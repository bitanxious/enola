use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex as SyncMutex;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::codec::Shape;
use crate::config::Settings;
use crate::event::{
    Draft, IngressLane, InstanceName, Kind, KindVersion, MAX_PAYLOAD_BYTES, NameError, NodeId,
    Payload, Sequence, StoredEvent, Stream, Timestamp,
};
use crate::files::{
    FileHash, FileMeta, FileReader, Files, FilesExt, LoadedFile, MediaHint, SavedFile,
};
use crate::journal::{Change, JournalReader, ReplayOrder, StateArea};
use crate::runtime::Pending;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CapabilityError {
    #[error("module {instance} lacks required capability {capability}")]
    Denied {
        instance: InstanceName,
        capability: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EmitError {
    #[error("module does not declare event kind {kind} version {version}")]
    Undeclared { kind: Kind, version: u16 },
    #[error("event of {0} bytes is over the limit")]
    TooLarge(usize),
    #[error("event parent cannot equal its own origin")]
    SelfParent,
    #[error("relayed event is missing its origin stamp")]
    MissingOrigin,
    #[error("module lacks emit capability")]
    Denied,
    #[error("kernel is no longer accepting events")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    #[error("module {0} is already registered")]
    Duplicate(String),
    #[error("module name is invalid")]
    BadName(#[from] NameError),
    #[error("module {module} declares a bad event kind")]
    BadKind {
        module: String,
        #[source]
        source: NameError,
    },
    #[error("module {module} declares an invalid or duplicate command {command:?}")]
    BadCommand { module: String, command: String },
}

pub type ModuleError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorClass {
    #[default]
    Transient,
    Fatal,
}

#[derive(Debug)]
pub struct ModuleFailure {
    pub class: ErrorClass,
    pub error: ModuleError,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Capabilities(u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub name: Cow<'static, str>,
    pub version: Cow<'static, str>,
    pub capabilities: Capabilities,
    pub emits: Cow<'static, [KindVersion]>,
    pub commands: Cow<'static, [Cow<'static, str>]>,
}

#[derive(Debug)]
pub struct Request {
    pub(crate) command: String,
    pub(crate) payload: Payload,
    pub(crate) answer: oneshot::Sender<Result<Payload, String>>,
}

pub(crate) type Requests = Arc<Mutex<mpsc::Receiver<Request>>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum KindFilter {
    #[default]
    All,
    Only(Vec<KindVersion>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interest {
    pub source: Option<InstanceName>,
    pub stream: Option<Stream>,
    pub kinds: KindFilter,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StartPosition {
    #[default]
    Earliest,
    Latest,
    After(Sequence),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    Replay,
    Live,
}

pub struct BatchView<'a> {
    pub events: &'a [StoredEvent],
    pub mode: DeliveryMode,
    pub head: Sequence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleOutcome {
    Ack,
    Retry(String),
    DeadLetter { sequence: Sequence, reason: String },
}

#[derive(Clone)]
pub struct ModuleContext {
    pub(crate) node_id: NodeId,
    pub(crate) instance: InstanceName,
    pub(crate) capabilities: Capabilities,
    pub(crate) emits: Arc<[KindVersion]>,
    pub(crate) live_queue: Option<mpsc::Sender<Pending>>,
    pub(crate) backfill_queue: Option<mpsc::Sender<Pending>>,
    pub(crate) ingress_wake: Arc<Notify>,
    pub(crate) requests: Option<Requests>,
    pub(crate) state: StateArea,
    pub(crate) staged: Arc<SyncMutex<Vec<Change>>>,
    pub(crate) journal: Arc<dyn JournalReader>,
    pub(crate) files: Arc<dyn Files>,
    pub(crate) cancel: CancellationToken,
}

type Build<T> = Box<dyn Fn(&Settings) -> Result<Box<T>, ModuleError> + Send + Sync>;

pub(crate) enum Entry {
    Actor {
        manifest: Manifest,
        build: Build<dyn Actor>,
    },
    Subscriber {
        manifest: Manifest,
        build: Build<dyn Subscriber>,
    },
}

#[derive(Default)]
pub struct Registry {
    entries: BTreeMap<String, Entry>,
    shapes: Vec<Arc<dyn Shape>>,
}

#[async_trait]
pub trait Actor: Send + 'static {
    async fn run(self: Box<Self>, context: ModuleContext) -> Result<(), ModuleFailure>;
}

#[async_trait]
pub trait Subscriber: Send + 'static {
    fn interest(&self) -> Interest {
        Interest::default()
    }

    fn start_position(&self) -> StartPosition {
        StartPosition::Earliest
    }

    fn replay_order(&self) -> ReplayOrder {
        ReplayOrder::StrictSequence
    }

    fn preferred_batch_size(&self) -> Option<NonZeroUsize> {
        None
    }

    fn coalesce_cursor_commits(&self) -> bool {
        false
    }

    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        context: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure>;

    async fn on_caught_up(&mut self, _context: &ModuleContext) -> Result<(), ModuleFailure> {
        Ok(())
    }

    async fn on_idle(&mut self, _context: &ModuleContext) -> Result<(), ModuleFailure> {
        Ok(())
    }
}

impl Capabilities {
    pub const NONE: Self = Self(0);
    pub const EMIT: Self = Self(1 << 0);
    pub const READ_JOURNAL: Self = Self(1 << 1);
    pub const READ_FILES: Self = Self(1 << 2);
    pub const WRITE_FILES: Self = Self(1 << 3);
    pub const COMMANDS: Self = Self(1 << 4);
    pub const STATE: Self = Self(1 << 5);
    pub const RELAY_EMIT: Self = Self(1 << 6);
    pub const ALL: Self = Self(0b0111_1111);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }
}

impl Manifest {
    pub const fn static_new(
        name: &'static str,
        version: &'static str,
        capabilities: Capabilities,
        emits: &'static [KindVersion],
        commands: &'static [Cow<'static, str>],
    ) -> Self {
        Self {
            name: Cow::Borrowed(name),
            version: Cow::Borrowed(version),
            capabilities,
            emits: Cow::Borrowed(emits),
            commands: Cow::Borrowed(commands),
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        InstanceName::try_from(self.name.as_ref())?;
        for emitted in self.emits.iter() {
            Kind::try_from(emitted.kind.as_ref()).map_err(|source| RegistryError::BadKind {
                module: self.name.as_ref().to_owned(),
                source,
            })?;
        }
        let mut seen = HashSet::with_capacity(self.commands.len());
        for command in self.commands.iter() {
            if command.is_empty() || !seen.insert(command.as_ref()) {
                return Err(RegistryError::BadCommand {
                    module: self.name.as_ref().to_owned(),
                    command: command.as_ref().to_owned(),
                });
            }
        }
        Ok(())
    }
}

impl ModuleFailure {
    pub fn transient(error: impl Into<ModuleError>) -> Self {
        Self {
            class: ErrorClass::Transient,
            error: error.into(),
        }
    }

    pub fn fatal(error: impl Into<ModuleError>) -> Self {
        Self {
            class: ErrorClass::Fatal,
            error: error.into(),
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> From<E> for ModuleFailure {
    fn from(error: E) -> Self {
        Self::transient(error)
    }
}

impl Interest {
    pub const fn is_all(&self) -> bool {
        self.source.is_none() && self.stream.is_none() && matches!(self.kinds, KindFilter::All)
    }

    pub fn kinds(kinds: Vec<KindVersion>) -> Self {
        Self {
            source: None,
            stream: None,
            kinds: KindFilter::Only(kinds),
        }
    }

    pub(crate) fn matches(&self, stored: &StoredEvent) -> bool {
        let event = &stored.event;
        if let Some(source) = &self.source
            && &event.source != source
        {
            return false;
        }
        if let Some(stream) = &self.stream
            && &event.stream != stream
        {
            return false;
        }
        match &self.kinds {
            KindFilter::All => true,
            KindFilter::Only(kinds) => kinds
                .iter()
                .any(|wanted| wanted.matches(&event.kind, event.version)),
        }
    }
}

impl Request {
    pub fn command(&self) -> &str {
        &self.command
    }

    pub const fn payload(&self) -> &Payload {
        &self.payload
    }

    pub fn answer(self, answer: Result<Payload, String>) {
        let _ = self.answer.send(answer);
    }
}

impl ModuleContext {
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn instance(&self) -> &InstanceName {
        &self.instance
    }

    pub fn state(&self) -> Result<&StateArea, CapabilityError> {
        self.require(Capabilities::STATE, "state")?;
        Ok(&self.state)
    }

    pub fn journal(&self) -> Result<&Arc<dyn JournalReader>, CapabilityError> {
        self.require(Capabilities::READ_JOURNAL, "read_journal")?;
        Ok(&self.journal)
    }

    pub fn stage(&self, change: Change) -> Result<(), CapabilityError> {
        self.require(Capabilities::STATE, "state")?;
        self.staged.lock().push(change);
        Ok(())
    }

    pub fn stage_put(
        &self,
        key: impl Into<String>,
        value: impl Into<Vec<u8>>,
    ) -> Result<(), CapabilityError> {
        self.stage(Change {
            key: key.into(),
            value: Some(value.into()),
        })
    }

    pub async fn save_file_bytes(
        &self,
        bytes: Vec<u8>,
        hint: MediaHint,
    ) -> Result<SavedFile, ModuleError> {
        self.require(Capabilities::WRITE_FILES, "write_files")?;
        Ok(self.files.save_bytes(bytes, hint).await?)
    }

    pub async fn read_file_bytes(&self, hash: FileHash) -> Result<Option<LoadedFile>, ModuleError> {
        self.require(Capabilities::READ_FILES, "read_files")?;
        Ok(self.files.read_bytes(hash).await?)
    }

    pub async fn open_file(&self, hash: FileHash) -> Result<Option<FileReader>, ModuleError> {
        self.require(Capabilities::READ_FILES, "read_files")?;
        Ok(self.files.open_reader(hash).await?)
    }

    pub async fn file_exists(&self, hash: FileHash) -> Result<Option<FileMeta>, ModuleError> {
        self.require(Capabilities::READ_FILES, "read_files")?;
        Ok(self.files.check_exists(hash).await?)
    }

    pub async fn next_request(&self) -> Result<Request, CapabilityError> {
        self.require(Capabilities::COMMANDS, "commands")?;
        let Some(requests) = &self.requests else {
            return std::future::pending().await;
        };
        match requests.lock().await.recv().await {
            Some(request) => Ok(request),
            None => std::future::pending().await,
        }
    }

    pub fn stopped_now(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub async fn stopped(&self) {
        self.cancel.cancelled().await;
    }

    pub async fn emit(&self, draft: Draft) -> Result<(), EmitError> {
        self.emit_lane(draft, IngressLane::Live).await
    }

    pub async fn emit_lane(&self, draft: Draft, lane: IngressLane) -> Result<(), EmitError> {
        self.send(draft, lane, None).await
    }

    pub async fn emit_stored(&self, draft: Draft) -> Result<Sequence, EmitError> {
        let (receipt, stored) = oneshot::channel();
        self.send(draft, IngressLane::Live, Some(receipt)).await?;
        stored.await.map_err(|_| EmitError::Closed)
    }

    pub async fn emit_batch_submit(
        &self,
        drafts: Vec<Draft>,
        lane: IngressLane,
    ) -> Result<Option<oneshot::Receiver<Sequence>>, EmitError> {
        if !self.capabilities.contains(Capabilities::EMIT) {
            return Err(EmitError::Denied);
        }
        let queue = self.queue_for(lane)?;
        let now = Timestamp::now();
        let mut events = Vec::with_capacity(drafts.len());
        for draft in drafts {
            self.check_draft(&draft)?;
            events.push(draft.into_event(self.instance.clone(), now));
        }
        if events.is_empty() {
            return Ok(None);
        }
        let (receipt, stored) = oneshot::channel();
        queue
            .send(Pending::Batch {
                events,
                receipt: Some(receipt),
            })
            .await
            .map_err(|_| EmitError::Closed)?;
        self.ingress_wake.notify_one();
        Ok(Some(stored))
    }

    pub async fn emit_batch(
        &self,
        drafts: Vec<Draft>,
        lane: IngressLane,
    ) -> Result<Option<Sequence>, EmitError> {
        let Some(stored) = self.emit_batch_submit(drafts, lane).await? else {
            return Ok(None);
        };
        stored.await.map(Some).map_err(|_| EmitError::Closed)
    }

    pub async fn emit_many_unacked(
        &self,
        drafts: Vec<Draft>,
        lane: IngressLane,
    ) -> Result<(), EmitError> {
        if !self.capabilities.contains(Capabilities::EMIT) {
            return Err(EmitError::Denied);
        }
        let queue = self.queue_for(lane)?;
        let now = Timestamp::now();
        let mut events = Vec::with_capacity(drafts.len());
        for draft in drafts {
            self.check_draft(&draft)?;
            events.push(draft.into_event(self.instance.clone(), now));
        }
        if events.is_empty() {
            return Ok(());
        }
        queue
            .send(Pending::Batch {
                events,
                receipt: None,
            })
            .await
            .map_err(|_| EmitError::Closed)?;
        self.ingress_wake.notify_one();
        Ok(())
    }

    pub async fn settle(&self) -> Result<(), EmitError> {
        if !self.capabilities.contains(Capabilities::EMIT) {
            return Err(EmitError::Denied);
        }
        let live_queue = self.queue_for(IngressLane::Live)?;
        let (live_barrier, live_stored) = oneshot::channel();
        live_queue
            .send(Pending::Barrier(live_barrier))
            .await
            .map_err(|_| EmitError::Closed)?;
        self.ingress_wake.notify_one();
        live_stored.await.map_err(|_| EmitError::Closed)?;

        if let Some(backfill_queue) = &self.backfill_queue {
            let (bf_barrier, bf_stored) = oneshot::channel();
            backfill_queue
                .send(Pending::Barrier(bf_barrier))
                .await
                .map_err(|_| EmitError::Closed)?;
            self.ingress_wake.notify_one();
            bf_stored.await.map_err(|_| EmitError::Closed)?;
        }
        Ok(())
    }

    pub(crate) fn take_staged(&self) -> Vec<Change> {
        std::mem::take(&mut *self.staged.lock())
    }

    pub(crate) fn clear_staged(&self) {
        self.staged.lock().clear();
    }

    fn require(
        &self,
        needed: Capabilities,
        capability: &'static str,
    ) -> Result<(), CapabilityError> {
        if self.capabilities.contains(needed) {
            return Ok(());
        }
        Err(CapabilityError::Denied {
            instance: self.instance.clone(),
            capability,
        })
    }

    fn queue_for(&self, lane: IngressLane) -> Result<&mpsc::Sender<Pending>, EmitError> {
        match lane {
            IngressLane::Live => self.live_queue.as_ref().ok_or(EmitError::Denied),
            IngressLane::Backfill => self
                .backfill_queue
                .as_ref()
                .or(self.live_queue.as_ref())
                .ok_or(EmitError::Denied),
        }
    }

    fn check_draft(&self, draft: &Draft) -> Result<(), EmitError> {
        let declared = self
            .emits
            .iter()
            .any(|known| known.matches(&draft.kind, draft.version));
        if !declared {
            return Err(EmitError::Undeclared {
                kind: draft.kind.clone(),
                version: draft.version,
            });
        }
        let size = draft.payload.as_ref().len();
        if size > MAX_PAYLOAD_BYTES {
            return Err(EmitError::TooLarge(size));
        }
        if draft.origin.is_some() && draft.origin == draft.parent {
            return Err(EmitError::SelfParent);
        }
        Ok(())
    }

    async fn send(
        &self,
        draft: Draft,
        lane: IngressLane,
        receipt: Option<oneshot::Sender<Sequence>>,
    ) -> Result<(), EmitError> {
        if !self.capabilities.contains(Capabilities::EMIT) {
            return Err(EmitError::Denied);
        }
        self.check_draft(&draft)?;
        let queue = self.queue_for(lane)?;
        let event = draft.into_event(self.instance.clone(), Timestamp::now());
        queue
            .send(Pending::Event { event, receipt })
            .await
            .map_err(|_| EmitError::Closed)?;
        self.ingress_wake.notify_one();
        Ok(())
    }
}

impl Entry {
    pub(crate) const fn manifest(&self) -> &Manifest {
        match self {
            Self::Actor { manifest, .. } | Self::Subscriber { manifest, .. } => manifest,
        }
    }
}

impl Registry {
    pub fn actor(
        &mut self,
        manifest: Manifest,
        build: impl Fn(&Settings) -> Result<Box<dyn Actor>, ModuleError> + Send + Sync + 'static,
    ) -> Result<(), RegistryError> {
        let build: Build<dyn Actor> = Box::new(build);
        self.add(Entry::Actor { manifest, build })
    }

    pub fn subscriber(
        &mut self,
        manifest: Manifest,
        build: impl Fn(&Settings) -> Result<Box<dyn Subscriber>, ModuleError> + Send + Sync + 'static,
    ) -> Result<(), RegistryError> {
        let build: Build<dyn Subscriber> = Box::new(build);
        self.add(Entry::Subscriber { manifest, build })
    }

    pub fn register_shape(&mut self, shape: impl Shape) {
        self.shapes.push(Arc::new(shape));
    }

    pub fn shapes(&self) -> &[Arc<dyn Shape>] {
        &self.shapes
    }

    pub fn manifests(&self) -> impl Iterator<Item = &Manifest> {
        self.entries.values().map(Entry::manifest)
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.get(name)
    }

    fn add(&mut self, entry: Entry) -> Result<(), RegistryError> {
        let manifest = entry.manifest();
        manifest.validate()?;
        let name = manifest.name.as_ref().to_owned();
        if self.entries.contains_key(&name) {
            return Err(RegistryError::Duplicate(name));
        }
        self.entries.insert(name, entry);
        Ok(())
    }
}
