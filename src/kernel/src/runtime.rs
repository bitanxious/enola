use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::codec::Shape;
use crate::config::{Config, ConfigError, KernelConfig, Settings};
use crate::event::{
    Draft, Event, IngressLane, InstanceName, KindVersion, MAX_PAYLOAD_BYTES, NodeId, Origin,
    Payload, Sequence, StoredEvent, Timestamp,
};
use crate::files::Files;
use crate::journal::{
    Change, DeadLetter, JournalReader, JournalWriter, ReaderExt, ReplayOrder, State, StateArea,
    StorageError, WriterExt,
};
use crate::module::{
    Actor, BatchView, Capabilities, DeliveryMode, EmitError, Entry, ErrorClass, HandleOutcome,
    Manifest, ModuleContext, ModuleError, ModuleFailure, Registry, Request, Requests,
    StartPosition, Subscriber,
};

const WAITING_REQUESTS: usize = 64;
const POSITION_KEY: &str = "sequence";
const CLOSING_RETRY: Duration = Duration::from_millis(50);
const SKIPPED_BEFORE_FLUSH: u64 = 4_096;
const WAL_GROUP_COMMIT_MAX: usize = 8_192;
const WAL_GROUP_COMMIT_BYTES: usize = 4 << 20;
const WAL_LANE_DEPTH: usize = 2;
const CONSUMER_DRAIN_CAP: Duration = Duration::from_secs(2);
const DRAIN_POLL: Duration = Duration::from_millis(20);
const IDLE_AFTER: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    #[error("{instance} uses unknown module {module}, available: {available}")]
    UnknownModule {
        instance: InstanceName,
        module: String,
        available: String,
    },
    #[error("failed to set up {instance}: {source}")]
    Setup {
        instance: InstanceName,
        source: ModuleError,
    },
    #[error("invalid kernel configuration")]
    InvalidConfig(#[from] ConfigError),
    #[error("failed to open the journal")]
    Journal(#[from] StorageError),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StopError {
    #[error("{0} events could not be stored before shutdown")]
    Lost(u64),
    #[error("writer did not stop in time, so some events may not be stored")]
    WriterStuck,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CommandError {
    #[error("no running module is called {0}")]
    UnknownTarget(String),
    #[error("{target} has no command {command}")]
    UnknownCommand { target: String, command: String },
    #[error("{0}")]
    Refused(String),
    #[error("the module stopped before it answered")]
    Unanswered,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DynamicError {
    #[error("instance {0} is already registered")]
    AlreadyRegistered(InstanceName),
    #[error("manifest is invalid: {0}")]
    InvalidManifest(String),
}

struct Desk {
    commands: Vec<String>,
    requests: mpsc::Sender<Request>,
}

enum Built {
    Actor(Box<dyn Actor>),
    Subscriber(Box<dyn Subscriber>),
}

struct Instance {
    name: InstanceName,
    module: String,
    manifest: Manifest,
    settings: Settings,
    first: Built,
}

struct RingChunk {
    first: Sequence,
    last: Sequence,
    approx_bytes: usize,
    events: Arc<Vec<Event>>,
    materialized: OnceLock<Arc<[StoredEvent]>>,
}

struct LiveRingState {
    chunks: VecDeque<Arc<RingChunk>>,
    total: usize,
    bytes: usize,
}

struct LiveRing {
    capacity: usize,
    max_bytes: usize,
    active_subscribers: Arc<AtomicUsize>,
    has_chunks: AtomicBool,
    state: RwLock<LiveRingState>,
}

struct LiveSubscriberGuard {
    shared: Arc<Shared>,
}

enum RingPage {
    Shared {
        chunk: Arc<[StoredEvent]>,
        start: usize,
        end: usize,
    },
    Owned(Vec<StoredEvent>),
}

impl RingPage {
    fn as_slice(&self) -> &[StoredEvent] {
        match self {
            Self::Shared { chunk, start, end } => &chunk[*start..*end],
            Self::Owned(vec) => vec.as_slice(),
        }
    }
}

struct Shared {
    node_id: NodeId,
    registry: Registry,
    config: KernelConfig,
    reader: Arc<dyn JournalReader>,
    state: Arc<dyn State>,
    files: Arc<dyn Files>,
    ring: LiveRing,
    replay_io: Arc<Semaphore>,
    board: StatusBoard,
    instances: RwLock<HashSet<InstanceName>>,
    desks: RwLock<BTreeMap<InstanceName, Desk>>,
    head: Arc<watch::Sender<Option<Sequence>>>,
    ingress_wake: Arc<Notify>,
    dynamic_live: mpsc::Sender<Pending>,
    dynamic_backfill: mpsc::Sender<Pending>,
}

pub struct Kernel {
    shared: Arc<Shared>,
    writer: Arc<dyn JournalWriter>,
    instances: Vec<Instance>,
    dynamic_live_rx: mpsc::Receiver<Pending>,
    dynamic_backfill_rx: mpsc::Receiver<Pending>,
}

#[derive(Clone)]
pub struct KernelClient {
    shared: Arc<Shared>,
}

pub struct KernelHandle {
    client: KernelClient,
    subscriber_names: Vec<InstanceName>,
    stop_actors: CancellationToken,
    stop_writer: CancellationToken,
    stop_subscribers: CancellationToken,
    actors: JoinSet<()>,
    subscribers: JoinSet<()>,
    writer: JoinHandle<u64>,
}

pub struct DynamicSession {
    context: ModuleContext,
    shared: Arc<Shared>,
    instance: InstanceName,
}

struct Supervisor {
    shared: Arc<Shared>,
    instance: InstanceName,
    module: String,
    manifest: Manifest,
    settings: Settings,
    first: Option<Built>,
    live_queue: Option<mpsc::Sender<Pending>>,
    backfill_queue: Option<mpsc::Sender<Pending>>,
    requests: Option<Requests>,
    cancel: CancellationToken,
}

struct Runner {
    shared: Arc<Shared>,
    context: ModuleContext,
    positions: StateArea,
    dlq: StateArea,
    head: watch::Receiver<Option<Sequence>>,
    _live_guard: LiveSubscriberGuard,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Activity {
    #[default]
    Starting,
    Running,
    WaitingToRestart,
    Degraded,
    Halted,
    Finished,
    Stopped,
    Disconnected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModuleStatus {
    pub activity: Activity,
    pub restarts: u64,
    pub dead_letters: u64,
    pub last_error: Option<String>,
    pub position: Option<Sequence>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriterStatus {
    pub stored: u64,
    pub failed_writes: u64,
    pub last_error: Option<String>,
    pub last: Option<Sequence>,
    pub last_ingest_lag_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelStatus {
    pub node_id: NodeId,
    pub modules: BTreeMap<InstanceName, ModuleStatus>,
    pub writer: WriterStatus,
}

#[derive(Debug, Default)]
struct StatusSlow {
    node_id: NodeId,
    modules: BTreeMap<InstanceName, ModuleStatus>,
    writer_last_error: Option<String>,
}

#[derive(Debug, Default)]
struct StatusBoardInner {
    stored: AtomicU64,
    failed_writes: AtomicU64,
    last_seq: AtomicU64,
    has_lag: AtomicBool,
    last_ingest_lag_ms: AtomicI64,
    has_error: AtomicBool,
    slow: Mutex<StatusSlow>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StatusBoard(Arc<StatusBoardInner>);

pub(crate) enum Pending {
    Event {
        event: Event,
        receipt: Option<oneshot::Sender<Sequence>>,
    },
    Batch {
        events: Vec<Event>,
        receipt: Option<oneshot::Sender<Sequence>>,
    },
    Barrier(oneshot::Sender<()>),
}

#[derive(Default)]
struct Batch {
    events: Vec<Event>,
    bytes: usize,
    receipts: Vec<(u64, oneshot::Sender<Sequence>)>,
    barriers: Vec<oneshot::Sender<()>>,
}

struct Ingress {
    live: Vec<mpsc::Receiver<Pending>>,
    backfill: Vec<mpsc::Receiver<Pending>>,
    wake: Arc<Notify>,
    live_cursor: usize,
    backfill_cursor: usize,
    live_streak: usize,
}

struct WalWriteReq {
    events: Arc<Vec<Event>>,
    reply: oneshot::Sender<Result<Sequence, StorageError>>,
}

struct WalWriterLane {
    tx: Option<std_mpsc::SyncSender<WalWriteReq>>,
    handle: Option<thread::JoinHandle<()>>,
}

struct Writer {
    ingress: Ingress,
    journal: Arc<dyn JournalWriter>,
    wal_lane: Option<WalWriterLane>,
    shared: Arc<Shared>,
    close: CancellationToken,
    closing_since: Option<Instant>,
}

impl RingChunk {
    #[inline]
    fn len(&self) -> usize {
        self.events.len()
    }

    fn materialize(&self) -> &Arc<[StoredEvent]> {
        self.materialized.get_or_init(|| {
            let mut stored = Vec::with_capacity(self.events.len());
            for (offset, event) in self.events.iter().enumerate() {
                stored.push(StoredEvent {
                    sequence: self.first.plus(offset as u64),
                    event: event.clone(),
                });
            }
            Arc::from(stored)
        })
    }
}

impl Drop for LiveSubscriberGuard {
    fn drop(&mut self) {
        let prev = self
            .shared
            .ring
            .active_subscribers
            .fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && self.shared.head.receiver_count() == 0 {
            self.shared.ring.clear();
        }
    }
}

impl Shared {
    fn has_live_subscribers(&self) -> bool {
        self.ring.active_subscribers() > 0 || self.head.receiver_count() > 0
    }

    fn register_live_subscriber(self: &Arc<Self>) -> LiveSubscriberGuard {
        self.ring.active_subscribers.fetch_add(1, Ordering::AcqRel);
        LiveSubscriberGuard {
            shared: Arc::clone(self),
        }
    }
}

impl LiveRing {
    fn new(capacity: usize, max_bytes: usize) -> Self {
        Self {
            capacity,
            max_bytes,
            active_subscribers: Arc::new(AtomicUsize::new(0)),
            has_chunks: AtomicBool::new(false),
            state: RwLock::new(LiveRingState {
                chunks: VecDeque::with_capacity(64),
                total: 0,
                bytes: 0,
            }),
        }
    }

    fn active_subscribers(&self) -> usize {
        self.active_subscribers.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn approx_bytes(&self) -> usize {
        self.state.read().bytes
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state.read().total
    }

    fn clear(&self) {
        let mut state = self.state.write();
        state.chunks.clear();
        state.total = 0;
        state.bytes = 0;
        self.has_chunks.store(false, Ordering::Release);
    }

    fn push_chunk(&self, first: Sequence, events: Arc<Vec<Event>>) {
        let Some(last_off) = events.len().checked_sub(1) else {
            return;
        };
        let approx_bytes = approx_chunk_bytes(&events);
        if approx_bytes > self.max_bytes {
            self.clear();
            return;
        }
        let len = events.len();
        let chunk = Arc::new(RingChunk {
            first,
            last: first.plus(last_off as u64),
            approx_bytes,
            events,
            materialized: OnceLock::new(),
        });
        let mut state = self.state.write();
        if state
            .chunks
            .back()
            .is_some_and(|back| back.last.plus(1) != first)
        {
            state.chunks.clear();
            state.total = 0;
            state.bytes = 0;
        }
        state.total = state.total.saturating_add(len);
        state.bytes = state.bytes.saturating_add(approx_bytes);
        state.chunks.push_back(chunk);
        while !state.chunks.is_empty()
            && (state.bytes > self.max_bytes
                || (state.chunks.len() > 1 && state.total > self.capacity))
        {
            if let Some(old) = state.chunks.pop_front() {
                state.total = state.total.saturating_sub(old.len());
                state.bytes = state.bytes.saturating_sub(old.approx_bytes);
            }
        }
        self.has_chunks
            .store(!state.chunks.is_empty(), Ordering::Release);
    }

    fn read_after_page(&self, position: Option<Sequence>, limit: usize) -> Option<RingPage> {
        if !self.has_chunks.load(Ordering::Acquire) {
            return None;
        }
        let state = self.state.read();
        let oldest = state.chunks.front()?.first;
        let newest = state.chunks.back()?.last;
        let wanted = position.map_or(Sequence::FIRST, |seq| seq.plus(1));
        if wanted < oldest {
            return None;
        }
        if wanted == newest.plus(1) {
            return Some(RingPage::Owned(Vec::new()));
        }
        if wanted > newest {
            return None;
        }
        let (s0, s1) = state.chunks.as_slices();
        let chunk_idx = if let Some(last0) = s0.last()
            && last0.last >= wanted
        {
            s0.partition_point(|chunk| chunk.last < wanted)
        } else {
            s0.len() + s1.partition_point(|chunk| chunk.last < wanted)
        };
        let first_chunk = state.chunks.get(chunk_idx)?;
        if wanted < first_chunk.first {
            return None;
        }
        let start = usize::try_from(wanted.get() - first_chunk.first.get()).ok()?;
        if start >= first_chunk.len() {
            return None;
        }
        if limit == 0 {
            return Some(RingPage::Owned(Vec::new()));
        }
        let take_first = (first_chunk.len() - start).min(limit);
        if take_first == limit || chunk_idx + 1 == state.chunks.len() {
            let chunk = Arc::clone(first_chunk);
            drop(state);
            return Some(RingPage::Shared {
                chunk: Arc::clone(chunk.materialize()),
                start,
                end: start + take_first,
            });
        }

        let mut needed = Vec::new();
        needed.push(Arc::clone(first_chunk));
        let mut collected = take_first;
        let mut expected_next = first_chunk.last.plus(1);
        let mut idx = chunk_idx + 1;
        while collected < limit && idx < state.chunks.len() {
            let next_chunk = &state.chunks[idx];
            if next_chunk.first != expected_next {
                return None;
            }
            needed.push(Arc::clone(next_chunk));
            collected = collected.saturating_add(next_chunk.len());
            expected_next = next_chunk.last.plus(1);
            idx += 1;
        }
        drop(state);

        let mut out = Vec::with_capacity(collected.min(limit));
        for (i, chunk) in needed.iter().enumerate() {
            let mat = chunk.materialize();
            let slice = if i == 0 { &mat[start..] } else { &mat[..] };
            let take = slice.len().min(limit - out.len());
            out.extend_from_slice(&slice[..take]);
            if out.len() >= limit {
                break;
            }
        }
        Some(RingPage::Owned(out))
    }

    fn read_after(&self, position: Option<Sequence>, limit: usize) -> Option<Vec<StoredEvent>> {
        self.read_after_page(position, limit)
            .map(|page| match page {
                RingPage::Shared { chunk, start, end } => chunk[start..end].to_vec(),
                RingPage::Owned(vec) => vec,
            })
    }
}

impl Kernel {
    pub fn new(
        node_id: NodeId,
        registry: Registry,
        config: Config,
        writer: Arc<dyn JournalWriter>,
        reader: Arc<dyn JournalReader>,
        state: Arc<dyn State>,
        files: Arc<dyn Files>,
    ) -> Result<Self, BuildError> {
        config.kernel.validate()?;
        let last = writer.last()?;
        let board = StatusBoard::default();
        board.set_node(node_id);
        board.set_initial_last(last);
        let mut instances = Vec::with_capacity(config.modules.len());
        for (name, module) in config.modules {
            if !module.enabled {
                continue;
            }
            let wanted = module.module.unwrap_or_else(|| name.to_string());
            let entry = registry
                .get(&wanted)
                .ok_or_else(|| BuildError::UnknownModule {
                    instance: name.clone(),
                    module: wanted.clone(),
                    available: available(&registry),
                })?;
            let first =
                Built::new(entry, &module.settings).map_err(|source| BuildError::Setup {
                    instance: name.clone(),
                    source,
                })?;
            board.module(&name, |_| {});
            instances.push(Instance {
                name,
                module: wanted,
                manifest: entry.manifest().clone(),
                settings: module.settings,
                first,
            });
        }
        let queue_size = config.kernel.queue.get();
        let (dynamic_live, dynamic_live_rx) = mpsc::channel(queue_size);
        let (dynamic_backfill, dynamic_backfill_rx) = mpsc::channel(queue_size);
        let ring = LiveRing::new(
            config.kernel.ring_capacity.get(),
            config.kernel.ring_max_bytes,
        );
        let replay_io = Arc::new(Semaphore::new(config.kernel.replay_io_limit.get()));
        let active_names: HashSet<InstanceName> = instances
            .iter()
            .map(|instance| instance.name.clone())
            .collect();
        let shared = Arc::new(Shared {
            node_id,
            registry,
            config: config.kernel,
            reader,
            state,
            files,
            ring,
            replay_io,
            board,
            instances: RwLock::new(active_names),
            desks: RwLock::default(),
            head: Arc::new(watch::Sender::new(last)),
            ingress_wake: Arc::new(Notify::new()),
            dynamic_live,
            dynamic_backfill,
        });
        Ok(Self {
            shared,
            writer,
            instances,
            dynamic_live_rx,
            dynamic_backfill_rx,
        })
    }

    pub fn start(self) -> KernelHandle {
        let stop_actors = CancellationToken::new();
        let stop_writer = CancellationToken::new();
        let stop_subscribers = CancellationToken::new();
        let mut live_rxs = vec![self.dynamic_live_rx];
        let mut backfill_rxs = vec![self.dynamic_backfill_rx];
        let mut actors = JoinSet::new();
        let mut subscribers = JoinSet::new();
        let mut subscriber_names = Vec::new();
        let queue_cap = self.shared.config.queue.get();

        for instance in self.instances {
            let can_emit = instance.manifest.capabilities.contains(Capabilities::EMIT);
            let (live_tx, backfill_tx) = if can_emit {
                let (l_tx, l_rx) = mpsc::channel(queue_cap);
                let (b_tx, b_rx) = mpsc::channel(queue_cap);
                live_rxs.push(l_rx);
                backfill_rxs.push(b_rx);
                (Some(l_tx), Some(b_tx))
            } else {
                (None, None)
            };
            let requests = instance
                .manifest
                .capabilities
                .contains(Capabilities::COMMANDS)
                .then(|| open_desk(&self.shared, &instance.name, &instance.manifest));
            let is_actor = matches!(instance.first, Built::Actor(_));
            if !is_actor {
                subscriber_names.push(instance.name.clone());
            }
            let (tasks, cancel) = if is_actor {
                (&mut actors, stop_actors.clone())
            } else {
                (&mut subscribers, stop_subscribers.clone())
            };
            let supervisor = Supervisor {
                shared: Arc::clone(&self.shared),
                instance: instance.name,
                module: instance.module,
                manifest: instance.manifest,
                settings: instance.settings,
                first: Some(instance.first),
                live_queue: live_tx,
                backfill_queue: backfill_tx,
                requests,
                cancel,
            };
            tasks.spawn(supervisor.run());
        }

        let wal_lane = WalWriterLane::spawn(Arc::clone(&self.writer));
        let writer = Writer {
            ingress: Ingress::new(
                live_rxs,
                backfill_rxs,
                Arc::clone(&self.shared.ingress_wake),
            ),
            journal: self.writer,
            wal_lane,
            shared: Arc::clone(&self.shared),
            close: stop_writer.clone(),
            closing_since: None,
        };
        KernelHandle {
            client: KernelClient {
                shared: self.shared,
            },
            subscriber_names,
            stop_actors,
            stop_writer,
            stop_subscribers,
            actors,
            subscribers,
            writer: tokio::spawn(writer.run()),
        }
    }
}

impl KernelClient {
    pub fn node_id(&self) -> NodeId {
        self.shared.node_id
    }

    pub fn newest(&self) -> watch::Receiver<Option<Sequence>> {
        self.shared.head.subscribe()
    }

    pub fn status(&self) -> KernelStatus {
        self.shared.board.snapshot()
    }

    pub fn journal(&self) -> &Arc<dyn JournalReader> {
        &self.shared.reader
    }

    pub fn files(&self) -> &Arc<dyn Files> {
        &self.shared.files
    }

    pub fn state(&self) -> &Arc<dyn State> {
        &self.shared.state
    }

    pub fn shapes(&self) -> &[Arc<dyn Shape>] {
        self.shared.registry.shapes()
    }

    pub fn read_live_ring(
        &self,
        position: Option<Sequence>,
        limit: usize,
    ) -> Option<Vec<StoredEvent>> {
        self.shared.ring.read_after(position, limit)
    }

    pub async fn read_after_bounded(
        &self,
        position: Option<Sequence>,
        limit: usize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let Some(limit) = NonZeroUsize::new(limit) else {
            return Ok(Vec::new());
        };
        let Ok(_permit) = self.shared.replay_io.acquire().await else {
            return Ok(Vec::new());
        };
        self.shared.reader.read_page(position, limit, order).await
    }

    pub async fn ingest_drafts_submit(
        &self,
        source: InstanceName,
        drafts: Vec<Draft>,
        lane: IngressLane,
    ) -> Result<Option<oneshot::Receiver<Sequence>>, EmitError> {
        if drafts.is_empty() {
            return Ok(None);
        }
        let now = Timestamp::now();
        let mut events = Vec::with_capacity(drafts.len());
        for mut draft in drafts {
            let size = draft.payload.as_ref().len();
            if size > MAX_PAYLOAD_BYTES {
                return Err(EmitError::TooLarge(size));
            }
            draft.origin = None;
            draft.ingested_at = None;
            events.push(draft.into_event(source.clone(), now));
        }
        let queue = match lane {
            IngressLane::Live => &self.shared.dynamic_live,
            IngressLane::Backfill => &self.shared.dynamic_backfill,
        };
        let (receipt, stored) = oneshot::channel();
        queue
            .send(Pending::Batch {
                events,
                receipt: Some(receipt),
            })
            .await
            .map_err(|_| EmitError::Closed)?;
        self.shared.ingress_wake.notify_one();
        Ok(Some(stored))
    }

    pub async fn ingest_drafts(
        &self,
        source: InstanceName,
        drafts: Vec<Draft>,
        lane: IngressLane,
    ) -> Result<Option<Sequence>, EmitError> {
        let Some(stored) = self.ingest_drafts_submit(source, drafts, lane).await? else {
            return Ok(None);
        };
        stored.await.map(Some).map_err(|_| EmitError::Closed)
    }

    pub async fn ingest_relayed_submit(
        &self,
        events: Vec<Event>,
        lane: IngressLane,
    ) -> Result<Option<oneshot::Receiver<Sequence>>, EmitError> {
        if events.is_empty() {
            return Ok(None);
        }
        for event in &events {
            let size = event.payload.as_ref().len();
            if size > MAX_PAYLOAD_BYTES {
                return Err(EmitError::TooLarge(size));
            }
            if event.origin.is_none() {
                return Err(EmitError::MissingOrigin);
            }
            if event.origin == event.parent {
                return Err(EmitError::SelfParent);
            }
        }
        let queue = match lane {
            IngressLane::Live => &self.shared.dynamic_live,
            IngressLane::Backfill => &self.shared.dynamic_backfill,
        };
        let (receipt, stored) = oneshot::channel();
        queue
            .send(Pending::Batch {
                events,
                receipt: Some(receipt),
            })
            .await
            .map_err(|_| EmitError::Closed)?;
        self.shared.ingress_wake.notify_one();
        Ok(Some(stored))
    }

    pub async fn ingest_relayed(
        &self,
        events: Vec<Event>,
        lane: IngressLane,
    ) -> Result<Option<Sequence>, EmitError> {
        let Some(stored) = self.ingest_relayed_submit(events, lane).await? else {
            return Ok(None);
        };
        stored.await.map(Some).map_err(|_| EmitError::Closed)
    }

    pub fn register_dynamic(
        &self,
        instance: InstanceName,
        manifest: &Manifest,
        cancel: CancellationToken,
    ) -> Result<DynamicSession, DynamicError> {
        manifest
            .validate()
            .map_err(|error| DynamicError::InvalidManifest(error.to_string()))?;
        if !self.shared.instances.write().insert(instance.clone()) {
            return Err(DynamicError::AlreadyRegistered(instance));
        }
        let requests = manifest
            .capabilities
            .contains(Capabilities::COMMANDS)
            .then(|| open_desk(&self.shared, &instance, manifest));
        self.shared
            .board
            .module(&instance, |status| status.activity = Activity::Running);
        let emits: Arc<[KindVersion]> = Arc::from(manifest.emits.as_ref());
        let context = ModuleContext {
            node_id: self.shared.node_id,
            instance: instance.clone(),
            capabilities: manifest.capabilities,
            emits,
            live_queue: manifest
                .capabilities
                .contains(Capabilities::EMIT)
                .then(|| self.shared.dynamic_live.clone()),
            backfill_queue: manifest
                .capabilities
                .contains(Capabilities::EMIT)
                .then(|| self.shared.dynamic_backfill.clone()),
            ingress_wake: Arc::clone(&self.shared.ingress_wake),
            requests,
            state: StateArea::module(Arc::clone(&self.shared.state), &instance),
            staged: Arc::default(),
            journal: Arc::clone(&self.shared.reader),
            files: Arc::clone(&self.shared.files),
            cancel,
        };
        Ok(DynamicSession {
            context,
            shared: Arc::clone(&self.shared),
            instance,
        })
    }

    pub async fn command(
        &self,
        target: &str,
        command: &str,
        payload: Payload,
    ) -> Result<Payload, CommandError> {
        let unknown = || CommandError::UnknownTarget(target.to_owned());
        let instance = InstanceName::try_from(target).map_err(|_| unknown())?;
        let sender = {
            let desks = self.shared.desks.read();
            let desk = desks.get(&instance).ok_or_else(unknown)?;
            if !desk.commands.iter().any(|known| known == command) {
                return Err(CommandError::UnknownCommand {
                    target: target.to_owned(),
                    command: command.to_owned(),
                });
            }
            desk.requests.clone()
        };
        let (answer, answered) = oneshot::channel();
        let request = Request {
            command: command.to_owned(),
            payload,
            answer,
        };
        sender
            .send(request)
            .await
            .map_err(|_| CommandError::Unanswered)?;
        answered
            .await
            .map_err(|_| CommandError::Unanswered)?
            .map_err(CommandError::Refused)
    }

    pub async fn dead_letters(
        &self,
        instance: &InstanceName,
    ) -> Result<Vec<DeadLetter>, StorageError> {
        let area = StateArea::dlq(Arc::clone(&self.shared.state), instance);
        let rows = area.list("").await?;
        let mut found = Vec::with_capacity(rows.len());
        for (_, bytes) in rows {
            if let Some(letter) = decode_dlq(&bytes) {
                found.push(letter);
            }
        }
        Ok(found)
    }

    pub async fn drop_dead_letter(
        &self,
        instance: &InstanceName,
        sequence: Sequence,
    ) -> Result<(), StorageError> {
        let area = StateArea::dlq(Arc::clone(&self.shared.state), instance);
        area.write(vec![Change {
            key: dlq_key(sequence),
            value: None,
        }])
        .await
    }

    pub async fn seek_subscriber(
        &self,
        instance: &InstanceName,
        position: Option<Sequence>,
    ) -> Result<(), StorageError> {
        let area = StateArea::position(Arc::clone(&self.shared.state), instance);
        let value = position.map(|seq| seq.get().to_be_bytes().to_vec());
        area.write(vec![Change {
            key: POSITION_KEY.to_owned(),
            value,
        }])
        .await
    }
}

impl DynamicSession {
    pub const fn context(&self) -> &ModuleContext {
        &self.context
    }
}

impl Drop for DynamicSession {
    fn drop(&mut self) {
        self.shared.instances.write().remove(&self.instance);
        self.shared.desks.write().remove(&self.instance);
        self.shared.board.disconnect_dynamic(&self.instance);
    }
}

impl KernelHandle {
    pub fn client(&self) -> KernelClient {
        self.client.clone()
    }

    pub fn newest(&self) -> watch::Receiver<Option<Sequence>> {
        self.client.newest()
    }

    pub fn status(&self) -> KernelStatus {
        self.client.status()
    }

    pub async fn command(
        &self,
        target: &str,
        command: &str,
        payload: Payload,
    ) -> Result<Payload, CommandError> {
        self.client.command(target, command, payload).await
    }

    pub async fn stop(mut self) -> Result<(), StopError> {
        self.stop_actors.cancel();
        while self.actors.join_next().await.is_some() {}
        self.drain_subscribers().await;
        self.stop_subscribers.cancel();
        while self.subscribers.join_next().await.is_some() {}
        self.stop_writer.cancel();
        let shared = &self.client.shared;
        let limit = shared.config.grace().saturating_mul(2) + shared.config.flush();
        let written = timeout(limit, &mut self.writer).await;
        match written {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(lost)) => Err(StopError::Lost(lost)),
            Ok(Err(_)) => Err(StopError::WriterStuck),
            Err(_) => {
                self.writer.abort();
                Err(StopError::WriterStuck)
            }
        }
    }

    async fn drain_subscribers(&self) {
        if self.subscribers.is_empty() {
            return;
        }
        let Some(target) = *self.client.shared.head.borrow() else {
            return;
        };
        let deadline = Instant::now() + self.client.shared.config.grace().min(CONSUMER_DRAIN_CAP);
        loop {
            let status = self.client.status();
            let caught_up = self.subscriber_names.iter().all(|name| {
                status.modules.get(name).is_none_or(|state| {
                    !matches!(state.activity, Activity::Running | Activity::Degraded)
                        || state.position >= Some(target)
                })
            });
            if caught_up || Instant::now() >= deadline {
                return;
            }
            sleep(DRAIN_POLL).await;
        }
    }
}

impl Drop for KernelHandle {
    fn drop(&mut self) {
        self.stop_actors.cancel();
        self.stop_writer.cancel();
        self.stop_subscribers.cancel();
    }
}

impl Built {
    fn new(entry: &Entry, settings: &Settings) -> Result<Self, ModuleError> {
        match entry {
            Entry::Actor { build, .. } => build(settings).map(Self::Actor),
            Entry::Subscriber { build, .. } => build(settings).map(Self::Subscriber),
        }
    }
}

impl Supervisor {
    async fn run(mut self) {
        let salt = name_salt(self.instance.as_ref());
        let mut failures = 0u32;
        loop {
            let activity = if failures > 0 {
                Activity::Degraded
            } else {
                Activity::Running
            };
            self.set(activity);
            let started = Instant::now();
            let outcome = self.attempt().await;
            if self.cancel.is_cancelled() {
                if let Err((error, _)) = outcome {
                    tracing::warn!(instance = %self.instance, %error, "module failed during shutdown");
                }
                return self.set(Activity::Stopped);
            }
            let Err((error, class)) = outcome else {
                return self.set(Activity::Finished);
            };
            if started.elapsed() >= Duration::from_millis(self.shared.config.restart_max_ms) {
                failures = 0;
            }
            failures = failures.saturating_add(1);
            let limit = self.shared.config.circuit_breaker_failures;
            let tripped = class == ErrorClass::Fatal || (limit > 0 && failures >= limit);
            if tripped {
                tracing::error!(instance = %self.instance, %error, failures, "module halted");
                self.shared.board.module(&self.instance, |status| {
                    status.activity = Activity::Halted;
                    status.last_error = Some(error);
                });
                return;
            }
            let delay = self.shared.config.delay(failures - 1, salt);
            tracing::warn!(instance = %self.instance, %error, ?delay, "module failed");
            self.shared.board.module(&self.instance, |status| {
                status.activity = Activity::WaitingToRestart;
                status.restarts += 1;
                status.last_error = Some(error);
            });
            tokio::select! {
                () = sleep(delay) => {}
                () = self.cancel.cancelled() => return self.set(Activity::Stopped),
            }
        }
    }

    async fn attempt(&mut self) -> Result<(), (String, ErrorClass)> {
        let mut task = JoinSet::new();
        let first = self.first.take();
        let shared = Arc::clone(&self.shared);
        let instance = self.instance.clone();
        let module = self.module.clone();
        let settings = self.settings.clone();
        let context = self.context();
        task.spawn(async move {
            let built = if let Some(built) = first {
                built
            } else {
                let entry = shared
                    .registry
                    .get(&module)
                    .ok_or_else(|| ModuleFailure::fatal("module is not registered"))?;
                Built::new(entry, &settings).map_err(ModuleFailure::transient)?
            };
            match built {
                Built::Actor(actor) => actor.run(context).await,
                Built::Subscriber(subscriber) => {
                    let runner = Runner {
                        positions: StateArea::position(Arc::clone(&shared.state), &instance),
                        dlq: StateArea::dlq(Arc::clone(&shared.state), &instance),
                        head: shared.head.subscribe(),
                        _live_guard: shared.register_live_subscriber(),
                        shared,
                        context,
                    };
                    runner.run(subscriber).await
                }
            }
        });
        let finished = tokio::select! {
            finished = task.join_next() => finished,
            () = self.cancel.cancelled() => {
                timeout(self.shared.config.grace(), task.join_next()).await.ok().flatten()
            }
        };
        match finished {
            Some(Ok(Ok(()))) | None => Ok(()),
            Some(Ok(Err(failure))) => Err((describe(failure.error.as_ref()), failure.class)),
            Some(Err(error)) => Err((panic_message(error), ErrorClass::Transient)),
        }
    }

    fn context(&self) -> ModuleContext {
        ModuleContext {
            node_id: self.shared.node_id,
            instance: self.instance.clone(),
            capabilities: self.manifest.capabilities,
            emits: Arc::from(self.manifest.emits.as_ref()),
            live_queue: self.live_queue.clone(),
            backfill_queue: self.backfill_queue.clone(),
            ingress_wake: Arc::clone(&self.shared.ingress_wake),
            requests: self.requests.clone(),
            state: StateArea::module(Arc::clone(&self.shared.state), &self.instance),
            staged: Arc::default(),
            journal: Arc::clone(&self.shared.reader),
            files: Arc::clone(&self.shared.files),
            cancel: self.cancel.clone(),
        }
    }

    fn set(&self, activity: Activity) {
        self.shared
            .board
            .module(&self.instance, |status| status.activity = activity);
    }
}

impl Runner {
    async fn run(mut self, mut subscriber: Box<dyn Subscriber>) -> Result<(), ModuleFailure> {
        let interest = subscriber.interest();
        let match_all = interest.is_all();
        let order = subscriber.replay_order();
        let batch_limit = subscriber
            .preferred_batch_size()
            .unwrap_or(self.shared.config.batch);
        let coalesce_cursor = subscriber.coalesce_cursor_commits();
        let mut position = self.load(subscriber.start_position()).await?;
        let mut flushed = position;
        let mut unflushed = 0u64;
        let mut caught_up = false;
        let mut filtered_buf: Vec<StoredEvent> = Vec::new();
        while !self.context.cancel.is_cancelled() {
            let head = *self.head.borrow_and_update();
            let page = self.read_next(position, batch_limit, order).await?;
            let slice = page.as_slice();
            let Some(last) = slice.last().map(|stored| stored.sequence) else {
                if let Some(pending) = position.filter(|_| position != flushed) {
                    self.commit(pending, Vec::new(), None).await?;
                    flushed = Some(pending);
                    unflushed = 0;
                }
                if !caught_up {
                    caught_up = true;
                    subscriber.on_caught_up(&self.context).await?;
                }
                if !self.wait_for_more(&mut *subscriber).await? {
                    break;
                }
                continue;
            };
            let current_head = head.unwrap_or(last).max(last);
            let mode = if caught_up {
                DeliveryMode::Live
            } else {
                DeliveryMode::Replay
            };
            let page_len = slice.len() as u64;
            let wanted: &[StoredEvent] = if match_all {
                slice
            } else {
                filtered_buf.clear();
                for stored in slice {
                    if interest.matches(stored) {
                        filtered_buf.push(stored.clone());
                    }
                }
                filtered_buf.as_slice()
            };
            self.context.clear_staged();
            if wanted.is_empty() {
                unflushed = unflushed.saturating_add(page_len);
                if unflushed >= SKIPPED_BEFORE_FLUSH {
                    self.commit(last, Vec::new(), None).await?;
                    flushed = Some(last);
                    unflushed = 0;
                }
                position = Some(last);
            } else {
                let delivered = self
                    .deliver(
                        &mut *subscriber,
                        wanted,
                        mode,
                        current_head,
                        last,
                        coalesce_cursor,
                    )
                    .await;
                let (next_pos, committed) = match delivered {
                    Ok(Some(pair)) => pair,
                    Ok(None) => break,
                    Err(failure) => {
                        if let Some(pending) = position.filter(|_| position != flushed) {
                            let _ = self.commit(pending, Vec::new(), None).await;
                        }
                        return Err(failure);
                    }
                };
                if committed {
                    flushed = Some(next_pos);
                    unflushed = 0;
                } else {
                    unflushed = unflushed.saturating_add(page_len);
                    if unflushed >= SKIPPED_BEFORE_FLUSH {
                        self.commit(next_pos, Vec::new(), None).await?;
                        flushed = Some(next_pos);
                        unflushed = 0;
                    }
                }
                position = Some(next_pos);
            }
            self.report(position);
        }
        if let Some(pending) = position.filter(|_| position != flushed) {
            self.commit(pending, Vec::new(), None).await?;
        }
        Ok(())
    }

    async fn wait_for_more(
        &mut self,
        subscriber: &mut dyn Subscriber,
    ) -> Result<bool, ModuleFailure> {
        tokio::select! {
            changed = self.head.changed() => Ok(changed.is_ok()),
            () = sleep(IDLE_AFTER) => {
                subscriber.on_idle(&self.context).await?;
                Ok(true)
            }
            () = self.context.cancel.cancelled() => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver(
        &self,
        subscriber: &mut dyn Subscriber,
        wanted: &[StoredEvent],
        mode: DeliveryMode,
        head: Sequence,
        last: Sequence,
        coalesce_cursor: bool,
    ) -> Result<Option<(Sequence, bool)>, ModuleFailure> {
        let view = BatchView {
            events: wanted,
            mode,
            head,
        };
        let outcome = subscriber.handle(view, &self.context).await?;
        match outcome {
            HandleOutcome::Ack => {
                let staged = self.context.take_staged();
                if staged.is_empty() && coalesce_cursor && !self.context.cancel.is_cancelled() {
                    return Ok(Some((last, false)));
                }
                self.commit(last, staged, None).await?;
                Ok(Some((last, true)))
            }
            HandleOutcome::Retry(reason) => {
                self.context.clear_staged();
                if self.context.cancel.is_cancelled() {
                    return Ok(None);
                }
                Err(ModuleFailure::transient(reason))
            }
            HandleOutcome::DeadLetter { sequence, reason } => {
                if !wanted.iter().any(|ev| ev.sequence == sequence) {
                    self.context.clear_staged();
                    return Err(ModuleFailure::fatal(
                        "dead letter sequence is outside the current batch",
                    ));
                }
                let staged = self.context.take_staged();
                let letter = DeadLetter {
                    sequence,
                    reason,
                    at_ms: Timestamp::now().as_millis(),
                };
                self.commit(sequence, staged, Some(letter)).await?;
                self.shared.board.module(&self.context.instance, |status| {
                    status.dead_letters += 1;
                });
                Ok(Some((sequence, true)))
            }
        }
    }

    async fn read_next(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<RingPage, StorageError> {
        if let Some(cached) = self.shared.ring.read_after_page(position, limit.get()) {
            return Ok(cached);
        }
        let Ok(_permit) = self.shared.replay_io.acquire().await else {
            return Ok(RingPage::Owned(Vec::new()));
        };
        self.shared
            .reader
            .read_page(position, limit, order)
            .await
            .map(RingPage::Owned)
    }

    async fn load(&self, start: StartPosition) -> Result<Option<Sequence>, ModuleFailure> {
        let instance = &self.context.instance;
        let head = *self.head.borrow();
        let Some(bytes) = self.positions.get(POSITION_KEY).await? else {
            let initial = match start {
                StartPosition::Earliest => None,
                StartPosition::Latest => head,
                StartPosition::After(sequence) => Some(sequence),
            };
            self.report(initial);
            return Ok(initial);
        };
        let position = <[u8; 8]>::try_from(bytes.as_slice())
            .ok()
            .and_then(|bytes| NonZeroU64::new(u64::from_be_bytes(bytes)))
            .map(Sequence::from)
            .ok_or_else(|| {
                ModuleFailure::fatal(StorageError::DamagedPosition {
                    instance: instance.clone(),
                })
            })?;
        if Some(position) > head {
            return Err(ModuleFailure::fatal(StorageError::PositionAhead {
                instance: instance.clone(),
            }));
        }
        self.report(Some(position));
        Ok(Some(position))
    }

    async fn commit(
        &self,
        last: Sequence,
        staged: Vec<Change>,
        dead_letter: Option<DeadLetter>,
    ) -> Result<(), StorageError> {
        let mut writes = Vec::with_capacity(3);
        if !staged.is_empty() {
            writes.push((self.context.state.area_name(), staged));
        }
        if let Some(letter) = dead_letter {
            writes.push((
                self.dlq.area_name(),
                vec![Change {
                    key: dlq_key(letter.sequence),
                    value: Some(encode_dlq(&letter)),
                }],
            ));
        }
        writes.push((
            self.positions.area_name(),
            vec![Change {
                key: POSITION_KEY.to_owned(),
                value: Some(last.get().to_be_bytes().to_vec()),
            }],
        ));
        StateArea::commit_many(Arc::clone(&self.shared.state), writes).await
    }

    fn report(&self, position: Option<Sequence>) {
        self.shared
            .board
            .module(&self.context.instance, |status| status.position = position);
    }
}

impl StatusBoard {
    fn set_node(&self, node_id: NodeId) {
        self.0.slow.lock().node_id = node_id;
    }

    fn set_initial_last(&self, last: Option<Sequence>) {
        self.0
            .last_seq
            .store(last.map_or(0, Sequence::get), Ordering::Release);
    }

    pub(crate) fn snapshot(&self) -> KernelStatus {
        let slow = self.0.slow.lock();
        let node_id = slow.node_id;
        let modules = slow.modules.clone();
        let last_error = if self.0.has_error.load(Ordering::Acquire) {
            slow.writer_last_error.clone()
        } else {
            None
        };
        drop(slow);

        let last = NonZeroU64::new(self.0.last_seq.load(Ordering::Acquire)).map(Sequence::new);
        let stored = self.0.stored.load(Ordering::Acquire);
        let failed_writes = self.0.failed_writes.load(Ordering::Relaxed);
        let last_ingest_lag_ms = if self.0.has_lag.load(Ordering::Acquire) {
            Some(self.0.last_ingest_lag_ms.load(Ordering::Relaxed))
        } else {
            None
        };
        KernelStatus {
            node_id,
            modules,
            writer: WriterStatus {
                stored,
                failed_writes,
                last_error,
                last,
                last_ingest_lag_ms,
            },
        }
    }

    pub(crate) fn module(&self, instance: &InstanceName, change: impl FnOnce(&mut ModuleStatus)) {
        change(
            self.0
                .slow
                .lock()
                .modules
                .entry(instance.clone())
                .or_default(),
        );
    }

    pub(crate) fn disconnect_dynamic(&self, instance: &InstanceName) {
        const MAX_STATUS_MODULES: usize = 512;
        let mut slow = self.0.slow.lock();
        if let Some(status) = slow.modules.get_mut(instance) {
            status.activity = Activity::Disconnected;
        }
        if slow.modules.len() > MAX_STATUS_MODULES {
            let stale: Vec<InstanceName> = slow
                .modules
                .iter()
                .filter(|(name, st)| *name != instance && st.activity == Activity::Disconnected)
                .map(|(name, _)| name.clone())
                .collect();
            for name in stale {
                slow.modules.remove(&name);
                if slow.modules.len() <= MAX_STATUS_MODULES {
                    break;
                }
            }
        }
    }

    pub(crate) fn record_confirm(&self, count: u64, last: Sequence, lag_ms: Option<i64>) {
        self.0.stored.fetch_add(count, Ordering::Release);
        if let Some(lag) = lag_ms {
            self.0.last_ingest_lag_ms.store(lag, Ordering::Relaxed);
            self.0.has_lag.store(true, Ordering::Release);
        } else {
            self.0.has_lag.store(false, Ordering::Release);
        }
        self.0.last_seq.store(last.get(), Ordering::Release);
        if self.0.has_error.load(Ordering::Acquire) {
            let mut slow = self.0.slow.lock();
            slow.writer_last_error = None;
            self.0.has_error.store(false, Ordering::Release);
        }
    }

    pub(crate) fn record_write_failure(&self, error: String) {
        self.0.failed_writes.fetch_add(1, Ordering::Relaxed);
        let mut slow = self.0.slow.lock();
        slow.writer_last_error = Some(error);
        self.0.has_error.store(true, Ordering::Release);
    }
}

impl Batch {
    fn add(&mut self, pending: Pending) {
        match pending {
            Pending::Event { event, receipt } => {
                if let Some(receipt) = receipt {
                    self.receipts.push((self.events.len() as u64, receipt));
                }
                self.bytes = self.bytes.saturating_add(event.payload.as_ref().len() + 64);
                self.events.push(event);
            }
            Pending::Batch { events, receipt } => {
                let offset = self.events.len() as u64;
                for event in &events {
                    self.bytes = self.bytes.saturating_add(event.payload.as_ref().len() + 64);
                }
                self.events.extend(events);
                if let Some(receipt) = receipt {
                    self.receipts.push((offset, receipt));
                }
            }
            Pending::Barrier(barrier) => self.barriers.push(barrier),
        }
    }
}

impl Ingress {
    const fn new(
        live: Vec<mpsc::Receiver<Pending>>,
        backfill: Vec<mpsc::Receiver<Pending>>,
        wake: Arc<Notify>,
    ) -> Self {
        Self {
            live,
            backfill,
            wake,
            live_cursor: 0,
            backfill_cursor: 0,
            live_streak: 0,
        }
    }

    fn try_next(&mut self) -> Option<Pending> {
        let prefer_backfill = self.live_streak >= 4;
        if prefer_backfill {
            if let Some(item) =
                Self::poll_round_robin(&mut self.backfill, &mut self.backfill_cursor)
            {
                self.live_streak = 0;
                return Some(item);
            }
            if let Some(item) = Self::poll_round_robin(&mut self.live, &mut self.live_cursor) {
                return Some(item);
            }
            return None;
        }
        if let Some(item) = Self::poll_round_robin(&mut self.live, &mut self.live_cursor) {
            self.live_streak += 1;
            return Some(item);
        }
        if let Some(item) = Self::poll_round_robin(&mut self.backfill, &mut self.backfill_cursor) {
            self.live_streak = 0;
            return Some(item);
        }
        None
    }

    fn poll_round_robin(
        queues: &mut [mpsc::Receiver<Pending>],
        cursor: &mut usize,
    ) -> Option<Pending> {
        let total = queues.len();
        if total == 0 {
            return None;
        }
        for step in 0..total {
            let index = (*cursor + step) % total;
            if let Ok(item) = queues[index].try_recv() {
                *cursor = (index + 1) % total;
                return Some(item);
            }
        }
        None
    }

    fn close_all(&mut self) {
        for rx in &mut self.live {
            rx.close();
        }
        for rx in &mut self.backfill {
            rx.close();
        }
    }

    async fn recv_any(&mut self) -> Option<Pending> {
        let wake = Arc::clone(&self.wake);
        loop {
            let notified = wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_next() {
                return Some(item);
            }
            let all_closed = self.live.iter().all(mpsc::Receiver::is_closed)
                && self.backfill.iter().all(mpsc::Receiver::is_closed);
            if all_closed {
                return None;
            }
            notified.await;
        }
    }
}

impl WalWriterLane {
    fn spawn(journal: Arc<dyn JournalWriter>) -> Option<Self> {
        let (tx, rx) = std_mpsc::sync_channel::<WalWriteReq>(WAL_LANE_DEPTH);
        let spawned = thread::Builder::new()
            .name("enola-wal-writer".to_owned())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    let res = journal.append_shared(req.events);
                    let _ = req.reply.send(res);
                }
            });
        match spawned {
            Ok(handle) => Some(Self {
                tx: Some(tx),
                handle: Some(handle),
            }),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "failed to spawn enola-wal-writer thread; falling back to blocking pool"
                );
                None
            }
        }
    }

    async fn shutdown(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.handle.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

impl Drop for WalWriterLane {
    fn drop(&mut self) {
        // Never call `JoinHandle::join()` in `Drop`: `KernelHandle::stop()` aborts the
        // writer task on timeout from a Tokio worker thread.
        drop(self.tx.take());
    }
}

impl Writer {
    async fn run(mut self) -> u64 {
        let mut lost = 0u64;
        while let Some(first) = self.next().await {
            let batch = self.fill(first).await;
            let size = batch.events.len() as u64;
            if !self.store(batch).await {
                lost = size + self.discard();
                break;
            }
        }
        if let Some(lane) = self.wal_lane.as_mut() {
            lane.shutdown().await;
        }
        lost
    }

    async fn next(&mut self) -> Option<Pending> {
        if !self.close.is_cancelled() {
            tokio::select! {
                pending = self.ingress.recv_any() => return pending,
                () = self.close.cancelled() => {}
            }
        }
        self.ingress.close_all();
        self.ingress.try_next()
    }

    async fn fill(&mut self, first: Pending) -> Batch {
        let deadline = Instant::now() + self.shared.config.flush();
        let max_events = self.shared.config.batch.get().max(WAL_GROUP_COMMIT_MAX);
        let mut batch = Batch::default();
        batch.add(first);
        while batch.barriers.is_empty()
            && batch.events.len() < max_events
            && batch.bytes < WAL_GROUP_COMMIT_BYTES
        {
            if let Some(pending) = self.ingress.try_next() {
                batch.add(pending);
                continue;
            }
            if !batch.receipts.is_empty() || batch.events.len() >= self.shared.config.batch.get() {
                break;
            }
            let Ok(Some(pending)) = timeout_at(deadline, self.ingress.recv_any()).await else {
                break;
            };
            batch.add(pending);
        }
        batch
    }

    async fn store(&mut self, batch: Batch) -> bool {
        let Batch {
            mut events,
            bytes: _,
            receipts,
            barriers,
        } = batch;
        if events.is_empty() {
            release(barriers);
            return true;
        }
        let node = self.shared.node_id;
        let next_guess = self
            .shared
            .head
            .borrow()
            .map_or(Sequence::FIRST, |seq| seq.plus(1));
        for (offset, event) in events.iter_mut().enumerate() {
            if event.origin.is_none() {
                event.origin = Some(Origin {
                    node,
                    sequence: next_guess.plus(offset as u64),
                });
            }
            if event.origin == event.parent {
                tracing::warn!(
                    source = %event.source,
                    stream = %event.stream,
                    "cleared self-referential parent matching stamped origin"
                );
                event.parent = None;
            }
        }
        let events: Arc<Vec<Event>> = Arc::new(events);
        let mut failures = 0u32;
        loop {
            match self.append_batch(Arc::clone(&events)).await {
                Ok(first) => {
                    self.confirm(first, events, receipts);
                    release(barriers);
                    return true;
                }
                Err(error) => {
                    tracing::warn!(%error, events = events.len(), "journal refused a batch");
                    let permanent = is_permanent_storage_error(&error);
                    self.shared.board.record_write_failure(error.to_string());
                    if permanent {
                        release(barriers);
                        return true;
                    }
                }
            }
            if self.close.is_cancelled() {
                let since = *self.closing_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= self.shared.config.grace() {
                    return false;
                }
                sleep(CLOSING_RETRY).await;
            } else {
                tokio::select! {
                    () = sleep(self.shared.config.delay(failures, 0)) => {}
                    () = self.close.cancelled() => {}
                }
            }
            failures = failures.saturating_add(1);
        }
    }

    async fn append_batch(&mut self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        let Some(lane) = &self.wal_lane else {
            return self.journal.append_batch(events).await;
        };
        let Some(tx) = &lane.tx else {
            self.wal_lane = None;
            return self.journal.append_batch(events).await;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        match tx.try_send(WalWriteReq {
            events,
            reply: reply_tx,
        }) {
            Ok(()) => {
                if let Ok(res) = reply_rx.await {
                    res
                } else {
                    tracing::warn!(
                        "enola-wal-writer thread exited unexpectedly; falling back to blocking pool"
                    );
                    self.wal_lane = None;
                    Err(wal_writer_exited_error())
                }
            }
            Err(std_mpsc::TrySendError::Full(req)) => self.journal.append_batch(req.events).await,
            Err(std_mpsc::TrySendError::Disconnected(req)) => {
                tracing::warn!(
                    "enola-wal-writer channel disconnected; falling back to blocking pool"
                );
                self.wal_lane = None;
                self.journal.append_batch(req.events).await
            }
        }
    }

    fn confirm(
        &self,
        first: Sequence,
        events: Arc<Vec<Event>>,
        receipts: Vec<(u64, oneshot::Sender<Sequence>)>,
    ) {
        let count = events.len() as u64;
        let last = first.plus(count.saturating_sub(1));
        let last_ingest_lag_ms = events.last().map(Event::ingest_lag_ms);
        if self.shared.has_live_subscribers() {
            self.shared.ring.push_chunk(first, events);
        } else if self.shared.ring.has_chunks.load(Ordering::Acquire) {
            self.shared.ring.clear();
        }
        self.shared
            .board
            .record_confirm(count, last, last_ingest_lag_ms);
        for (offset, receipt) in receipts {
            let _ = receipt.send(first.plus(offset));
        }
        self.shared.head.send_replace(Some(last));
    }

    fn discard(&mut self) -> u64 {
        self.ingress.close_all();
        let mut lost = 0;
        while let Some(pending) = self.ingress.try_next() {
            match pending {
                Pending::Event { .. } => lost += 1,
                Pending::Batch { events, .. } => lost += events.len() as u64,
                Pending::Barrier(_) => {}
            }
        }
        lost
    }
}

fn approx_event_bytes(event: &Event) -> usize {
    const INLINE_STR_CAP: usize = 22;
    let mut bytes = std::mem::size_of::<Event>().saturating_add(event.payload.as_ref().len());
    if event.source.as_bytes().len() > INLINE_STR_CAP {
        bytes = bytes.saturating_add(event.source.as_bytes().len());
    }
    if event.kind.as_bytes().len() > INLINE_STR_CAP {
        bytes = bytes.saturating_add(event.kind.as_bytes().len());
    }
    if event.stream.as_bytes().len() > INLINE_STR_CAP {
        bytes = bytes.saturating_add(event.stream.as_bytes().len());
    }
    if let Some(key) = &event.key
        && key.as_bytes().len() > INLINE_STR_CAP
    {
        bytes = bytes.saturating_add(key.as_bytes().len());
    }
    bytes
}

fn approx_chunk_bytes(events: &[Event]) -> usize {
    let mut bytes = std::mem::size_of::<RingChunk>();
    for event in events {
        bytes = bytes.saturating_add(approx_event_bytes(event));
    }
    bytes
}

fn open_desk(shared: &Shared, instance: &InstanceName, manifest: &Manifest) -> Requests {
    let (sender, receiver) = mpsc::channel(WAITING_REQUESTS);
    let commands = manifest
        .commands
        .iter()
        .map(|cmd| cmd.as_ref().to_owned())
        .collect();
    shared.desks.write().insert(
        instance.clone(),
        Desk {
            commands,
            requests: sender,
        },
    );
    Arc::new(tokio::sync::Mutex::new(receiver))
}

fn available(registry: &Registry) -> String {
    let names: Vec<&str> = registry
        .manifests()
        .map(|manifest| manifest.name.as_ref())
        .collect();
    if names.is_empty() {
        return "none".to_owned();
    }
    names.join(", ")
}

fn describe(error: &(dyn std::error::Error + Send + Sync + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn panic_message(error: JoinError) -> String {
    let Ok(panic) = error.try_into_panic() else {
        return "module task was cancelled".to_owned();
    };
    let message = panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown cause".to_owned());
    format!("module panicked: {message}")
}

fn name_salt(name: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash.max(1)
}

fn dlq_key(sequence: Sequence) -> String {
    format!("{:020}", sequence.get())
}

fn encode_dlq(letter: &DeadLetter) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + letter.reason.len());
    out.extend_from_slice(&letter.sequence.get().to_be_bytes());
    out.extend_from_slice(&letter.at_ms.to_be_bytes());
    out.extend_from_slice(letter.reason.as_bytes());
    out
}

fn decode_dlq(bytes: &[u8]) -> Option<DeadLetter> {
    if bytes.len() < 16 {
        return None;
    }
    let seq = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    let at_ms = i64::from_be_bytes(bytes[8..16].try_into().ok()?);
    let reason = std::str::from_utf8(&bytes[16..]).ok()?.to_owned();
    Some(DeadLetter {
        sequence: Sequence::new(NonZeroU64::new(seq)?),
        reason,
        at_ms,
    })
}

fn is_permanent_storage_error(error: &StorageError) -> bool {
    match error {
        StorageError::DamagedPosition { .. } | StorageError::PositionAhead { .. } => true,
        StorageError::Failed { action, .. } => *action == "check event partition",
        _ => false,
    }
}

fn wal_writer_exited_error() -> StorageError {
    StorageError::Failed {
        action: "append events",
        source: Box::new(io::Error::other("wal writer thread exited")),
    }
}

fn release(barriers: Vec<oneshot::Sender<()>>) {
    for barrier in barriers {
        let _ = barrier.send(());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::config::DEFAULT_RING_MAX_BYTES;
    use crate::{
        Draft, Event, IngressLane, InstanceName, JournalReader, JournalWriter, Kind, MemoryFiles,
        MemoryJournal, MemoryState, NodeId, Payload, ReplayOrder, Sequence, StorageError,
        StoredEvent, Stream,
    };

    use super::*;

    struct PanicOnceJournal {
        panicked: AtomicBool,
        inner: MemoryJournal,
    }

    impl JournalWriter for PanicOnceJournal {
        fn last(&self) -> Result<Option<Sequence>, StorageError> {
            JournalWriter::last(&self.inner)
        }

        fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
            assert!(
                self.panicked.swap(true, Ordering::AcqRel),
                "simulated wal writer crash"
            );
            self.inner.append(events)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn writer_recovers_via_blocking_pool_when_wal_writer_thread_panics() {
        let journal = Arc::new(PanicOnceJournal {
            panicked: AtomicBool::new(false),
            inner: MemoryJournal::default(),
        });
        let reader = Arc::new(MemoryJournal::default());
        let cfg: Config =
            "[kernel]\nflushMs = 5\nrestartMinMs = 5\nrestartMaxMs = 20\nshutdownMs = 500\n"
                .parse()
                .unwrap();
        let handle = Kernel::new(
            NodeId::from_public_key(b"wal-recovery-node"),
            Registry::default(),
            cfg,
            Arc::clone(&journal) as Arc<dyn JournalWriter>,
            reader as Arc<dyn JournalReader>,
            Arc::new(MemoryState::default()),
            Arc::new(MemoryFiles::default()),
        )
        .unwrap()
        .start();

        let client = handle.client();
        let src = InstanceName::try_from("ops").unwrap();
        let draft = Draft {
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("room").unwrap(),
            key: None,
            at: Timestamp::now(),
            ingested_at: None,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"after-panic".as_slice()),
        };

        let seq1 = timeout(
            Duration::from_secs(3),
            client.ingest_drafts(src.clone(), vec![draft.clone()], IngressLane::Live),
        )
        .await
        .expect("writer wedged after wal writer panic")
        .unwrap()
        .unwrap();
        assert_eq!(seq1, Sequence::FIRST);

        let seq2 = timeout(
            Duration::from_secs(3),
            client.ingest_drafts(src, vec![draft], IngressLane::Live),
        )
        .await
        .expect("subsequent write wedged after wal writer recovery")
        .unwrap()
        .unwrap();
        assert_eq!(seq2.get(), 2);

        let rows: Vec<StoredEvent> = journal
            .inner
            .read_after(
                None,
                NonZeroUsize::new(10).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(rows.len(), 2);

        handle.stop().await.unwrap();
    }

    #[test]
    fn lazy_live_ring_wrapped_binary_search() {
        let mk_ev = |label: &str| Event {
            source: InstanceName::try_from("ring-src").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("room").unwrap(),
            key: None,
            at: Timestamp::from_millis(100),
            ingested_at: Timestamp::from_millis(105),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(label.as_bytes()),
        };

        // Capacity 20 events (5 chunks of 4); push 66 chunks into cap-64 VecDeque so head=61,
        // tail=2 and BOTH `as_slices().0` (3 chunks) and `as_slices().1` (2 chunks) are non-empty.
        let ring = LiveRing::new(20, DEFAULT_RING_MAX_BYTES);
        for c in 0..66u64 {
            let first = Sequence::new(NonZeroU64::new(c * 4 + 1).unwrap());
            let batch = Arc::new(
                (0..4u64)
                    .map(|j| mk_ev(&format!("ev-{}", c * 4 + j + 1)))
                    .collect::<Vec<_>>(),
            );
            ring.push_chunk(first, batch);
        }
        // Verify VecDeque actually wrapped AND chunks remain lazily unmaterialized until read!
        {
            let state = ring.state.read();
            let (s0, s1) = state.chunks.as_slices();
            assert!(
                !s0.is_empty() && !s1.is_empty(),
                "expected wrapped VecDeque"
            );
            assert!(
                state
                    .chunks
                    .iter()
                    .all(|chunk| chunk.materialized.get().is_none())
            );
        }

        // Oldest retained chunk starts at seq 245 (20 events: 245..=264 across s0 & s1).
        assert!(ring.read_after_page(None, 4).is_none());
        let p244 = Some(Sequence::new(NonZeroU64::new(244).unwrap()));
        // Single-chunk Shared read from s0
        let page1 = ring.read_after_page(p244, 4).unwrap();
        assert!(matches!(page1, RingPage::Shared { .. }));
        assert_eq!(
            page1
                .as_slice()
                .iter()
                .map(|s| s.sequence.get())
                .collect::<Vec<_>>(),
            vec![245, 246, 247, 248]
        );
        // Single-chunk Shared read from wrapped tail slice s1
        let p260 = Some(Sequence::new(NonZeroU64::new(260).unwrap()));
        let page_s1 = ring.read_after_page(p260, 4).unwrap();
        assert!(matches!(page_s1, RingPage::Shared { .. }));
        assert_eq!(
            page_s1
                .as_slice()
                .iter()
                .map(|s| s.sequence.get())
                .collect::<Vec<_>>(),
            vec![261, 262, 263, 264]
        );
        // Multi-chunk Owned read spanning s0 -> s1 wrap boundary
        let p246 = Some(Sequence::new(NonZeroU64::new(246).unwrap()));
        let page2 = ring.read_after_page(p246, 16).unwrap();
        assert!(matches!(page2, RingPage::Owned(_)));
        assert_eq!(
            page2
                .as_slice()
                .iter()
                .map(|s| s.sequence.get())
                .collect::<Vec<_>>(),
            (247..=262).collect::<Vec<_>>()
        );
        // Tail caught-up returns empty slice; beyond tail returns None
        let p264 = Some(Sequence::new(NonZeroU64::new(264).unwrap()));
        assert!(
            ring.read_after_page(p264, 10)
                .unwrap()
                .as_slice()
                .is_empty()
        );
        let p265 = Some(Sequence::new(NonZeroU64::new(265).unwrap()));
        assert!(ring.read_after_page(p265, 10).is_none());
    }

    #[test]
    fn atomic_status_board_snapshot_parity() {
        let board = StatusBoard::default();
        let node = NodeId::from_public_key(b"status-board-node");
        board.set_node(node);
        let init_snap = board.snapshot();
        assert_eq!(init_snap.node_id, node);
        assert_eq!(init_snap.writer.stored, 0);
        assert_eq!(init_snap.writer.failed_writes, 0);
        assert_eq!(init_snap.writer.last, None);
        assert_eq!(init_snap.writer.last_error, None);
        assert_eq!(init_snap.writer.last_ingest_lag_ms, None);

        board.record_confirm(5, Sequence::new(NonZeroU64::new(5).unwrap()), Some(12));
        let s1 = board.snapshot();
        assert_eq!(s1.writer.stored, 5);
        assert_eq!(s1.writer.last.map(Sequence::get), Some(5));
        assert_eq!(s1.writer.last_ingest_lag_ms, Some(12));
        assert_eq!(s1.writer.last_error, None);

        board.record_write_failure("disk full".to_owned());
        let s2 = board.snapshot();
        assert_eq!(s2.writer.failed_writes, 1);
        assert_eq!(s2.writer.last_error.as_deref(), Some("disk full"));

        board.record_confirm(3, Sequence::new(NonZeroU64::new(8).unwrap()), Some(4));
        let s3 = board.snapshot();
        assert_eq!(s3.writer.stored, 8);
        assert_eq!(s3.writer.failed_writes, 1);
        assert_eq!(s3.writer.last.map(Sequence::get), Some(8));
        assert_eq!(s3.writer.last_ingest_lag_ms, Some(4));
        assert_eq!(s3.writer.last_error, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn emit_many_unacked_batches_into_single_pending() {
        const EMITS: &[KindVersion] = &[KindVersion::static_new("post", 1)];
        let journal = Arc::new(MemoryJournal::default());
        let cfg: Config =
            "[kernel]\nflushMs = 5\nrestartMinMs = 5\nrestartMaxMs = 20\nshutdownMs = 500\n"
                .parse()
                .unwrap();
        let handle = Kernel::new(
            NodeId::from_public_key(b"unacked-batch-node"),
            Registry::default(),
            cfg,
            Arc::clone(&journal) as Arc<dyn JournalWriter>,
            Arc::clone(&journal) as Arc<dyn JournalReader>,
            Arc::new(MemoryState::default()),
            Arc::new(MemoryFiles::default()),
        )
        .unwrap()
        .start();

        let client = handle.client();
        let _head = client.newest();
        let manifest =
            Manifest::static_new("batch-emitter", "1.0.0", Capabilities::EMIT, EMITS, &[]);
        let cancel = CancellationToken::new();
        let session = client
            .register_dynamic(
                InstanceName::try_from("batch-emitter").unwrap(),
                &manifest,
                cancel,
            )
            .unwrap();

        // Empty unacked batch is a clean no-op.
        session
            .context()
            .emit_many_unacked(Vec::new(), IngressLane::Live)
            .await
            .unwrap();

        let drafts: Vec<Draft> = (0..16u32)
            .map(|i| Draft {
                kind: Kind::try_from("post").unwrap(),
                version: 1,
                stream: Stream::try_from("room").unwrap(),
                key: None,
                at: Timestamp::now(),
                ingested_at: None,
                origin: None,
                parent: None,
                dedup_key: None,
                payload: Payload::from(format!("unacked-{i}").into_bytes()),
            })
            .collect();
        session
            .context()
            .emit_many_unacked(drafts, IngressLane::Live)
            .await
            .unwrap();
        session.context().settle().await.unwrap();

        let status = client.status();
        assert_eq!(status.writer.stored, 16);
        assert_eq!(status.writer.last.map(Sequence::get), Some(16));

        let ring_rows = client.read_live_ring(None, 32).unwrap();
        assert_eq!(ring_rows.len(), 16);
        for (idx, stored) in ring_rows.iter().enumerate() {
            assert_eq!(stored.sequence.get(), idx as u64 + 1);
            assert_eq!(
                stored.event.payload.as_ref(),
                format!("unacked-{idx}").as_bytes()
            );
        }

        drop(session);
        handle.stop().await.unwrap();
    }

    #[test]
    fn live_ring_enforces_byte_ceiling_and_evicts_oversized_chunks() {
        let mk_ev = |payload_len: usize, fill: u8| Event {
            source: InstanceName::try_from("ring-src").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("room").unwrap(),
            key: None,
            at: Timestamp::from_millis(100),
            ingested_at: Timestamp::from_millis(105),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(vec![fill; payload_len]),
        };

        let sample = vec![mk_ev(1_024, b'a')];
        let single_chunk_bytes = approx_chunk_bytes(&sample);
        let max_bytes = single_chunk_bytes * 3;
        let ring = LiveRing::new(1_024, max_bytes);

        for seq in 1..=10u64 {
            let first = Sequence::new(NonZeroU64::new(seq).unwrap());
            let batch = Arc::new(vec![mk_ev(1_024, u8::try_from(seq).unwrap())]);
            ring.push_chunk(first, batch);
            assert!(
                ring.approx_bytes() <= max_bytes,
                "ring bytes {} exceeded ceiling {} at seq {}",
                ring.approx_bytes(),
                max_bytes,
                seq
            );
        }

        // Only the 3 most recent chunks (sequences 8, 9, 10) fit inside `max_bytes`.
        assert_eq!(ring.len(), 3);
        assert!(ring.read_after(None, 10).is_none());
        let p7 = Some(Sequence::new(NonZeroU64::new(7).unwrap()));
        let retained = ring.read_after(p7, 10).unwrap();
        assert_eq!(
            retained
                .iter()
                .map(|s| s.sequence.get())
                .collect::<Vec<_>>(),
            vec![8, 9, 10]
        );

        // A single event exceeding `max_bytes` leaves the ring cleanly empty without gaps.
        let oversized_seq = Sequence::new(NonZeroU64::new(11).unwrap());
        let oversized = Arc::new(vec![mk_ev(max_bytes + 512, b'z')]);
        ring.push_chunk(oversized_seq, oversized);
        assert_eq!(ring.approx_bytes(), 0);
        assert_eq!(ring.len(), 0);
        assert!(ring.read_after(p7, 10).is_none());

        // Subsequent in-budget chunks populate cleanly starting after the oversized event.
        let seq12 = Sequence::new(NonZeroU64::new(12).unwrap());
        ring.push_chunk(seq12, Arc::new(vec![mk_ev(1_024, b'w')]));
        assert_eq!(ring.len(), 1);
        assert!(ring.approx_bytes() <= max_bytes);
        let p11 = Some(Sequence::new(NonZeroU64::new(11).unwrap()));
        let after11 = ring.read_after(p11, 10).unwrap();
        assert_eq!(after11.len(), 1);
        assert_eq!(after11[0].sequence.get(), 12);

        // Zero byte ceiling disables retention cleanly.
        let zero_ring = LiveRing::new(100, 0);
        zero_ring.push_chunk(Sequence::FIRST, Arc::new(vec![mk_ev(16, b'x')]));
        assert_eq!(zero_ring.approx_bytes(), 0);
        assert_eq!(zero_ring.len(), 0);
        assert!(zero_ring.read_after(None, 10).is_none());
    }

    struct CollectingSubscriber {
        received: Arc<Mutex<Vec<u64>>>,
        target: usize,
        done: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl Subscriber for CollectingSubscriber {
        async fn handle(
            &mut self,
            batch: BatchView<'_>,
            _ctx: &ModuleContext,
        ) -> Result<HandleOutcome, ModuleFailure> {
            let mut guard = self.received.lock();
            for stored in batch.events {
                guard.push(stored.sequence.get());
            }
            if guard.len() >= self.target {
                self.done.notify_one();
            }
            Ok(HandleOutcome::Ack)
        }
    }

    fn test_draft(label: &str) -> Draft {
        Draft {
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("room").unwrap(),
            key: None,
            at: Timestamp::now(),
            ingested_at: None,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(label.as_bytes()),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_ring_demand_gating_skips_when_idle_and_clears_on_drop() {
        let journal = Arc::new(MemoryJournal::default());
        let cfg: Config =
            "[kernel]\nflushMs = 5\nrestartMinMs = 5\nrestartMaxMs = 20\nshutdownMs = 500\n"
                .parse()
                .unwrap();
        let handle = Kernel::new(
            NodeId::from_public_key(b"demand-gate-idle"),
            Registry::default(),
            cfg,
            Arc::clone(&journal) as Arc<dyn JournalWriter>,
            Arc::clone(&journal) as Arc<dyn JournalReader>,
            Arc::new(MemoryState::default()),
            Arc::new(MemoryFiles::default()),
        )
        .unwrap()
        .start();

        let client = handle.client();
        let src = InstanceName::try_from("emitter").unwrap();
        let idle_drafts: Vec<Draft> = (1..=4).map(|i| test_draft(&format!("idle-{i}"))).collect();
        let first_idle = client
            .ingest_drafts(src.clone(), idle_drafts, IngressLane::Live)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first_idle.get(), 1);
        assert_eq!(client.shared.ring.approx_bytes(), 0);
        assert!(client.read_live_ring(None, 16).is_none());

        let catchup = client
            .read_after_bounded(None, 16, ReplayOrder::StrictSequence)
            .await
            .unwrap();
        assert_eq!(catchup.len(), 4);

        let head = client.newest();
        let live_drafts: Vec<Draft> = (5..=8).map(|i| test_draft(&format!("live-{i}"))).collect();
        client
            .ingest_drafts(src.clone(), live_drafts, IngressLane::Live)
            .await
            .unwrap()
            .unwrap();
        assert!(client.shared.ring.approx_bytes() > 0);
        let p4 = Some(Sequence::new(NonZeroU64::new(4).unwrap()));
        let ring_rows = client.read_live_ring(p4, 16).unwrap();
        assert_eq!(
            ring_rows
                .iter()
                .map(|s| s.sequence.get())
                .collect::<Vec<_>>(),
            vec![5, 6, 7, 8]
        );

        drop(head);
        client
            .ingest_drafts(
                src.clone(),
                vec![test_draft("after-drop-9")],
                IngressLane::Live,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.shared.ring.approx_bytes(), 0);
        assert!(client.read_live_ring(p4, 16).is_none());

        let guard = client.shared.register_live_subscriber();
        assert_eq!(client.shared.ring.active_subscribers(), 1);
        client
            .ingest_drafts(src, vec![test_draft("guarded-10")], IngressLane::Live)
            .await
            .unwrap()
            .unwrap();
        assert!(client.shared.ring.approx_bytes() > 0);
        let p9 = Some(Sequence::new(NonZeroU64::new(9).unwrap()));
        let guarded_rows = client.read_live_ring(p9, 16).unwrap();
        assert_eq!(guarded_rows.len(), 1);
        assert_eq!(guarded_rows[0].sequence.get(), 10);
        drop(guard);
        assert_eq!(client.shared.ring.active_subscribers(), 0);
        assert_eq!(client.shared.ring.approx_bytes(), 0);

        handle.stop().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_ring_subscriber_catches_up_from_journal_and_receives_live_events() {
        let journal = Arc::new(MemoryJournal::default());
        let src = InstanceName::try_from("emitter").unwrap();
        let initial: Vec<Event> = (1..=4)
            .map(|i| test_draft(&format!("replay-{i}")).into_event(src.clone(), Timestamp::now()))
            .collect();
        journal.append(&initial).unwrap();

        let received = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(Notify::new());
        let (rec_c, done_c) = (Arc::clone(&received), Arc::clone(&done));
        let mut registry = Registry::default();
        registry
            .subscriber(
                Manifest::static_new("collector", "1.0.0", Capabilities::NONE, &[], &[]),
                move |_| {
                    Ok(Box::new(CollectingSubscriber {
                        received: Arc::clone(&rec_c),
                        target: 6,
                        done: Arc::clone(&done_c),
                    }))
                },
            )
            .unwrap();
        let sub_cfg: Config =
            "[kernel]\nflushMs = 5\nrestartMinMs = 5\nrestartMaxMs = 20\nshutdownMs = 500\n\
             [modules.collector]\n"
                .parse()
                .unwrap();
        let sub_handle = Kernel::new(
            NodeId::from_public_key(b"demand-gate-sub"),
            registry,
            sub_cfg,
            Arc::clone(&journal) as Arc<dyn JournalWriter>,
            Arc::clone(&journal) as Arc<dyn JournalReader>,
            Arc::new(MemoryState::default()),
            Arc::new(MemoryFiles::default()),
        )
        .unwrap()
        .start();
        let sub_client = sub_handle.client();
        sub_client
            .ingest_drafts(
                src,
                vec![test_draft("live-5"), test_draft("live-6")],
                IngressLane::Live,
            )
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(3), done.notified())
            .await
            .expect("subscriber timed out receiving replay + live events");
        assert_eq!(*received.lock(), (1..=6u64).collect::<Vec<_>>());
        sub_handle.stop().await.unwrap();
    }
}
