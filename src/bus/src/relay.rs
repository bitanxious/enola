use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kernel::{
    BatchView, Change, DedupKey, DeliveryMode, EmitError, Event, Extracted, FileHash,
    HandleOutcome, IngressLane, KernelClient, MediaHint, ModuleContext, ModuleFailure, NodeId,
    Sequence, Shape, StartPosition, StorageError, Subscriber,
};
use parking_lot::Mutex;
use tokio::time::{Instant, sleep};

use crate::client::{BusClient, ClientError, HelloOptions};
use crate::identity::{NodePublicKey, NodeSecret, PeerRole};

const RELAY_HWM_AREA: &str = "relay_hwm";
const DEFAULT_DEDUP_WINDOW: usize = 100_000;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RelayError {
    #[error("relay loop detected involving node {0}")]
    LoopDetected(NodeId),
    #[error("relayed event is missing its origin stamp")]
    MissingOrigin,
    #[error("relayed event references missing file {0}")]
    MissingFile(FileHash),
    #[error("failed to emit relayed batch")]
    Emit(#[from] EmitError),
    #[error("storage error during relay")]
    Storage(#[from] StorageError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayOutcome {
    pub accepted: u64,
    pub deduplicated: u64,
    pub high_water: Vec<(NodeId, Sequence)>,
}

#[derive(Debug, Clone)]
pub struct RelayReceiverConfig {
    pub dedup_window_capacity: usize,
    pub enforce_media_present: bool,
}

#[derive(Default)]
struct DedupWindow {
    capacity: usize,
    seen: HashSet<DedupKey>,
    order: VecDeque<DedupKey>,
}

pub struct RelayDeduplicator {
    config: RelayReceiverConfig,
    hwm: Mutex<HashMap<NodeId, Sequence>>,
    dedup: Mutex<DedupWindow>,
}

#[derive(Debug)]
pub struct SpoolTracker {
    required: Vec<String>,
    acked: Mutex<HashMap<String, Sequence>>,
}

pub struct BandwidthPacer {
    max_bytes_per_sec: Option<u64>,
    tokens: u64,
    last_refill: Instant,
}

#[derive(Debug, Clone)]
pub enum RelayEndpoint {
    Unix(PathBuf),
    Mtls {
        addr: SocketAddr,
        server_key: NodePublicKey,
    },
}

pub struct RelaySenderConfig {
    pub name: String,
    pub endpoints: Vec<RelayEndpoint>,
    pub secret: Arc<NodeSecret>,
    pub shapes: Vec<Arc<dyn Shape>>,
    pub max_bandwidth_bps: Option<u64>,
    pub spool: Option<Arc<SpoolTracker>>,
    pub start_position: StartPosition,
}

pub struct RelaySender {
    config: RelaySenderConfig,
    active_index: usize,
    client: Option<BusClient>,
    pacer: BandwidthPacer,
}

impl Default for RelayReceiverConfig {
    fn default() -> Self {
        Self {
            dedup_window_capacity: DEFAULT_DEDUP_WINDOW,
            enforce_media_present: true,
        }
    }
}

impl DedupWindow {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seen: HashSet::with_capacity(capacity.min(4_096)),
            order: VecDeque::with_capacity(capacity.min(4_096)),
        }
    }

    fn contains(&self, key: &DedupKey) -> bool {
        self.capacity > 0 && self.seen.contains(key)
    }

    fn insert(&mut self, key: DedupKey) {
        if self.capacity == 0 || !self.seen.insert(key) {
            return;
        }
        self.order.push_back(key);
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
    }
}

impl RelayDeduplicator {
    pub fn new(config: RelayReceiverConfig) -> Self {
        let dedup = DedupWindow::new(config.dedup_window_capacity);
        Self {
            config,
            hwm: Mutex::default(),
            dedup: Mutex::new(dedup),
        }
    }

    pub async fn accept_batch(
        &self,
        client: &KernelClient,
        via: &[NodeId],
        lane: IngressLane,
        events: Vec<Event>,
    ) -> Result<RelayOutcome, RelayError> {
        let local = client.node_id();
        if via.contains(&local) {
            return Err(RelayError::LoopDetected(local));
        }
        if events.is_empty() {
            return Ok(RelayOutcome {
                accepted: 0,
                deduplicated: 0,
                high_water: Vec::new(),
            });
        }
        let origins = collect_origin_nodes(&events)?;
        self.load_missing_hwms(client, &origins).await?;
        if self.config.enforce_media_present {
            verify_media_present(client, &events).await?;
        }
        let (accepted_events, deduplicated, pending_hwm, pending_keys) = self.filter_batch(events);
        let accepted = accepted_events.len() as u64;
        if !accepted_events.is_empty() {
            client.ingest_relayed(accepted_events, lane).await?;
        }
        let high_water = self.commit_hwms(client, pending_hwm, &pending_keys).await?;
        Ok(RelayOutcome {
            accepted,
            deduplicated,
            high_water,
        })
    }

    async fn load_missing_hwms(
        &self,
        client: &KernelClient,
        nodes: &[NodeId],
    ) -> Result<(), RelayError> {
        let missing: Vec<NodeId> = {
            let hwm = self.hwm.lock();
            nodes
                .iter()
                .copied()
                .filter(|node| !hwm.contains_key(node))
                .collect()
        };
        if missing.is_empty() {
            return Ok(());
        }
        let state = Arc::clone(client.state());
        let loaded = tokio::task::spawn_blocking(
            move || -> Result<Vec<(NodeId, Sequence)>, StorageError> {
                let mut found = Vec::new();
                for node in missing {
                    if let Some(bytes) = state.get(RELAY_HWM_AREA, &node.to_string())?
                        && let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice())
                        && let Some(seq) =
                            NonZeroU64::new(u64::from_be_bytes(arr)).map(Sequence::new)
                    {
                        found.push((node, seq));
                    }
                }
                Ok(found)
            },
        )
        .await
        .map_err(|source| StorageError::Interrupted {
            action: "load relay high-water marks",
            source,
        })??;
        let mut hwm = self.hwm.lock();
        for (node, seq) in loaded {
            hwm.entry(node)
                .and_modify(|current| *current = (*current).max(seq))
                .or_insert(seq);
        }
        Ok(())
    }

    fn filter_batch(
        &self,
        events: Vec<Event>,
    ) -> (Vec<Event>, u64, HashMap<NodeId, Sequence>, Vec<DedupKey>) {
        let hwm = self.hwm.lock();
        let dedup = self.dedup.lock();
        let mut accepted = Vec::with_capacity(events.len());
        let mut deduplicated = 0u64;
        let mut pending_hwm: HashMap<NodeId, Sequence> = HashMap::new();
        let mut pending_keys: Vec<DedupKey> = Vec::new();
        let mut batch_keys: HashSet<DedupKey> = HashSet::new();

        for event in events {
            let Some(origin) = event.origin else {
                continue;
            };
            let current = pending_hwm
                .get(&origin.node)
                .copied()
                .or_else(|| hwm.get(&origin.node).copied());
            if current.is_some_and(|mark| origin.sequence <= mark) {
                deduplicated += 1;
                continue;
            }
            pending_hwm
                .entry(origin.node)
                .and_modify(|mark| *mark = (*mark).max(origin.sequence))
                .or_insert(origin.sequence);
            if let Some(key) = event.dedup_key {
                if dedup.contains(&key) || !batch_keys.insert(key) {
                    deduplicated += 1;
                    continue;
                }
                pending_keys.push(key);
            }
            accepted.push(event);
        }
        (accepted, deduplicated, pending_hwm, pending_keys)
    }

    async fn commit_hwms(
        &self,
        client: &KernelClient,
        pending_hwm: HashMap<NodeId, Sequence>,
        pending_keys: &[DedupKey],
    ) -> Result<Vec<(NodeId, Sequence)>, RelayError> {
        if !pending_hwm.is_empty() {
            let changes: Vec<Change> = pending_hwm
                .iter()
                .map(|(node, seq)| Change {
                    key: node.to_string(),
                    value: Some(seq.get().to_be_bytes().to_vec()),
                })
                .collect();
            let state = Arc::clone(client.state());
            tokio::task::spawn_blocking(move || state.write(RELAY_HWM_AREA, &changes))
                .await
                .map_err(|source| StorageError::Interrupted {
                    action: "save relay high-water marks",
                    source,
                })??;
        }
        let mut high_water = Vec::with_capacity(pending_hwm.len());
        {
            let mut hwm = self.hwm.lock();
            for (node, seq) in pending_hwm {
                let updated = hwm
                    .entry(node)
                    .and_modify(|current| *current = (*current).max(seq))
                    .or_insert(seq);
                high_water.push((node, *updated));
            }
        }
        if !pending_keys.is_empty() {
            let mut dedup = self.dedup.lock();
            for &key in pending_keys {
                dedup.insert(key);
            }
        }
        Ok(high_water)
    }
}

impl SpoolTracker {
    pub fn new(required: Vec<String>) -> Self {
        Self {
            required,
            acked: Mutex::default(),
        }
    }

    pub fn record_ack(&self, sink: &str, sequence: Sequence) {
        self.acked
            .lock()
            .entry(sink.to_owned())
            .and_modify(|current| *current = (*current).max(sequence))
            .or_insert(sequence);
    }

    pub fn min_acked(&self) -> Option<Sequence> {
        if self.required.is_empty() {
            return None;
        }
        let acked = self.acked.lock();
        let mut lowest: Option<Sequence> = None;
        for name in &self.required {
            let seq = *acked.get(name)?;
            lowest = Some(lowest.map_or(seq, |prev| prev.min(seq)));
        }
        lowest
    }
}

impl BandwidthPacer {
    pub fn new(max_bytes_per_sec: Option<u64>) -> Self {
        Self {
            max_bytes_per_sec,
            tokens: max_bytes_per_sec.unwrap_or(0),
            last_refill: Instant::now(),
        }
    }

    pub async fn acquire(&mut self, bytes: usize) {
        let Some(rate) = self.max_bytes_per_sec else {
            return;
        };
        if rate == 0 || bytes == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed_ns = now.duration_since(self.last_refill).as_nanos();
        self.last_refill = now;
        let refilled = elapsed_ns.saturating_mul(u128::from(rate)) / 1_000_000_000;
        let added = u64::try_from(refilled).unwrap_or(rate);
        self.tokens = self.tokens.saturating_add(added).min(rate);
        let needed = bytes as u64;
        if self.tokens >= needed {
            self.tokens -= needed;
            return;
        }
        let deficit = u128::from(needed - self.tokens);
        self.tokens = 0;
        let wait_ns = deficit.saturating_mul(1_000_000_000) / u128::from(rate);
        let wait = Duration::from_nanos(u64::try_from(wait_ns).unwrap_or(u64::MAX));
        sleep(wait).await;
        self.last_refill = Instant::now();
    }
}

impl RelaySender {
    pub fn new(config: RelaySenderConfig) -> Self {
        let pacer = BandwidthPacer::new(config.max_bandwidth_bps);
        Self {
            config,
            active_index: 0,
            client: None,
            pacer,
        }
    }

    async fn connect(&mut self, local_node: NodeId) -> Result<BusClient, ClientError> {
        if let Some(client) = &self.client
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        self.client = None;
        let total = self.config.endpoints.len();
        if total == 0 {
            return Err(ClientError::Remote {
                code: 503,
                message: "no relay endpoints configured".to_owned(),
            });
        }
        let hello = HelloOptions {
            node_id: local_node,
            role: PeerRole::RelayEdge,
            instance: None,
            manifest: None,
        };
        let mut last_error = None;
        for step in 0..total {
            let idx = (self.active_index + step) % total;
            let connected = match &self.config.endpoints[idx] {
                RelayEndpoint::Unix(path) => BusClient::connect_unix(path, hello.clone()).await,
                RelayEndpoint::Mtls { addr, server_key } => {
                    BusClient::connect_mtls(*addr, &self.config.secret, *server_key, hello.clone())
                        .await
                }
            };
            match connected {
                Ok(client) => {
                    self.active_index = idx;
                    self.client = Some(client.clone());
                    return Ok(client);
                }
                Err(error) => {
                    tracing::warn!(
                        relay = %self.config.name,
                        endpoint_index = idx,
                        %error,
                        "relay hub connection failed"
                    );
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or(ClientError::Remote {
            code: 503,
            message: "all relay hubs unreachable".to_owned(),
        }))
    }

    async fn send_once(
        &mut self,
        batch: &BatchView<'_>,
        ctx: &ModuleContext,
    ) -> Result<(), ClientError> {
        let hashes = collect_file_hashes(&self.config.shapes, batch.events);
        let client = self.connect(ctx.node_id()).await?;
        if !hashes.is_empty() {
            let missing = client.file_check(&hashes).await?;
            for hash in missing {
                let reader = ctx
                    .open_file(hash)
                    .await
                    .map_err(|error| ClientError::Remote {
                        code: 500,
                        message: format!("failed to open local file {hash}: {error}"),
                    })?
                    .ok_or_else(|| ClientError::Remote {
                        code: 404,
                        message: format!("local file {hash} missing before relay"),
                    })?;
                let total_size = reader.meta().raw_size;
                client
                    .put_file_reader(
                        hash,
                        MediaHint::Auto,
                        total_size,
                        reader,
                        Some(&mut self.pacer),
                    )
                    .await?;
            }
        }
        let lane = match batch.mode {
            DeliveryMode::Live => IngressLane::Live,
            DeliveryMode::Replay => IngressLane::Backfill,
        };
        let events: Vec<Event> = batch
            .events
            .iter()
            .map(|stored| stored.event.clone())
            .collect();
        let approx_bytes: usize = events
            .iter()
            .map(|event| event.payload.as_ref().len() + 64)
            .sum();
        self.pacer.acquire(approx_bytes).await;
        let _ack = client
            .send_relay_batch(vec![ctx.node_id()], lane, events)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl Subscriber for RelaySender {
    fn start_position(&self) -> StartPosition {
        self.config.start_position
    }

    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        ctx: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure> {
        let attempts = self.config.endpoints.len().max(1);
        for attempt in 0..attempts {
            match self.send_once(&batch, ctx).await {
                Ok(()) => {
                    if let (Some(spool), Some(last)) =
                        (&self.config.spool, batch.events.last().map(|e| e.sequence))
                    {
                        spool.record_ack(&self.config.name, last);
                    }
                    return Ok(HandleOutcome::Ack);
                }
                Err(error) => {
                    tracing::warn!(
                        relay = %self.config.name,
                        attempt,
                        %error,
                        "relay batch failed"
                    );
                    if let Some(old) = self.client.take() {
                        old.close();
                    }
                    if self.config.endpoints.len() > 1 {
                        self.active_index = (self.active_index + 1) % self.config.endpoints.len();
                    }
                    if attempt + 1 == attempts {
                        return Ok(HandleOutcome::Retry(error.to_string()));
                    }
                }
            }
        }
        Ok(HandleOutcome::Retry("relay failed".to_owned()))
    }
}

fn collect_origin_nodes(events: &[Event]) -> Result<Vec<NodeId>, RelayError> {
    let mut nodes = Vec::new();
    let mut seen = HashSet::new();
    for event in events {
        let Some(origin) = event.origin else {
            return Err(RelayError::MissingOrigin);
        };
        if seen.insert(origin.node) {
            nodes.push(origin.node);
        }
    }
    Ok(nodes)
}

fn collect_file_hashes(shapes: &[Arc<dyn Shape>], events: &[kernel::StoredEvent]) -> Vec<FileHash> {
    let mut hashes = Vec::new();
    let mut seen = HashSet::new();
    let mut extracted = Extracted::default();
    for stored in events {
        let event = &stored.event;
        for shape in shapes {
            if shape.kind().matches(&event.kind, event.version) {
                extracted.clear();
                shape.extract(event.payload.as_ref(), &mut extracted);
                for &hash in &extracted.file_hashes {
                    if seen.insert(hash) {
                        hashes.push(hash);
                    }
                }
            }
        }
    }
    hashes
}

async fn verify_media_present(client: &KernelClient, events: &[Event]) -> Result<(), RelayError> {
    let shapes = client.shapes();
    if shapes.is_empty() {
        return Ok(());
    }
    let mut hashes = Vec::new();
    let mut seen = HashSet::new();
    let mut extracted = Extracted::default();
    for event in events {
        for shape in shapes {
            if shape.kind().matches(&event.kind, event.version) {
                extracted.clear();
                shape.extract(event.payload.as_ref(), &mut extracted);
                for &hash in &extracted.file_hashes {
                    if seen.insert(hash) {
                        hashes.push(hash);
                    }
                }
            }
        }
    }
    if hashes.is_empty() {
        return Ok(());
    }
    let files = Arc::clone(client.files());
    let missing = tokio::task::spawn_blocking(move || -> Result<Option<FileHash>, StorageError> {
        for hash in hashes {
            if files.exists(&hash)?.is_none() {
                return Ok(Some(hash));
            }
        }
        Ok(None)
    })
    .await
    .map_err(|source| StorageError::Interrupted {
        action: "verify relayed files",
        source,
    })??;
    if let Some(hash) = missing {
        return Err(RelayError::MissingFile(hash));
    }
    Ok(())
}
