use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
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

use crate::client::{BusClient, ClientError, HelloOptions, RelayStream};
use crate::identity::{NodePublicKey, NodeSecret, PeerRole};

const RELAY_HWM_AREA: &str = "relay_hwm";
const DEFAULT_DEDUP_WINDOW: usize = 100_000;
const RELAY_PREFERRED_BATCH: usize = 2_048;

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

#[derive(Default, Clone, Copy)]
pub(crate) struct IdentityBuildHasher;

#[derive(Default)]
pub(crate) struct IdentityHasher(u64);

#[derive(Default)]
pub(crate) struct DedupWindow {
    capacity: usize,
    seen: HashSet<DedupKey, IdentityBuildHasher>,
    order: VecDeque<DedupKey>,
}

pub(crate) struct FilteredRelayBatch {
    pub accepted_events: Vec<Event>,
    pub accepted: u64,
    pub deduplicated: u64,
    pub pending_hwm: Vec<(NodeId, Sequence)>,
    pub pending_keys: Vec<DedupKey>,
}

enum OriginNodes {
    One(NodeId),
    Many(Vec<NodeId>),
}

pub struct RelayDeduplicator {
    config: RelayReceiverConfig,
    hwm: Mutex<HashMap<NodeId, Option<Sequence>>>,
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
    stream: Option<RelayStream>,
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

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;

    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            let chunk: [u8; 8] = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ];
            self.0 = u64::from_ne_bytes(chunk);
        } else {
            let mut acc = self.0;
            for &b in bytes {
                acc = acc.wrapping_mul(0x100_0000_01b3) ^ u64::from(b);
            }
            self.0 = acc;
        }
    }
}

impl DedupWindow {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seen: HashSet::with_capacity_and_hasher(capacity.min(4_096), IdentityBuildHasher),
            order: VecDeque::with_capacity(capacity.min(4_096)),
        }
    }

    pub(crate) fn contains(&self, key: &DedupKey) -> bool {
        self.capacity > 0 && self.seen.contains(key)
    }

    pub(crate) fn insert(&mut self, key: DedupKey) {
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

    pub fn seed_hwms(&self, entries: impl IntoIterator<Item = (NodeId, Sequence)>) {
        let mut hwm = self.hwm.lock();
        for (node, seq) in entries {
            hwm.entry(node)
                .and_modify(|current| {
                    *current = Some(current.map_or(seq, |prev| prev.max(seq)));
                })
                .or_insert(Some(seq));
        }
    }

    pub(crate) const fn dedup_window_capacity(&self) -> usize {
        self.config.dedup_window_capacity
    }

    pub async fn accept_batch(
        &self,
        client: &KernelClient,
        via: &[NodeId],
        lane: IngressLane,
        events: Vec<Event>,
    ) -> Result<RelayOutcome, RelayError> {
        let filtered = self.prepare_batch(client, via, events, None, None).await?;
        if !filtered.accepted_events.is_empty() {
            client
                .ingest_relayed(filtered.accepted_events, lane)
                .await?;
        }
        let high_water = self
            .commit_hwms_batch(client, &filtered.pending_hwm, &filtered.pending_keys)
            .await?;
        Ok(RelayOutcome {
            accepted: filtered.accepted,
            deduplicated: filtered.deduplicated,
            high_water,
        })
    }

    pub(crate) async fn prepare_batch(
        &self,
        client: &KernelClient,
        via: &[NodeId],
        events: Vec<Event>,
        stream_hwm: Option<&mut HashMap<NodeId, Sequence>>,
        stream_keys: Option<&mut DedupWindow>,
    ) -> Result<FilteredRelayBatch, RelayError> {
        let local = client.node_id();
        if via.contains(&local) {
            return Err(RelayError::LoopDetected(local));
        }
        if events.is_empty() {
            return Ok(FilteredRelayBatch {
                accepted_events: Vec::new(),
                accepted: 0,
                deduplicated: 0,
                pending_hwm: Vec::new(),
                pending_keys: Vec::new(),
            });
        }
        let origins = collect_origin_nodes(&events)?;
        self.load_missing_hwms(client, &origins).await?;
        if self.config.enforce_media_present {
            verify_media_present(client, &events).await?;
        }
        Ok(self.filter_batch(events, &origins, stream_hwm, stream_keys))
    }

    async fn load_missing_hwms(
        &self,
        client: &KernelClient,
        origins: &OriginNodes,
    ) -> Result<(), RelayError> {
        let missing: Vec<NodeId> = {
            let hwm = self.hwm.lock();
            match origins {
                OriginNodes::One(node) => {
                    if hwm.contains_key(node) {
                        return Ok(());
                    }
                    vec![*node]
                }
                OriginNodes::Many(nodes) => {
                    let list: Vec<NodeId> = nodes
                        .iter()
                        .copied()
                        .filter(|node| !hwm.contains_key(node))
                        .collect();
                    if list.is_empty() {
                        return Ok(());
                    }
                    list
                }
            }
        };
        let state = Arc::clone(client.state());
        let loaded = tokio::task::spawn_blocking(
            move || -> Result<Vec<(NodeId, Option<Sequence>)>, StorageError> {
                let mut found = Vec::with_capacity(missing.len());
                for node in missing {
                    let seq = if let Some(bytes) = state.get(RELAY_HWM_AREA, &node.to_string())?
                        && let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice())
                    {
                        NonZeroU64::new(u64::from_be_bytes(arr)).map(Sequence::new)
                    } else {
                        None
                    };
                    found.push((node, seq));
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
                .and_modify(|current| {
                    if let Some(loaded_seq) = seq {
                        *current = Some(current.map_or(loaded_seq, |prev| prev.max(loaded_seq)));
                    }
                })
                .or_insert(seq);
        }
        Ok(())
    }

    fn filter_batch(
        &self,
        events: Vec<Event>,
        origins: &OriginNodes,
        stream_hwm: Option<&mut HashMap<NodeId, Sequence>>,
        stream_keys: Option<&mut DedupWindow>,
    ) -> FilteredRelayBatch {
        let any_dedup =
            self.config.dedup_window_capacity > 0 && events.iter().any(|e| e.dedup_key.is_some());
        if let OriginNodes::One(node) = origins
            && !any_dedup
        {
            return self.filter_single_origin_fast(events, *node, stream_hwm);
        }

        let hwm = self.hwm.lock();
        let dedup = any_dedup.then(|| self.dedup.lock());
        let mut accepted = Vec::with_capacity(events.len());
        let mut deduplicated = 0u64;
        let mut pending_hwm: HashMap<NodeId, Sequence> = HashMap::new();
        let mut pending_keys: Vec<DedupKey> = Vec::new();
        let mut batch_keys: HashSet<DedupKey, IdentityBuildHasher> =
            HashSet::with_hasher(IdentityBuildHasher);

        for event in events {
            let Some(origin) = event.origin else {
                continue;
            };
            let current = pending_hwm
                .get(&origin.node)
                .copied()
                .or_else(|| {
                    stream_hwm
                        .as_deref()
                        .and_then(|m| m.get(&origin.node).copied())
                })
                .or_else(|| hwm.get(&origin.node).copied().flatten());
            if current.is_some_and(|mark| origin.sequence <= mark) {
                deduplicated += 1;
                continue;
            }
            pending_hwm
                .entry(origin.node)
                .and_modify(|mark| *mark = (*mark).max(origin.sequence))
                .or_insert(origin.sequence);
            if let Some(key) = event.dedup_key {
                let seen_committed = dedup.as_ref().is_some_and(|d| d.contains(&key));
                let seen_stream = stream_keys.as_deref().is_some_and(|s| s.contains(&key));
                if seen_committed || seen_stream || !batch_keys.insert(key) {
                    deduplicated += 1;
                    continue;
                }
                pending_keys.push(key);
            }
            accepted.push(event);
        }

        if let Some(shwm) = stream_hwm {
            for (&node, &seq) in &pending_hwm {
                shwm.entry(node)
                    .and_modify(|current| *current = (*current).max(seq))
                    .or_insert(seq);
            }
        }
        if let Some(skeys) = stream_keys {
            for &key in &pending_keys {
                skeys.insert(key);
            }
        }
        let accepted_count = accepted.len() as u64;
        FilteredRelayBatch {
            accepted_events: accepted,
            accepted: accepted_count,
            deduplicated,
            pending_hwm: pending_hwm.into_iter().collect(),
            pending_keys,
        }
    }

    fn filter_single_origin_fast(
        &self,
        events: Vec<Event>,
        node: NodeId,
        stream_hwm: Option<&mut HashMap<NodeId, Sequence>>,
    ) -> FilteredRelayBatch {
        let committed_mark = self.hwm.lock().get(&node).copied().flatten();
        let stream_mark = stream_hwm.as_deref().and_then(|m| m.get(&node).copied());
        let mut mark = match (committed_mark, stream_mark) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let mut accepted = Vec::with_capacity(events.len());
        let mut deduplicated = 0u64;
        let mut highest_new: Option<Sequence> = None;

        for event in events {
            let Some(origin) = event.origin else {
                continue;
            };
            if mark.is_some_and(|m| origin.sequence <= m) {
                deduplicated += 1;
                continue;
            }
            mark = Some(origin.sequence);
            highest_new = Some(origin.sequence);
            accepted.push(event);
        }

        let mut pending_hwm = Vec::new();
        if let Some(seq) = highest_new {
            if let Some(shwm) = stream_hwm {
                shwm.entry(node)
                    .and_modify(|current| *current = (*current).max(seq))
                    .or_insert(seq);
            }
            pending_hwm.push((node, seq));
        }
        let accepted_count = accepted.len() as u64;
        FilteredRelayBatch {
            accepted_events: accepted,
            accepted: accepted_count,
            deduplicated,
            pending_hwm,
            pending_keys: Vec::new(),
        }
    }

    pub(crate) async fn commit_hwms_batch(
        &self,
        client: &KernelClient,
        pending_hwm: &[(NodeId, Sequence)],
        pending_keys: &[DedupKey],
    ) -> Result<Vec<(NodeId, Sequence)>, RelayError> {
        let mut merged: Vec<(NodeId, Sequence)> = Vec::with_capacity(pending_hwm.len());
        for &(node, seq) in pending_hwm {
            if let Some(slot) = merged.iter_mut().find(|(n, _)| *n == node) {
                slot.1 = slot.1.max(seq);
            } else {
                merged.push((node, seq));
            }
        }
        if !merged.is_empty() {
            let changes: Vec<Change> = merged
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
        let mut high_water = Vec::with_capacity(merged.len());
        if !merged.is_empty() {
            let mut hwm = self.hwm.lock();
            for (node, seq) in merged {
                let updated = hwm
                    .entry(node)
                    .and_modify(|current| {
                        *current = Some(current.map_or(seq, |prev| prev.max(seq)));
                    })
                    .or_insert(Some(seq));
                if let Some(val) = *updated {
                    high_water.push((node, val));
                }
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
            stream: None,
            pacer,
        }
    }

    async fn connect(&mut self, local_node: NodeId) -> Result<BusClient, ClientError> {
        if let Some(client) = &self.client
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        self.stream = None;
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
        let approx_bytes: usize = batch
            .events
            .iter()
            .map(|stored| stored.event.payload.as_ref().len() + 64)
            .sum();
        self.pacer.acquire(approx_bytes).await;
        let stream = self
            .stream
            .get_or_insert_with(|| client.open_relay_stream());
        stream
            .send_stored(&[ctx.node_id()], lane, batch.events, false)
            .await?;
        let _ack = stream.recv_ack().await?;
        Ok(())
    }
}

#[async_trait]
impl Subscriber for RelaySender {
    fn start_position(&self) -> StartPosition {
        self.config.start_position
    }

    fn preferred_batch_size(&self) -> Option<NonZeroUsize> {
        NonZeroUsize::new(RELAY_PREFERRED_BATCH)
    }

    fn coalesce_cursor_commits(&self) -> bool {
        true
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
                    self.stream = None;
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

fn collect_origin_nodes(events: &[Event]) -> Result<OriginNodes, RelayError> {
    let first = events[0].origin.ok_or(RelayError::MissingOrigin)?.node;
    let mut multi: Option<(Vec<NodeId>, HashSet<NodeId>)> = None;
    for event in &events[1..] {
        let node = event.origin.ok_or(RelayError::MissingOrigin)?.node;
        if node != first {
            let (nodes, seen) = multi.get_or_insert_with(|| {
                let mut seen = HashSet::new();
                seen.insert(first);
                (vec![first], seen)
            });
            if seen.insert(node) {
                nodes.push(node);
            }
        }
    }
    Ok(match multi {
        Some((nodes, _)) => OriginNodes::Many(nodes),
        None => OriginNodes::One(first),
    })
}

fn collect_file_hashes(shapes: &[Arc<dyn Shape>], events: &[kernel::StoredEvent]) -> Vec<FileHash> {
    if shapes.is_empty() {
        return Vec::new();
    }
    let mut hashes = Vec::new();
    let mut seen: Option<HashSet<FileHash>> = None;
    let mut extracted = Extracted::default();
    for stored in events {
        let event = &stored.event;
        for shape in shapes {
            if shape.kind().matches(&event.kind, event.version) {
                extracted.clear();
                shape.extract(event.payload.as_ref(), &mut extracted);
                for &hash in &extracted.file_hashes {
                    let set = seen.get_or_insert_with(HashSet::new);
                    if set.insert(hash) {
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
    let mut seen: Option<HashSet<FileHash>> = None;
    let mut extracted = Extracted::default();
    for event in events {
        for shape in shapes {
            if shape.kind().matches(&event.kind, event.version) {
                extracted.clear();
                shape.extract(event.payload.as_ref(), &mut extracted);
                for &hash in &extracted.file_hashes {
                    let set = seen.get_or_insert_with(HashSet::new);
                    if set.insert(hash) {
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
