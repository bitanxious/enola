use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kernel::{
    BatchView, Change, DedupKey, DeliveryMode, EmitError, Event, Extracted, FileHash,
    HandleOutcome, IngressLane, KernelClient, MediaHint, ModuleContext, ModuleFailure, NodeId,
    ORIGIN_SEQ_STRIDE, ORIGIN_SEQ_STRIDE_AREA, Sequence, Shape, StartPosition, StorageError,
    StoredEvent, Subscriber, decode_stride_span, encode_stride_span, origin_stride_key_raw,
};
use parking_lot::Mutex;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::client::{BusClient, ClientError, HelloOptions, RelayStream};
use crate::identity::{NodePublicKey, NodeSecret, PeerRole};
use crate::wire::{MAX_BATCH_WIRE_BUDGET, estimate_event_wire_bytes};

type StrideKey = (NodeId, u64);
type StrideSpan = (Sequence, Sequence);

const RELAY_HWM_AREA: &str = "relay_hwm";
const DEFAULT_DEDUP_WINDOW: usize = 100_000;
const RELAY_PREFERRED_BATCH: usize = 16_384;
const RELAY_SENDER_WINDOW: usize = 8;
const RELAY_PIPELINE_CHUNK_BYTES: usize = 2 << 20;
const FILE_CHECK_CHUNK_SIZE: usize = 4_096;
const MAX_CONCURRENT_RELAY_UPLOADS: usize = 6;
const RELAY_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_BACKOFF_MIN: Duration = Duration::from_millis(250);
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RelayError {
    #[error("relay loop detected involving node {0}")]
    LoopDetected(NodeId),
    #[error("relayed event is missing its origin stamp")]
    MissingOrigin,
    #[error("relayed event origin {actual} is not authorized for peer {expected}")]
    UnauthorizedOrigin { expected: NodeId, actual: NodeId },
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
pub(crate) struct DedupWindow {
    capacity: usize,
    seen: HashSet<DedupKey>,
    order: VecDeque<DedupKey>,
}

pub(crate) struct FilteredRelayBatch {
    pub accepted_events: Vec<Event>,
    pub accepted: u64,
    pub deduplicated: u64,
    pub pending_hwm: Vec<(NodeId, Sequence)>,
    pub pending_keys: Vec<DedupKey>,
    pub pending_stride_offsets: Vec<(NodeId, u64, u64, u64)>,
}

enum OriginNodes {
    One(NodeId),
    Many(Vec<NodeId>),
}

pub struct RelayDeduplicator {
    config: RelayReceiverConfig,
    hwm: Mutex<HashMap<NodeId, Option<Sequence>>>,
    loaded_from_state: Mutex<HashSet<NodeId>>,
    stride_spans: Mutex<HashMap<(NodeId, u64), (Sequence, Sequence)>>,
    dedup: Mutex<DedupWindow>,
    commit_lock: AsyncMutex<()>,
}

#[derive(Debug)]
pub struct SpoolTracker {
    required: Vec<String>,
    acked: Mutex<HashMap<String, Sequence>>,
}

pub struct BandwidthPacer {
    max_bytes_per_sec: Option<u64>,
    token_nbytes: i128,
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
    pacer: Arc<Mutex<BandwidthPacer>>,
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
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seen: HashSet::with_capacity(capacity.min(4_096)),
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
            loaded_from_state: Mutex::default(),
            stride_spans: Mutex::default(),
            dedup: Mutex::new(dedup),
            commit_lock: AsyncMutex::new(()),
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
        let first_hub_seq = if filtered.accepted_events.is_empty() {
            None
        } else {
            client
                .ingest_relayed(filtered.accepted_events, lane)
                .await?
        };
        let resolved_strides =
            resolve_stride_offsets(first_hub_seq, &filtered.pending_stride_offsets);
        let high_water = self
            .commit_hwms_batch(
                client,
                &filtered.pending_hwm,
                &filtered.pending_keys,
                &resolved_strides,
            )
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
                pending_stride_offsets: Vec::new(),
            });
        }
        let origins = collect_origin_nodes(&events, local)?;
        self.load_missing_hwms(client, &origins).await?;
        let filtered = self.filter_batch(
            events,
            &origins,
            stream_hwm.as_deref(),
            stream_keys.as_deref(),
        );
        if self.config.enforce_media_present && !filtered.accepted_events.is_empty() {
            verify_media_present(client, &filtered.accepted_events).await?;
        }
        if let Some(shwm) = stream_hwm {
            for &(node, seq) in &filtered.pending_hwm {
                shwm.entry(node)
                    .and_modify(|current| *current = (*current).max(seq))
                    .or_insert(seq);
            }
        }
        if let Some(skeys) = stream_keys {
            for &key in &filtered.pending_keys {
                skeys.insert(key);
            }
        }
        Ok(filtered)
    }

    async fn load_missing_hwms(
        &self,
        client: &KernelClient,
        origins: &OriginNodes,
    ) -> Result<(), RelayError> {
        let missing: Vec<NodeId> = {
            let loaded = self.loaded_from_state.lock();
            match origins {
                OriginNodes::One(node) => {
                    if loaded.contains(node) {
                        return Ok(());
                    }
                    vec![*node]
                }
                OriginNodes::Many(nodes) => {
                    let list: Vec<NodeId> = nodes
                        .iter()
                        .copied()
                        .filter(|node| !loaded.contains(node))
                        .collect();
                    if list.is_empty() {
                        return Ok(());
                    }
                    list
                }
            }
        };
        let state = Arc::clone(client.state());
        let loaded_rows = tokio::task::spawn_blocking(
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
        let mut loaded_set = self.loaded_from_state.lock();
        for (node, seq) in loaded_rows {
            hwm.entry(node)
                .and_modify(|current| {
                    if let Some(loaded_seq) = seq {
                        *current = Some(current.map_or(loaded_seq, |prev| prev.max(loaded_seq)));
                    }
                })
                .or_insert(seq);
            loaded_set.insert(node);
        }
        Ok(())
    }

    fn filter_batch(
        &self,
        events: Vec<Event>,
        origins: &OriginNodes,
        stream_hwm: Option<&HashMap<NodeId, Sequence>>,
        stream_keys: Option<&DedupWindow>,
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
        let mut batch_keys: HashSet<DedupKey> = HashSet::new();
        let mut stride_offsets: HashMap<(NodeId, u64), (u64, u64)> = HashMap::new();

        for event in events {
            let Some(origin) = event.origin else {
                continue;
            };
            let current = max_opt_seq(
                max_opt_seq(
                    pending_hwm.get(&origin.node).copied(),
                    stream_hwm.and_then(|m| m.get(&origin.node).copied()),
                ),
                hwm.get(&origin.node).copied().flatten(),
            );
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
                let seen_stream = stream_keys.is_some_and(|s| s.contains(&key));
                if seen_committed || seen_stream || !batch_keys.insert(key) {
                    deduplicated += 1;
                    continue;
                }
                pending_keys.push(key);
            }
            let off = accepted.len() as u64;
            let stride = origin.sequence.get() / ORIGIN_SEQ_STRIDE;
            stride_offsets
                .entry((origin.node, stride))
                .and_modify(|(lo, hi)| {
                    *lo = (*lo).min(off);
                    *hi = (*hi).max(off);
                })
                .or_insert((off, off));
            accepted.push(event);
        }

        let accepted_count = accepted.len() as u64;
        let pending_stride_offsets = stride_offsets
            .into_iter()
            .map(|((node, stride), (lo, hi))| (node, stride, lo, hi))
            .collect();
        FilteredRelayBatch {
            accepted_events: accepted,
            accepted: accepted_count,
            deduplicated,
            pending_hwm: pending_hwm.into_iter().collect(),
            pending_keys,
            pending_stride_offsets,
        }
    }

    fn filter_single_origin_fast(
        &self,
        events: Vec<Event>,
        node: NodeId,
        stream_hwm: Option<&HashMap<NodeId, Sequence>>,
    ) -> FilteredRelayBatch {
        let committed_mark = self.hwm.lock().get(&node).copied().flatten();
        let stream_mark = stream_hwm.and_then(|m| m.get(&node).copied());
        let mut mark = max_opt_seq(committed_mark, stream_mark);
        let mut accepted = Vec::with_capacity(events.len());
        let mut deduplicated = 0u64;
        let mut highest_new: Option<Sequence> = None;
        let mut pending_stride_offsets: Vec<(NodeId, u64, u64, u64)> = Vec::new();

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
            let off = accepted.len() as u64;
            let stride = origin.sequence.get() / ORIGIN_SEQ_STRIDE;
            if let Some(last) = pending_stride_offsets.last_mut()
                && last.1 == stride
            {
                last.3 = last.3.max(off);
            } else if let Some(slot) = pending_stride_offsets.iter_mut().find(|s| s.1 == stride) {
                slot.2 = slot.2.min(off);
                slot.3 = slot.3.max(off);
            } else {
                pending_stride_offsets.push((node, stride, off, off));
            }
            accepted.push(event);
        }

        let mut pending_hwm = Vec::new();
        if let Some(seq) = highest_new {
            pending_hwm.push((node, seq));
        }
        let accepted_count = accepted.len() as u64;
        FilteredRelayBatch {
            accepted_events: accepted,
            accepted: accepted_count,
            deduplicated,
            pending_hwm,
            pending_keys: Vec::new(),
            pending_stride_offsets,
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn commit_hwms_batch(
        &self,
        client: &KernelClient,
        pending_hwm: &[(NodeId, Sequence)],
        pending_keys: &[DedupKey],
        pending_strides: &[(NodeId, u64, Sequence, Sequence)],
    ) -> Result<Vec<(NodeId, Sequence)>, RelayError> {
        let _commit_guard = self.commit_lock.lock().await;
        let mut merged: Vec<(NodeId, Sequence)> = Vec::with_capacity(pending_hwm.len());
        for &(node, seq) in pending_hwm {
            if let Some(slot) = merged.iter_mut().find(|(n, _)| *n == node) {
                slot.1 = slot.1.max(seq);
            } else {
                merged.push((node, seq));
            }
        }
        let monotonic_to_write: Vec<(NodeId, Sequence)> = if merged.is_empty() {
            Vec::new()
        } else {
            let hwm = self.hwm.lock();
            merged
                .iter()
                .map(|&(node, seq)| {
                    let prev = hwm.get(&node).copied().flatten();
                    (node, prev.map_or(seq, |p| p.max(seq)))
                })
                .collect()
        };

        let mut merged_strides: HashMap<(NodeId, u64), (Sequence, Sequence)> = HashMap::new();
        for &(node, stride, lo, hi) in pending_strides {
            merged_strides
                .entry((node, stride))
                .and_modify(|(cur_lo, cur_hi)| {
                    *cur_lo = (*cur_lo).min(lo);
                    *cur_hi = (*cur_hi).max(hi);
                })
                .or_insert((lo, hi));
        }

        let mut missing_stride_keys: Vec<(NodeId, u64)> = Vec::new();
        if !merged_strides.is_empty() {
            let cached = self.stride_spans.lock();
            for &k in merged_strides.keys() {
                if !cached.contains_key(&k) {
                    missing_stride_keys.push(k);
                }
            }
        }
        if !missing_stride_keys.is_empty() {
            let state = Arc::clone(client.state());
            let loaded = tokio::task::spawn_blocking(
                move || -> Result<Vec<(StrideKey, Option<StrideSpan>)>, StorageError> {
                    let mut out = Vec::with_capacity(missing_stride_keys.len());
                    for (node, stride) in missing_stride_keys {
                        let key = origin_stride_key_raw(node, stride);
                        let span = state
                            .get(ORIGIN_SEQ_STRIDE_AREA, &key)?
                            .and_then(|bytes| decode_stride_span(&bytes));
                        out.push(((node, stride), span));
                    }
                    Ok(out)
                },
            )
            .await
            .map_err(|source| StorageError::Interrupted {
                action: "load origin sequence strides",
                source,
            })??;
            let mut cached = self.stride_spans.lock();
            for (k, span) in loaded {
                if let Some((lo, hi)) = span {
                    cached
                        .entry(k)
                        .and_modify(|(cur_lo, cur_hi)| {
                            *cur_lo = (*cur_lo).min(lo);
                            *cur_hi = (*cur_hi).max(hi);
                        })
                        .or_insert((lo, hi));
                }
            }
        }

        let mut stride_updates: Vec<((NodeId, u64), (Sequence, Sequence))> = Vec::new();
        if !merged_strides.is_empty() {
            let cached = self.stride_spans.lock();
            for (k, (lo, hi)) in merged_strides {
                let next = match cached.get(&k).copied() {
                    Some((prev_lo, prev_hi)) => (prev_lo.min(lo), prev_hi.max(hi)),
                    None => (lo, hi),
                };
                if cached.get(&k).copied() != Some(next) {
                    stride_updates.push((k, next));
                }
            }
        }

        if !monotonic_to_write.is_empty() || !stride_updates.is_empty() {
            let hwm_changes: Vec<Change> = monotonic_to_write
                .iter()
                .map(|(node, seq)| Change {
                    key: node.to_string(),
                    value: Some(seq.get().to_be_bytes().to_vec()),
                })
                .collect();
            let stride_changes: Vec<Change> = stride_updates
                .iter()
                .map(|&((node, stride), (lo, hi))| Change {
                    key: origin_stride_key_raw(node, stride),
                    value: Some(encode_stride_span(lo, hi).to_vec()),
                })
                .collect();
            let state = Arc::clone(client.state());
            tokio::task::spawn_blocking(move || {
                let mut writes: Vec<(&str, &[Change])> = Vec::with_capacity(2);
                if !hwm_changes.is_empty() {
                    writes.push((RELAY_HWM_AREA, &hwm_changes));
                }
                if !stride_changes.is_empty() {
                    writes.push((ORIGIN_SEQ_STRIDE_AREA, &stride_changes));
                }
                state.write_many(&writes)
            })
            .await
            .map_err(|source| StorageError::Interrupted {
                action: "save relay high-water marks and strides",
                source,
            })??;
        }

        if !stride_updates.is_empty() {
            let mut cached = self.stride_spans.lock();
            for (k, span) in stride_updates {
                cached
                    .entry(k)
                    .and_modify(|(lo, hi)| {
                        *lo = (*lo).min(span.0);
                        *hi = (*hi).max(span.1);
                    })
                    .or_insert(span);
            }
        }

        let mut high_water = Vec::with_capacity(monotonic_to_write.len());
        if !monotonic_to_write.is_empty() {
            let mut hwm = self.hwm.lock();
            for (node, seq) in monotonic_to_write {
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

pub(crate) fn resolve_stride_offsets(
    first_hub_seq: Option<Sequence>,
    offsets: &[(NodeId, u64, u64, u64)],
) -> Vec<(NodeId, u64, Sequence, Sequence)> {
    let Some(base) = first_hub_seq else {
        return Vec::new();
    };
    offsets
        .iter()
        .map(|&(node, stride, lo, hi)| (node, stride, base.plus(lo), base.plus(hi)))
        .collect()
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
        let initial_nbytes =
            max_bytes_per_sec.map_or(0, |rate| i128::from(rate).saturating_mul(1_000_000_000));
        Self {
            max_bytes_per_sec,
            token_nbytes: initial_nbytes,
            last_refill: Instant::now(),
        }
    }

    pub fn reserve_delay(&mut self, bytes: usize) -> Option<Duration> {
        let rate = self.max_bytes_per_sec?;
        if rate == 0 || bytes == 0 {
            return None;
        }
        let now = Instant::now();
        let elapsed_ns = now.duration_since(self.last_refill).as_nanos();
        self.last_refill = now;
        let cap = i128::from(rate).saturating_mul(1_000_000_000);
        let added = i128::try_from(elapsed_ns.saturating_mul(u128::from(rate))).unwrap_or(cap);
        self.token_nbytes = self.token_nbytes.saturating_add(added).min(cap);
        let needed = i128::try_from(bytes)
            .unwrap_or(i128::MAX)
            .saturating_mul(1_000_000_000);
        self.token_nbytes = self.token_nbytes.saturating_sub(needed);
        if self.token_nbytes >= 0 {
            return None;
        }
        let deficit_nbytes = self.token_nbytes.unsigned_abs();
        let wait_ns = deficit_nbytes / u128::from(rate);
        Some(Duration::from_nanos(
            u64::try_from(wait_ns).unwrap_or(u64::MAX),
        ))
    }

    pub async fn acquire_shared<F>(pacer: &Mutex<Self>, bytes: usize, stopped: F) -> bool
    where
        F: Future<Output = ()>,
    {
        let delay = pacer.lock().reserve_delay(bytes);
        let Some(wait) = delay else {
            return true;
        };
        tokio::select! {
            () = sleep(wait) => true,
            () = stopped => false,
        }
    }

    pub async fn acquire(&mut self, bytes: usize) {
        let _ = self.acquire_until(bytes, std::future::pending()).await;
    }

    pub async fn acquire_until<F>(&mut self, bytes: usize, stopped: F) -> bool
    where
        F: Future<Output = ()>,
    {
        let Some(wait) = self.reserve_delay(bytes) else {
            return true;
        };
        tokio::select! {
            () = sleep(wait) => true,
            () = stopped => false,
        }
    }
}

impl RelaySender {
    pub fn new(config: RelaySenderConfig) -> Self {
        let pacer = Arc::new(Mutex::new(BandwidthPacer::new(config.max_bandwidth_bps)));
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
            let mut missing = Vec::new();
            for hash_chunk in hashes.chunks(FILE_CHECK_CHUNK_SIZE) {
                let chunk_missing = timeout(RELAY_RPC_TIMEOUT, client.file_check(hash_chunk))
                    .await
                    .map_err(|_| timeout_client_err())??;
                missing.extend(chunk_missing);
            }
            if !missing.is_empty() {
                upload_missing_files_concurrent(&client, ctx, &self.pacer, missing).await?;
            }
        }
        let lane = match batch.mode {
            DeliveryMode::Live => IngressLane::Live,
            DeliveryMode::Replay => IngressLane::Backfill,
        };
        let chunks = split_stored_by_wire_budget(batch.events);
        let mut in_flight: VecDeque<u64> = VecDeque::with_capacity(RELAY_SENDER_WINDOW);
        for chunk in chunks {
            if in_flight.len() >= RELAY_SENDER_WINDOW {
                let expected = in_flight.pop_front().unwrap_or(0);
                let stream = self.stream.as_mut().ok_or(ClientError::Transport(
                    crate::transport::TransportError::Closed,
                ))?;
                let ack = recv_relay_ack(stream, ctx).await?;
                if ack.accepted.saturating_add(ack.deduplicated) != expected {
                    return Err(ClientError::UnexpectedReply);
                }
            }
            let approx_bytes: usize = chunk
                .iter()
                .map(|stored| estimate_event_wire_bytes(&stored.event))
                .sum();
            if !BandwidthPacer::acquire_shared(&self.pacer, approx_bytes, ctx.stopped()).await {
                return Err(ClientError::Transport(
                    crate::transport::TransportError::Closed,
                ));
            }
            let stream = self
                .stream
                .get_or_insert_with(|| client.open_relay_stream());
            send_relay_chunk(stream, &[ctx.node_id()], lane, chunk, ctx).await?;
            in_flight.push_back(chunk.len() as u64);
        }
        while let Some(expected) = in_flight.pop_front() {
            let stream = self.stream.as_mut().ok_or(ClientError::Transport(
                crate::transport::TransportError::Closed,
            ))?;
            let ack = recv_relay_ack(stream, ctx).await?;
            if ack.accepted.saturating_add(ack.deduplicated) != expected {
                return Err(ClientError::UnexpectedReply);
            }
        }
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
        if self.config.endpoints.is_empty() {
            return Err(ModuleFailure::fatal("no relay endpoints configured"));
        }
        let attempts_per_round = self.config.endpoints.len().max(1);
        let mut backoff = RELAY_BACKOFF_MIN;
        loop {
            for attempt in 0..attempts_per_round {
                if ctx.stopped_now() {
                    return Ok(HandleOutcome::Retry("relay stopped".to_owned()));
                }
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
                        self.stream = None;
                        if matches!(
                            error,
                            ClientError::Remote {
                                code: 403 | 422,
                                ..
                            }
                        ) {
                            return Ok(HandleOutcome::Retry(error.to_string()));
                        }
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
                            self.active_index =
                                (self.active_index + 1) % self.config.endpoints.len();
                        }
                    }
                }
            }
            tokio::select! {
                () = sleep(backoff) => {}
                () = ctx.stopped() => return Ok(HandleOutcome::Retry("relay stopped".to_owned())),
            }
            backoff = backoff.saturating_mul(2).min(RELAY_BACKOFF_MAX);
        }
    }
}

const fn max_opt_seq(a: Option<Sequence>, b: Option<Sequence>) -> Option<Sequence> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if x.get() >= y.get() {
                Some(x)
            } else {
                Some(y)
            }
        }
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn timeout_client_err() -> ClientError {
    ClientError::Transport(crate::transport::TransportError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "relay rpc timed out",
    )))
}

async fn upload_missing_files_concurrent(
    client: &BusClient,
    ctx: &ModuleContext,
    pacer: &Arc<Mutex<BandwidthPacer>>,
    missing: Vec<FileHash>,
) -> Result<(), ClientError> {
    let mut uploads: JoinSet<Result<(), ClientError>> = JoinSet::new();
    for hash in missing {
        while uploads.len() >= MAX_CONCURRENT_RELAY_UPLOADS {
            if let Err(err) = join_one_relay_upload(&mut uploads, ctx).await {
                uploads.abort_all();
                while uploads.join_next().await.is_some() {}
                return Err(err);
            }
        }
        let client_c = client.clone();
        let ctx_c = ctx.clone();
        let pacer_c = Arc::clone(pacer);
        uploads.spawn(async move {
            upload_single_missing_file(&client_c, &ctx_c, &pacer_c, hash).await
        });
    }
    while !uploads.is_empty() {
        if let Err(err) = join_one_relay_upload(&mut uploads, ctx).await {
            uploads.abort_all();
            while uploads.join_next().await.is_some() {}
            return Err(err);
        }
    }
    Ok(())
}

async fn join_one_relay_upload(
    uploads: &mut JoinSet<Result<(), ClientError>>,
    ctx: &ModuleContext,
) -> Result<(), ClientError> {
    let joined = tokio::select! {
        res = uploads.join_next() => res,
        () = ctx.stopped() => {
            return Err(ClientError::Transport(
                crate::transport::TransportError::Closed,
            ));
        }
    };
    match joined {
        Some(Ok(Ok(()))) | None => Ok(()),
        Some(Ok(Err(err))) => Err(err),
        Some(Err(_)) => Err(ClientError::Transport(
            crate::transport::TransportError::Closed,
        )),
    }
}

async fn upload_single_missing_file(
    client: &BusClient,
    ctx: &ModuleContext,
    pacer: &Arc<Mutex<BandwidthPacer>>,
    hash: FileHash,
) -> Result<(), ClientError> {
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
    let upload_timeout =
        RELAY_RPC_TIMEOUT.saturating_add(Duration::from_secs((total_size / (1 << 20)).min(600)));
    let saved = tokio::select! {
        res = timeout(
            upload_timeout,
            client.put_file_reader_shared(
                hash,
                MediaHint::Auto,
                total_size,
                reader,
                Arc::clone(pacer),
            ),
        ) => res.map_err(|_| timeout_client_err())??,
        () = ctx.stopped() => {
            return Err(ClientError::Transport(
                crate::transport::TransportError::Closed,
            ));
        }
    };
    if saved.hash != hash {
        return Err(ClientError::UnexpectedReply);
    }
    Ok(())
}

async fn send_relay_chunk(
    stream: &RelayStream,
    via: &[NodeId],
    lane: IngressLane,
    chunk: &[StoredEvent],
    ctx: &ModuleContext,
) -> Result<(), ClientError> {
    tokio::select! {
        res = timeout(RELAY_RPC_TIMEOUT, stream.send_stored(via, lane, chunk, false)) => {
            res.map_err(|_| timeout_client_err())?
        }
        () = ctx.stopped() => Err(ClientError::Transport(
            crate::transport::TransportError::Closed,
        )),
    }
}

async fn recv_relay_ack(
    stream: &mut RelayStream,
    ctx: &ModuleContext,
) -> Result<RelayOutcome, ClientError> {
    tokio::select! {
        res = timeout(RELAY_RPC_TIMEOUT, stream.recv_ack()) => {
            res.map_err(|_| timeout_client_err())?
        }
        () = ctx.stopped() => Err(ClientError::Transport(
            crate::transport::TransportError::Closed,
        )),
    }
}

fn split_stored_by_wire_budget(events: &[StoredEvent]) -> Vec<&[StoredEvent]> {
    let budget = RELAY_PIPELINE_CHUNK_BYTES.min(MAX_BATCH_WIRE_BUDGET);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut acc = 64usize;
    for (idx, stored) in events.iter().enumerate() {
        let est = estimate_event_wire_bytes(&stored.event);
        if idx > start && acc.saturating_add(est) > budget {
            chunks.push(&events[start..idx]);
            start = idx;
            acc = 64;
        }
        acc = acc.saturating_add(est);
    }
    if start < events.len() {
        chunks.push(&events[start..]);
    }
    chunks
}

fn collect_origin_nodes(events: &[Event], local: NodeId) -> Result<OriginNodes, RelayError> {
    let first = events[0].origin.ok_or(RelayError::MissingOrigin)?.node;
    if first == local {
        return Err(RelayError::LoopDetected(local));
    }
    let mut multi: Option<(Vec<NodeId>, HashSet<NodeId>)> = None;
    for event in &events[1..] {
        let node = event.origin.ok_or(RelayError::MissingOrigin)?.node;
        if node == local {
            return Err(RelayError::LoopDetected(local));
        }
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

fn collect_file_hashes(shapes: &[Arc<dyn Shape>], events: &[StoredEvent]) -> Vec<FileHash> {
    if !shapes.iter().any(|shape| shape.has_file_hash_fields()) {
        return Vec::new();
    }
    let mut hashes = Vec::new();
    let mut seen: Option<HashSet<FileHash>> = None;
    let mut extracted = Extracted::default();
    for stored in events {
        let event = &stored.event;
        for shape in shapes {
            if shape.has_file_hash_fields() && shape.kind().matches(&event.kind, event.version) {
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
    if !shapes.iter().any(|shape| shape.has_file_hash_fields()) {
        return Ok(());
    }
    let mut hashes = Vec::new();
    let mut seen: Option<HashSet<FileHash>> = None;
    let mut extracted = Extracted::default();
    for event in events {
        for shape in shapes {
            if shape.has_file_hash_fields() && shape.kind().matches(&event.kind, event.version) {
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
        action: "verify relayed media files",
        source,
    })??;
    if let Some(hash) = missing {
        return Err(RelayError::MissingFile(hash));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_bandwidth_pacer_accumulates_debt_and_drops_lock_before_sleep() {
        let pacer = Arc::new(Mutex::new(BandwidthPacer::new(Some(100_000))));
        // First 100 KB uses initial 1s burst without delay.
        assert_eq!(pacer.lock().reserve_delay(100_000), None);
        // Two concurrent 50 KB reservations accumulate sequential debt: ~500 ms then ~1000 ms.
        let d1 = pacer.lock().reserve_delay(50_000).unwrap();
        let d2 = pacer.lock().reserve_delay(50_000).unwrap();
        assert!(d1 >= Duration::from_millis(450));
        assert!(d2 > d1 + Duration::from_millis(450));

        // Cancellation via `stopped` returns false immediately and never leaves mutex locked.
        let cancelled =
            BandwidthPacer::acquire_shared(&pacer, 50_000, std::future::ready(())).await;
        assert!(!cancelled);
        assert!(pacer.try_lock().is_some());

        // Unlimited pacer never delays.
        let unlimited = Arc::new(Mutex::new(BandwidthPacer::new(None)));
        assert!(BandwidthPacer::acquire_shared(&unlimited, 10 << 20, std::future::pending()).await);
    }
}
