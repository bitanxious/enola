use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use kernel::{
    Codecs, Cursor, DedupKey, Event, Extracted, InstanceName, JournalReader, JournalWriter, Key,
    Kind, NodeId, Query, ReplayOrder, Sequence, Shape, State, StorageError, StoreHealth,
    StoredEvent, Stream, StreamId, Timestamp,
};
use parking_lot::{Condvar, Mutex, RwLock};

use crate::cache::ShardedArcCache;
use crate::index::{
    BlockBloomProbe, Bloom4096, FastBuildHasher, INGESTED_SHIFT_COARSE, INGESTED_SHIFT_FINE,
    QueryTerms, TextMatcher, ascii_query_mask, bloom2048_bits_u64, bloom4096_bits_u64,
    hash_i64_u64, hash_origin, ingested_coarse_hash, ingested_fine_hash, quick_text_contains_ci,
    short_query_term, splitmix64, stream_bucket, stream_bucket_parts,
};
use crate::manifest::{
    LeaseTable, ManifestDb, ManifestError, ManifestSnapshot, PartitionSpec, SegmentId,
    SegmentLease, SegmentLevel, SegmentMeta,
};
use crate::object::ObjectKey;
use crate::placement::DistributedStorage;
use crate::pool::segment_pool;
use crate::postings::{
    DecodedIngestedPage, DecodedPostingPage, DeltaIds, PostingEntryRef, intersect_sorted_into,
    intersect_sorted_with_delta_into,
};
use crate::segment::{
    BlockMeta, COALESCE_GAP_BYTES, COALESCE_MAX_SPAN_BYTES, COLUMN_COUNT, CachedBlock, ColumnKind,
    CompactInput, IndexConfig, LabelFilter, LazyBlock, OwnedWriteOptions, PostingSectionKind,
    SegmentError, SegmentFilter, SegmentReader, SegmentSummary, compact_segments_streaming,
    write_segment_from_wal_chunks,
};
use crate::state::StateDb;
use crate::wal::{
    ActiveWal, FRAME_BATCH_META_BYTES, MAX_FRAME_BYTES, PreEncodedChunk, StandbyWal, WalError,
    pre_encode_events, sync_dir,
};

type SealableWal = (u64, PathBuf, Arc<WalFrozen>);

struct BuiltSeal {
    wal_id: u64,
    wal_path: PathBuf,
    seg_id: SegmentId,
    abs_path: PathBuf,
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
}

struct CompactionCreated {
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
    abs_path: PathBuf,
}

struct SealJob {
    wal_id: u64,
    wal_path: PathBuf,
    frozen: Arc<WalFrozen>,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
}

struct BucketJob {
    bucket: u8,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
    inputs: Arc<[CompactInput]>,
}

const DEFAULT_WAL_ROTATE_BYTES: u64 = 16 << 20;
const DEFAULT_BLOCK_EVENTS: usize = 512;
const DEFAULT_COMPACTION_TRIGGER: usize = 4;
const DEFAULT_L3_TARGET_BYTES: u64 = 256 << 20;
const DEFAULT_READER_CACHE: usize = 512;
const DEFAULT_BLOCK_CACHE: usize = 1_024;
const DEFAULT_POSTING_PAGE_CACHE: usize = 512;
const DEFAULT_INGESTED_PAGE_CACHE: usize = 256;
const DEFAULT_KEY_FILTER_CACHE: usize = 256;
const DEFAULT_HYDRATED_CACHE_MAX_BYTES: u64 = 512 << 20;
const MAX_GROUP_COMMIT_BYTES: usize = 16 << 20;
const MAX_LEADER_DRAIN_ROUNDS: usize = 32;
const REMOTE_HYDRATE_TIMEOUT: Duration = Duration::from_secs(30);
const REPLICA_BIT_LOCAL: u64 = 1;
const STACK_KEY_SPECS: usize = 32;
const ROW_VERIFY_BMH_THRESHOLD: usize = 4;
const SELECTIVE_BYPASS_MAX: usize = 16;
const INGESTED_INDEX_SKIP_DOCS: usize = 64;
const REPLAY_WINDOW_INITIAL_MAX: u64 = 65_536;
const PARALLEL_COLD_SEG_THRESHOLD: usize = 16;
const PARALLEL_COLD_MISS_THRESHOLD: usize = 8;
const MAX_L2_BUCKETS_PER_STEP: usize = 64;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("store io failed")]
    Io(#[from] std::io::Error),
    #[error("wal error")]
    Wal(#[from] WalError),
    #[error("segment error")]
    Segment(#[from] SegmentError),
    #[error("manifest error")]
    Manifest(#[from] ManifestError),
    #[error("state database error")]
    State(#[from] StorageError),
    #[error("stream {stream} belongs to bucket {bucket}, outside partition {partition_id}")]
    WrongPartition {
        stream: StreamId,
        bucket: u8,
        partition_id: u16,
    },
}

#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub data_dir: PathBuf,
    pub partition: PartitionSpec,
    pub wal_rotate_bytes: u64,
    pub block_events: usize,
    pub l0_compaction_trigger: usize,
    pub l1_compaction_trigger: usize,
    pub l2_bucket_compaction_trigger: usize,
    pub l3_target_bytes: u64,
    pub compaction_workers: usize,
    pub text_codec: String,
    pub index: IndexConfig,
    pub reader_cache_entries: usize,
    pub block_cache_entries: usize,
    pub posting_page_cache_entries: usize,
    pub ingested_page_cache_entries: usize,
    pub key_filter_cache_entries: usize,
    pub hydrated_cache_max_bytes: u64,
    pub initial_epoch: u64,
}

pub(crate) struct WalChunk {
    pub first_seq: Sequence,
    pub events: Arc<Vec<Event>>,
}

pub(crate) struct WalFrozen {
    pub chunks: Vec<WalChunk>,
    pub total_events: usize,
}

struct WalBuffer {
    wal_id: u64,
    path: PathBuf,
    event_count: usize,
    chunks: Vec<WalChunk>,
    frozen: Option<Arc<WalFrozen>>,
}

struct SegmentEntry {
    meta: SegmentMeta,
    filter: Option<SegmentFilter>,
    _lease: Option<SegmentLease>,
}

struct SlabPlanes {
    len: usize,
    entries: Box<[Arc<SegmentEntry>]>,
    min_earliest_at: i64,
    max_latest_at: i64,
    min_earliest_ingested: i64,
    max_latest_ingested: i64,
    max_seq: u64,
    earliest_at: Box<[i64]>,
    latest_at: Box<[i64]>,
    earliest_ingested: Box<[i64]>,
    latest_ingested: Box<[i64]>,
    fts_bloom_mask: u64,
    fts_fuse_mask: u64,
    no_fts_mask: u64,
    fts_planes: Option<Box<[u64; 4096]>>,
    short_text_mask: u64,
    ascii_planes: Option<Box<[u64; 128]>>,
    sender_bloom_mask: u64,
    sender_fuse_mask: u64,
    no_senders_mask: u64,
    sender_planes: Option<Box<[u64; 2048]>>,
    parent_bloom_mask: u64,
    parent_fuse_mask: u64,
    parent_unknown_mask: u64,
    has_parents_mask: u64,
    parent_planes: Option<Box<[u64; 2048]>>,
    ingested_planes: Option<Box<[u64; 4096]>>,
    no_ingested_fine_mask: u64,
    no_ingested_coarse_mask: u64,
    kind_planes: HashMap<Kind, u64, FastBuildHasher>,
    kind_fallback_mask: u64,
    source_planes: HashMap<InstanceName, u64, FastBuildHasher>,
    source_fallback_mask: u64,
}

struct HotCatalog {
    slabs: Box<[Arc<SlabPlanes>]>,
    max_seq: u64,
    total_segments: usize,
}

struct BucketSlabs {
    slabs: Box<[Arc<SlabPlanes>]>,
    max_seq: u64,
    total_segments: usize,
}

struct ColdCatalog {
    buckets: [Arc<BucketSlabs>; 256],
    max_seq: u64,
    total_segments: usize,
}

struct LiveCatalog {
    hot: Arc<HotCatalog>,
    cold: Arc<ColdCatalog>,
}

struct HotSnapshot {
    chunks: Vec<WalChunk>,
    min_seq: Option<Sequence>,
    max_seq: Option<Sequence>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LatestSource {
    Hot,
    Segment(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LatestHeapItem {
    cursor: Cursor,
    source: LatestSource,
}

struct OpenSegCursor {
    seg_id: SegmentId,
    reader: Arc<SegmentReader>,
    blocks: Vec<BlockMeta>,
    next_block_rev: usize,
    cur_block: Option<Arc<CachedBlock>>,
    cur_row: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TermOrigin {
    Parent,
    Sender,
    Fts,
}

struct ActiveKeySpecs<'a> {
    inline: [Option<(&'a Key, BlockBloomProbe)>; STACK_KEY_SPECS],
    len: usize,
    overflow: Option<Vec<(&'a Key, BlockBloomProbe)>>,
}

struct HealthErrors {
    last_seal: Option<String>,
    last_merge: Option<String>,
}

struct GroupCommitWaiter {
    pre_encoded: Option<PreEncodedChunk>,
    events: Option<Arc<Vec<Event>>>,
    wire_bytes: usize,
    result: Option<Result<Sequence, StorageError>>,
    handoff: bool,
    done: bool,
}

#[derive(Default)]
struct StandbyState {
    ready: Option<StandbyWal>,
    worker: Option<std::thread::JoinHandle<()>>,
    inflight: bool,
}

#[derive(Default)]
struct GroupCommitQueue {
    leader_active: bool,
    waiters: VecDeque<Arc<(Mutex<GroupCommitWaiter>, Condvar)>>,
}

struct LeaderGuard<'a> {
    queue: &'a Mutex<GroupCommitQueue>,
    active: bool,
}

struct DrainedWaitersGuard {
    waiters: Vec<Arc<(Mutex<GroupCommitWaiter>, Condvar)>>,
}

struct HydratedCacheState {
    entries: HashMap<SegmentId, (PathBuf, u64, u64)>,
    total_bytes: u64,
    clock: u64,
    in_flight: HashMap<SegmentId, Arc<Mutex<()>>>,
}

struct HydratedSegmentCache {
    dir: PathBuf,
    max_bytes: u64,
    state: Mutex<HydratedCacheState>,
    tmp_seq: AtomicU64,
}

struct QueryPlan<'a> {
    raw_text: Option<&'a str>,
    fts_terms: QueryTerms,
    short_term: Option<u64>,
    ascii_chars_mask: Option<[u64; 2]>,
    sender_hash: Option<u64>,
    parent_hash: Option<u64>,
    ingested_probes: IngestedWindowProbes,
}

enum IngestedWindowProbes {
    None,
    FineOrCoarse {
        fine: [u64; 8],
        fine_len: usize,
        coarse: [u64; 8],
        coarse_len: usize,
    },
    CoarseOnly {
        coarse: [u64; 8],
        coarse_len: usize,
    },
}

struct ScanScratch {
    extracted: Extracted,
    lower: String,
    matcher: Option<TextMatcher>,
    ids_a: Vec<u32>,
    row_buf: Vec<usize>,
    decoded_buf: Vec<StoredEvent>,
}

enum SegmentMatchIds {
    ExactDocs {
        docs: Vec<u32>,
        sender_filtered: bool,
    },
    BlockIds(Vec<u32>),
    AllBlocks,
    Empty,
}

#[repr(align(128))]
struct WriteHot {
    writer_epoch: AtomicU64,
    last_seq: AtomicU64,
    hot_events: AtomicUsize,
    wal: Mutex<ActiveWal>,
    standby_slot: Arc<Mutex<StandbyState>>,
    group_commit: Mutex<GroupCommitQueue>,
    hot: RwLock<VecDeque<WalBuffer>>,
    l2_dirs_ready: [AtomicBool; 256],
    l3_dirs_ready: [AtomicBool; 256],
}

#[repr(align(128))]
struct ReadHot {
    catalog: ArcSwap<LiveCatalog>,
    readers: ShardedArcCache<SegmentId, SegmentReader>,
    blocks: ShardedArcCache<(SegmentId, u32), CachedBlock>,
    posting_pages: ShardedArcCache<(SegmentId, u8, u32), DecodedPostingPage>,
    ingested_pages: ShardedArcCache<(SegmentId, u32), DecodedIngestedPage>,
    key_filters: ShardedArcCache<(SegmentId, u32), Box<[Bloom4096]>>,
}

struct DistributedStoreBridge {
    storage: Arc<DistributedStorage>,
    runtime: tokio::runtime::Handle,
}

pub struct Store {
    config: StoreConfig,
    codecs: Arc<Codecs>,
    shapes: Arc<[Arc<dyn Shape>]>,
    manifest: Arc<ManifestDb>,
    state: Arc<StateDb>,
    leases: Arc<LeaseTable>,
    hydrated_cache: HydratedSegmentCache,
    seal_mu: Mutex<()>,
    compact_mu: Mutex<()>,
    catalog_mu: Mutex<()>,
    distributed: RwLock<Option<DistributedStoreBridge>>,
    write: WriteHot,
    read: ReadHot,
    health_errors: Mutex<HealthErrors>,
}

impl StoreConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            partition: PartitionSpec::default(),
            wal_rotate_bytes: DEFAULT_WAL_ROTATE_BYTES,
            block_events: DEFAULT_BLOCK_EVENTS,
            l0_compaction_trigger: DEFAULT_COMPACTION_TRIGGER,
            l1_compaction_trigger: DEFAULT_COMPACTION_TRIGGER,
            l2_bucket_compaction_trigger: DEFAULT_COMPACTION_TRIGGER,
            l3_target_bytes: DEFAULT_L3_TARGET_BYTES,
            compaction_workers: 0,
            text_codec: "chat-1".to_owned(),
            index: IndexConfig::default(),
            reader_cache_entries: DEFAULT_READER_CACHE,
            block_cache_entries: DEFAULT_BLOCK_CACHE,
            posting_page_cache_entries: DEFAULT_POSTING_PAGE_CACHE,
            ingested_page_cache_entries: DEFAULT_INGESTED_PAGE_CACHE,
            key_filter_cache_entries: DEFAULT_KEY_FILTER_CACHE,
            hydrated_cache_max_bytes: DEFAULT_HYDRATED_CACHE_MAX_BYTES,
            initial_epoch: 1,
        }
    }
}

impl WalBuffer {
    #[inline]
    fn chunks(&self) -> &[WalChunk] {
        self.frozen
            .as_deref()
            .map_or(self.chunks.as_slice(), |f| f.chunks.as_slice())
    }

    #[inline]
    fn len(&self) -> usize {
        self.frozen
            .as_ref()
            .map_or(self.event_count, |f| f.total_events)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let worker = self.write.standby_slot.lock().worker.take();
        if let Some(handle) = worker {
            let _ = handle.join();
        }
        let _ = self.write.standby_slot.lock().ready.take();
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let drained: Vec<_> = {
            let mut gc = self.queue.lock();
            gc.leader_active = false;
            gc.waiters.drain(..).collect()
        };
        for waiter in drained {
            let mut guard = waiter.0.lock();
            guard.handoff = true;
            guard.done = true;
            waiter.1.notify_one();
        }
    }
}

impl Drop for DrainedWaitersGuard {
    fn drop(&mut self) {
        for waiter in self.waiters.drain(..) {
            let mut guard = waiter.0.lock();
            if !guard.done {
                guard.result = Some(Err(StorageError::Failed {
                    action: "group commit wal",
                    source: Box::new(io::Error::other("group commit leader aborted")),
                }));
                guard.done = true;
                waiter.1.notify_one();
            }
        }
    }
}

impl HydratedSegmentCache {
    fn open(dir: PathBuf, max_bytes: u64) -> Self {
        let mut entries = HashMap::new();
        let mut total_bytes = 0u64;
        let mut clock = 0u64;
        if let Ok(read_dir) = fs::read_dir(&dir) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                if let Some(hex) = name.strip_prefix('s').and_then(|s| s.strip_suffix(".eblk"))
                    && let Ok(raw_id) = u64::from_str_radix(hex, 16)
                    && let Ok(meta) = entry.metadata()
                {
                    let size = meta.len();
                    clock = clock.saturating_add(1);
                    entries.insert(SegmentId(raw_id), (path, size, clock));
                    total_bytes = total_bytes.saturating_add(size);
                }
            }
        }
        let cache = Self {
            dir,
            max_bytes,
            state: Mutex::new(HydratedCacheState {
                entries,
                total_bytes,
                clock,
                in_flight: HashMap::new(),
            }),
            tmp_seq: AtomicU64::new(1),
        };
        cache.evict_over_budget(None);
        cache
    }

    fn get_or_hydrate(
        &self,
        meta: &SegmentMeta,
        storage: &Arc<DistributedStorage>,
        runtime: &tokio::runtime::Handle,
    ) -> Result<PathBuf, StoreError> {
        {
            let mut state = self.state.lock();
            if let Some((path, _, _)) = state.entries.get(&meta.seg_id) {
                if path.exists() {
                    let cloned = path.clone();
                    state.clock = state.clock.saturating_add(1);
                    let next_clock = state.clock;
                    if let Some((_, _, slot_clock)) = state.entries.get_mut(&meta.seg_id) {
                        *slot_clock = next_clock;
                    }
                    return Ok(cloned);
                }
                if let Some((_, size, _)) = state.entries.remove(&meta.seg_id) {
                    state.total_bytes = state.total_bytes.saturating_sub(size);
                }
            }
        }

        let seg_lock = {
            let mut state = self.state.lock();
            Arc::clone(
                state
                    .in_flight
                    .entry(meta.seg_id)
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let flight_guard = seg_lock.lock();

        let result = (|| -> Result<PathBuf, StoreError> {
            fs::create_dir_all(&self.dir)?;
            let hydrated = self.dir.join(format!("s{:016x}.eblk", meta.seg_id.0));
            if hydrated.exists() {
                let size = fs::metadata(&hydrated).map(|m| m.len()).unwrap_or(0);
                self.record_entry(meta.seg_id, hydrated.clone(), size);
                return Ok(hydrated);
            }
            let key = ObjectKey::try_from(meta.rel_path.as_str()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid segment object key")
            })?;
            let sha = meta.sha256;
            let storage = Arc::clone(storage);
            let bytes = run_store_async(runtime, async move {
                tokio::time::timeout(REMOTE_HYDRATE_TIMEOUT, storage.get_all_verified(&key, sha))
                    .await
            })?
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "segment hydration timed out"))?
            .map_err(|err| io::Error::other(err.to_string()))?;

            let pid = std::process::id();
            let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
            let tmp = self
                .dir
                .join(format!("s{:016x}.{pid}.{seq}.eblk.tmp", meta.seg_id.0));
            let write_res = (|| -> io::Result<()> {
                let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = fs::remove_file(&tmp);
                return Err(StoreError::Io(err));
            }
            if let Err(err) = fs::rename(&tmp, &hydrated) {
                let _ = fs::remove_file(&tmp);
                return Err(StoreError::Io(err));
            }
            sync_dir(&self.dir)?;
            self.record_entry(meta.seg_id, hydrated.clone(), bytes.len() as u64);
            Ok(hydrated)
        })();

        drop(flight_guard);
        {
            let mut state = self.state.lock();
            if state
                .in_flight
                .get(&meta.seg_id)
                .is_some_and(|lock| Arc::strong_count(lock) == 2)
            {
                state.in_flight.remove(&meta.seg_id);
            }
        }
        drop(seg_lock);
        result
    }

    fn record_entry(&self, seg_id: SegmentId, path: PathBuf, size: u64) {
        {
            let mut state = self.state.lock();
            state.clock = state.clock.saturating_add(1);
            let next_clock = state.clock;
            if let Some((_, old_size, _)) = state.entries.insert(seg_id, (path, size, next_clock)) {
                state.total_bytes = state.total_bytes.saturating_sub(old_size);
            }
            state.total_bytes = state.total_bytes.saturating_add(size);
        }
        self.evict_over_budget(Some(seg_id));
    }

    fn evict_over_budget(&self, keep: Option<SegmentId>) {
        let mut to_remove = Vec::new();
        {
            let mut state = self.state.lock();
            while state.total_bytes > self.max_bytes {
                let oldest = state
                    .entries
                    .iter()
                    .filter(|&(&id, _)| Some(id) != keep)
                    .min_by_key(|&(_, (_, _, g))| *g)
                    .map(|(&id, _)| id);
                let Some(evict_id) = oldest else {
                    break;
                };
                if let Some((path, size, _)) = state.entries.remove(&evict_id) {
                    state.total_bytes = state.total_bytes.saturating_sub(size);
                    to_remove.push(path);
                }
            }
        }
        for path in to_remove {
            let _ = fs::remove_file(path);
        }
    }

    fn remove(&self, seg_id: SegmentId) {
        let path = {
            let mut state = self.state.lock();
            state.entries.remove(&seg_id).map(|(path, size, _)| {
                state.total_bytes = state.total_bytes.saturating_sub(size);
                path
            })
        };
        if let Some(p) = path {
            let _ = fs::remove_file(p);
        } else {
            let fallback = self.dir.join(format!("s{:016x}.eblk", seg_id.0));
            let _ = fs::remove_file(fallback);
        }
    }
}

impl SegmentEntry {
    fn from_item(
        meta: SegmentMeta,
        filter: Option<SegmentFilter>,
        leases: &Arc<LeaseTable>,
    ) -> Arc<Self> {
        let lease = (meta.replicas & REPLICA_BIT_LOCAL != 0).then(|| leases.acquire(meta.seg_id));
        Arc::new(Self {
            meta,
            filter,
            _lease: lease,
        })
    }

    #[inline]
    fn may_contain_source(&self, source: &InstanceName) -> bool {
        self.filter
            .as_ref()
            .is_none_or(|f| f.sources.might_contain(source))
    }
}

impl SlabPlanes {
    #[allow(clippy::too_many_lines)]
    fn build(entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        let len = entries.len();
        let mut min_earliest_at = i64::MAX;
        let mut max_latest_at = i64::MIN;
        let mut min_earliest_ingested = i64::MAX;
        let mut max_latest_ingested = i64::MIN;
        let mut max_seq = 0u64;

        let mut earliest_at = Vec::with_capacity(len);
        let mut latest_at = Vec::with_capacity(len);
        let mut earliest_ingested = Vec::with_capacity(len);
        let mut latest_ingested = Vec::with_capacity(len);

        let mut fts_bloom_mask = 0u64;
        let mut fts_fuse_mask = 0u64;
        let mut no_fts_mask = 0u64;
        let mut fts_planes: Option<Box<[u64; 4096]>> = None;
        let mut short_text_mask = 0u64;
        let mut ascii_planes: Option<Box<[u64; 128]>> = None;

        let mut sender_bloom_mask = 0u64;
        let mut sender_fuse_mask = 0u64;
        let mut no_senders_mask = 0u64;
        let mut sender_planes: Option<Box<[u64; 2048]>> = None;

        let mut parent_bloom_mask = 0u64;
        let mut parent_fuse_mask = 0u64;
        let mut parent_unknown_mask = 0u64;
        let mut has_parents_mask = 0u64;
        let mut parent_planes: Option<Box<[u64; 2048]>> = None;

        let mut ingested_planes: Option<Box<[u64; 4096]>> = None;
        let mut no_ingested_fine_mask = 0u64;
        let mut no_ingested_coarse_mask = 0u64;

        let mut kind_planes: HashMap<Kind, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut kind_fallback_mask = 0u64;
        let mut source_planes: HashMap<InstanceName, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut source_fallback_mask = 0u64;

        for (slot, entry) in entries.iter().enumerate() {
            let bit = 1u64 << slot;
            let meta = &entry.meta;
            let ea = meta.earliest_at.as_millis();
            let la = meta.latest_at.as_millis();
            let ei = meta.earliest_ingested_at.as_millis();
            let li = meta.latest_ingested_at.as_millis();
            min_earliest_at = min_earliest_at.min(ea);
            max_latest_at = max_latest_at.max(la);
            min_earliest_ingested = min_earliest_ingested.min(ei);
            max_latest_ingested = max_latest_ingested.max(li);
            max_seq = max_seq.max(meta.max_seq.get());
            earliest_at.push(ea);
            latest_at.push(la);
            earliest_ingested.push(ei);
            latest_ingested.push(li);

            let Some(filter) = &entry.filter else {
                no_fts_mask |= bit;
                no_senders_mask |= bit;
                has_parents_mask |= bit;
                parent_unknown_mask |= bit;
                no_ingested_fine_mask |= bit;
                no_ingested_coarse_mask |= bit;
                kind_fallback_mask |= bit;
                source_fallback_mask |= bit;
                continue;
            };

            if filter.has_short_text {
                short_text_mask |= bit;
                let planes = ascii_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(&filter.ascii_chars, planes.as_mut_slice(), bit);
                if filter.has_fts {
                    if filter.fts_fuse.is_some() {
                        fts_fuse_mask |= bit;
                    } else {
                        fts_bloom_mask |= bit;
                        let fts_p = fts_planes.get_or_insert_with(alloc_boxed_u64_array);
                        set_slab_planes_u64(filter.fts_bloom.as_words(), fts_p.as_mut_slice(), bit);
                    }
                }
            } else if !filter.has_fts {
                no_fts_mask |= bit;
            } else if filter.fts_fuse.is_some() {
                fts_fuse_mask |= bit;
            } else {
                fts_bloom_mask |= bit;
                let planes = fts_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(filter.fts_bloom.as_words(), planes.as_mut_slice(), bit);
            }

            if !filter.has_senders {
                no_senders_mask |= bit;
            } else if filter.sender_fuse.is_some() {
                sender_fuse_mask |= bit;
            } else {
                sender_bloom_mask |= bit;
                let planes = sender_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_bytes(filter.sender_bloom.as_bytes(), planes, bit);
            }

            if filter.has_parents {
                has_parents_mask |= bit;
                if filter.parent_fuse.is_some() {
                    parent_fuse_mask |= bit;
                } else {
                    parent_bloom_mask |= bit;
                    let planes = parent_planes.get_or_insert_with(alloc_boxed_u64_array);
                    set_slab_planes_bytes(filter.parent_bloom.as_bytes(), planes, bit);
                }
            }

            if let Some(bloom) = &filter.ingested_bloom {
                let planes = ingested_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(bloom.as_words(), planes.as_mut_slice(), bit);
                if !filter.has_ingested_fine {
                    no_ingested_fine_mask |= bit;
                }
                if !filter.has_ingested_coarse {
                    no_ingested_coarse_mask |= bit;
                }
            } else {
                no_ingested_fine_mask |= bit;
                no_ingested_coarse_mask |= bit;
            }

            match &filter.kinds {
                LabelFilter::Exact(items) => {
                    for kind in items {
                        *kind_planes.entry(kind.clone()).or_insert(0) |= bit;
                    }
                }
                LabelFilter::Bloom(_) | LabelFilter::Unknown => {
                    kind_fallback_mask |= bit;
                }
            }

            match &filter.sources {
                LabelFilter::Exact(items) => {
                    for source in items {
                        *source_planes.entry(source.clone()).or_insert(0) |= bit;
                    }
                }
                LabelFilter::Bloom(_) | LabelFilter::Unknown => {
                    source_fallback_mask |= bit;
                }
            }
        }

        Arc::new(Self {
            len,
            entries: entries.into_boxed_slice(),
            min_earliest_at,
            max_latest_at,
            min_earliest_ingested,
            max_latest_ingested,
            max_seq,
            earliest_at: earliest_at.into_boxed_slice(),
            latest_at: latest_at.into_boxed_slice(),
            earliest_ingested: earliest_ingested.into_boxed_slice(),
            latest_ingested: latest_ingested.into_boxed_slice(),
            fts_bloom_mask,
            fts_fuse_mask,
            no_fts_mask,
            fts_planes,
            short_text_mask,
            ascii_planes,
            sender_bloom_mask,
            sender_fuse_mask,
            no_senders_mask,
            sender_planes,
            parent_bloom_mask,
            parent_fuse_mask,
            parent_unknown_mask,
            has_parents_mask,
            parent_planes,
            ingested_planes,
            no_ingested_fine_mask,
            no_ingested_coarse_mask,
            kind_planes,
            kind_fallback_mask,
            source_planes,
            source_fallback_mask,
        })
    }

    #[inline]
    fn segment_matches_bounds(&self, slot: usize, query: &Query) -> bool {
        if let Some(since) = query.since
            && self.latest_at[slot] < since.as_millis()
        {
            return false;
        }
        if let Some(until) = query.until
            && self.earliest_at[slot] > until.as_millis()
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && self.latest_ingested[slot] < since.as_millis()
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && self.earliest_ingested[slot] > until.as_millis()
        {
            return false;
        }
        true
    }

    fn probe_kind_mask(&self, mask: u64, kind: &Kind) -> u64 {
        let mut hit = mask & self.kind_planes.get(kind).copied().unwrap_or(0);
        let mut fallback = mask & self.kind_fallback_mask;
        while fallback != 0 {
            let slot = fallback.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fallback &= fallback - 1;
            if self.entries[slot]
                .filter
                .as_ref()
                .is_none_or(|f| f.kinds.might_contain(kind))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_source_mask(&self, mask: u64, source: &InstanceName) -> u64 {
        let mut hit = mask & self.source_planes.get(source).copied().unwrap_or(0);
        let mut fallback = mask & self.source_fallback_mask;
        while fallback != 0 {
            let slot = fallback.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fallback &= fallback - 1;
            if self.entries[slot].may_contain_source(source) {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_parent_mask(&self, mask: u64, ph: u64) -> u64 {
        let cand = mask & self.has_parents_mask;
        if cand == 0 {
            return 0;
        }
        let mut hit = cand & self.parent_unknown_mask;
        let bloom_cand = cand & self.parent_bloom_mask;
        if bloom_cand != 0
            && let Some(planes) = &self.parent_planes
        {
            let [b0, b1, b2] = bloom2048_bits_u64(ph);
            hit |= bloom_cand & planes[b0] & planes[b1] & planes[b2];
        }
        let mut fuse_cand = cand & self.parent_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if self.entries[slot]
                .filter
                .as_ref()
                .and_then(|f| f.parent_fuse.as_ref())
                .is_none_or(|fuse| fuse.might_contain(ph))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_sender_mask(&self, mask: u64, sh: u64) -> u64 {
        let mut hit = mask & self.no_senders_mask;
        let bloom_cand = mask & self.sender_bloom_mask;
        if bloom_cand != 0
            && let Some(planes) = &self.sender_planes
        {
            let [b0, b1, b2] = bloom2048_bits_u64(sh);
            hit |= bloom_cand & planes[b0] & planes[b1] & planes[b2];
        }
        let mut fuse_cand = mask & self.sender_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if self.entries[slot]
                .filter
                .as_ref()
                .and_then(|f| f.sender_fuse.as_ref())
                .is_none_or(|fuse| fuse.might_contain(sh))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_ingested(&self, probes: &IngestedWindowProbes) -> u64 {
        match probes {
            IngestedWindowProbes::None => u64::MAX,
            IngestedWindowProbes::FineOrCoarse {
                fine,
                fine_len,
                coarse,
                coarse_len,
            } => {
                let Some(planes) = &self.ingested_planes else {
                    return u64::MAX;
                };
                let mut fine_hit = 0u64;
                for &h in &fine[..*fine_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    fine_hit |= planes[b0] & planes[b1] & planes[b2];
                }
                let mut coarse_hit = 0u64;
                for &h in &coarse[..*coarse_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    coarse_hit |= planes[b0] & planes[b1] & planes[b2];
                }
                let no_fine = self.no_ingested_fine_mask;
                let no_coarse = self.no_ingested_coarse_mask;
                (no_fine & no_coarse) | (!no_fine & fine_hit) | (no_fine & !no_coarse & coarse_hit)
            }
            IngestedWindowProbes::CoarseOnly { coarse, coarse_len } => {
                let Some(planes) = &self.ingested_planes else {
                    return u64::MAX;
                };
                let mut coarse_hit = 0u64;
                for &h in &coarse[..*coarse_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    coarse_hit |= planes[b0] & planes[b1] & planes[b2];
                }
                self.no_ingested_coarse_mask | coarse_hit
            }
        }
    }

    fn probe_fts_mask(&self, mask: u64, terms: &[u64], query: &Query) -> u64 {
        let mut hit = mask & self.no_fts_mask;
        let mut bloom_cand = mask & self.fts_bloom_mask;
        if bloom_cand != 0
            && let Some(planes) = &self.fts_planes
        {
            for &term in terms {
                let [b0, b1, b2] = bloom4096_bits_u64(term);
                bloom_cand &= planes[b0] & planes[b1] & planes[b2];
                if bloom_cand == 0 {
                    break;
                }
            }
            hit |= bloom_cand;
        }
        let mut fuse_cand = mask & self.fts_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if !self.segment_matches_bounds(slot, query) {
                continue;
            }
            if self.entries[slot]
                .filter
                .as_ref()
                .and_then(|f| f.fts_fuse.as_ref())
                .is_none_or(|fuse| terms.iter().all(|&term| fuse.might_contain(term)))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_ascii_chars_mask(&self, mask: u64, required: [u64; 2]) -> u64 {
        let mut indexed = mask & self.short_text_mask;
        let legacy = mask & !self.short_text_mask;
        if indexed == 0 {
            return legacy;
        }
        let Some(planes) = &self.ascii_planes else {
            return mask;
        };
        for word_idx in 0..2usize {
            let mut word = required[word_idx];
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                indexed &= planes[(word_idx << 6) | bit];
                if indexed == 0 {
                    return legacy;
                }
            }
        }
        legacy | indexed
    }

    fn select_matching(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) {
        if let Some(since) = query.since
            && self.max_latest_at < since.as_millis()
        {
            return;
        }
        if let Some(until) = query.until
            && self.min_earliest_at > until.as_millis()
        {
            return;
        }
        if let Some(since) = query.ingested_since
            && self.max_latest_ingested < since.as_millis()
        {
            return;
        }
        if let Some(until) = query.ingested_until
            && self.min_earliest_ingested > until.as_millis()
        {
            return;
        }
        let mut mask = if self.len >= 64 {
            u64::MAX
        } else {
            (1u64 << self.len) - 1
        };
        if let Some(kind) = &query.kind {
            mask &= self.probe_kind_mask(mask, kind);
            if mask == 0 {
                return;
            }
        }
        let wanted_source = query
            .source
            .as_ref()
            .or_else(|| query.stream.as_ref().map(|s| &s.source));
        if let Some(source) = wanted_source {
            mask &= self.probe_source_mask(mask, source);
            if mask == 0 {
                return;
            }
        }
        if let Some(ph) = plan.parent_hash {
            mask &= self.probe_parent_mask(mask, ph);
            if mask == 0 {
                return;
            }
        }
        if let Some(sh) = plan.sender_hash {
            mask &= self.probe_sender_mask(mask, sh);
            if mask == 0 {
                return;
            }
        }
        mask &= self.probe_ingested(&plan.ingested_probes);
        if mask == 0 {
            return;
        }
        if let Some(req_ascii) = plan.ascii_chars_mask {
            mask &= self.probe_ascii_chars_mask(mask, req_ascii);
            if mask == 0 {
                return;
            }
        }
        let fts_terms = plan.fts_terms.as_slice();
        if !fts_terms.is_empty() {
            mask &= self.probe_fts_mask(mask, fts_terms, query);
            if mask == 0 {
                return;
            }
        } else if let Some(short_term) = plan.short_term {
            let indexed = mask & self.short_text_mask;
            let legacy = mask & !self.short_text_mask;
            let short_hit = if indexed != 0 {
                self.probe_fts_mask(indexed, &[short_term], query)
            } else {
                0
            };
            mask = legacy | short_hit;
            if mask == 0 {
                return;
            }
        }
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.segment_matches_bounds(slot, query) {
                let entry = &self.entries[slot];
                if entry.meta.replicas & REPLICA_BIT_LOCAL != 0 {
                    local_out.push(Arc::clone(entry));
                } else {
                    remote_out.push(Arc::clone(entry));
                }
            }
        }
    }
}

impl HotCatalog {
    fn from_entries(entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        let total_segments = entries.len();
        let slabs = build_slabs(entries);
        let max_seq = slabs.iter().map(|s| s.max_seq).max().unwrap_or(0);
        Arc::new(Self {
            slabs,
            max_seq,
            total_segments,
        })
    }
}

impl BucketSlabs {
    fn from_entries(entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        let total_segments = entries.len();
        let slabs = build_slabs(entries);
        let max_seq = slabs.iter().map(|s| s.max_seq).max().unwrap_or(0);
        Arc::new(Self {
            slabs,
            max_seq,
            total_segments,
        })
    }
}

impl LiveCatalog {
    fn from_manifest_items(
        items: Vec<(SegmentMeta, Option<SegmentFilter>)>,
        leases: &Arc<LeaseTable>,
    ) -> Self {
        let mut hot_entries = Vec::new();
        let mut cold_buckets: [Vec<Arc<SegmentEntry>>; 256] = std::array::from_fn(|_| Vec::new());
        let mut seen: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(items.len(), FastBuildHasher);
        for (meta, filter) in items {
            if !seen.insert(meta.seg_id) {
                continue;
            }
            let bucket = meta.bucket;
            let entry = SegmentEntry::from_item(meta, filter, leases);
            if let Some(b) = bucket {
                cold_buckets[usize::from(b)].push(entry);
            } else {
                hot_entries.push(entry);
            }
        }
        let hot = HotCatalog::from_entries(hot_entries);
        let mut total_cold = 0usize;
        let mut cold_max_seq = 0u64;
        let buckets: [Arc<BucketSlabs>; 256] = std::array::from_fn(|idx| {
            let list = std::mem::take(&mut cold_buckets[idx]);
            total_cold = total_cold.saturating_add(list.len());
            let built = BucketSlabs::from_entries(list);
            cold_max_seq = cold_max_seq.max(built.max_seq);
            built
        });
        Self {
            hot,
            cold: Arc::new(ColdCatalog {
                buckets,
                max_seq: cold_max_seq,
                total_segments: total_cold,
            }),
        }
    }

    fn apply_delta(
        &self,
        retired: &[SegmentMeta],
        added: Vec<(SegmentMeta, Option<SegmentFilter>)>,
        leases: &Arc<LeaseTable>,
    ) -> Self {
        let mut retired_set: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(retired.len(), FastBuildHasher);
        let mut hot_touched = false;
        let mut cold_touched = [false; 256];
        let mut any_cold_touched = false;

        for seg in retired {
            retired_set.insert(seg.seg_id);
            if let Some(b) = seg.bucket {
                cold_touched[usize::from(b)] = true;
                any_cold_touched = true;
            } else {
                hot_touched = true;
            }
        }

        let mut added_hot: Vec<Arc<SegmentEntry>> = Vec::new();
        let mut added_cold: HashMap<u8, Vec<Arc<SegmentEntry>>, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        for (meta, filter) in added {
            let bucket = meta.bucket;
            let entry = SegmentEntry::from_item(meta, filter, leases);
            if let Some(b) = bucket {
                cold_touched[usize::from(b)] = true;
                any_cold_touched = true;
                added_cold.entry(b).or_default().push(entry);
            } else {
                hot_touched = true;
                added_hot.push(entry);
            }
        }

        let next_hot = if hot_touched {
            let merged = merge_slab_entries(&self.hot.slabs, &retired_set, added_hot);
            HotCatalog::from_entries(merged)
        } else {
            Arc::clone(&self.hot)
        };

        let next_cold = if any_cold_touched {
            let mut total_cold = self.cold.total_segments;
            let mut cold_max_seq = 0u64;
            let buckets: [Arc<BucketSlabs>; 256] = std::array::from_fn(|b_idx| {
                let bucket_slabs = if cold_touched[b_idx] {
                    let old_bucket = &self.cold.buckets[b_idx];
                    total_cold = total_cold.saturating_sub(old_bucket.total_segments);
                    let key = u8::try_from(b_idx).unwrap_or(0);
                    let bucket_added = added_cold.remove(&key).unwrap_or_default();
                    let merged = merge_slab_entries(&old_bucket.slabs, &retired_set, bucket_added);
                    let rebuilt = BucketSlabs::from_entries(merged);
                    total_cold = total_cold.saturating_add(rebuilt.total_segments);
                    rebuilt
                } else {
                    Arc::clone(&self.cold.buckets[b_idx])
                };
                cold_max_seq = cold_max_seq.max(bucket_slabs.max_seq);
                bucket_slabs
            });
            Arc::new(ColdCatalog {
                buckets,
                max_seq: cold_max_seq,
                total_segments: total_cold,
            })
        } else {
            Arc::clone(&self.cold)
        };

        Self {
            hot: next_hot,
            cold: next_cold,
        }
    }

    #[inline]
    fn total_segments(&self) -> usize {
        self.hot.total_segments + self.cold.total_segments
    }

    #[inline]
    fn max_seq(&self) -> Option<Sequence> {
        let raw = self.hot.max_seq.max(self.cold.max_seq);
        NonZeroU64::new(raw).map(Sequence::new)
    }

    #[inline]
    fn single_bucket_segment(&self, bucket: u8) -> Option<&Arc<SegmentEntry>> {
        let cold_bucket = &self.cold.buckets[usize::from(bucket)];
        let count = self.hot.total_segments + cold_bucket.total_segments;
        if count != 1 {
            return None;
        }
        if self.hot.total_segments == 1 {
            return self.hot.slabs.first()?.entries.first();
        }
        cold_bucket.slabs.first()?.entries.first()
    }

    fn for_each_bucket_segment(
        &self,
        bucket: u8,
        mut visit: impl FnMut(&Arc<SegmentEntry>) -> bool,
    ) {
        for slab in &self.hot.slabs {
            for entry in &slab.entries {
                if !visit(entry) {
                    return;
                }
            }
        }
        for slab in &self.cold.buckets[usize::from(bucket)].slabs {
            for entry in &slab.entries {
                if !visit(entry) {
                    return;
                }
            }
        }
    }

    fn for_each_segment(&self, mut visit: impl FnMut(&Arc<SegmentEntry>) -> bool) {
        for slab in &self.hot.slabs {
            for entry in &slab.entries {
                if !visit(entry) {
                    return;
                }
            }
        }
        for bucket in &self.cold.buckets {
            for slab in &bucket.slabs {
                for entry in &slab.entries {
                    if !visit(entry) {
                        return;
                    }
                }
            }
        }
    }

    fn for_each_segment_ge_seq(
        &self,
        min_seq: u64,
        mut visit: impl FnMut(&Arc<SegmentEntry>) -> bool,
    ) {
        for slab in &self.hot.slabs {
            if slab.max_seq < min_seq {
                continue;
            }
            for entry in &slab.entries {
                if entry.meta.max_seq.get() >= min_seq && !visit(entry) {
                    return;
                }
            }
        }
        for bucket in &self.cold.buckets {
            if bucket.max_seq < min_seq {
                continue;
            }
            for slab in &bucket.slabs {
                if slab.max_seq < min_seq {
                    continue;
                }
                for entry in &slab.entries {
                    if entry.meta.max_seq.get() >= min_seq && !visit(entry) {
                        return;
                    }
                }
            }
        }
    }

    fn select_segments(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) {
        local_out.clear();
        remote_out.clear();
        for slab in &self.hot.slabs {
            slab.select_matching(query, plan, local_out, remote_out);
        }
        if let Some(stream) = &query.stream {
            let bucket = usize::from(stream_bucket(stream));
            for slab in &self.cold.buckets[bucket].slabs {
                slab.select_matching(query, plan, local_out, remote_out);
            }
        } else {
            for bucket in &self.cold.buckets {
                for slab in &bucket.slabs {
                    slab.select_matching(query, plan, local_out, remote_out);
                }
            }
        }
        sort_entries_newest_first(local_out);
        sort_entries_newest_first(remote_out);
    }
}

fn sort_entries_newest_first(entries: &mut [Arc<SegmentEntry>]) {
    if entries.len() > 1 {
        entries.sort_unstable_by(|a, b| {
            b.meta
                .max_seq
                .cmp(&a.meta.max_seq)
                .then_with(|| b.meta.seg_id.cmp(&a.meta.seg_id))
        });
    }
}

fn alloc_boxed_u64_array<const N: usize>() -> Box<[u64; N]> {
    vec![0u64; N]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| Box::new([0u64; N]))
}

#[inline]
fn set_slab_planes_u64(words_src: &[u64], planes: &mut [u64], bit: u64) {
    for (wi, &raw) in words_src.iter().enumerate() {
        let mut word = raw;
        let base_bit = wi * 64;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            word &= word - 1;
            planes[base_bit + tz] |= bit;
        }
    }
}

#[inline]
fn set_slab_planes_bytes(bytes: &[u8; 256], planes: &mut [u64; 2048], bit: u64) {
    for (wi, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let base_bit = wi * 64;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            word &= word - 1;
            planes[base_bit + tz] |= bit;
        }
    }
}

fn build_slabs(mut entries: Vec<Arc<SegmentEntry>>) -> Box<[Arc<SlabPlanes>]> {
    if entries.is_empty() {
        return Box::default();
    }
    entries.sort_unstable_by(|a, b| {
        b.meta
            .max_seq
            .cmp(&a.meta.max_seq)
            .then_with(|| b.meta.seg_id.cmp(&a.meta.seg_id))
    });
    let mut slabs = Vec::with_capacity(entries.len().div_ceil(64));
    let mut iter = entries.into_iter();
    loop {
        let mut chunk = Vec::with_capacity(64);
        for _ in 0..64 {
            if let Some(entry) = iter.next() {
                chunk.push(entry);
            } else {
                break;
            }
        }
        if chunk.is_empty() {
            break;
        }
        slabs.push(SlabPlanes::build(chunk));
    }
    slabs.into_boxed_slice()
}

fn merge_slab_entries(
    old_slabs: &[Arc<SlabPlanes>],
    retired_set: &HashSet<SegmentId, FastBuildHasher>,
    added: Vec<Arc<SegmentEntry>>,
) -> Vec<Arc<SegmentEntry>> {
    let old_count: usize = old_slabs.iter().map(|s| s.len).sum();
    let mut seen: HashSet<SegmentId, FastBuildHasher> =
        HashSet::with_capacity_and_hasher(old_count + added.len(), FastBuildHasher);
    let mut merged = Vec::with_capacity(old_count + added.len());
    for entry in added {
        if seen.insert(entry.meta.seg_id) {
            merged.push(entry);
        }
    }
    for slab in old_slabs {
        for entry in &slab.entries {
            if !retired_set.contains(&entry.meta.seg_id) && seen.insert(entry.meta.seg_id) {
                merged.push(Arc::clone(entry));
            }
        }
    }
    merged
}

impl<'a> ActiveKeySpecs<'a> {
    fn from_keys(keys: &'a HashSet<Key>) -> Self {
        let mut inline: [Option<(&'a Key, BlockBloomProbe)>; STACK_KEY_SPECS] =
            [None; STACK_KEY_SPECS];
        if keys.len() <= STACK_KEY_SPECS {
            let mut len = 0usize;
            for key in keys {
                inline[len] = Some((key, BlockBloomProbe::for_bytes(key.as_ref().as_bytes())));
                len += 1;
            }
            return Self {
                inline,
                len,
                overflow: None,
            };
        }
        let vec: Vec<(&'a Key, BlockBloomProbe)> = keys
            .iter()
            .map(|key| (key, BlockBloomProbe::for_bytes(key.as_ref().as_bytes())))
            .collect();
        let len = vec.len();
        Self {
            inline,
            len,
            overflow: Some(vec),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.overflow.as_ref().map_or(self.len, Vec::len)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn retain(&mut self, mut keep: impl FnMut(&Key) -> bool) {
        if let Some(vec) = self.overflow.as_mut() {
            vec.retain(|&(key, _)| keep(key));
            self.len = vec.len();
            return;
        }
        let mut write = 0usize;
        for read in 0..self.len {
            if let Some((key, probe)) = self.inline[read]
                && keep(key)
            {
                self.inline[write] = Some((key, probe));
                write += 1;
            }
        }
        for slot in &mut self.inline[write..self.len] {
            *slot = None;
        }
        self.len = write;
    }

    fn for_each(&self, mut visit: impl FnMut(&'a Key, BlockBloomProbe)) {
        if let Some(vec) = &self.overflow {
            for &(key, probe) in vec {
                visit(key, probe);
            }
            return;
        }
        for &(key, probe) in self.inline[..self.len].iter().flatten() {
            visit(key, probe);
        }
    }
}

impl HotSnapshot {
    #[inline]
    fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    fn for_each_entry(&self, mut visit: impl FnMut(Sequence, &Event) -> bool) {
        for chunk in &self.chunks {
            for (offset, event) in chunk.events.iter().enumerate() {
                if !visit(chunk.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
    }

    fn for_each_entry_from(
        &self,
        min_wanted: Sequence,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for chunk in &self.chunks {
            let Some(last_off) = chunk.events.len().checked_sub(1) else {
                continue;
            };
            let chunk_last = chunk.first_seq.plus(last_off as u64);
            if chunk_last < min_wanted {
                continue;
            }
            let start_off = if min_wanted > chunk.first_seq {
                usize::try_from(min_wanted.get() - chunk.first_seq.get()).unwrap_or(0)
            } else {
                0
            };
            for (offset, event) in chunk.events.iter().enumerate().skip(start_off) {
                if !visit(chunk.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
    }
}

impl OpenSegCursor {
    fn advance(
        &mut self,
        store: &Store,
        before: Option<Cursor>,
    ) -> Result<Option<Cursor>, StorageError> {
        if let Some(block) = &self.cur_block
            && self.cur_row > 0
        {
            self.cur_row -= 1;
            if let Some(cursor) = block.cursor_at(self.cur_row) {
                return Ok(Some(cursor));
            }
        }
        self.cur_block = None;
        while self.next_block_rev > 0 {
            self.next_block_rev -= 1;
            let meta = self.blocks[self.next_block_rev];
            if before.is_some_and(|cursor| meta.earliest_at > cursor.at) {
                continue;
            }
            let cached = store
                .read_block_cached(self.seg_id, &self.reader, &meta)
                .map_err(|error| to_storage_err("read segment block", error))?;
            let end = before.map_or(cached.len(), |cursor| {
                cached.partition_point_cursor_lt(cursor)
            });
            if end > 0 {
                self.cur_row = end - 1;
                let cursor = cached.cursor_at(self.cur_row);
                self.cur_block = Some(cached);
                return Ok(cursor);
            }
        }
        Ok(None)
    }

    fn materialize_current(&self) -> Option<StoredEvent> {
        self.cur_block
            .as_ref()
            .and_then(|block| block.materialize_row(self.cur_row))
    }
}

impl<'a> QueryPlan<'a> {
    fn build(query: &'a Query) -> Self {
        let raw_text = query.text.as_deref().filter(|s| !s.is_empty());
        let fts_terms =
            raw_text.map_or_else(|| QueryTerms::from_needle(""), QueryTerms::from_needle);
        let short_term = if fts_terms.as_slice().is_empty() {
            raw_text.and_then(short_query_term)
        } else {
            None
        };
        let ascii_chars_mask = raw_text.and_then(ascii_query_mask);
        let ingested_probes =
            build_ingested_window_probes(query.ingested_since, query.ingested_until);
        Self {
            raw_text,
            fts_terms,
            short_term,
            ascii_chars_mask,
            sender_hash: query.sender.map(hash_i64_u64),
            parent_hash: query.parent.map(hash_origin),
            ingested_probes,
        }
    }
}

fn build_ingested_window_probes(
    since: Option<Timestamp>,
    until: Option<Timestamp>,
) -> IngestedWindowProbes {
    let (Some(s), Some(u)) = (since, until) else {
        return IngestedWindowProbes::None;
    };
    if s > u {
        return IngestedWindowProbes::None;
    }
    let fine_lo = s.as_millis() >> INGESTED_SHIFT_FINE;
    let fine_hi = u.as_millis() >> INGESTED_SHIFT_FINE;
    let coarse_lo = s.as_millis() >> INGESTED_SHIFT_COARSE;
    let coarse_hi = u.as_millis() >> INGESTED_SHIFT_COARSE;
    if fine_hi >= fine_lo && fine_hi.abs_diff(fine_lo) < 8 {
        let mut fine = [0u64; 8];
        let fine_len = usize::try_from(fine_hi.abs_diff(fine_lo) + 1).unwrap_or(0);
        for (i, slot) in fine.iter_mut().take(fine_len).enumerate() {
            let b = fine_lo.wrapping_add(i64::try_from(i).unwrap_or(0));
            *slot = ingested_fine_hash(Timestamp::from_millis(b << INGESTED_SHIFT_FINE));
        }
        let mut coarse = [0u64; 8];
        let coarse_span = coarse_hi.abs_diff(coarse_lo);
        let coarse_len = if coarse_hi >= coarse_lo && coarse_span < 8 {
            let len = usize::try_from(coarse_span + 1).unwrap_or(0);
            for (i, slot) in coarse.iter_mut().take(len).enumerate() {
                let b = coarse_lo.wrapping_add(i64::try_from(i).unwrap_or(0));
                *slot = ingested_coarse_hash(Timestamp::from_millis(b << INGESTED_SHIFT_COARSE));
            }
            len
        } else {
            0
        };
        return IngestedWindowProbes::FineOrCoarse {
            fine,
            fine_len,
            coarse,
            coarse_len,
        };
    }
    if coarse_hi >= coarse_lo && coarse_hi.abs_diff(coarse_lo) < 8 {
        let mut coarse = [0u64; 8];
        let coarse_len = usize::try_from(coarse_hi.abs_diff(coarse_lo) + 1).unwrap_or(0);
        for (i, slot) in coarse.iter_mut().take(coarse_len).enumerate() {
            let b = coarse_lo.wrapping_add(i64::try_from(i).unwrap_or(0));
            *slot = ingested_coarse_hash(Timestamp::from_millis(b << INGESTED_SHIFT_COARSE));
        }
        return IngestedWindowProbes::CoarseOnly { coarse, coarse_len };
    }
    IngestedWindowProbes::None
}

impl ScanScratch {
    fn new() -> Self {
        Self {
            extracted: Extracted::default(),
            lower: String::new(),
            matcher: None,
            ids_a: Vec::new(),
            row_buf: Vec::new(),
            decoded_buf: Vec::new(),
        }
    }

    fn ensure_matcher(&mut self, needle: &str) -> &TextMatcher {
        self.matcher.get_or_insert_with(|| TextMatcher::new(needle))
    }
}

impl Store {
    #[allow(clippy::too_many_lines)]
    pub fn open(
        config: StoreConfig,
        codecs: Arc<Codecs>,
        shapes: Vec<Arc<dyn Shape>>,
    ) -> Result<Self, StoreError> {
        fs::create_dir_all(&config.data_dir)?;
        let manifest = Arc::new(ManifestDb::open(
            &config.data_dir.join("manifest.db"),
            config.partition,
            config.initial_epoch,
        )?);
        let state = Arc::new(StateDb::open(&config.data_dir.join("state.db"))?);
        let epoch = manifest.epoch()?;

        let retired = manifest.retired_paths()?;
        if !retired.is_empty() {
            let mut purged = Vec::with_capacity(retired.len());
            for (seg_id, rel_path) in retired {
                let abs = config.data_dir.join(rel_path);
                if abs.exists() {
                    let _ = fs::remove_file(abs);
                }
                purged.push(seg_id);
            }
            let _ = manifest.purge_retired(&purged);
        }

        let leases = LeaseTable::new();
        {
            let manifest_for_hook = Arc::clone(&manifest);
            leases.set_unlink_hook(Arc::new(move |seg_id| {
                let _ = manifest_for_hook.purge_retired(&[seg_id]);
            }));
        }
        let live_raw = manifest.live_segments_with_filters()?;
        let live_rel_paths: HashSet<String> = live_raw
            .iter()
            .map(|(meta, _)| meta.rel_path.clone())
            .collect();
        sweep_orphan_segment_files(&config.data_dir, &live_rel_paths);

        let mut last_seq = manifest.max_assigned_sequence()?;
        let live_items: Vec<(SegmentMeta, Option<SegmentFilter>)> = live_raw
            .into_iter()
            .map(|(meta, blob)| {
                let filter = if blob.is_empty() {
                    None
                } else {
                    SegmentFilter::decode(&blob)
                };
                (meta, filter)
            })
            .collect();
        let catalog = LiveCatalog::from_manifest_items(live_items, &leases);

        let wal_dir = config.data_dir.join("wal");
        sweep_orphan_wal_temps(&wal_dir);
        let sealed_wals = manifest.sealed_wals()?;
        let min_wal_id = sealed_wals
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let (recovered, active_wal) = ActiveWal::open_unsealed(&wal_dir, min_wal_id, &sealed_wals)?;

        let mut buffers = VecDeque::new();
        let mut hot_count = 0usize;
        let mut removed_sealed = false;
        let mut all_sealed_removed = true;
        for entry in recovered {
            if sealed_wals.contains(&entry.wal_id) {
                if entry.wal_id != active_wal.wal_id() {
                    match fs::remove_file(&entry.path) {
                        Ok(()) => removed_sealed = true,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => all_sealed_removed = false,
                    }
                }
                continue;
            }
            if let Some(max_ev) = entry.events.last().map(|stored| stored.sequence) {
                last_seq = Some(last_seq.map_or(max_ev, |prev| prev.max(max_ev)));
            }
            if !entry.events.is_empty() {
                let event_count = entry.events.len();
                hot_count = hot_count.saturating_add(event_count);
                buffers.push_back(WalBuffer {
                    wal_id: entry.wal_id,
                    path: entry.path,
                    event_count,
                    chunks: chunks_from_stored(entry.events),
                    frozen: None,
                });
            }
        }
        if removed_sealed {
            let _ = sync_dir(&wal_dir);
        }
        if all_sealed_removed && active_wal.wal_id() > 1 {
            let _ = manifest.prune_sealed_wals(active_wal.wal_id());
        }

        let hydrated_cache = HydratedSegmentCache::open(
            config.data_dir.join("cache/segments"),
            config.hydrated_cache_max_bytes,
        );
        let reader_cap = config.reader_cache_entries;
        let block_cap = config.block_cache_entries;
        let posting_cap = config.posting_page_cache_entries;
        let ingested_cap = config.ingested_page_cache_entries;
        let key_filter_cap = config.key_filter_cache_entries;
        Ok(Self {
            config,
            codecs,
            shapes: Arc::from(shapes),
            manifest,
            state,
            leases,
            hydrated_cache,
            seal_mu: Mutex::new(()),
            compact_mu: Mutex::new(()),
            catalog_mu: Mutex::new(()),
            distributed: RwLock::new(None),
            write: WriteHot {
                writer_epoch: AtomicU64::new(epoch),
                last_seq: AtomicU64::new(last_seq.map_or(0, Sequence::get)),
                hot_events: AtomicUsize::new(hot_count),
                wal: Mutex::new(active_wal),
                standby_slot: Arc::new(Mutex::new(StandbyState::default())),
                group_commit: Mutex::default(),
                hot: RwLock::new(buffers),
                l2_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
                l3_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
            },
            read: ReadHot {
                catalog: ArcSwap::from_pointee(catalog),
                readers: ShardedArcCache::with_capacity(reader_cap),
                blocks: ShardedArcCache::with_capacity(block_cap),
                posting_pages: ShardedArcCache::with_capacity(posting_cap),
                ingested_pages: ShardedArcCache::with_capacity(ingested_cap),
                key_filters: ShardedArcCache::with_capacity(key_filter_cap),
            },
            health_errors: Mutex::new(HealthErrors {
                last_seal: None,
                last_merge: None,
            }),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.config.data_dir
    }

    pub fn attach_distributed(
        &self,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
    ) {
        *self.distributed.write() = Some(DistributedStoreBridge { storage, runtime });
    }

    pub fn distributed_storage(&self) -> Option<(Arc<DistributedStorage>, tokio::runtime::Handle)> {
        let guard = self.distributed.read();
        guard
            .as_ref()
            .map(|bridge| (Arc::clone(&bridge.storage), bridge.runtime.clone()))
    }

    pub fn evict_local_segment(&self, seg_id: SegmentId, rel_path: &str) -> bool {
        let _ = self.rebuild_catalog_from_manifest();
        self.evict_segment_id_caches(seg_id);
        let abs_path = self.config.data_dir.join(rel_path);
        if !abs_path.exists() {
            return false;
        }
        self.leases.retire(seg_id, abs_path)
    }

    pub fn state(&self) -> Arc<StateDb> {
        Arc::clone(&self.state)
    }

    pub fn manifest(&self) -> &ManifestDb {
        &self.manifest
    }

    pub fn manifest_arc(&self) -> Arc<ManifestDb> {
        Arc::clone(&self.manifest)
    }

    pub fn wal_origin_hwms(&self) -> HashMap<NodeId, Sequence> {
        let mut hwms: HashMap<NodeId, Sequence> = HashMap::new();
        let hot = self.write.hot.read();
        for buf in hot.iter() {
            for chunk in buf.chunks() {
                for event in chunk.events.iter() {
                    if let Some(origin) = event.origin {
                        hwms.entry(origin.node)
                            .and_modify(|mark| *mark = (*mark).max(origin.sequence))
                            .or_insert(origin.sequence);
                    }
                }
            }
        }
        hwms
    }

    pub fn snapshot(&self) -> Result<ManifestSnapshot, StoreError> {
        Ok(self.manifest.snapshot()?)
    }

    pub fn set_writer_epoch(&self, epoch: u64) {
        self.write.writer_epoch.store(epoch, Ordering::SeqCst);
    }

    pub fn writer_epoch(&self) -> u64 {
        self.write.writer_epoch.load(Ordering::SeqCst)
    }

    pub fn acquire_lease(&self, seg_id: SegmentId) -> SegmentLease {
        self.leases.acquire(seg_id)
    }

    pub fn seal_wal(&self) -> Result<Vec<SegmentId>, StoreError> {
        let _seal_guard = self.seal_mu.lock();
        let to_seal = self.drain_sealable_wals()?;
        if to_seal.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.state.sync();
        let mut non_empty = Vec::with_capacity(to_seal.len());
        let mut empty_wals = Vec::new();
        for item in to_seal {
            if item.2.total_events == 0 {
                empty_wals.push((item.0, item.1));
            } else {
                non_empty.push(item);
            }
        }
        if !empty_wals.is_empty() {
            let mut hot = self.write.hot.write();
            for (wal_id, path) in empty_wals {
                hot.retain(|entry| entry.wal_id != wal_id);
                let _ = fs::remove_file(path);
            }
        }
        if non_empty.is_empty() {
            return Ok(Vec::new());
        }
        match self.seal_wal_batch(non_empty) {
            Ok(created) => {
                if !created.is_empty() {
                    self.health_errors.lock().last_seal = None;
                }
                Ok(created)
            }
            Err(error) => {
                self.health_errors.lock().last_seal = Some(error.to_string());
                Err(error)
            }
        }
    }

    pub fn compact_step(&self) -> Result<bool, StoreError> {
        let _compact_guard = self.compact_mu.lock();
        let outcome = self.run_compaction_once();
        match &outcome {
            Ok(_) => self.health_errors.lock().last_merge = None,
            Err(error) => self.health_errors.lock().last_merge = Some(error.to_string()),
        }
        outcome
    }

    pub fn compact_all(&self) -> Result<(), StoreError> {
        let _ = self.seal_wal()?;
        while self.compact_step()? {}
        Ok(())
    }

    fn rebuild_catalog_from_manifest(&self) -> Result<(), StoreError> {
        let prev = {
            let _catalog_guard = self.catalog_mu.lock();
            let live_raw = self.manifest.live_segments_with_filters()?;
            let items: Vec<(SegmentMeta, Option<SegmentFilter>)> = live_raw
                .into_iter()
                .map(|(meta, blob)| {
                    let filter = if blob.is_empty() {
                        None
                    } else {
                        SegmentFilter::decode(&blob)
                    };
                    (meta, filter)
                })
                .collect();
            let next = Arc::new(LiveCatalog::from_manifest_items(items, &self.leases));
            self.read.catalog.swap(next)
        };
        drop(prev);
        Ok(())
    }

    fn apply_catalog_delta_locked(
        &self,
        retired: &[SegmentMeta],
        added: Vec<(SegmentMeta, Option<SegmentFilter>)>,
    ) -> Arc<LiveCatalog> {
        let next = {
            let current = self.read.catalog.load();
            Arc::new(current.apply_delta(retired, added, &self.leases))
        };
        self.read.catalog.swap(next)
    }

    fn retire_catalog_entries(&self, retired: &[SegmentMeta], prev: Arc<LiveCatalog>) {
        for seg in retired {
            let _ = self
                .leases
                .retire(seg.seg_id, self.config.data_dir.join(&seg.rel_path));
            self.hydrated_cache.remove(seg.seg_id);
        }
        drop(prev);
    }

    #[inline]
    fn has_hot(&self) -> bool {
        self.write.hot_events.load(Ordering::Acquire) > 0
    }

    #[inline]
    fn load_last_seq(&self) -> Option<Sequence> {
        NonZeroU64::new(self.write.last_seq.load(Ordering::Acquire)).map(Sequence::new)
    }

    fn drain_sealable_wals(&self) -> Result<Vec<SealableWal>, StoreError> {
        let new_active_id = {
            let mut wal = self.write.wal.lock();
            let active_id = wal.wal_id();
            let active_has_events = self
                .write
                .hot
                .read()
                .iter()
                .any(|buf| buf.wal_id == active_id && !buf.is_empty());
            if active_has_events {
                let standby = self.take_matching_standby(active_id.saturating_add(1));
                let _ = wal.rotate_with_standby(standby)?;
            }
            wal.wal_id()
        };

        let mut hot = self.write.hot.write();
        let mut ready = Vec::new();
        for buf in hot.iter_mut() {
            if buf.wal_id < new_active_id {
                let frozen = if let Some(existing) = &buf.frozen {
                    Arc::clone(existing)
                } else {
                    let arc = Arc::new(WalFrozen {
                        chunks: std::mem::take(&mut buf.chunks),
                        total_events: buf.event_count,
                    });
                    buf.frozen = Some(Arc::clone(&arc));
                    arc
                };
                ready.push((buf.wal_id, buf.path.clone(), frozen));
            }
        }
        Ok(ready)
    }

    fn seal_wal_batch(&self, batch: Vec<SealableWal>) -> Result<Vec<SegmentId>, StoreError> {
        let epoch = self.writer_epoch();
        let opts = self.owned_write_options_for(SegmentLevel::L0, true, false);
        let budget = resolve_compaction_workers(self.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, batch.len());

        let jobs: Vec<SealJob> = batch
            .into_iter()
            .map(|(wal_id, wal_path, frozen)| {
                let seg_id = self.manifest.alloc_segment_id();
                let rel_path = segment_rel_path(SegmentLevel::L0, None, seg_id);
                let abs_path = self.config.data_dir.join(&rel_path);
                SealJob {
                    wal_id,
                    wal_path,
                    frozen,
                    seg_id,
                    rel_path,
                    abs_path,
                }
            })
            .collect();

        let l0_dir = self.config.data_dir.join("blocks/L0");
        fs::create_dir_all(&l0_dir)?;
        let built = run_seal_jobs(jobs, epoch, &opts, outer_workers, inner_workers);
        if built.iter().any(Result::is_ok)
            && let Err(error) = sync_dir(&l0_dir)
        {
            for item in built.into_iter().flatten() {
                let _ = fs::remove_file(item.abs_path);
            }
            return Err(StoreError::Io(error));
        }
        self.commit_sealed_batch(built)
    }

    fn commit_sealed_batch(
        &self,
        built: Vec<Result<BuiltSeal, StoreError>>,
    ) -> Result<Vec<SegmentId>, StoreError> {
        let epoch = self.writer_epoch();
        let mut ready = Vec::with_capacity(built.len());
        let mut first_err: Option<StoreError> = None;

        for item in built {
            match item {
                Ok(seal) => {
                    if first_err.is_some() {
                        let _ = fs::remove_file(&seal.abs_path);
                    } else {
                        ready.push(seal);
                    }
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }

        let mut created = Vec::with_capacity(ready.len());
        let mut sealed_wals: Vec<(u64, PathBuf)> = Vec::with_capacity(ready.len());
        if !ready.is_empty() {
            let prev = {
                let catalog_guard = self.catalog_mu.lock();
                let batch_refs: Vec<(u64, &SegmentMeta, &[u8])> = ready
                    .iter()
                    .map(|item| (item.wal_id, &item.meta, item.filter_blob.as_slice()))
                    .collect();
                if let Err(error) = self.manifest.commit_sealed_wal_batch(epoch, &batch_refs) {
                    drop(catalog_guard);
                    for item in ready {
                        let _ = fs::remove_file(item.abs_path);
                    }
                    return Err(StoreError::Manifest(error));
                }
                let mut added = Vec::with_capacity(ready.len());
                for item in ready {
                    created.push(item.seg_id);
                    sealed_wals.push((item.wal_id, item.wal_path));
                    added.push((item.meta, Some(item.filter)));
                }
                let swapped = self.apply_catalog_delta_locked(&[], added);
                drop(catalog_guard);
                swapped
            };
            drop(prev);

            let sealed_ids: HashSet<u64> = sealed_wals.iter().map(|(id, _)| *id).collect();
            {
                let mut hot = self.write.hot.write();
                hot.retain(|entry| !sealed_ids.contains(&entry.wal_id));
                let remaining: usize = hot.iter().map(WalBuffer::len).sum();
                self.write.hot_events.store(remaining, Ordering::Release);
            }
            let mut synced_dir: Option<PathBuf> = None;
            for (_, wal_path) in sealed_wals {
                if fs::remove_file(&wal_path).is_ok()
                    && synced_dir.is_none()
                    && let Some(parent) = wal_path.parent()
                {
                    synced_dir = Some(parent.to_path_buf());
                }
            }
            if let Some(dir) = synced_dir {
                let _ = sync_dir(&dir);
            }
        }

        if let Some(error) = first_err {
            return Err(error);
        }
        Ok(created)
    }

    fn run_compaction_once(&self) -> Result<bool, StoreError> {
        let live = self.manifest.live_segments()?;
        let mut l2_by_bucket: BTreeMap<u8, Vec<SegmentMeta>> = BTreeMap::new();
        let mut l3_by_bucket: BTreeMap<u8, Vec<SegmentMeta>> = BTreeMap::new();
        for seg in &live {
            match (seg.level, seg.bucket) {
                (SegmentLevel::L2, Some(bucket)) => {
                    l2_by_bucket.entry(bucket).or_default().push(seg.clone());
                }
                (SegmentLevel::L3, Some(bucket)) => {
                    l3_by_bucket.entry(bucket).or_default().push(seg.clone());
                }
                _ => {}
            }
        }

        let mut ready_buckets: Vec<(u8, Vec<SegmentMeta>)> = l2_by_bucket
            .into_iter()
            .filter(|(_, group)| group.len() >= self.config.l2_bucket_compaction_trigger)
            .collect();
        if !ready_buckets.is_empty() {
            ready_buckets.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
            ready_buckets.truncate(MAX_L2_BUCKETS_PER_STEP);
            let l2_batch_cap = self.config.l2_bucket_compaction_trigger.saturating_mul(2);
            let l3_cap = self.config.l3_target_bytes;
            let mut groups = Vec::with_capacity(ready_buckets.len());
            for (bucket, mut l2_group) in ready_buckets {
                l2_group.sort_by_key(|seg| seg.seg_id);
                l2_group.truncate(l2_batch_cap);
                if let Some(existing_l3) = l3_by_bucket.get(&bucket) {
                    for seg in existing_l3 {
                        if seg.size_bytes < l3_cap {
                            l2_group.push(seg.clone());
                        }
                    }
                }
                groups.push((bucket, l2_group));
            }
            self.compact_l2_buckets_to_l3(groups)?;
            return Ok(true);
        }

        let mut l1: Vec<SegmentMeta> = live
            .iter()
            .filter(|seg| seg.level == SegmentLevel::L1)
            .cloned()
            .collect();
        if l1.len() >= self.config.l1_compaction_trigger {
            l1.sort_by_key(|seg| seg.seg_id);
            l1.truncate(self.config.l1_compaction_trigger);
            self.compact_l1_to_l2_buckets(&l1)?;
            return Ok(true);
        }

        let mut l0: Vec<SegmentMeta> = live
            .iter()
            .filter(|seg| seg.level == SegmentLevel::L0)
            .cloned()
            .collect();
        if l0.len() >= self.config.l0_compaction_trigger {
            l0.sort_by_key(|seg| seg.seg_id);
            l0.truncate(self.config.l0_compaction_trigger.saturating_mul(2));
            self.compact_into_single(&l0, SegmentLevel::L1, None)?;
            return Ok(true);
        }

        Ok(false)
    }

    fn compact_into_single(
        &self,
        inputs: &[SegmentMeta],
        target_level: SegmentLevel,
        target_bucket: Option<u8>,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut compact_inputs = Vec::with_capacity(inputs.len());
        for seg in inputs {
            compact_inputs.push(CompactInput {
                reader: self.open_segment(seg)?,
                stream_indices: None,
                passthrough_allowed: true,
            });
        }
        let seg_id = self.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(target_level, target_bucket, seg_id);
        let abs_path = self.config.data_dir.join(&rel_path);
        if let Some(bucket) = target_bucket {
            self.ensure_bucket_dir(target_level, bucket)?;
        }
        let opts = self.owned_write_options_for(target_level, true, true);
        let workers = resolve_compaction_workers(self.config.compaction_workers);
        let summary_opt = compact_segments_streaming(
            &abs_path,
            &Arc::from(compact_inputs),
            &opts,
            workers,
            fold_duplicates,
        )?;
        let retire_ids: Vec<SegmentId> = inputs.iter().map(|seg| seg.seg_id).collect();
        let epoch = self.writer_epoch();
        let prev = {
            let catalog_guard = self.catalog_mu.lock();
            if let Some(summary) = summary_opt {
                let meta = meta_from_summary(
                    seg_id,
                    target_level,
                    target_bucket,
                    rel_path,
                    epoch,
                    &summary,
                );
                if let Err(error) = self.manifest.commit_compaction(
                    epoch,
                    &retire_ids,
                    &[(&meta, summary.filter_blob.as_slice())],
                ) {
                    drop(catalog_guard);
                    let _ = fs::remove_file(&abs_path);
                    return Err(StoreError::Manifest(error));
                }
                let swapped =
                    self.apply_catalog_delta_locked(inputs, vec![(meta, Some(summary.filter))]);
                drop(catalog_guard);
                swapped
            } else {
                self.manifest.commit_compaction(epoch, &retire_ids, &[])?;
                let swapped = self.apply_catalog_delta_locked(inputs, Vec::new());
                drop(catalog_guard);
                swapped
            }
        };
        self.retire_catalog_entries(inputs, prev);
        self.evict_segment_caches(inputs);
        Ok(())
    }

    fn compact_l2_buckets_to_l3(
        &self,
        groups: Vec<(u8, Vec<SegmentMeta>)>,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let upgrade_fast_l2 = matches!(self.config.text_codec.as_str(), "chat-1" | "chat-2");
        let mut jobs = Vec::with_capacity(groups.len());
        let mut retired = Vec::new();
        for (bucket, metas) in groups {
            self.ensure_bucket_dir(SegmentLevel::L3, bucket)?;
            let mut compact_inputs = Vec::with_capacity(metas.len());
            for seg in &metas {
                compact_inputs.push(CompactInput {
                    reader: self.open_segment(seg)?,
                    stream_indices: None,
                    passthrough_allowed: !upgrade_fast_l2 || seg.level == SegmentLevel::L3,
                });
            }
            retired.extend(metas);
            let seg_id = self.manifest.alloc_segment_id();
            let rel_path = segment_rel_path(SegmentLevel::L3, Some(bucket), seg_id);
            let abs_path = self.config.data_dir.join(&rel_path);
            jobs.push(BucketJob {
                bucket,
                seg_id,
                rel_path,
                abs_path,
                inputs: Arc::from(compact_inputs),
            });
        }

        let opts = self.owned_write_options_for(SegmentLevel::L3, true, true);
        let epoch = self.writer_epoch();
        let budget = resolve_compaction_workers(self.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, jobs.len());
        let created = run_bucket_compactions(
            jobs,
            SegmentLevel::L3,
            epoch,
            &opts,
            outer_workers,
            inner_workers,
        )?;
        self.commit_compaction_batch(&retired, created)
    }

    fn compact_l1_to_l2_buckets(&self, inputs: &[SegmentMeta]) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut readers = Vec::with_capacity(inputs.len());
        let mut reader_bucket_streams: Vec<[Vec<u32>; 256]> = Vec::with_capacity(inputs.len());
        for seg in inputs {
            let reader = self.open_segment(seg)?;
            let mut per_bucket: [Vec<u32>; 256] = std::array::from_fn(|_| Vec::new());
            for (s_idx, sid) in reader.streams().iter().enumerate() {
                let b = stream_bucket_parts(sid.source.as_ref(), sid.stream.as_ref());
                per_bucket[usize::from(b)].push(u32::try_from(s_idx).unwrap_or(u32::MAX));
            }
            readers.push(reader);
            reader_bucket_streams.push(per_bucket);
        }

        let mut jobs = Vec::new();
        for b_idx in 0..256usize {
            let mut compact_inputs = Vec::new();
            for (r_idx, per_bucket) in reader_bucket_streams.iter_mut().enumerate() {
                if per_bucket[b_idx].is_empty() {
                    continue;
                }
                let indices = std::mem::take(&mut per_bucket[b_idx]);
                compact_inputs.push(CompactInput {
                    reader: Arc::clone(&readers[r_idx]),
                    stream_indices: Some(Arc::from(indices)),
                    passthrough_allowed: false,
                });
            }
            if compact_inputs.is_empty() {
                continue;
            }
            let bucket = u8::try_from(b_idx).unwrap_or(0);
            self.ensure_bucket_dir(SegmentLevel::L2, bucket)?;
            let seg_id = self.manifest.alloc_segment_id();
            let rel_path = segment_rel_path(SegmentLevel::L2, Some(bucket), seg_id);
            let abs_path = self.config.data_dir.join(&rel_path);
            jobs.push(BucketJob {
                bucket,
                seg_id,
                rel_path,
                abs_path,
                inputs: Arc::from(compact_inputs),
            });
        }

        let opts = self.owned_write_options_for(SegmentLevel::L2, true, true);
        let epoch = self.writer_epoch();
        let budget = resolve_compaction_workers(self.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, jobs.len());
        let created = run_bucket_compactions(
            jobs,
            SegmentLevel::L2,
            epoch,
            &opts,
            outer_workers,
            inner_workers,
        )?;
        self.commit_compaction_batch(inputs, created)
    }

    fn commit_compaction_batch(
        &self,
        retired: &[SegmentMeta],
        created: Vec<CompactionCreated>,
    ) -> Result<(), StoreError> {
        let epoch = self.writer_epoch();
        let retire_ids: Vec<SegmentId> = retired.iter().map(|seg| seg.seg_id).collect();
        let prev = {
            let catalog_guard = self.catalog_mu.lock();
            let add_refs: Vec<(&SegmentMeta, &[u8])> = created
                .iter()
                .map(|item| (&item.meta, item.filter_blob.as_slice()))
                .collect();
            if let Err(error) = self
                .manifest
                .commit_compaction(epoch, &retire_ids, &add_refs)
            {
                drop(catalog_guard);
                for item in created {
                    let _ = fs::remove_file(item.abs_path);
                }
                return Err(StoreError::Manifest(error));
            }
            let added: Vec<(SegmentMeta, Option<SegmentFilter>)> = created
                .into_iter()
                .map(|item| (item.meta, Some(item.filter)))
                .collect();
            let swapped = self.apply_catalog_delta_locked(retired, added);
            drop(catalog_guard);
            swapped
        };
        self.retire_catalog_entries(retired, prev);
        self.evict_segment_caches(retired);
        Ok(())
    }

    fn ensure_bucket_dir(&self, level: SegmentLevel, bucket: u8) -> Result<(), StoreError> {
        let flags = match level {
            SegmentLevel::L2 => &self.write.l2_dirs_ready,
            SegmentLevel::L3 => &self.write.l3_dirs_ready,
            _ => return Ok(()),
        };
        if !flags[usize::from(bucket)].load(Ordering::Acquire) {
            let prefix = if level == SegmentLevel::L2 {
                "L2"
            } else {
                "L3"
            };
            let level_dir = self.config.data_dir.join(format!("blocks/{prefix}"));
            let dir = level_dir.join(format!("b{bucket:02x}"));
            fs::create_dir_all(&dir)?;
            sync_dir(&dir)?;
            sync_dir(&level_dir)?;
            flags[usize::from(bucket)].store(true, Ordering::Release);
        }
        Ok(())
    }

    fn evict_segment_id_caches(&self, seg_id: SegmentId) {
        self.read.readers.remove(seg_id, hash_seg_id(seg_id));
        self.read.blocks.remove_where(|(id, _)| id == seg_id);
        self.read
            .posting_pages
            .remove_where(|(id, _, _)| id == seg_id);
        self.read
            .ingested_pages
            .remove_where(|(id, _)| id == seg_id);
        self.read.key_filters.remove_where(|(id, _)| id == seg_id);
    }

    fn evict_segment_caches(&self, retired: &[SegmentMeta]) {
        let mut set: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(retired.len(), FastBuildHasher);
        for seg in retired {
            set.insert(seg.seg_id);
            self.read
                .readers
                .remove(seg.seg_id, hash_seg_id(seg.seg_id));
        }
        self.read.blocks.remove_where(|(id, _)| set.contains(&id));
        self.read
            .posting_pages
            .remove_where(|(id, _, _)| set.contains(&id));
        self.read
            .ingested_pages
            .remove_where(|(id, _)| set.contains(&id));
        self.read
            .key_filters
            .remove_where(|(id, _)| set.contains(&id));
    }

    fn open_segment(&self, meta: &SegmentMeta) -> Result<Arc<SegmentReader>, StoreError> {
        let hash = hash_seg_id(meta.seg_id);
        if let Some(cached) = self.read.readers.get(meta.seg_id, hash) {
            return Ok(cached);
        }
        let _lease = self.leases.acquire(meta.seg_id);
        let abs_path = self.config.data_dir.join(&meta.rel_path);
        let reader = match SegmentReader::open_with_size(
            &abs_path,
            meta.size_bytes,
            Arc::clone(&self.codecs),
        ) {
            Ok(reader) => reader,
            Err(SegmentError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => {
                if let Some((storage, runtime)) = self.distributed_storage() {
                    let hydrated = self
                        .hydrated_cache
                        .get_or_hydrate(meta, &storage, &runtime)?;
                    SegmentReader::open_with_size(
                        &hydrated,
                        meta.size_bytes,
                        Arc::clone(&self.codecs),
                    )?
                } else {
                    return Err(StoreError::Segment(SegmentError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("segment missing: {}", abs_path.display()),
                    ))));
                }
            }
            Err(err) => return Err(StoreError::Segment(err)),
        };
        let reader = Arc::new(reader);
        self.read
            .readers
            .insert(meta.seg_id, hash, Arc::clone(&reader));
        Ok(reader)
    }

    fn read_block_cached(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
    ) -> Result<Arc<CachedBlock>, StoreError> {
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(cached) = self.read.blocks.get(key, hash) {
            return Ok(cached);
        }
        let block = Arc::new(reader.decode_block_soa(meta)?);
        self.read.blocks.insert(key, hash, Arc::clone(&block));
        Ok(block)
    }

    fn load_key_filter_page(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        page_idx: usize,
    ) -> Result<Arc<Box<[Bloom4096]>>, StoreError> {
        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
        let key = (seg_id, p_u32);
        let hash = hash_seg_u32(seg_id, p_u32);
        if let Some(cached) = self.read.key_filters.get(key, hash) {
            return Ok(cached);
        }
        let filters = Arc::new(reader.read_key_filter_page(page_idx)?);
        self.read
            .key_filters
            .insert(key, hash, Arc::clone(&filters));
        Ok(filters)
    }

    fn load_posting_page(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        kind: PostingSectionKind,
        page_idx: usize,
    ) -> Result<Option<Arc<DecodedPostingPage>>, StoreError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(None);
        };
        let Some(&page_ref) = dir.pages.get(page_idx) else {
            return Ok(None);
        };
        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
        let key = (seg_id, kind as u8, p_u32);
        let hash = hash_seg_kind_page(seg_id, kind as u8, p_u32);
        if let Some(cached) = self.read.posting_pages.get(key, hash) {
            return Ok(Some(cached));
        }
        let page = Arc::new(reader.read_posting_page(kind, page_ref)?);
        self.read.posting_pages.insert(key, hash, Arc::clone(&page));
        Ok(Some(page))
    }

    fn lookup_posting(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        kind: PostingSectionKind,
        target: u64,
    ) -> Result<Option<(Arc<DecodedPostingPage>, PostingEntryRef)>, StoreError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(None);
        };
        let Some(page_idx) = dir.find_page(target) else {
            return Ok(None);
        };
        let Some(page) = self.load_posting_page(seg_id, reader, kind, page_idx)? else {
            return Ok(None);
        };
        let Some(entry) = page.lookup_entry(target) else {
            return Ok(None);
        };
        Ok(Some((page, entry)))
    }

    fn load_ingested_page(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        page_idx: usize,
    ) -> Result<Option<Arc<DecodedIngestedPage>>, StoreError> {
        let Some(dir) = reader.ingested_dir()? else {
            return Ok(None);
        };
        let Some(&page_ref) = dir.pages.get(page_idx) else {
            return Ok(None);
        };
        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
        let key = (seg_id, p_u32);
        let hash = hash_seg_u32(seg_id, p_u32);
        if let Some(cached) = self.read.ingested_pages.get(key, hash) {
            return Ok(Some(cached));
        }
        let page = Arc::new(reader.read_ingested_page(page_ref)?);
        self.read
            .ingested_pages
            .insert(key, hash, Arc::clone(&page));
        Ok(Some(page))
    }

    fn owned_write_options_for(
        &self,
        level: SegmentLevel,
        sync_file: bool,
        sync_parent_dir: bool,
    ) -> Arc<OwnedWriteOptions> {
        let (text_codec, fast_text_codec, zstd_level) = match level {
            SegmentLevel::L0 | SegmentLevel::L1 => (None, false, 1),
            SegmentLevel::L2 => (Some(Arc::from(self.config.text_codec.as_str())), true, 3),
            SegmentLevel::L3 => (Some(Arc::from(self.config.text_codec.as_str())), false, 3),
        };
        Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&self.codecs),
            text_codec,
            fast_text_codec,
            zstd_level,
            shapes: Arc::clone(&self.shapes),
            block_events: self.config.block_events,
            index: self.config.index,
            sync_file,
            sync_parent_dir,
        })
    }

    fn capture_hot_snapshot(&self) -> HotSnapshot {
        if !self.has_hot() {
            return HotSnapshot {
                chunks: Vec::new(),
                min_seq: None,
                max_seq: None,
            };
        }
        let hot = self.write.hot.read();
        let mut chunks = Vec::new();
        let mut min_seq: Option<Sequence> = None;
        let mut max_seq: Option<Sequence> = None;
        for buf in hot.iter() {
            for chunk in buf.chunks() {
                let Some(last_off) = chunk.events.len().checked_sub(1) else {
                    continue;
                };
                let first = chunk.first_seq;
                let last = first.plus(last_off as u64);
                min_seq = Some(min_seq.map_or(first, |m| m.min(first)));
                max_seq = Some(max_seq.map_or(last, |m| m.max(last)));
                chunks.push(WalChunk {
                    first_seq: first,
                    events: Arc::clone(&chunk.events),
                });
            }
        }
        HotSnapshot {
            chunks,
            min_seq,
            max_seq,
        }
    }

    fn row_matches_full(
        &self,
        event: &Event,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
    ) -> bool {
        if let Some(source) = &query.source
            && &event.source != source
        {
            return false;
        }
        if let Some(stream) = &query.stream
            && !stream.holds(event)
        {
            return false;
        }
        if let Some(kind) = &query.kind
            && &event.kind != kind
        {
            return false;
        }
        if let Some(since) = query.since
            && event.at < since
        {
            return false;
        }
        if let Some(until) = query.until
            && event.at > until
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && event.ingested_at < since
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && event.ingested_at > until
        {
            return false;
        }
        if let Some(parent) = query.parent
            && event.parent != Some(parent)
        {
            return false;
        }
        if query.sender.is_some() || plan.raw_text.is_some() {
            return self.row_matches_extracted_parts(
                &event.kind,
                event.version,
                event.payload.as_ref(),
                query.sender,
                plan.raw_text,
                scratch,
                use_bmh,
            );
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn row_matches_extracted_parts(
        &self,
        kind: &Kind,
        version: u16,
        payload: &[u8],
        wanted_sender: Option<i64>,
        raw_text: Option<&str>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
    ) -> bool {
        let prechecked = if let Some(needle) = raw_text
            && (needle.is_ascii() || std::str::from_utf8(payload).is_ok())
        {
            if !matches_text_fast(payload, needle, scratch, use_bmh) {
                return false;
            }
            true
        } else {
            false
        };
        scratch.extracted.clear();
        let mut matched_shape = false;
        for shape in self.shapes.iter() {
            if shape.kind().matches(kind, version) {
                shape.extract(payload, &mut scratch.extracted);
                matched_shape = true;
                break;
            }
        }
        if let Some(sender) = wanted_sender
            && scratch.extracted.sender != Some(sender)
        {
            return false;
        }
        if let Some(needle) = raw_text {
            if !matched_shape && prechecked {
                return true;
            }
            return text_matches_extracted(payload, matched_shape, needle, scratch, use_bmh);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn cached_row_matches(
        &self,
        block: &CachedBlock,
        row: usize,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
        skip_sender_extract: bool,
        check_bounds: bool,
    ) -> bool {
        if check_bounds {
            if let Some(since) = query.since
                && block
                    .times()
                    .get(row)
                    .is_none_or(|&t| t < since.as_millis())
            {
                return false;
            }
            if let Some(until) = query.until
                && block
                    .times()
                    .get(row)
                    .is_none_or(|&t| t > until.as_millis())
            {
                return false;
            }
        }
        if let Some(since) = query.ingested_since
            && block
                .ingested_times()
                .get(row)
                .is_none_or(|&t| t < since.as_millis())
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && block
                .ingested_times()
                .get(row)
                .is_none_or(|&t| t > until.as_millis())
        {
            return false;
        }
        let Some((kind, version)) = block.kind_at(row) else {
            return false;
        };
        if let Some(wanted_kind) = &query.kind
            && kind != wanted_kind
        {
            return false;
        }
        if let Some(parent) = query.parent
            && block.parent_at(row) != Some(parent)
        {
            return false;
        }
        let check_sender = if skip_sender_extract {
            None
        } else {
            query.sender
        };
        if check_sender.is_some() || plan.raw_text.is_some() {
            let Some(payload) = block.payload_at(row) else {
                return false;
            };
            return self.row_matches_extracted_parts(
                kind,
                version,
                payload,
                check_sender,
                plan.raw_text,
                scratch,
                use_bmh,
            );
        }
        true
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_segment_matches(
        &self,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
    ) -> Result<SegmentMatchIds, StoreError> {
        let stream_bid_range = if let Some(stream) = &query.stream {
            let Some(range) = reader.stream_block_id_range(stream)? else {
                return Ok(SegmentMatchIds::Empty);
            };
            Some(range)
        } else {
            None
        };

        let mut row_terms: Vec<(Arc<DecodedPostingPage>, PostingEntryRef, TermOrigin)> = Vec::new();
        let mut block_terms: Vec<(Arc<DecodedPostingPage>, PostingEntryRef)> = Vec::new();

        if let Some(ph) = plan.parent_hash
            && reader.posting_dir(PostingSectionKind::Parents)?.is_some()
        {
            let Some((page, entry)) =
                self.lookup_posting(seg.seg_id, reader, PostingSectionKind::Parents, ph)?
            else {
                return Ok(SegmentMatchIds::Empty);
            };
            if entry.byte_len() == 0 {
                return Ok(SegmentMatchIds::Empty);
            }
            if entry.is_row_level {
                row_terms.push((page, entry, TermOrigin::Parent));
            } else {
                block_terms.push((page, entry));
            }
        }

        if let Some(sh) = plan.sender_hash
            && reader.posting_dir(PostingSectionKind::Senders)?.is_some()
        {
            let Some((page, entry)) =
                self.lookup_posting(seg.seg_id, reader, PostingSectionKind::Senders, sh)?
            else {
                return Ok(SegmentMatchIds::Empty);
            };
            if entry.byte_len() == 0 {
                return Ok(SegmentMatchIds::Empty);
            }
            if entry.is_row_level {
                row_terms.push((page, entry, TermOrigin::Sender));
            } else {
                block_terms.push((page, entry));
            }
        }

        let short_buf;
        let terms: &[u64] = if !plan.fts_terms.as_slice().is_empty() {
            plan.fts_terms.as_slice()
        } else if let Some(short_term) = plan.short_term
            && reader.has_short_text()
        {
            short_buf = [short_term];
            &short_buf
        } else {
            &[]
        };
        if !terms.is_empty() {
            if let Some(fts_dir) = reader.posting_dir(PostingSectionKind::Fts)? {
                let mut uncached: Vec<(usize, u64)> = Vec::new();
                for &term in terms {
                    let Some(page_idx) = fts_dir.find_page(term) else {
                        return Ok(SegmentMatchIds::Empty);
                    };
                    let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
                    let key = (seg.seg_id, PostingSectionKind::Fts as u8, p_u32);
                    let hash = hash_seg_kind_page(seg.seg_id, PostingSectionKind::Fts as u8, p_u32);
                    if let Some(page) = self.read.posting_pages.get(key, hash) {
                        let Some(entry) = page.lookup_entry(term) else {
                            return Ok(SegmentMatchIds::Empty);
                        };
                        if entry.byte_len() == 0 {
                            return Ok(SegmentMatchIds::Empty);
                        }
                        if entry.is_row_level {
                            row_terms.push((page, entry, TermOrigin::Fts));
                        } else {
                            block_terms.push((page, entry));
                        }
                    } else {
                        uncached.push((page_idx, term));
                    }
                }
                if !uncached.is_empty() {
                    uncached.sort_unstable_by_key(|&(page_idx, _)| page_idx);
                    let mut idx = 0usize;
                    while idx < uncached.len() {
                        let page_idx = uncached[idx].0;
                        let Some(page) = self.load_posting_page(
                            seg.seg_id,
                            reader,
                            PostingSectionKind::Fts,
                            page_idx,
                        )?
                        else {
                            return Ok(SegmentMatchIds::Empty);
                        };
                        while idx < uncached.len() && uncached[idx].0 == page_idx {
                            let term = uncached[idx].1;
                            idx += 1;
                            let Some(entry) = page.lookup_entry(term) else {
                                return Ok(SegmentMatchIds::Empty);
                            };
                            if entry.byte_len() == 0 {
                                return Ok(SegmentMatchIds::Empty);
                            }
                            if entry.is_row_level {
                                row_terms.push((Arc::clone(&page), entry, TermOrigin::Fts));
                            } else {
                                block_terms.push((Arc::clone(&page), entry));
                            }
                        }
                    }
                }
            } else if reader.has_short_text() {
                return Ok(SegmentMatchIds::Empty);
            }
        }

        row_terms.sort_unstable_by_key(|(_, entry, _)| entry.byte_len());
        let shift = reader.row_bits();
        let row_mask = (1u32 << shift) - 1;

        let mut docs: Option<Vec<u32>> = None;
        let mut sender_filtered = false;
        for (page, entry, origin) in row_terms {
            if let Some(cur_docs) = &docs
                && cur_docs.len() <= ROW_VERIFY_BMH_THRESHOLD
            {
                break;
            }
            let delta_bytes = page.slice(entry);
            docs = Some(match docs {
                None => {
                    let mut list: Vec<u32> = DeltaIds::new(delta_bytes).collect();
                    if let Some((lo_bid, hi_bid)) = stream_bid_range {
                        slice_u32_range_in_place(
                            &mut list,
                            lo_bid << shift,
                            (hi_bid << shift) | row_mask,
                        );
                    }
                    if list.is_empty() {
                        return Ok(SegmentMatchIds::Empty);
                    }
                    list
                }
                Some(prev) => {
                    intersect_sorted_with_delta_into(&prev, delta_bytes, &mut scratch.ids_a);
                    if scratch.ids_a.is_empty() {
                        return Ok(SegmentMatchIds::Empty);
                    }
                    std::mem::take(&mut scratch.ids_a)
                }
            });
            if origin == TermOrigin::Sender {
                sender_filtered = true;
            }
        }

        let mut blocks: Option<Vec<u32>> = None;
        if !block_terms.is_empty()
            && docs
                .as_ref()
                .is_none_or(|d| d.len() > ROW_VERIFY_BMH_THRESHOLD)
        {
            block_terms.sort_unstable_by_key(|(_, entry)| entry.byte_len());
            for (page, entry) in block_terms {
                let delta_bytes = page.slice(entry);
                blocks = Some(match blocks {
                    None => {
                        let mut list: Vec<u32> = DeltaIds::new(delta_bytes).collect();
                        if let Some((lo_bid, hi_bid)) = stream_bid_range {
                            slice_u32_range_in_place(&mut list, lo_bid, hi_bid);
                        }
                        if list.is_empty() {
                            return Ok(SegmentMatchIds::Empty);
                        }
                        list
                    }
                    Some(prev) => {
                        intersect_sorted_with_delta_into(&prev, delta_bytes, &mut scratch.ids_a);
                        if scratch.ids_a.is_empty() {
                            return Ok(SegmentMatchIds::Empty);
                        }
                        std::mem::take(&mut scratch.ids_a)
                    }
                });
            }
        }

        if let (Some(doc_list), Some(allowed_blocks)) = (&mut docs, &blocks) {
            doc_list.retain(|&doc_id| allowed_blocks.binary_search(&(doc_id >> shift)).is_ok());
            if doc_list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
        }

        let has_ingested_filter = query.ingested_since.is_some() || query.ingested_until.is_some();
        let skip_ingested_by_docs = docs
            .as_ref()
            .is_some_and(|d| d.len() <= INGESTED_INDEX_SKIP_DOCS);
        if has_ingested_filter
            && !skip_ingested_by_docs
            && let Some(dir) = reader.ingested_dir()?
        {
            let since_ms = query.ingested_since.map_or(i64::MIN, Timestamp::as_millis);
            let until_ms = query.ingested_until.map_or(i64::MAX, Timestamp::as_millis);
            let first_page = dir.pages.partition_point(|p| p.last_ts < since_ms);
            let end_page = dir.pages.partition_point(|p| p.first_ts <= until_ms);
            let matching_pages = end_page.saturating_sub(first_page);
            if matching_pages == 0 {
                return Ok(SegmentMatchIds::Empty);
            }
            let skip_by_coverage = docs.is_none()
                && query.limit > 0
                && matching_pages.saturating_mul(4) > dir.pages.len();
            if !skip_by_coverage {
                let mut ing_docs = Vec::new();
                for page_idx in first_page..end_page {
                    if let Some(page) = self.load_ingested_page(seg.seg_id, reader, page_idx)? {
                        page.collect_range(
                            query.ingested_since,
                            query.ingested_until,
                            &mut ing_docs,
                        );
                    }
                }
                if ing_docs.is_empty() {
                    return Ok(SegmentMatchIds::Empty);
                }
                ing_docs.sort_unstable();
                ing_docs.dedup();
                if let Some((lo_bid, hi_bid)) = stream_bid_range {
                    slice_u32_range_in_place(
                        &mut ing_docs,
                        lo_bid << shift,
                        (hi_bid << shift) | row_mask,
                    );
                }
                if let Some(allowed_blocks) = &blocks {
                    ing_docs
                        .retain(|&doc_id| allowed_blocks.binary_search(&(doc_id >> shift)).is_ok());
                }
                if ing_docs.is_empty() {
                    return Ok(SegmentMatchIds::Empty);
                }
                docs = Some(match docs {
                    None => ing_docs,
                    Some(prev) => {
                        intersect_sorted_into(&prev, &ing_docs, &mut scratch.ids_a);
                        if scratch.ids_a.is_empty() {
                            return Ok(SegmentMatchIds::Empty);
                        }
                        std::mem::take(&mut scratch.ids_a)
                    }
                });
            }
        }

        if let Some(doc_list) = docs {
            if doc_list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            return Ok(SegmentMatchIds::ExactDocs {
                docs: doc_list,
                sender_filtered,
            });
        }
        if let Some(block_list) = blocks {
            if block_list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            return Ok(SegmentMatchIds::BlockIds(block_list));
        }
        Ok(SegmentMatchIds::AllBlocks)
    }

    fn visit_query_segment(
        &self,
        seg: &SegmentMeta,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        visit: &mut impl FnMut(StoredEvent) -> bool,
    ) -> Result<bool, StoreError> {
        let reader = self.open_segment(seg)?;
        if let Some(source) = &query.source
            && !reader.has_source(source)
        {
            return Ok(true);
        }
        let wanted_kind_idx = match &query.kind {
            Some(kind) => match reader.kind_index(kind) {
                Some(idx) => Some(idx),
                None => return Ok(true),
            },
            None => None,
        };
        let matched = self.resolve_segment_matches(seg, &reader, query, plan, scratch)?;
        let mut keep_going = true;
        match matched {
            SegmentMatchIds::Empty => {}
            SegmentMatchIds::ExactDocs {
                docs,
                sender_filtered,
            } => {
                keep_going = self.visit_exact_docs(
                    seg,
                    &reader,
                    &docs,
                    sender_filtered,
                    query,
                    wanted_kind_idx,
                    plan,
                    scratch,
                    visit,
                )?;
            }
            SegmentMatchIds::BlockIds(ids) => {
                reader.for_each_block_by_ids(&ids, |meta| -> Result<bool, StoreError> {
                    keep_going = self.visit_candidate_block(
                        seg,
                        &reader,
                        meta,
                        query,
                        wanted_kind_idx,
                        plan,
                        scratch,
                        visit,
                    )?;
                    Ok(keep_going)
                })?;
            }
            SegmentMatchIds::AllBlocks => {
                let cb = |meta: &BlockMeta| -> Result<bool, StoreError> {
                    keep_going = self.visit_candidate_block(
                        seg,
                        &reader,
                        meta,
                        query,
                        wanted_kind_idx,
                        plan,
                        scratch,
                        visit,
                    )?;
                    Ok(keep_going)
                };
                if let Some(sid) = &query.stream {
                    reader.for_each_stream_block(sid, cb)?;
                } else {
                    reader.for_each_all_blocks(cb)?;
                }
            }
        }
        Ok(keep_going)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_exact_docs(
        &self,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        doc_ids: &[u32],
        sender_filtered: bool,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        visit: &mut impl FnMut(StoredEvent) -> bool,
    ) -> Result<bool, StoreError> {
        let use_bmh = doc_ids.len() > ROW_VERIFY_BMH_THRESHOLD;
        let mut i = 0usize;
        while i < doc_ids.len() {
            let (block_id, _) = reader.split_doc_id(doc_ids[i]);
            scratch.row_buf.clear();
            while i < doc_ids.len() {
                let (bid, ridx) = reader.split_doc_id(doc_ids[i]);
                if bid != block_id {
                    break;
                }
                scratch.row_buf.push(ridx);
                i += 1;
            }
            let Some(meta) = reader.block_meta_by_id(block_id)? else {
                continue;
            };
            if let Some(source) = &query.source
                && reader
                    .stream_at(meta.stream_idx)
                    .is_none_or(|stream| &stream.source != source)
            {
                continue;
            }
            if !block_matches_bounds(&meta, query, wanted_kind_idx) {
                continue;
            }
            let hash = hash_seg_u32(seg.seg_id, block_id);
            let mut row_indices = std::mem::take(&mut scratch.row_buf);
            if let Some(hit) = self.read.blocks.get_borrowed((seg.seg_id, block_id), hash)
                && let Some(cached) = hit.get()
            {
                let mut keep_going = true;
                for &ridx in &row_indices {
                    if self.cached_row_matches(
                        cached,
                        ridx,
                        query,
                        plan,
                        scratch,
                        use_bmh,
                        sender_filtered,
                        true,
                    ) && let Some(stored) = cached.materialize_row(ridx)
                        && !visit(stored)
                    {
                        keep_going = false;
                        break;
                    }
                }
                scratch.row_buf = row_indices;
                if !keep_going {
                    return Ok(false);
                }
                continue;
            }
            let keep_going = self.visit_cold_lazy_block(
                seg.seg_id,
                reader,
                &meta,
                hash,
                &mut row_indices,
                query,
                wanted_kind_idx,
                plan,
                sender_filtered,
                scratch,
                visit,
            )?;
            scratch.row_buf = row_indices;
            if !keep_going {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_candidate_block(
        &self,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        meta: &BlockMeta,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        visit: &mut impl FnMut(StoredEvent) -> bool,
    ) -> Result<bool, StoreError> {
        if let Some(source) = &query.source
            && reader
                .stream_at(meta.stream_idx)
                .is_none_or(|stream| &stream.source != source)
        {
            return Ok(true);
        }
        if !block_matches_bounds(meta, query, wanted_kind_idx) {
            return Ok(true);
        }
        let hash = hash_seg_u32(seg.seg_id, meta.block_id);
        if let Some(hit) = self
            .read
            .blocks
            .get_borrowed((seg.seg_id, meta.block_id), hash)
            && let Some(cached) = hit.get()
        {
            return Ok(self.scan_cached_block(cached, query, plan, scratch, visit));
        }
        let mut surviving = std::mem::take(&mut scratch.row_buf);
        surviving.clear();
        surviving.extend(0..meta.event_count as usize);
        let keep_going = self.visit_cold_lazy_block(
            seg.seg_id,
            reader,
            meta,
            hash,
            &mut surviving,
            query,
            wanted_kind_idx,
            plan,
            false,
            scratch,
            visit,
        )?;
        scratch.row_buf = surviving;
        Ok(keep_going)
    }

    fn prune_cold_lazy_block(
        lazy: &mut LazyBlock<'_>,
        surviving: &mut Vec<usize>,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
    ) -> Result<bool, StoreError> {
        if let Some(kid) = wanted_kind_idx {
            lazy.filter_rows_by_kind(kid, surviving)?;
            if surviving.is_empty() {
                return Ok(false);
            }
        }
        if let Some(parent) = query.parent {
            lazy.filter_rows_by_parent(parent, surviving)?;
            if surviving.is_empty() {
                return Ok(false);
            }
        }
        if query.since.is_some() || query.until.is_some() {
            lazy.filter_rows_by_time(ColumnKind::Times, query.since, query.until, surviving)?;
            if surviving.is_empty() {
                return Ok(false);
            }
        }
        if query.ingested_since.is_some() || query.ingested_until.is_some() {
            lazy.filter_rows_by_time(
                ColumnKind::IngestedTimes,
                query.ingested_since,
                query.ingested_until,
                surviving,
            )?;
            if surviving.is_empty() {
                return Ok(false);
            }
        }
        if let Some(needle) = plan.raw_text {
            let matcher = scratch.ensure_matcher(needle).clone();
            if !lazy.text_column_matches(&matcher, &mut scratch.lower)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_cold_lazy_block(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        block_hash: u64,
        surviving: &mut Vec<usize>,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        skip_sender_extract: bool,
        scratch: &mut ScanScratch,
        visit: &mut impl FnMut(StoredEvent) -> bool,
    ) -> Result<bool, StoreError> {
        if surviving.is_empty() {
            return Ok(true);
        }
        let mut lazy = LazyBlock::open(reader, meta)?;
        if !Self::prune_cold_lazy_block(
            &mut lazy,
            surviving,
            query,
            wanted_kind_idx,
            plan,
            scratch,
        )? {
            return Ok(true);
        }

        let use_bmh = surviving.len() > ROW_VERIFY_BMH_THRESHOLD;
        let check_sender = if skip_sender_extract {
            None
        } else {
            query.sender
        };
        let need_extract = check_sender.is_some() || plan.raw_text.is_some();

        if surviving.len() <= SELECTIVE_BYPASS_MAX
            && !self.read.blocks.touch_ghost_admission(block_hash)
        {
            let mut decoded = std::mem::take(&mut scratch.decoded_buf);
            decoded.clear();
            let res = lazy.decode_selected_rows(surviving, &mut decoded);
            if let Err(err) = res {
                scratch.decoded_buf = decoded;
                return Err(StoreError::Segment(err));
            }
            let mut keep_going = true;
            for stored in decoded.drain(..) {
                if (!need_extract
                    || self.row_matches_extracted_parts(
                        &stored.event.kind,
                        stored.event.version,
                        stored.event.payload.as_ref(),
                        check_sender,
                        plan.raw_text,
                        scratch,
                        use_bmh,
                    ))
                    && !visit(stored)
                {
                    keep_going = false;
                    break;
                }
            }
            scratch.decoded_buf = decoded;
            return Ok(keep_going);
        }

        let cached = Arc::new(lazy.into_cached_block()?);
        self.read
            .blocks
            .insert((seg_id, meta.block_id), block_hash, Arc::clone(&cached));
        for &ridx in surviving.iter() {
            if need_extract {
                let Some((kind, version)) = cached.kind_at(ridx) else {
                    continue;
                };
                let Some(payload) = cached.payload_at(ridx) else {
                    continue;
                };
                if !self.row_matches_extracted_parts(
                    kind,
                    version,
                    payload,
                    check_sender,
                    plan.raw_text,
                    scratch,
                    use_bmh,
                ) {
                    continue;
                }
            }
            if let Some(stored) = cached.materialize_row(ridx)
                && !visit(stored)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn scan_cached_block(
        &self,
        block: &CachedBlock,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        visit: &mut impl FnMut(StoredEvent) -> bool,
    ) -> bool {
        let times = block.times();
        let lo = query
            .since
            .map_or(0, |since| times.partition_point(|&t| t < since.as_millis()));
        let hi = query.until.map_or(times.len(), |until| {
            times.partition_point(|&t| t <= until.as_millis())
        });
        if lo >= hi {
            return true;
        }
        let use_bmh = hi - lo > ROW_VERIFY_BMH_THRESHOLD;
        if let Some(needle) = plan.raw_text
            && use_bmh
        {
            let matcher = scratch.ensure_matcher(needle).clone();
            if matcher.supports_byte_offset() {
                let slab = block.payload_slab();
                let end_byte = block.payload_offset(hi).min(slab.len());
                let mut row = lo;
                while row < hi {
                    let start_byte = block.payload_offset(row);
                    if start_byte >= end_byte {
                        break;
                    }
                    let Some(rel) = matcher.find_byte_offset(&slab[start_byte..end_byte]) else {
                        break;
                    };
                    let hit_row = block.row_for_payload_offset(row, hi, start_byte + rel);
                    if self.cached_row_matches(
                        block, hit_row, query, plan, scratch, true, false, false,
                    ) && let Some(stored) = block.materialize_row(hit_row)
                        && !visit(stored)
                    {
                        return false;
                    }
                    row = hit_row + 1;
                }
                return true;
            }
        }
        for row in lo..hi {
            if self.cached_row_matches(block, row, query, plan, scratch, use_bmh, false, false)
                && let Some(stored) = block.materialize_row(row)
                && !visit(stored)
            {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_query_entries(
        &self,
        entries: &[Arc<SegmentEntry>],
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        hot_min_seq: Option<Sequence>,
        dedup_against_overlap: bool,
        overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
        emitted: &mut usize,
        stopped: &mut bool,
        scratch: &mut ScanScratch,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        for entry in entries {
            if *stopped || *emitted >= limit {
                return Ok(());
            }
            let mut emit = |stored: StoredEvent| {
                if dedup_against_overlap
                    && !overlap_seen.is_empty()
                    && overlap_seen.contains(&stored.sequence)
                {
                    return true;
                }
                if !dedup_against_overlap && hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    overlap_seen.insert(stored.sequence);
                }
                *emitted += 1;
                if !visit(&stored) {
                    *stopped = true;
                    return false;
                }
                *emitted < limit
            };
            self.visit_query_segment(&entry.meta, query, plan, scratch, &mut emit)
                .map_err(|error| to_storage_err("query segment", error))?;
        }
        Ok(())
    }

    fn query_segment_slice(
        &self,
        hits: &[Arc<SegmentEntry>],
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), StorageError> {
        if hits.is_empty() || out.len() >= limit {
            return Ok(());
        }
        let cold_misses = if hits.len() >= PARALLEL_COLD_SEG_THRESHOLD {
            hits.iter()
                .take(32)
                .filter(|entry| {
                    let seg_id = entry.meta.seg_id;
                    self.read
                        .readers
                        .get_borrowed(seg_id, hash_seg_id(seg_id))
                        .is_none()
                })
                .count()
        } else {
            0
        };
        let workers = crate::pool::effective_threads(8);
        if workers > 1
            && hits.len() >= PARALLEL_COLD_SEG_THRESHOLD
            && cold_misses >= PARALLEL_COLD_MISS_THRESHOLD
        {
            return self.query_segment_slice_parallel(hits, query, plan, limit, workers, out);
        }
        let mut scratch = ScanScratch::new();
        for entry in hits {
            if out.len() >= limit {
                break;
            }
            let mut emit = |stored: StoredEvent| {
                out.push(stored);
                out.len() < limit
            };
            self.visit_query_segment(&entry.meta, query, plan, &mut scratch, &mut emit)
                .map_err(|error| to_storage_err("query segment", error))?;
        }
        Ok(())
    }

    fn query_segment_slice_parallel(
        &self,
        hits: &[Arc<SegmentEntry>],
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        workers: usize,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), StorageError> {
        let spawn_workers = workers.min(hits.len());
        let next_idx = AtomicUsize::new(0);
        let found_budget = AtomicUsize::new(out.len());
        let mut parts: Vec<Result<Vec<StoredEvent>, StoreError>> =
            Vec::with_capacity(spawn_workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(spawn_workers);
            for _ in 0..spawn_workers {
                let next_ref = &next_idx;
                let budget_ref = &found_budget;
                handles.push(
                    scope.spawn(move || -> Result<Vec<StoredEvent>, StoreError> {
                        let mut scratch = ScanScratch::new();
                        let mut local = Vec::new();
                        loop {
                            let cur_found = budget_ref.load(Ordering::Relaxed);
                            if cur_found >= limit {
                                break;
                            }
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= hits.len() {
                                break;
                            }
                            let remaining = limit.saturating_sub(cur_found);
                            let before = local.len();
                            let seg_cap = before.saturating_add(remaining);
                            let mut emit = |stored: StoredEvent| {
                                local.push(stored);
                                local.len() < seg_cap
                            };
                            self.visit_query_segment(
                                &hits[idx].meta,
                                query,
                                plan,
                                &mut scratch,
                                &mut emit,
                            )?;
                            let added = local.len() - before;
                            if added > 0 {
                                budget_ref.fetch_add(added, Ordering::Relaxed);
                            }
                        }
                        Ok(local)
                    }),
                );
            }
            for handle in handles {
                match handle.join() {
                    Ok(part) => parts.push(part),
                    Err(_) => parts.push(Err(StoreError::Io(io::Error::other(
                        "query worker panicked",
                    )))),
                }
            }
        });
        for part_res in parts {
            let part = part_res.map_err(|error| to_storage_err("query segment", error))?;
            out.extend(part);
        }
        Ok(())
    }

    fn visit_after_strict_windows(
        &self,
        catalog: &LiveCatalog,
        hot_snap: &HotSnapshot,
        min_wanted: Sequence,
        global_max: Sequence,
        limit: usize,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let mut cursor_min = min_wanted;
        let mut remaining = limit;
        let mut span = (remaining as u64).clamp(256, REPLAY_WINDOW_INITIAL_MAX);
        while remaining > 0 && cursor_min <= global_max {
            let window_hi = Sequence::new(
                NonZeroU64::new(
                    cursor_min
                        .get()
                        .saturating_add(span - 1)
                        .min(global_max.get()),
                )
                .unwrap_or(NonZeroU64::MIN),
            );
            let window_rows =
                self.replay_strict_window(catalog, hot_snap, cursor_min, window_hi, remaining)?;
            for stored in &window_rows {
                remaining -= 1;
                if !visit(stored) || remaining == 0 {
                    return Ok(());
                }
            }
            if window_hi >= global_max {
                break;
            }
            cursor_min = window_hi.plus(1);
            if window_rows.is_empty() {
                span = span.saturating_mul(4).min(1 << 24);
            } else {
                span = (remaining as u64).clamp(256, 65_536);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn visit_after_segment_order(
        &self,
        catalog: &LiveCatalog,
        hot_snap: &HotSnapshot,
        min_wanted: Sequence,
        global_max: Sequence,
        limit: usize,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let hot_min_seq = hot_snap.min_seq;
        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut emitted = 0usize;
        let mut stopped = false;
        let mut scan_err: Option<StorageError> = None;
        let mut raw_buf = Vec::new();
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        let mut tmp: Vec<StoredEvent> = Vec::new();
        let mut cold_batch: Vec<BlockMeta> = Vec::new();

        catalog.for_each_segment_ge_seq(min_wanted.get(), |entry| {
            if stopped || emitted >= limit {
                return false;
            }
            let seg = &entry.meta;
            if seg.min_seq > global_max {
                return true;
            }
            let reader = match self.open_segment(seg) {
                Ok(r) => r,
                Err(error) => {
                    scan_err = Some(to_storage_err("open segment", error));
                    return false;
                }
            };
            let blocks = match reader.blocks_in_sequence_range(min_wanted, global_max) {
                Ok(b) => b,
                Err(error) => {
                    scan_err = Some(to_storage_err("read sequence map", error));
                    return false;
                }
            };
            cold_batch.clear();
            for block in blocks {
                let hash = hash_seg_u32(seg.seg_id, block.block_id);
                if let Some(hit) = self
                    .read
                    .blocks
                    .get_borrowed((seg.seg_id, block.block_id), hash)
                    && let Some(cached) = hit.get()
                {
                    if !cold_batch.is_empty() {
                        if let Err(err) = reader.for_each_block_coalesced(
                            &cold_batch,
                            COALESCE_GAP_BYTES,
                            COALESCE_MAX_SPAN_BYTES,
                            &mut raw_buf,
                            &mut cols,
                            &mut tmp,
                            |meta, decoded| -> Result<bool, SegmentError> {
                                Ok(emit_stream_block_rows(
                                    meta,
                                    decoded,
                                    min_wanted,
                                    global_max,
                                    hot_min_seq,
                                    &mut overlap_seen,
                                    &mut emitted,
                                    limit,
                                    &mut stopped,
                                    visit,
                                ))
                            },
                        ) {
                            scan_err = Some(to_storage_err("read segment block", err));
                            return false;
                        }
                        cold_batch.clear();
                        if stopped || emitted >= limit {
                            return false;
                        }
                    }
                    if !emit_cached_block_seq_range(
                        cached,
                        &block,
                        min_wanted,
                        global_max,
                        hot_min_seq,
                        &mut overlap_seen,
                        &mut emitted,
                        limit,
                        &mut stopped,
                        visit,
                    ) {
                        return false;
                    }
                } else {
                    cold_batch.push(block);
                }
            }
            if !cold_batch.is_empty() {
                if let Err(err) = reader.for_each_block_coalesced(
                    &cold_batch,
                    COALESCE_GAP_BYTES,
                    COALESCE_MAX_SPAN_BYTES,
                    &mut raw_buf,
                    &mut cols,
                    &mut tmp,
                    |meta, decoded| -> Result<bool, SegmentError> {
                        Ok(emit_stream_block_rows(
                            meta,
                            decoded,
                            min_wanted,
                            global_max,
                            hot_min_seq,
                            &mut overlap_seen,
                            &mut emitted,
                            limit,
                            &mut stopped,
                            visit,
                        ))
                    },
                ) {
                    scan_err = Some(to_storage_err("read segment block", err));
                    return false;
                }
                cold_batch.clear();
            }
            !stopped && emitted < limit
        });
        if let Some(err) = scan_err {
            return Err(err);
        }
        if stopped || emitted >= limit {
            return Ok(());
        }
        hot_snap.for_each_entry_from(min_wanted, |sequence, event| {
            if sequence > global_max {
                return false;
            }
            if overlap_seen.contains(&sequence) {
                return true;
            }
            let stored = StoredEvent {
                sequence,
                event: event.clone(),
            };
            emitted += 1;
            visit(&stored) && emitted < limit
        });
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn replay_strict_window(
        &self,
        catalog: &LiveCatalog,
        hot_snap: &HotSnapshot,
        min_wanted: Sequence,
        window_hi: Sequence,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut seg_tasks: Vec<(SegmentId, Arc<SegmentReader>, Vec<BlockMeta>)> = Vec::new();
        let mut total_blocks = 0usize;
        let mut scan_err: Option<StorageError> = None;
        catalog.for_each_segment_ge_seq(min_wanted.get(), |entry| {
            let seg = &entry.meta;
            if seg.min_seq > window_hi {
                return true;
            }
            let reader = match self.open_segment(seg) {
                Ok(r) => r,
                Err(error) => {
                    scan_err = Some(to_storage_err("open segment", error));
                    return false;
                }
            };
            let blocks = match reader.blocks_in_sequence_range(min_wanted, window_hi) {
                Ok(b) => b,
                Err(error) => {
                    scan_err = Some(to_storage_err("read sequence map", error));
                    return false;
                }
            };
            if !blocks.is_empty() {
                total_blocks = total_blocks.saturating_add(blocks.len());
                seg_tasks.push((seg.seg_id, reader, blocks));
            }
            true
        });
        if let Some(err) = scan_err {
            return Err(err);
        }

        let workers = crate::pool::effective_threads(16);
        let mut out = Vec::with_capacity(limit.min(65_536));

        if workers <= 1 || seg_tasks.len() < 2 || total_blocks < 8 {
            let mut raw_buf = Vec::new();
            let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
            let mut tmp = Vec::new();
            for (seg_id, reader, blocks) in &seg_tasks {
                collect_strict_segment_blocks(
                    &self.read.blocks,
                    *seg_id,
                    reader,
                    blocks,
                    min_wanted,
                    window_hi,
                    &mut raw_buf,
                    &mut cols,
                    &mut tmp,
                    &mut out,
                )
                .map_err(|error| to_storage_err("read segment block", error))?;
            }
        } else {
            let spawn_workers = workers.min(seg_tasks.len());
            let next_seg = AtomicUsize::new(0);
            let mut parts: Vec<Result<Vec<StoredEvent>, SegmentError>> =
                Vec::with_capacity(spawn_workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(spawn_workers);
                for _ in 0..spawn_workers {
                    let tasks_ref = &seg_tasks;
                    let next_ref = &next_seg;
                    let blocks_cache = &self.read.blocks;
                    handles.push(
                        scope.spawn(move || -> Result<Vec<StoredEvent>, SegmentError> {
                            let mut raw_buf = Vec::new();
                            let mut cols: [Vec<u8>; COLUMN_COUNT] =
                                std::array::from_fn(|_| Vec::new());
                            let mut tmp = Vec::new();
                            let mut part =
                                Vec::with_capacity(limit.min(32_768) / spawn_workers + 64);
                            loop {
                                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= tasks_ref.len() {
                                    break;
                                }
                                let (seg_id, reader, blocks) = &tasks_ref[idx];
                                collect_strict_segment_blocks(
                                    blocks_cache,
                                    *seg_id,
                                    reader,
                                    blocks,
                                    min_wanted,
                                    window_hi,
                                    &mut raw_buf,
                                    &mut cols,
                                    &mut tmp,
                                    &mut part,
                                )?;
                            }
                            Ok(part)
                        }),
                    );
                }
                for handle in handles {
                    match handle.join() {
                        Ok(res) => parts.push(res),
                        Err(_) => parts.push(Err(SegmentError::Io(io::Error::other(
                            "replay worker panicked",
                        )))),
                    }
                }
            });
            for part_res in parts {
                let part = part_res.map_err(|error| to_storage_err("read segment block", error))?;
                out.extend(part);
            }
        }

        hot_snap.for_each_entry_from(min_wanted, |sequence, event| {
            if sequence <= window_hi {
                out.push(StoredEvent {
                    sequence,
                    event: event.clone(),
                });
            }
            sequence <= window_hi
        });

        out.sort_unstable_by_key(|entry| entry.sequence);
        out.dedup_by_key(|entry| entry.sequence);
        out.truncate(limit);
        Ok(out)
    }

    fn visit_latest_single_segment(
        &self,
        seg: &SegmentMeta,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: usize,
        mut visit: impl FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        if before.is_some_and(|cursor| seg.earliest_at > cursor.at) {
            return Ok(());
        }
        let seg_hash = hash_seg_id(seg.seg_id);
        let owned_reader;
        let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
        let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(|h| h.get()) {
            r
        } else {
            owned_reader = self
                .open_segment(seg)
                .map_err(|error| to_storage_err("open segment", error))?;
            owned_reader.as_ref()
        };

        let mut emitted = 0usize;
        reader
            .for_each_stream_block_rev(stream, |block| -> Result<bool, StoreError> {
                if before.is_some_and(|cursor| block.earliest_at > cursor.at) {
                    return Ok(true);
                }
                let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                let owned_block;
                let block_hit = self
                    .read
                    .blocks
                    .get_borrowed((seg.seg_id, block.block_id), bhash);
                let cached: &CachedBlock = if let Some(b) = block_hit.as_ref().and_then(|h| h.get())
                {
                    b
                } else {
                    owned_block = self.read_block_cached(seg.seg_id, reader, block)?;
                    owned_block.as_ref()
                };
                let end = before.map_or(cached.len(), |cursor| {
                    cached.partition_point_cursor_lt(cursor)
                });
                let take_count = (limit - emitted).min(end);
                for row in (end - take_count..end).rev() {
                    if let Some(stored) = cached.materialize_row(row) {
                        emitted += 1;
                        if !visit(&stored) || emitted >= limit {
                            return Ok(false);
                        }
                    }
                }
                Ok(emitted < limit)
            })
            .map_err(|error| to_storage_err("read stream blocks", error))?;
        Ok(())
    }

    fn open_latest_seg_cursor(
        &self,
        seg: &SegmentMeta,
        stream: &StreamId,
        before: Option<Cursor>,
    ) -> Result<Option<(OpenSegCursor, Cursor)>, StorageError> {
        let reader = self
            .open_segment(seg)
            .map_err(|error| to_storage_err("open segment", error))?;
        let blocks = reader
            .blocks_for_stream(stream)
            .map_err(|error| to_storage_err("read stream blocks", error))?;
        if blocks.is_empty() {
            return Ok(None);
        }
        let next_block_rev = blocks.len();
        let mut cursor = OpenSegCursor {
            seg_id: seg.seg_id,
            reader,
            blocks,
            next_block_rev,
            cur_block: None,
            cur_row: 0,
        };
        let Some(first_cursor) = cursor.advance(self, before)? else {
            return Ok(None);
        };
        Ok(Some((cursor, first_cursor)))
    }

    fn take_matching_standby(&self, expected_wal_id: u64) -> Option<StandbyWal> {
        let (matched, stale) = {
            let mut state = self.write.standby_slot.lock();
            if state
                .ready
                .as_ref()
                .is_some_and(|s| s.expected_wal_id() == expected_wal_id)
            {
                (state.ready.take(), None)
            } else {
                (None, state.ready.take())
            }
        };
        drop(stale);
        matched
    }

    fn maybe_prepare_standby(&self, wal_dir: &Path, next_id: u64) {
        let (discarded, old_worker, should_spawn) = {
            let mut state = self.write.standby_slot.lock();
            let discarded = if state
                .ready
                .as_ref()
                .is_some_and(|s| s.expected_wal_id() != next_id)
            {
                state.ready.take()
            } else {
                None
            };
            if state.ready.is_none() && !state.inflight {
                state.inflight = true;
                (discarded, state.worker.take(), true)
            } else {
                (discarded, None, false)
            }
        };
        drop(discarded);
        if let Some(handle) = old_worker {
            let _ = handle.join();
        }
        if !should_spawn {
            return;
        }
        let slot = Arc::clone(&self.write.standby_slot);
        let dir = wal_dir.to_path_buf();
        match std::thread::Builder::new()
            .name("enola-wal-standby".to_owned())
            .spawn(move || {
                let prepared = StandbyWal::prepare(&dir, next_id).ok();
                let mut state = slot.lock();
                state.inflight = false;
                if let Some(standby) = prepared
                    && state.ready.is_none()
                {
                    state.ready = Some(standby);
                }
            }) {
            Ok(handle) => {
                self.write.standby_slot.lock().worker = Some(handle);
            }
            Err(_) => {
                self.write.standby_slot.lock().inflight = false;
            }
        }
    }

    fn append_committed_chunks(
        &self,
        chunks: &[&PreEncodedChunk],
        event_batches: Vec<Arc<Vec<Event>>>,
    ) -> Result<Sequence, StorageError> {
        let total_added: usize = event_batches.iter().map(|b| b.len()).sum();
        let Some(last_off) = total_added.checked_sub(1) else {
            return Ok(self.load_last_seq().unwrap_or(Sequence::FIRST));
        };

        let (first, arm_standby) = {
            let mut wal = self.write.wal.lock();
            let first = self
                .load_last_seq()
                .map_or(Sequence::FIRST, |seq| seq.plus(1));
            let wal_size = wal
                .append_vectored(first, chunks)
                .map_err(|error| to_storage_err("append wal batch", error))?;
            let wal_id = wal.wal_id();
            let wal_path = wal.path().to_path_buf();
            let last = first.plus(last_off as u64);

            {
                let mut hot = self.write.hot.write();
                let append_to_back = hot
                    .back()
                    .is_some_and(|back| back.wal_id == wal_id && back.frozen.is_none());
                if !append_to_back {
                    hot.push_back(WalBuffer {
                        wal_id,
                        path: wal_path,
                        event_count: 0,
                        chunks: Vec::with_capacity(event_batches.len()),
                        frozen: None,
                    });
                }
                if let Some(back) = hot.back_mut() {
                    let mut cursor = first;
                    for batch in event_batches {
                        let len = batch.len();
                        if len == 0 {
                            continue;
                        }
                        back.chunks.push(WalChunk {
                            first_seq: cursor,
                            events: batch,
                        });
                        back.event_count = back.event_count.saturating_add(len);
                        cursor = cursor.plus(len as u64);
                    }
                }
                self.write
                    .hot_events
                    .fetch_add(total_added, Ordering::Release);
            }
            self.write.last_seq.store(last.get(), Ordering::Release);

            let mut arm_standby = None;
            if wal_size >= self.config.wal_rotate_bytes {
                let next_id = wal.wal_id().saturating_add(1);
                let standby = self.take_matching_standby(next_id);
                if let Err(error) = wal.rotate_with_standby(standby) {
                    self.health_errors.lock().last_seal = Some(format!("rotate wal file: {error}"));
                }
            } else if wal_size >= self.config.wal_rotate_bytes / 2 {
                arm_standby = Some((wal.dir().to_path_buf(), wal.wal_id().saturating_add(1)));
            }
            (first, arm_standby)
        };

        if let Some((wal_dir, next_id)) = arm_standby {
            self.maybe_prepare_standby(&wal_dir, next_id);
        }
        Ok(first)
    }

    fn append_leader_drain(
        &self,
        mut leader_guard: LeaderGuard<'_>,
        leader_chunk: &PreEncodedChunk,
        leader_events: Arc<Vec<Event>>,
    ) -> Result<Sequence, StorageError> {
        let leader_res = self.append_committed_chunks(&[leader_chunk], vec![leader_events]);
        let max_batch_bytes = MAX_GROUP_COMMIT_BYTES.min(MAX_FRAME_BYTES);
        let mut rounds = 0usize;
        loop {
            let drained: Vec<Arc<(Mutex<GroupCommitWaiter>, Condvar)>> = {
                let mut gc = self.write.group_commit.lock();
                if gc.waiters.is_empty() {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    return leader_res;
                }
                if rounds >= MAX_LEADER_DRAIN_ROUNDS {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    let handoff_waiters: Vec<_> = gc.waiters.drain(..).collect();
                    drop(gc);
                    for waiter in handoff_waiters {
                        let mut guard = waiter.0.lock();
                        guard.handoff = true;
                        guard.done = true;
                        waiter.1.notify_one();
                    }
                    return leader_res;
                }
                let mut batch = Vec::new();
                let mut bytes = FRAME_BATCH_META_BYTES;
                let mut total_events = 0u64;
                while let Some(front) = gc.waiters.front() {
                    let (entry_bytes, entry_events) = {
                        let g = front.0.lock();
                        (
                            g.wire_bytes,
                            u64::from(g.pre_encoded.as_ref().map_or(0, |c| c.event_count)),
                        )
                    };
                    if !batch.is_empty()
                        && (bytes.saturating_add(entry_bytes) > max_batch_bytes
                            || total_events.saturating_add(entry_events) > u64::from(u32::MAX))
                    {
                        break;
                    }
                    if let Some(item) = gc.waiters.pop_front() {
                        bytes = bytes.saturating_add(entry_bytes);
                        total_events = total_events.saturating_add(entry_events);
                        batch.push(item);
                    }
                }
                batch
            };
            rounds += 1;
            let mut drained_guard = DrainedWaitersGuard { waiters: drained };
            let mut pre_chunks: Vec<PreEncodedChunk> =
                Vec::with_capacity(drained_guard.waiters.len());
            let mut event_arcs: Vec<Arc<Vec<Event>>> =
                Vec::with_capacity(drained_guard.waiters.len());
            let mut offsets: Vec<u64> = Vec::with_capacity(drained_guard.waiters.len());
            let mut running_offset = 0u64;
            for waiter in &drained_guard.waiters {
                let mut guard = waiter.0.lock();
                offsets.push(running_offset);
                if let (Some(chunk), Some(events)) = (guard.pre_encoded.take(), guard.events.take())
                {
                    running_offset = running_offset.saturating_add(events.len() as u64);
                    pre_chunks.push(chunk);
                    event_arcs.push(events);
                }
            }
            let chunk_refs: Vec<&PreEncodedChunk> = pre_chunks.iter().collect();
            let batch_res = self.append_committed_chunks(&chunk_refs, event_arcs);
            for (waiter, offset) in std::mem::take(&mut drained_guard.waiters)
                .into_iter()
                .zip(offsets)
            {
                let mut guard = waiter.0.lock();
                guard.result = Some(match &batch_res {
                    Ok(first) => Ok(first.plus(offset)),
                    Err(err) => Err(StorageError::Failed {
                        action: "group commit wal",
                        source: Box::new(io::Error::other(err.to_string())),
                    }),
                });
                guard.done = true;
                waiter.1.notify_one();
            }
        }
    }

    fn append_shared_impl(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        let full_partition =
            self.config.partition.bucket_start == 0 && self.config.partition.bucket_end == u8::MAX;
        if !full_partition {
            for event in events.iter() {
                let bucket = stream_bucket_parts(event.source.as_ref(), event.stream.as_ref());
                if !self.config.partition.contains_bucket(bucket) {
                    return Err(to_storage_err(
                        "check event partition",
                        StoreError::WrongPartition {
                            stream: StreamId::of(event),
                            bucket,
                            partition_id: self.config.partition.partition_id,
                        },
                    ));
                }
            }
        }

        let pre_encoded = pre_encode_events(&events)
            .map_err(|error| to_storage_err("encode wal batch", error))?;
        let wire_bytes = pre_encoded.bytes.len();
        let mut pre_encoded_opt = Some(pre_encoded);
        let mut events_opt = Some(events);
        loop {
            let (waiter, leader_guard) = {
                let mut gc = self.write.group_commit.lock();
                if gc.leader_active {
                    let entry = Arc::new((
                        Mutex::new(GroupCommitWaiter {
                            pre_encoded: pre_encoded_opt.take(),
                            events: events_opt.take(),
                            wire_bytes,
                            result: None,
                            handoff: false,
                            done: false,
                        }),
                        Condvar::new(),
                    ));
                    gc.waiters.push_back(Arc::clone(&entry));
                    (Some(entry), None)
                } else {
                    gc.leader_active = true;
                    (
                        None,
                        Some(LeaderGuard {
                            queue: &self.write.group_commit,
                            active: true,
                        }),
                    )
                }
            };

            if let Some(entry) = waiter {
                let mut guard = entry.0.lock();
                while !guard.done {
                    entry.1.wait(&mut guard);
                }
                if guard.handoff {
                    pre_encoded_opt = guard.pre_encoded.take();
                    events_opt = guard.events.take();
                    continue;
                }
                return guard.result.take().unwrap_or_else(|| {
                    Err(StorageError::Failed {
                        action: "group commit wal",
                        source: Box::new(io::Error::other("missing group commit result")),
                    })
                });
            }

            let Some(leader_guard) = leader_guard else {
                continue;
            };
            let (Some(chunk), Some(shared_events)) = (pre_encoded_opt.take(), events_opt.take())
            else {
                return Err(StorageError::Failed {
                    action: "group commit wal",
                    source: Box::new(io::Error::other("missing pre-encoded wal batch")),
                });
            };
            return self.append_leader_drain(leader_guard, &chunk, shared_events);
        }
    }
}

impl JournalWriter for Store {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        self.append_shared_impl(Arc::new(events.to_vec()))
    }

    fn append_shared(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        self.append_shared_impl(events)
    }

    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.load_last_seq())
    }
}

impl JournalReader for Store {
    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.load_last_seq())
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let min_wanted = position.map_or(Sequence::FIRST, |seq| seq.plus(1));
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let global_max = match (catalog.max_seq(), hot_snap.max_seq) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return Ok(Vec::new()),
        };
        if min_wanted > global_max {
            return Ok(Vec::new());
        }
        let remaining_span = global_max
            .get()
            .saturating_sub(min_wanted.get())
            .saturating_add(1);
        let cap = limit.get();
        let limit_u64 = u64::try_from(cap).unwrap_or(u64::MAX);
        if order == ReplayOrder::SegmentOrder
            && limit_u64 >= remaining_span
            && remaining_span <= 1_000_000
        {
            return self.replay_strict_window(&catalog, &hot_snap, min_wanted, global_max, cap);
        }
        let mut out = Vec::with_capacity(cap.min(65_536));
        let mut cursor_min = min_wanted;
        let mut remaining = cap;
        let mut span = (remaining as u64).clamp(256, REPLAY_WINDOW_INITIAL_MAX);
        while remaining > 0 && cursor_min <= global_max {
            let window_hi = Sequence::new(
                NonZeroU64::new(
                    cursor_min
                        .get()
                        .saturating_add(span - 1)
                        .min(global_max.get()),
                )
                .unwrap_or(NonZeroU64::MIN),
            );
            let window_rows =
                self.replay_strict_window(&catalog, &hot_snap, cursor_min, window_hi, remaining)?;
            let count = window_rows.len();
            if out.is_empty() && count == remaining {
                return Ok(window_rows);
            }
            remaining = remaining.saturating_sub(count);
            out.extend(window_rows);
            if window_hi >= global_max {
                break;
            }
            cursor_min = window_hi.plus(1);
            if count == 0 {
                span = span.saturating_mul(4).min(1 << 24);
            } else {
                span = (remaining as u64).clamp(256, 65_536);
            }
        }
        Ok(out)
    }

    fn visit_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let min_wanted = position.map_or(Sequence::FIRST, |seq| seq.plus(1));
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let global_max = match (catalog.max_seq(), hot_snap.max_seq) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return Ok(()),
        };
        if min_wanted > global_max {
            return Ok(());
        }
        let remaining_span = global_max
            .get()
            .saturating_sub(min_wanted.get())
            .saturating_add(1);
        let limit_u64 = u64::try_from(limit.get()).unwrap_or(u64::MAX);
        if order == ReplayOrder::SegmentOrder && limit_u64 >= remaining_span {
            return self.visit_after_segment_order(
                &catalog,
                &hot_snap,
                min_wanted,
                global_max,
                limit.get(),
                visit,
            );
        }
        self.visit_after_strict_windows(
            &catalog,
            &hot_snap,
            min_wanted,
            global_max,
            limit.get(),
            visit,
        )
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut found = Vec::with_capacity(limit.get().min(1_024));
        self.visit_latest(stream, before, limit, &mut |stored| {
            found.push(stored.clone());
            true
        })?;
        Ok(found)
    }

    #[allow(clippy::too_many_lines)]
    fn visit_latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let cap = limit.get();
        let bucket = stream_bucket(stream);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        if hot_snap.is_empty()
            && let Some(only) = catalog.single_bucket_segment(bucket)
        {
            if !only.may_contain_source(&stream.source) {
                return Ok(());
            }
            return self.visit_latest_single_segment(&only.meta, stream, before, cap, visit);
        }

        let mut hot_rows: Vec<(Cursor, usize, usize)> = Vec::new();
        for (c_idx, chunk) in hot_snap.chunks.iter().enumerate() {
            for (r_idx, event) in chunk.events.iter().enumerate() {
                if stream.holds(event) {
                    let cursor = Cursor {
                        at: event.at,
                        sequence: chunk.first_seq.plus(r_idx as u64),
                    };
                    if before.is_none_or(|b| cursor < b) {
                        hot_rows.push((cursor, c_idx, r_idx));
                    }
                }
            }
        }
        if hot_rows.len() > 1 {
            hot_rows.sort_unstable_by_key(|&(cursor, _, _)| Reverse(cursor));
        }
        hot_rows.truncate(cap);
        let mut hot_pos = 0usize;

        let mut unopened: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.for_each_bucket_segment(bucket, |entry| {
            if entry.may_contain_source(&stream.source)
                && before.is_none_or(|b| entry.meta.earliest_at <= b.at)
            {
                unopened.push(Arc::clone(entry));
            }
            true
        });
        unopened.sort_unstable_by(|a, b| {
            b.meta
                .latest_at
                .cmp(&a.meta.latest_at)
                .then_with(|| b.meta.max_seq.cmp(&a.meta.max_seq))
        });

        let mut heap: BinaryHeap<LatestHeapItem> = BinaryHeap::new();
        if let Some(&(first_hot, _, _)) = hot_rows.first() {
            heap.push(LatestHeapItem {
                cursor: first_hot,
                source: LatestSource::Hot,
            });
        }

        let mut open_segs: Vec<OpenSegCursor> = Vec::new();
        let mut next_unopened = 0usize;
        let mut emitted = 0usize;
        let mut last_emitted_seq: Option<Sequence> = None;

        loop {
            while next_unopened < unopened.len() {
                let should_open = match heap.peek() {
                    None => true,
                    Some(top) => unopened[next_unopened].meta.latest_at >= top.cursor.at,
                };
                if !should_open {
                    break;
                }
                let entry = &unopened[next_unopened];
                next_unopened += 1;
                if let Some((seg_cursor, first_cursor)) =
                    self.open_latest_seg_cursor(&entry.meta, stream, before)?
                {
                    let seg_slot = open_segs.len();
                    open_segs.push(seg_cursor);
                    heap.push(LatestHeapItem {
                        cursor: first_cursor,
                        source: LatestSource::Segment(seg_slot),
                    });
                }
            }

            let Some(top) = heap.pop() else {
                break;
            };
            let is_dup = last_emitted_seq == Some(top.cursor.sequence);
            match top.source {
                LatestSource::Hot => {
                    if !is_dup {
                        let (_, c_idx, r_idx) = hot_rows[hot_pos];
                        let stored = StoredEvent {
                            sequence: top.cursor.sequence,
                            event: hot_snap.chunks[c_idx].events[r_idx].clone(),
                        };
                        last_emitted_seq = Some(top.cursor.sequence);
                        emitted += 1;
                        if !visit(&stored) || emitted >= cap {
                            return Ok(());
                        }
                    }
                    hot_pos += 1;
                    if let Some(&(next_cursor, _, _)) = hot_rows.get(hot_pos) {
                        heap.push(LatestHeapItem {
                            cursor: next_cursor,
                            source: LatestSource::Hot,
                        });
                    }
                }
                LatestSource::Segment(seg_slot) => {
                    if !is_dup && let Some(stored) = open_segs[seg_slot].materialize_current() {
                        last_emitted_seq = Some(top.cursor.sequence);
                        emitted += 1;
                        if !visit(&stored) || emitted >= cap {
                            return Ok(());
                        }
                    }
                    if let Some(next_cursor) = open_segs[seg_slot].advance(self, before)? {
                        heap.push(LatestHeapItem {
                            cursor: next_cursor,
                            source: LatestSource::Segment(seg_slot),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        let mut found = Vec::new();
        self.visit_find(stream, key, &mut |stored| {
            found.push(stored.clone());
            true
        })?;
        if found.len() > 1 {
            found.sort_by_key(|entry| entry.sequence);
            found.dedup_by_key(|entry| entry.sequence);
        }
        Ok(found)
    }

    #[allow(clippy::too_many_lines)]
    fn visit_find(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let probe = BlockBloomProbe::for_bytes(key.as_ref().as_bytes());
        let bucket = stream_bucket(stream);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let hot_min_seq = hot_snap.min_seq;
        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut keep_going = true;
        let mut seg_err: Option<StorageError> = None;
        let mut matched_rows: Vec<usize> = Vec::new();
        let mut decoded_buf: Vec<StoredEvent> = Vec::new();

        catalog.for_each_bucket_segment(bucket, |entry| {
            if !keep_going {
                return false;
            }
            if !entry.may_contain_source(&stream.source) {
                return true;
            }
            let seg = &entry.meta;
            let seg_hash = hash_seg_id(seg.seg_id);
            let owned_reader;
            let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
            let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(|h| h.get())
            {
                r
            } else {
                owned_reader = match self.open_segment(seg) {
                    Ok(r) => r,
                    Err(error) => {
                        seg_err = Some(to_storage_err("open segment", error));
                        return false;
                    }
                };
                owned_reader.as_ref()
            };
            if let Err(error) = reader.for_each_stream_block_with_page(
                stream,
                |page_idx, slot, block| -> Result<bool, StoreError> {
                    let p_u32 = u32::try_from(page_idx).unwrap_or(0);
                    let kf_hash = hash_seg_u32(seg.seg_id, p_u32);
                    let kf_key = (seg.seg_id, p_u32);
                    let owned_kf;
                    let kf_hit = self.read.key_filters.get_borrowed(kf_key, kf_hash);
                    let filters: &[Bloom4096] =
                        if let Some(f) = kf_hit.as_ref().and_then(|h| h.get()) {
                            f.as_ref()
                        } else {
                            owned_kf = self.load_key_filter_page(seg.seg_id, reader, page_idx)?;
                            owned_kf.as_ref()
                        };
                    if let Some(bloom) = filters.get(slot)
                        && !bloom.matches_probe(probe)
                    {
                        return Ok(true);
                    }
                    let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                    if let Some(bhit) = self
                        .read
                        .blocks
                        .get_borrowed((seg.seg_id, block.block_id), bhash)
                        && let Some(cached) = bhit.get()
                    {
                        keep_going = cached.visit_key(key, probe.hash, |stored| {
                            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                                overlap_seen.insert(stored.sequence);
                            }
                            visit(&stored)
                        });
                        return Ok(keep_going);
                    }
                    let mut lazy = LazyBlock::open(reader, block)?;
                    lazy.scan_key_rows(key, &mut matched_rows)?;
                    if matched_rows.is_empty() {
                        return Ok(true);
                    }
                    if matched_rows.len() <= SELECTIVE_BYPASS_MAX
                        && !self.read.blocks.touch_ghost_admission(bhash)
                    {
                        decoded_buf.clear();
                        lazy.decode_selected_rows(&matched_rows, &mut decoded_buf)?;
                        for stored in decoded_buf.drain(..) {
                            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                                overlap_seen.insert(stored.sequence);
                            }
                            if !visit(&stored) {
                                keep_going = false;
                                break;
                            }
                        }
                        return Ok(keep_going);
                    }
                    let cached = Arc::new(lazy.into_cached_block()?);
                    self.read.blocks.insert(
                        (seg.seg_id, block.block_id),
                        bhash,
                        Arc::clone(&cached),
                    );
                    for &ridx in &matched_rows {
                        if let Some(stored) = cached.materialize_row(ridx) {
                            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                                overlap_seen.insert(stored.sequence);
                            }
                            if !visit(&stored) {
                                keep_going = false;
                                break;
                            }
                        }
                    }
                    Ok(keep_going)
                },
            ) {
                seg_err = Some(to_storage_err("find key in segment", error));
                return false;
            }
            keep_going
        });
        if let Some(err) = seg_err {
            return Err(err);
        }
        if keep_going {
            hot_snap.for_each_entry(|sequence, event| {
                if !overlap_seen.contains(&sequence)
                    && stream.holds(event)
                    && event.key.as_ref() == Some(key)
                {
                    let stored = StoredEvent {
                        sequence,
                        event: event.clone(),
                    };
                    return visit(&stored);
                }
                true
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let mut found: HashMap<Key, StoredEvent> = HashMap::with_capacity(keys.len());
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();

        hot_snap.for_each_entry(|sequence, event| {
            if stream.holds(event) && event.key.as_ref().is_some_and(|key| keys.contains(key)) {
                insert_if_newer_entry(&mut found, sequence, event);
            }
            true
        });

        let mut active_specs = ActiveKeySpecs::from_keys(keys);

        let bucket = stream_bucket(stream);
        let mut segs: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.for_each_bucket_segment(bucket, |entry| {
            if entry.may_contain_source(&stream.source) {
                segs.push(Arc::clone(entry));
            }
            true
        });
        sort_entries_newest_first(&mut segs);

        let mut matched_keys: Vec<(&Key, u64)> = Vec::with_capacity(active_specs.len());
        let mut min_seqs: Vec<Option<Sequence>> = Vec::with_capacity(active_specs.len());
        let mut key_row_pairs: Vec<(usize, usize)> = Vec::new();
        let mut winning_rows: Vec<usize> = Vec::new();
        let mut decoded_buf: Vec<StoredEvent> = Vec::new();

        for entry in segs {
            let seg = &entry.meta;
            active_specs.retain(|key| {
                found
                    .get(key)
                    .is_none_or(|existing| existing.sequence < seg.max_seq)
            });
            if active_specs.is_empty() {
                break;
            }
            let seg_hash = hash_seg_id(seg.seg_id);
            let owned_reader;
            let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
            let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(|h| h.get())
            {
                r
            } else {
                owned_reader = self
                    .open_segment(seg)
                    .map_err(|error| to_storage_err("open segment", error))?;
                owned_reader.as_ref()
            };
            reader
                .for_each_stream_block_rev_with_page(
                    stream,
                    |page_idx, slot, block| -> Result<bool, StoreError> {
                        let p_u32 = u32::try_from(page_idx).unwrap_or(0);
                        let kf_hash = hash_seg_u32(seg.seg_id, p_u32);
                        let owned_kf;
                        let kf_hit = self
                            .read
                            .key_filters
                            .get_borrowed((seg.seg_id, p_u32), kf_hash);
                        let filters: &[Bloom4096] = if let Some(f) =
                            kf_hit.as_ref().and_then(|h| h.get())
                        {
                            f.as_ref()
                        } else {
                            owned_kf = self.load_key_filter_page(seg.seg_id, reader, page_idx)?;
                            owned_kf.as_ref()
                        };
                        let bloom = filters.get(slot);
                        matched_keys.clear();
                        min_seqs.clear();
                        active_specs.for_each(|key, probe| {
                            let existing_seq = found.get(key).map(|e| e.sequence);
                            if existing_seq.is_some_and(|s| s >= block.max_seq) {
                                return;
                            }
                            if bloom.is_none_or(|b| b.matches_probe(probe)) {
                                matched_keys.push((key, probe.hash));
                                min_seqs.push(existing_seq);
                            }
                        });
                        if matched_keys.is_empty() {
                            return Ok(true);
                        }
                        let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                        if let Some(bhit) = self
                            .read
                            .blocks
                            .get_borrowed((seg.seg_id, block.block_id), bhash)
                            && let Some(cached) = bhit.get()
                        {
                            for &(key, hash) in &matched_keys {
                                cached.newest_for_key(key, hash, &mut found);
                            }
                            return Ok(true);
                        }
                        let mut lazy = LazyBlock::open(reader, block)?;
                        lazy.scan_multi_key_rows(&matched_keys, &mut key_row_pairs)?;
                        if key_row_pairs.is_empty() {
                            return Ok(true);
                        }
                        if key_row_pairs.len() == 1 && min_seqs[key_row_pairs[0].1].is_none() {
                            winning_rows.clear();
                            winning_rows.push(key_row_pairs[0].0);
                        } else {
                            lazy.select_newest_key_rows(
                                &key_row_pairs,
                                &min_seqs,
                                &mut winning_rows,
                            )?;
                            if winning_rows.is_empty() {
                                return Ok(true);
                            }
                        }
                        if winning_rows.len() <= SELECTIVE_BYPASS_MAX
                            && !self.read.blocks.touch_ghost_admission(bhash)
                        {
                            decoded_buf.clear();
                            lazy.decode_selected_rows(&winning_rows, &mut decoded_buf)?;
                            for stored in decoded_buf.drain(..) {
                                insert_if_newer(&mut found, stored);
                            }
                        } else {
                            let cached = Arc::new(lazy.into_cached_block()?);
                            self.read.blocks.insert(
                                (seg.seg_id, block.block_id),
                                bhash,
                                Arc::clone(&cached),
                            );
                            for &(key, hash) in &matched_keys {
                                cached.newest_for_key(key, hash, &mut found);
                            }
                        }
                        Ok(true)
                    },
                )
                .map_err(|error| to_storage_err("read stream blocks", error))?;
        }
        Ok(found)
    }

    #[allow(clippy::too_many_lines)]
    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        if let (Some(source), Some(stream)) = (&query.source, &query.stream)
            && &stream.source != source
        {
            return Ok(Vec::new());
        }
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        let plan = QueryPlan::build(query);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let mut local_hits: Vec<Arc<SegmentEntry>> = Vec::with_capacity(32);
        let mut remote_hits: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.select_segments(query, &plan, &mut local_hits, &mut remote_hits);

        let mut out = Vec::new();
        self.query_segment_slice(&local_hits, query, &plan, limit, &mut out)?;

        if !hot_snap.is_empty() && out.len() < limit {
            let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
                HashSet::with_hasher(FastBuildHasher);
            if let Some(hot_min) = hot_snap.min_seq {
                for stored in &out {
                    if stored.sequence >= hot_min {
                        overlap_seen.insert(stored.sequence);
                    }
                }
            }
            let mut scratch = ScanScratch::new();
            hot_snap.for_each_entry(|sequence, event| {
                if !overlap_seen.contains(&sequence)
                    && self.row_matches_full(event, query, &plan, &mut scratch, false)
                {
                    out.push(StoredEvent {
                        sequence,
                        event: event.clone(),
                    });
                }
                out.len() < limit
            });
        }

        if out.len() > 1 {
            out.sort_unstable_by_key(|entry| entry.sequence);
            out.dedup_by_key(|entry| entry.sequence);
        }

        if !remote_hits.is_empty() && out.len() < limit {
            let mut remote_out = Vec::new();
            let remaining = limit - out.len();
            let overlap_possible = hot_snap.min_seq.is_some()
                && remote_hits
                    .first()
                    .is_some_and(|e| Some(e.meta.max_seq) >= hot_snap.min_seq);
            let remote_limit = if overlap_possible { limit } else { remaining };
            self.query_segment_slice(&remote_hits, query, &plan, remote_limit, &mut remote_out)?;
            out.extend(remote_out);
            if out.len() > 1 {
                out.sort_unstable_by_key(|entry| entry.sequence);
                out.dedup_by_key(|entry| entry.sequence);
            }
        }

        out.truncate(limit);
        Ok(out)
    }

    fn visit_query(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        if let (Some(source), Some(stream)) = (&query.source, &query.stream)
            && &stream.source != source
        {
            return Ok(());
        }
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        let plan = QueryPlan::build(query);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let mut local_hits: Vec<Arc<SegmentEntry>> = Vec::with_capacity(32);
        let mut remote_hits: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.select_segments(query, &plan, &mut local_hits, &mut remote_hits);

        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut emitted = 0usize;
        let mut stopped = false;
        let mut scratch = ScanScratch::new();

        self.visit_query_entries(
            &local_hits,
            query,
            &plan,
            limit,
            hot_snap.min_seq,
            false,
            &mut overlap_seen,
            &mut emitted,
            &mut stopped,
            &mut scratch,
            visit,
        )?;
        if stopped || emitted >= limit {
            return Ok(());
        }
        if !hot_snap.is_empty() {
            let remote_max = remote_hits.first().map(|e| e.meta.max_seq);
            hot_snap.for_each_entry(|sequence, event| {
                if overlap_seen.contains(&sequence) {
                    return true;
                }
                if self.row_matches_full(event, query, &plan, &mut scratch, false) {
                    if remote_max.is_some_and(|rm| rm >= sequence) {
                        overlap_seen.insert(sequence);
                    }
                    let stored = StoredEvent {
                        sequence,
                        event: event.clone(),
                    };
                    emitted += 1;
                    if !visit(&stored) {
                        stopped = true;
                        return false;
                    }
                    return emitted < limit;
                }
                true
            });
        }
        self.visit_query_entries(
            &remote_hits,
            query,
            &plan,
            limit,
            hot_snap.min_seq,
            true,
            &mut overlap_seen,
            &mut emitted,
            &mut stopped,
            &mut scratch,
            visit,
        )
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let mut set = HashSet::new();
        let mut seg_err: Option<StorageError> = None;
        catalog.for_each_segment(|entry| {
            let reader = match self.open_segment(&entry.meta) {
                Ok(r) => r,
                Err(error) => {
                    seg_err = Some(to_storage_err("open segment", error));
                    return false;
                }
            };
            for stream in reader.streams() {
                set.insert(stream.clone());
            }
            true
        });
        if let Some(err) = seg_err {
            return Err(err);
        }
        hot_snap.for_each_entry(|_, event| {
            set.insert(StreamId::of(event));
            true
        });
        let mut list: Vec<StreamId> = set.into_iter().collect();
        list.sort();
        Ok(list)
    }

    fn health(&self) -> StoreHealth {
        let sealed_segments = self.read.catalog.load().total_segments();
        let (waiting_logs, unsealed_events) = {
            let hot = self.write.hot.read();
            let waiting = hot.len().saturating_sub(1);
            let count = hot.iter().map(WalBuffer::len).sum();
            (waiting, count)
        };
        let errors = self.health_errors.lock();
        StoreHealth {
            sealed_segments,
            waiting_logs,
            unsealed_events,
            last_seal_error: errors.last_seal.clone(),
            last_merge_error: errors.last_merge.clone(),
        }
    }
}

fn resolve_compaction_workers(configured: usize) -> usize {
    if configured > 0 {
        let workers = configured.clamp(1, 128);
        return crate::pool::configured_max_threads().map_or(workers, |cap| workers.min(cap));
    }
    crate::pool::max_threads()
}

fn split_worker_budget(budget: usize, jobs: usize) -> (usize, usize) {
    let budget = budget.max(1);
    let outer = budget.min(jobs.max(1));
    let inner = if jobs >= budget {
        1
    } else {
        (budget / outer).max(1)
    };
    (outer, inner)
}

fn chunks_from_stored(stored: Vec<StoredEvent>) -> Vec<WalChunk> {
    let mut chunks = Vec::new();
    let mut cur_first: Option<Sequence> = None;
    let mut cur_events: Vec<Event> = Vec::new();
    for item in stored {
        let contiguous =
            cur_first.is_some_and(|first| item.sequence == first.plus(cur_events.len() as u64));
        if contiguous {
            cur_events.push(item.event);
        } else {
            if let Some(first_seq) = cur_first
                && !cur_events.is_empty()
            {
                chunks.push(WalChunk {
                    first_seq,
                    events: Arc::new(std::mem::take(&mut cur_events)),
                });
            }
            cur_first = Some(item.sequence);
            cur_events.push(item.event);
        }
    }
    if let Some(first_seq) = cur_first
        && !cur_events.is_empty()
    {
        chunks.push(WalChunk {
            first_seq,
            events: Arc::new(cur_events),
        });
    }
    chunks
}

fn run_single_seal_job(
    job: &SealJob,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<BuiltSeal, StoreError> {
    let summary =
        write_segment_from_wal_chunks(&job.abs_path, Arc::clone(&job.frozen), opts, inner_workers)?;
    let meta = meta_from_summary(
        job.seg_id,
        SegmentLevel::L0,
        None,
        job.rel_path.clone(),
        epoch,
        &summary,
    );
    Ok(BuiltSeal {
        wal_id: job.wal_id,
        wal_path: job.wal_path.clone(),
        seg_id: job.seg_id,
        abs_path: job.abs_path.clone(),
        meta,
        filter: summary.filter,
        filter_blob: summary.filter_blob,
    })
}

fn run_seal_jobs(
    jobs: Vec<SealJob>,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    outer_workers: usize,
    inner_workers: usize,
) -> Vec<Result<BuiltSeal, StoreError>> {
    if outer_workers <= 1 || jobs.len() <= 1 {
        return jobs
            .iter()
            .map(|job| run_single_seal_job(job, epoch, opts, inner_workers))
            .collect();
    }

    let job_count = jobs.len();
    let jobs_arc: Arc<[SealJob]> = Arc::from(jobs);
    let jobs_ref = Arc::clone(&jobs_arc);
    let opts_ref = Arc::clone(opts);
    if let Ok(results) = segment_pool().run_collect(job_count, outer_workers, move |idx| {
        run_single_seal_job(&jobs_ref[idx], epoch, &opts_ref, inner_workers)
    }) {
        results
    } else {
        for job in jobs_arc.iter() {
            let _ = fs::remove_file(&job.abs_path);
        }
        vec![Err(StoreError::Io(io::Error::other(
            "seal worker panicked",
        )))]
    }
}

fn run_bucket_compactions(
    jobs: Vec<BucketJob>,
    level: SegmentLevel,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    outer_workers: usize,
    inner_workers: usize,
) -> Result<Vec<CompactionCreated>, StoreError> {
    let run_one = move |job: &BucketJob,
                        opts_ref: &Arc<OwnedWriteOptions>|
          -> Result<Option<CompactionCreated>, StoreError> {
        let summary_opt = compact_segments_streaming(
            &job.abs_path,
            &job.inputs,
            opts_ref,
            inner_workers,
            fold_duplicates,
        )?;
        Ok(summary_opt.map(|summary| {
            let meta = meta_from_summary(
                job.seg_id,
                level,
                Some(job.bucket),
                job.rel_path.clone(),
                epoch,
                &summary,
            );
            CompactionCreated {
                meta,
                filter: summary.filter,
                filter_blob: summary.filter_blob,
                abs_path: job.abs_path.clone(),
            }
        }))
    };

    let outcomes: Vec<Result<Option<CompactionCreated>, StoreError>> =
        if outer_workers <= 1 || jobs.len() <= 1 {
            jobs.iter().map(|job| run_one(job, opts)).collect()
        } else {
            let job_count = jobs.len();
            let jobs_arc: Arc<[BucketJob]> = Arc::from(jobs);
            let jobs_ref = Arc::clone(&jobs_arc);
            let opts_ref = Arc::clone(opts);
            if let Ok(results) = segment_pool().run_collect(job_count, outer_workers, move |idx| {
                run_one(&jobs_ref[idx], &opts_ref)
            }) {
                results
            } else {
                for job in jobs_arc.iter() {
                    let _ = fs::remove_file(&job.abs_path);
                }
                return Err(StoreError::Io(io::Error::other(
                    "compaction worker panicked",
                )));
            }
        };

    let mut created = Vec::with_capacity(outcomes.len());
    let mut first_err: Option<StoreError> = None;
    for res in outcomes {
        match res {
            Ok(Some(item)) => created.push(item),
            Ok(None) => {}
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if let Some(error) = first_err {
        for item in created {
            let _ = fs::remove_file(item.abs_path);
        }
        return Err(error);
    }
    Ok(created)
}

fn meta_from_summary(
    seg_id: SegmentId,
    level: SegmentLevel,
    bucket: Option<u8>,
    rel_path: String,
    epoch: u64,
    summary: &SegmentSummary,
) -> SegmentMeta {
    SegmentMeta {
        seg_id,
        level,
        bucket,
        rel_path,
        epoch,
        size_bytes: summary.size_bytes,
        sha256: summary.sha256,
        event_count: summary.event_count,
        min_seq: summary.min_seq,
        max_seq: summary.max_seq,
        earliest_at: summary.earliest_at,
        latest_at: summary.latest_at,
        earliest_ingested_at: summary.earliest_ingested_at,
        latest_ingested_at: summary.latest_ingested_at,
        replicas: 1,
    }
}

fn slice_u32_range_in_place(list: &mut Vec<u32>, min_val: u32, max_val: u32) {
    let lo = list.partition_point(|&v| v < min_val);
    let hi = list.partition_point(|&v| v <= max_val);
    if lo >= hi {
        list.clear();
        return;
    }
    if hi < list.len() {
        list.truncate(hi);
    }
    if lo > 0 {
        list.drain(..lo);
    }
}

fn matches_text_fast(
    payload: &[u8],
    needle: &str,
    scratch: &mut ScanScratch,
    use_bmh: bool,
) -> bool {
    if !use_bmh {
        return quick_text_contains_ci(payload, needle, &mut scratch.lower);
    }
    if scratch.matcher.is_none() {
        scratch.matcher = Some(TextMatcher::new(needle));
    }
    if let Some(matcher) = &scratch.matcher {
        return matcher.matches_bytes(payload, &mut scratch.lower);
    }
    false
}

fn text_matches_extracted(
    payload: &[u8],
    matched_shape: bool,
    needle: &str,
    scratch: &mut ScanScratch,
    use_bmh: bool,
) -> bool {
    if !matched_shape {
        return matches_text_fast(payload, needle, scratch, use_bmh);
    }
    if use_bmh && scratch.matcher.is_none() {
        scratch.matcher = Some(TextMatcher::new(needle));
    }
    let spans = std::mem::take(&mut scratch.extracted.text_spans);
    let found = spans.iter().any(|span| {
        payload.get(span.clone()).is_some_and(|slice| {
            if use_bmh && let Some(matcher) = &scratch.matcher {
                matcher.matches_bytes(slice, &mut scratch.lower)
            } else {
                quick_text_contains_ci(slice, needle, &mut scratch.lower)
            }
        })
    });
    scratch.extracted.text_spans = spans;
    found
}

fn sweep_orphan_wal_temps(wal_dir: &Path) {
    let Ok(entries) = fs::read_dir(wal_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn sweep_orphan_segment_files(data_dir: &Path, live_rel_paths: &HashSet<String>) {
    fn walk(root: &Path, dir: &Path, live_rel_paths: &HashSet<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                walk(root, &path, live_rel_paths);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
            {
                let _ = fs::remove_file(&path);
                continue;
            }
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("eblk"))
                && let Ok(rel) = path.strip_prefix(root)
            {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !live_rel_paths.contains(&rel_str) {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    let blocks_dir = data_dir.join("blocks");
    if blocks_dir.exists() {
        walk(data_dir, &blocks_dir, live_rel_paths);
    }
}

type DedupIdentity = (InstanceName, Stream, Option<Key>, Kind, u16, DedupKey);

fn fold_duplicates(events: Vec<StoredEvent>) -> Vec<StoredEvent> {
    if !events.iter().any(|stored| stored.event.dedup_key.is_some()) {
        return events;
    }
    let mut kept = Vec::with_capacity(events.len());
    let mut winners: HashMap<DedupIdentity, StoredEvent> = HashMap::new();
    for stored in events {
        let Some(dedup_key) = stored.event.dedup_key else {
            kept.push(stored);
            continue;
        };
        let id = (
            stored.event.source.clone(),
            stored.event.stream.clone(),
            stored.event.key.clone(),
            stored.event.kind.clone(),
            stored.event.version,
            dedup_key,
        );
        match winners.get(&id) {
            Some(existing) if dedup_rank(existing) <= dedup_rank(&stored) => {}
            _ => {
                winners.insert(id, stored);
            }
        }
    }
    kept.extend(winners.into_values());
    kept
}

fn dedup_rank(stored: &StoredEvent) -> (Timestamp, Option<([u8; 16], u64)>, Sequence) {
    let origin_rank = stored
        .event
        .origin
        .map(|origin| (*origin.node.as_bytes(), origin.sequence.get()));
    (stored.event.at, origin_rank, stored.sequence)
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_block_rows(
    meta: &BlockMeta,
    decoded: &[StoredEvent],
    min_wanted: Sequence,
    global_max: Sequence,
    hot_min_seq: Option<Sequence>,
    overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
    emitted: &mut usize,
    limit: usize,
    stopped: &mut bool,
    visit: &mut dyn FnMut(&StoredEvent) -> bool,
) -> bool {
    if meta.seq_sorted {
        let start = decoded.partition_point(|e| e.sequence < min_wanted);
        for stored in &decoded[start..] {
            if stored.sequence > global_max {
                break;
            }
            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                overlap_seen.insert(stored.sequence);
            }
            *emitted += 1;
            if !visit(stored) {
                *stopped = true;
                return false;
            }
            if *emitted >= limit {
                return false;
            }
        }
    } else {
        for stored in decoded {
            if stored.sequence < min_wanted || stored.sequence > global_max {
                continue;
            }
            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                overlap_seen.insert(stored.sequence);
            }
            *emitted += 1;
            if !visit(stored) {
                *stopped = true;
                return false;
            }
            if *emitted >= limit {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn emit_cached_block_seq_range(
    cached: &CachedBlock,
    meta: &BlockMeta,
    min_wanted: Sequence,
    global_max: Sequence,
    hot_min_seq: Option<Sequence>,
    overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
    emitted: &mut usize,
    limit: usize,
    stopped: &mut bool,
    visit: &mut dyn FnMut(&StoredEvent) -> bool,
) -> bool {
    let seqs = cached.sequences();
    let min_raw = min_wanted.get();
    let max_raw = global_max.get();
    if meta.seq_sorted {
        let start = seqs.partition_point(|&s| s < min_raw);
        for (row, &s) in seqs.iter().enumerate().skip(start) {
            if s > max_raw {
                break;
            }
            if let Some(stored) = cached.materialize_row(row) {
                if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    overlap_seen.insert(stored.sequence);
                }
                *emitted += 1;
                if !visit(&stored) {
                    *stopped = true;
                    return false;
                }
                if *emitted >= limit {
                    return false;
                }
            }
        }
    } else {
        for (row, &s) in seqs.iter().enumerate() {
            if s < min_raw || s > max_raw {
                continue;
            }
            if let Some(stored) = cached.materialize_row(row) {
                if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    overlap_seen.insert(stored.sequence);
                }
                *emitted += 1;
                if !visit(&stored) {
                    *stopped = true;
                    return false;
                }
                if *emitted >= limit {
                    return false;
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn collect_strict_segment_blocks(
    blocks_cache: &ShardedArcCache<(SegmentId, u32), CachedBlock>,
    seg_id: SegmentId,
    reader: &SegmentReader,
    blocks: &[BlockMeta],
    min_wanted: Sequence,
    window_hi: Sequence,
    raw_buf: &mut Vec<u8>,
    cols: &mut [Vec<u8>; COLUMN_COUNT],
    tmp: &mut Vec<StoredEvent>,
    out: &mut Vec<StoredEvent>,
) -> Result<(), SegmentError> {
    let min_raw = min_wanted.get();
    let hi_raw = window_hi.get();
    let mut cold_batch: Vec<BlockMeta> = Vec::new();
    for block in blocks {
        let hash = hash_seg_u32(seg_id, block.block_id);
        if let Some(hit) = blocks_cache.get_borrowed((seg_id, block.block_id), hash)
            && let Some(cached) = hit.get()
        {
            if !cold_batch.is_empty() {
                reader.for_each_block_coalesced(
                    &cold_batch,
                    COALESCE_GAP_BYTES,
                    COALESCE_MAX_SPAN_BYTES,
                    raw_buf,
                    cols,
                    tmp,
                    |meta, decoded| -> Result<bool, SegmentError> {
                        append_seq_window(meta, decoded, min_wanted, window_hi, out);
                        Ok(true)
                    },
                )?;
                cold_batch.clear();
            }
            let seqs = cached.sequences();
            if block.seq_sorted {
                let start = seqs.partition_point(|&s| s < min_raw);
                for (row, &s) in seqs.iter().enumerate().skip(start) {
                    if s > hi_raw {
                        break;
                    }
                    if let Some(stored) = cached.materialize_row(row) {
                        out.push(stored);
                    }
                }
            } else {
                for (row, &s) in seqs.iter().enumerate() {
                    if s >= min_raw
                        && s <= hi_raw
                        && let Some(stored) = cached.materialize_row(row)
                    {
                        out.push(stored);
                    }
                }
            }
        } else {
            cold_batch.push(*block);
        }
    }
    if !cold_batch.is_empty() {
        reader.for_each_block_coalesced(
            &cold_batch,
            COALESCE_GAP_BYTES,
            COALESCE_MAX_SPAN_BYTES,
            raw_buf,
            cols,
            tmp,
            |meta, decoded| -> Result<bool, SegmentError> {
                append_seq_window(meta, decoded, min_wanted, window_hi, out);
                Ok(true)
            },
        )?;
    }
    Ok(())
}

fn append_seq_window(
    meta: &BlockMeta,
    decoded: &mut Vec<StoredEvent>,
    min_wanted: Sequence,
    window_hi: Sequence,
    out: &mut Vec<StoredEvent>,
) {
    if meta.seq_sorted {
        let start = decoded.partition_point(|e| e.sequence < min_wanted);
        let end = decoded[start..].partition_point(|e| e.sequence <= window_hi) + start;
        out.extend(decoded.drain(start..end));
    } else {
        for stored in decoded.drain(..) {
            if stored.sequence >= min_wanted && stored.sequence <= window_hi {
                out.push(stored);
            }
        }
    }
}

fn block_matches_bounds(meta: &BlockMeta, query: &Query, wanted_kind_idx: Option<u16>) -> bool {
    if let Some(kind_idx) = wanted_kind_idx
        && !meta.may_contain_kind(kind_idx)
    {
        return false;
    }
    if let Some(since) = query.since
        && meta.latest_at < since
    {
        return false;
    }
    if let Some(until) = query.until
        && meta.earliest_at > until
    {
        return false;
    }
    if let Some(since) = query.ingested_since
        && meta.latest_ingested_at < since
    {
        return false;
    }
    if let Some(until) = query.ingested_until
        && meta.earliest_ingested_at > until
    {
        return false;
    }
    if query.parent.is_some() && !meta.has_parents {
        return false;
    }
    true
}

fn insert_if_newer(found: &mut HashMap<Key, StoredEvent>, stored: StoredEvent) {
    let Some(key) = stored.event.key.as_ref() else {
        return;
    };
    if let Some(existing) = found.get(key)
        && existing.sequence >= stored.sequence
    {
        return;
    }
    found.insert(key.clone(), stored);
}

fn insert_if_newer_entry(found: &mut HashMap<Key, StoredEvent>, sequence: Sequence, event: &Event) {
    let Some(key) = event.key.as_ref() else {
        return;
    };
    if let Some(existing) = found.get(key)
        && existing.sequence >= sequence
    {
        return;
    }
    found.insert(
        key.clone(),
        StoredEvent {
            sequence,
            event: event.clone(),
        },
    );
}

#[inline]
const fn hash_seg_id(seg_id: SegmentId) -> u64 {
    splitmix64(seg_id.0)
}

#[inline]
fn hash_seg_u32(seg_id: SegmentId, second: u32) -> u64 {
    splitmix64(seg_id.0 ^ (u64::from(second).wrapping_mul(0x9e37_79b9_7f4a_7c15)))
}

#[inline]
fn hash_seg_kind_page(seg_id: SegmentId, kind: u8, page: u32) -> u64 {
    splitmix64(
        seg_id.0 ^ (u64::from(kind) << 56) ^ (u64::from(page).wrapping_mul(0xbf58_476d_1ce4_e5b9)),
    )
}

fn segment_rel_path(level: SegmentLevel, bucket: Option<u8>, seg_id: SegmentId) -> String {
    match (level, bucket) {
        (SegmentLevel::L0, _) => format!("blocks/L0/{:08}.eblk", seg_id.0),
        (SegmentLevel::L1, _) => format!("blocks/L1/{:08}.eblk", seg_id.0),
        (SegmentLevel::L2, Some(b)) => format!("blocks/L2/b{b:02x}/{:08}.eblk", seg_id.0),
        (SegmentLevel::L3, Some(b)) => format!("blocks/L3/b{b:02x}/{:08}.eblk", seg_id.0),
        (SegmentLevel::L2, None) => format!("blocks/L2/{:08}.eblk", seg_id.0),
        (SegmentLevel::L3, None) => format!("blocks/L3/{:08}.eblk", seg_id.0),
    }
}

fn run_store_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> io::Result<T>
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    if let Ok(current) = tokio::runtime::Handle::try_current() {
        if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return Ok(tokio::task::block_in_place(|| handle.block_on(fut)));
        }
        let h = handle.clone();
        return std::thread::scope(|scope| {
            scope
                .spawn(move || h.block_on(fut))
                .join()
                .map_err(|_| io::Error::other("store async bridge panicked"))
        });
    }
    Ok(handle.block_on(fut))
}

fn to_storage_err<E: std::error::Error + Send + Sync + 'static>(
    action: &'static str,
    source: E,
) -> StorageError {
    StorageError::Failed {
        action,
        source: Box::new(source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_worker_resolution_and_flat_budget_invariants() {
        let auto = resolve_compaction_workers(0);
        assert!((1..=64).contains(&auto));
        assert_eq!(resolve_compaction_workers(1), 1);
        assert_eq!(resolve_compaction_workers(4), 4);
        assert_eq!(resolve_compaction_workers(256), 128);

        for budget in [0usize, 1, 2, 3, 4, 8, 16, 32, 64] {
            for jobs in [0usize, 1, 2, 3, 4, 7, 8, 16, 64] {
                let (outer, inner) = split_worker_budget(budget, jobs);
                let eff_budget = budget.max(1);
                assert!(outer >= 1);
                assert!(inner >= 1);
                assert!(outer * inner <= eff_budget);
                if jobs >= eff_budget {
                    assert_eq!(inner, 1);
                }
            }
        }
    }

    #[test]
    fn chunks_from_stored_groups_contiguous_and_gapped_runs() {
        let mk = |seq: u64| StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: Event {
                source: InstanceName::try_from("src").unwrap(),
                kind: Kind::try_from("post").unwrap(),
                version: 1,
                stream: Stream::try_from("room").unwrap(),
                key: None,
                at: Timestamp::from_millis(i64::try_from(seq).unwrap()),
                ingested_at: Timestamp::from_millis(i64::try_from(seq).unwrap()),
                origin: None,
                parent: None,
                dedup_key: None,
                payload: kernel::Payload::from(format!("ev-{seq}").into_bytes()),
            },
        };
        let chunks = chunks_from_stored(vec![mk(1), mk(2), mk(3), mk(10), mk(11), mk(25)]);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].first_seq.get(), 1);
        assert_eq!(chunks[0].events.len(), 3);
        assert_eq!(chunks[1].first_seq.get(), 10);
        assert_eq!(chunks[1].events.len(), 2);
        assert_eq!(chunks[2].first_seq.get(), 25);
        assert_eq!(chunks[2].events.len(), 1);
    }

    #[test]
    fn leader_drain_admits_single_waiter_exceeding_max_group_commit_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 64 << 20;
        let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());

        let mk_ev = |at: i64, payload: Vec<u8>| Event {
            source: InstanceName::try_from("src").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("big").unwrap(),
            key: None,
            at: Timestamp::from_millis(at),
            ingested_at: Timestamp::from_millis(at),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: kernel::Payload::from(payload),
        };

        let oversized_batch: Vec<Event> = (0..5i64)
            .map(|i| {
                mk_ev(
                    1_000 + i,
                    vec![u8::try_from(i + 1).unwrap(); kernel::MAX_PAYLOAD_BYTES],
                )
            })
            .collect();
        let pre = pre_encode_events(&oversized_batch).unwrap();
        assert!(pre.bytes.len() > MAX_GROUP_COMMIT_BYTES);
        assert!(pre.bytes.len() <= MAX_FRAME_BYTES - FRAME_BATCH_META_BYTES);

        let wal_guard = store.write.wal.lock();

        let s1 = Arc::clone(&store);
        let leader_event = vec![mk_ev(100, b"leader".to_vec())];
        let h_leader = std::thread::spawn(move || s1.append_shared(Arc::new(leader_event)));
        while !store.write.group_commit.lock().leader_active {
            std::thread::yield_now();
        }

        let s2 = Arc::clone(&store);
        let h_oversized = std::thread::spawn(move || s2.append_shared(Arc::new(oversized_batch)));
        while store.write.group_commit.lock().waiters.is_empty() {
            std::thread::yield_now();
        }

        let s3 = Arc::clone(&store);
        let tail_event = vec![mk_ev(2_000, b"tail".to_vec())];
        let h_tail = std::thread::spawn(move || s3.append_shared(Arc::new(tail_event)));
        while store.write.group_commit.lock().waiters.len() < 2 {
            std::thread::yield_now();
        }

        drop(wal_guard);

        let seq_leader = h_leader.join().unwrap().unwrap();
        let seq_oversized = h_oversized.join().unwrap().unwrap();
        let seq_tail = h_tail.join().unwrap().unwrap();
        assert_eq!(seq_leader.get(), 1);
        assert_eq!(seq_oversized.get(), 2);
        assert_eq!(seq_tail.get(), 7);
        drop(store);

        let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
        let rows = reopened
            .read_after(
                None,
                NonZeroUsize::new(16).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(rows.len(), 7);
        assert_eq!(rows[0].event.payload.as_ref(), b"leader");
        for i in 0..5usize {
            assert_eq!(
                rows[1 + i].event.payload.as_ref().len(),
                kernel::MAX_PAYLOAD_BYTES
            );
            assert_eq!(
                rows[1 + i].event.payload.as_ref()[0],
                u8::try_from(i + 1).unwrap()
            );
        }
        assert_eq!(rows[6].event.payload.as_ref(), b"tail");
    }

    struct EngineTestShape;

    impl Shape for EngineTestShape {
        fn kind(&self) -> kernel::KindVersion {
            kernel::KindVersion::static_new("post", 1)
        }

        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            let Ok(text) = std::str::from_utf8(payload) else {
                return;
            };
            let Some(rest) = text.strip_prefix("s=") else {
                return;
            };
            let Some(sep) = rest.find("|t=") else {
                return;
            };
            if let Ok(sender) = rest[..sep].parse::<i64>() {
                out.sender = Some(sender);
            }
            let start = "s=".len() + sep + "|t=".len();
            if start < payload.len() {
                out.text_spans.push(start..payload.len());
            }
        }
    }

    fn mk_store_event(
        source: &str,
        stream: &str,
        kind: &str,
        key: Option<&str>,
        at_ms: i64,
        parent: Option<kernel::Origin>,
        payload: &str,
    ) -> Event {
        Event {
            source: InstanceName::try_from(source).unwrap(),
            kind: Kind::try_from(kind).unwrap(),
            version: 1,
            stream: Stream::try_from(stream).unwrap(),
            key: key.map(|k| Key::try_from(k).unwrap()),
            at: Timestamp::from_millis(at_ms),
            ingested_at: Timestamp::from_millis(at_ms),
            origin: None,
            parent,
            dedup_key: None,
            payload: kernel::Payload::from(payload.as_bytes().to_vec()),
        }
    }

    fn collect_catalog_ids(catalog: &LiveCatalog) -> Vec<SegmentId> {
        let mut ids = Vec::new();
        catalog.for_each_segment(|entry| {
            ids.push(entry.meta.seg_id);
            true
        });
        let raw_len = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), raw_len, "catalog contains duplicate segment ids");
        ids
    }

    fn assert_catalog_matches_manifest(store: &Store, sample_queries: &[Query]) {
        let live_cat = store.read.catalog.load();
        let raw = store.manifest.live_segments_with_filters().unwrap();
        let rebuilt_items: Vec<(SegmentMeta, Option<SegmentFilter>)> = raw
            .into_iter()
            .map(|(meta, blob)| {
                let filter = if blob.is_empty() {
                    None
                } else {
                    SegmentFilter::decode(&blob)
                };
                (meta, filter)
            })
            .collect();
        let fresh_leases = LeaseTable::new();
        let rebuilt = LiveCatalog::from_manifest_items(rebuilt_items, &fresh_leases);

        assert_eq!(live_cat.total_segments(), rebuilt.total_segments());
        assert_eq!(live_cat.hot.total_segments, rebuilt.hot.total_segments);
        assert_eq!(live_cat.cold.total_segments, rebuilt.cold.total_segments);
        assert_eq!(
            collect_catalog_ids(&live_cat),
            collect_catalog_ids(&rebuilt)
        );

        for query in sample_queries {
            let plan = QueryPlan::build(query);
            let mut a_local = Vec::new();
            let mut a_remote = Vec::new();
            let mut b_local = Vec::new();
            let mut b_remote = Vec::new();
            live_cat.select_segments(query, &plan, &mut a_local, &mut a_remote);
            rebuilt.select_segments(query, &plan, &mut b_local, &mut b_remote);
            let mut a_ids: Vec<SegmentId> = a_local
                .iter()
                .chain(a_remote.iter())
                .map(|e| e.meta.seg_id)
                .collect();
            let mut b_ids: Vec<SegmentId> = b_local
                .iter()
                .chain(b_remote.iter())
                .map(|e| e.meta.seg_id)
                .collect();
            a_ids.sort_unstable();
            b_ids.sort_unstable();
            assert_eq!(a_ids, b_ids);
        }
    }

    #[test]
    fn expanded_reader_cache_holds_over_512_segments_without_thrashing() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 1;
        cfg.reader_cache_entries = 1_024;
        cfg.block_cache_entries = 2_048;
        cfg.posting_page_cache_entries = 256;
        cfg.ingested_page_cache_entries = 128;
        cfg.key_filter_cache_entries = 64;
        let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();
        assert_eq!(store.read.readers.capacity(), 1_024);
        assert_eq!(store.read.readers.shard_count(), 128);
        assert_eq!(store.read.blocks.capacity(), 2_048);
        assert_eq!(store.read.posting_pages.capacity(), 256);
        assert_eq!(store.read.ingested_pages.capacity(), 128);
        assert_eq!(store.read.key_filters.capacity(), 64);

        for i in 0..560i64 {
            let ev = mk_store_event("src", "room", "post", None, 1_000 + i, None, "payload");
            store.append(&[ev]).unwrap();
        }
        let sealed = store.seal_wal().unwrap();
        assert_eq!(sealed.len(), 560);

        let catalog = store.read.catalog.load();
        let mut metas = Vec::with_capacity(560);
        catalog.for_each_segment(|entry| {
            metas.push(entry.meta.clone());
            true
        });
        for meta in &metas {
            let _ = store.open_segment(meta).unwrap();
        }
        let resident = metas
            .iter()
            .filter(|m| {
                store
                    .read
                    .readers
                    .get(m.seg_id, hash_seg_id(m.seg_id))
                    .is_some()
            })
            .count();
        assert!(
            resident > 512,
            "expected expanded reader cache to hold > 512 segments without thrashing, got {resident}/560"
        );

        let dir_zero = tempfile::tempdir().unwrap();
        let mut cfg_zero = StoreConfig::new(dir_zero.path());
        cfg_zero.reader_cache_entries = 0;
        cfg_zero.block_cache_entries = 0;
        let store_zero = Store::open(cfg_zero, codecs, Vec::new()).unwrap();
        assert_eq!(store_zero.read.readers.capacity(), 0);
        assert_eq!(store_zero.read.blocks.capacity(), 0);
        store_zero
            .append(&[mk_store_event("src", "r", "post", None, 1, None, "hi")])
            .unwrap();
        let segs = store_zero.seal_wal().unwrap();
        assert_eq!(segs.len(), 1);
        let live_meta = store_zero.manifest.live_segments().unwrap().pop().unwrap();
        let _ = store_zero.open_segment(&live_meta).unwrap();
        assert!(
            store_zero
                .read
                .readers
                .get(live_meta.seg_id, hash_seg_id(live_meta.seg_id))
                .is_none()
        );
    }

    #[test]
    fn live_catalog_prunes_kind_and_source_precisely_with_zero_false_negatives() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 2;
        cfg.l2_bucket_compaction_trigger = 2;
        let store = Store::open(cfg, codecs, Vec::new()).unwrap();

        let mut at = 1_000i64;
        for s in 0..5 {
            for k in 0..5 {
                let src = format!("src-{s}");
                let kind = format!("kind-{k}");
                let ev = mk_store_event(&src, &format!("room-{s}-{k}"), &kind, None, at, None, "x");
                at += 10;
                store.append(&[ev]).unwrap();
                let _ = store.seal_wal().unwrap();
            }
        }
        let mixed = vec![
            mk_store_event("src-2", "mixed", "kind-3", None, at, None, "m1"),
            mk_store_event("src-4", "mixed", "kind-0", None, at + 1, None, "m2"),
        ];
        store.append(&mixed).unwrap();
        let _ = store.seal_wal().unwrap();

        let catalog = store.read.catalog.load();
        assert_eq!(catalog.total_segments(), 26);

        let exact_q = Query {
            source: Some(InstanceName::try_from("src-2").unwrap()),
            kind: Some(Kind::try_from("kind-3").unwrap()),
            ..Query::default()
        };
        let mut hits = Vec::new();
        let mut remote = Vec::new();
        catalog.select_segments(
            &exact_q,
            &QueryPlan::build(&exact_q),
            &mut hits,
            &mut remote,
        );
        assert_eq!(hits.len(), 2);
        assert!(remote.is_empty());
        assert_eq!(store.query(&exact_q).unwrap().len(), 2);

        let kind_only = Query {
            kind: Some(Kind::try_from("kind-4").unwrap()),
            ..Query::default()
        };
        catalog.select_segments(
            &kind_only,
            &QueryPlan::build(&kind_only),
            &mut hits,
            &mut remote,
        );
        assert_eq!(hits.len(), 5);
        assert_eq!(store.query(&kind_only).unwrap().len(), 5);

        let src_only = Query {
            source: Some(InstanceName::try_from("src-1").unwrap()),
            ..Query::default()
        };
        catalog.select_segments(
            &src_only,
            &QueryPlan::build(&src_only),
            &mut hits,
            &mut remote,
        );
        assert_eq!(hits.len(), 5);
        assert_eq!(store.query(&src_only).unwrap().len(), 5);

        let absent_q = Query {
            kind: Some(Kind::try_from("does-not-exist").unwrap()),
            ..Query::default()
        };
        catalog.select_segments(
            &absent_q,
            &QueryPlan::build(&absent_q),
            &mut hits,
            &mut remote,
        );
        assert!(hits.is_empty());

        store.compact_all().unwrap();
        for s in 0..5 {
            for k in 0..5 {
                let q = Query {
                    source: Some(InstanceName::try_from(format!("src-{s}")).unwrap()),
                    kind: Some(Kind::try_from(format!("kind-{k}")).unwrap()),
                    ..Query::default()
                };
                let expected = usize::from((s == 2 && k == 3) || (s == 4 && k == 0)) + 1;
                assert_eq!(store.query(&q).unwrap().len(), expected);
            }
        }
    }

    fn strip_manifest_segment_filters(
        manifest_path: &Path,
        legacy_seg: SegmentId,
        nofilter_seg: SegmentId,
    ) {
        let conn = rusqlite::Connection::open(manifest_path).unwrap();
        let raw_legacy_blob: Vec<u8> = conn
            .query_row(
                "SELECT filter_blob FROM segments WHERE seg_id = ?1",
                rusqlite::params![legacy_seg.0.cast_signed()],
                |row| row.get(0),
            )
            .unwrap();
        let mut legacy_filter = SegmentFilter::decode(&raw_legacy_blob).unwrap();
        legacy_filter.kinds = LabelFilter::Unknown;
        legacy_filter.sources = LabelFilter::Unknown;
        legacy_filter.fts_fuse = None;
        legacy_filter.sender_fuse = None;
        legacy_filter.parent_fuse = None;
        legacy_filter.has_short_text = false;
        legacy_filter.ascii_chars = [0, 0];
        let stripped = legacy_filter.encode();
        assert_eq!(stripped[0] & 0xc0, 0);
        conn.execute(
            "UPDATE segments SET filter_blob = ?1 WHERE seg_id = ?2",
            rusqlite::params![stripped, legacy_seg.0.cast_signed()],
        )
        .unwrap();
        conn.execute(
            "UPDATE segments SET filter_blob = ?1 WHERE seg_id = ?2",
            rusqlite::params![Vec::<u8>::new(), nofilter_seg.0.cast_signed()],
        )
        .unwrap();
    }

    fn build_fuse_store_events(count: u64) -> Vec<Event> {
        let mut events = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 0..count {
            let sender = i64::try_from(20_000 + i).unwrap();
            let parent = kernel::Origin {
                node: NodeId::from_public_key(b"fuse-parent"),
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            };
            let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
            let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
            let body = format!("s={sender}|t=fuse{a}{b}idx{i:04}q");
            events.push(mk_store_event(
                "src-fuse",
                "s-fuse",
                "post",
                None,
                1_000 + i64::try_from(i).unwrap(),
                Some(parent),
                &body,
            ));
        }
        events
    }

    #[test]
    fn fuse8_and_legacy_bloom_segments_coexist_and_prune_accurately() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
        let mut cfg = StoreConfig::new(dir.path());
        cfg.block_events = 64;
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();

        store.append(&build_fuse_store_events(600)).unwrap();
        let fuse_seg = store.seal_wal().unwrap()[0];

        let cat = store.read.catalog.load();
        assert_eq!(cat.hot.slabs.len(), 1);
        let slab = &cat.hot.slabs[0];
        assert!(slab.fts_planes.is_none());
        assert!(slab.sender_planes.is_none());
        assert!(slab.parent_planes.is_none());
        assert_ne!(slab.fts_fuse_mask, 0);
        assert_ne!(slab.sender_fuse_mask, 0);
        assert_ne!(slab.parent_fuse_mask, 0);

        let legacy_parent = kernel::Origin {
            node: NodeId::from_public_key(b"legacy-parent"),
            sequence: Sequence::new(NonZeroU64::new(77).unwrap()),
        };
        store
            .append(&[mk_store_event(
                "src-legacy",
                "s-legacy",
                "post",
                None,
                5_000,
                Some(legacy_parent),
                "s=77777|t=legacybloomtoken",
            )])
            .unwrap();
        let legacy_seg = store.seal_wal().unwrap()[0];

        let nofilter_parent = kernel::Origin {
            node: NodeId::from_public_key(b"nofilter-parent"),
            sequence: Sequence::new(NonZeroU64::new(88).unwrap()),
        };
        store
            .append(&[mk_store_event(
                "src-nofilter",
                "s-nofilter",
                "post",
                None,
                6_000,
                Some(nofilter_parent),
                "s=88888|t=nofiltertoken",
            )])
            .unwrap();
        let nofilter_seg = store.seal_wal().unwrap()[0];
        drop(store);

        strip_manifest_segment_filters(&dir.path().join("manifest.db"), legacy_seg, nofilter_seg);

        let reopened = Store::open(cfg, codecs, shapes).unwrap();
        let q_fuse = Query {
            text: Some("fuseaaidx0000q".to_owned()),
            sender: Some(20_000),
            ..Query::default()
        };
        let mut hits = Vec::new();
        let mut remote = Vec::new();
        reopened.read.catalog.load().select_segments(
            &q_fuse,
            &QueryPlan::build(&q_fuse),
            &mut hits,
            &mut remote,
        );
        assert!(hits.iter().any(|e| e.meta.seg_id == fuse_seg));
        assert_eq!(reopened.query(&q_fuse).unwrap().len(), 1);

        let q_legacy = Query {
            text: Some("legacybloomtoken".to_owned()),
            sender: Some(77_777),
            parent: Some(legacy_parent),
            ..Query::default()
        };
        assert_eq!(reopened.query(&q_legacy).unwrap().len(), 1);

        let q_nofilter = Query {
            text: Some("nofiltertoken".to_owned()),
            sender: Some(88_888),
            parent: Some(nofilter_parent),
            ..Query::default()
        };
        assert_eq!(reopened.query(&q_nofilter).unwrap().len(), 1);

        let q_absent = Query {
            text: Some("zzabsentxyznope".to_owned()),
            ..Query::default()
        };
        reopened.read.catalog.load().select_segments(
            &q_absent,
            &QueryPlan::build(&q_absent),
            &mut hits,
            &mut remote,
        );
        assert!(!hits.iter().any(|e| e.meta.seg_id == fuse_seg));
        assert!(reopened.query(&q_absent).unwrap().is_empty());
    }

    fn verify_fenced_batch_seal_rollback(store: &Store, data_dir: &Path, sample_queries: &[Query]) {
        let before_fenced_ids = collect_catalog_ids(&store.read.catalog.load());
        store.manifest.set_epoch(2).unwrap();
        for i in 0..3i64 {
            store
                .append(&[mk_store_event(
                    "edge-a",
                    "room-0",
                    "post",
                    None,
                    9_000 + i,
                    None,
                    "fenced wal rollback batch padding 0123456789abcdefghijklmnopqrstuvwxyz",
                )])
                .unwrap();
        }
        let seal_err = store.seal_wal().unwrap_err();
        assert!(matches!(
            seal_err,
            StoreError::Manifest(ManifestError::FencedEpoch {
                writer: 1,
                actual: 2
            })
        ));
        assert_eq!(
            collect_catalog_ids(&store.read.catalog.load()),
            before_fenced_ids
        );
        assert!(store.health().unsealed_events >= 3);
        let l0_files: Vec<_> = fs::read_dir(data_dir.join("blocks/L0"))
            .unwrap()
            .flatten()
            .collect();
        assert!(l0_files.is_empty());

        store.set_writer_epoch(2);
        assert!(!store.seal_wal().unwrap().is_empty());
        assert_catalog_matches_manifest(store, sample_queries);
    }

    fn verify_l2_to_l3_cow_sharing(store: &Store, sample_queries: &[Query]) {
        let target_bucket = stream_bucket_parts("edge-a", "room-0");
        let mut saw_l2_to_l3 = false;
        loop {
            let before_cat = store.read.catalog.load_full();
            let l2_ready = store
                .manifest
                .live_segments()
                .unwrap()
                .iter()
                .filter(|s| s.level == SegmentLevel::L2 && s.bucket == Some(target_bucket))
                .count();
            let did_step = store.compact_step().unwrap();
            if !did_step {
                break;
            }
            let after_cat = store.read.catalog.load_full();
            if l2_ready >= store.config.l2_bucket_compaction_trigger {
                assert!(Arc::ptr_eq(&before_cat.hot, &after_cat.hot));
                let mut untouched_shared = 0usize;
                for b in 0..256usize {
                    if Arc::ptr_eq(&before_cat.cold.buckets[b], &after_cat.cold.buckets[b]) {
                        untouched_shared += 1;
                    }
                }
                assert!(untouched_shared >= 254);
                saw_l2_to_l3 = true;
            }
            assert_catalog_matches_manifest(store, sample_queries);
        }
        assert!(saw_l2_to_l3);
    }

    #[test]
    fn incremental_live_catalog_matches_manifest_rebuild_across_seals_compactions_eviction_and_reopen()
     {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 256;
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 2;
        cfg.l2_bucket_compaction_trigger = 2;
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

        let sample_queries = vec![
            Query {
                kind: Some(Kind::try_from("post").unwrap()),
                ..Query::default()
            },
            Query {
                source: Some(InstanceName::try_from("edge-b").unwrap()),
                ..Query::default()
            },
            Query {
                text: Some("batch".to_owned()),
                ..Query::default()
            },
        ];

        for round in 0..16i64 {
            let cold_before = Arc::clone(&store.read.catalog.load().cold);
            for w in 0..2i64 {
                let src = if (round + w) % 2 == 0 {
                    "edge-a"
                } else {
                    "edge-b"
                };
                let ev = mk_store_event(
                    src,
                    &format!("room-{}", (round + w) % 2),
                    if w == 0 { "post" } else { "reply" },
                    Some(&format!("k-{round}-{w}")),
                    1_000 + round * 100 + w,
                    None,
                    &format!(
                        "batch payload padding {round}-{w} 0123456789abcdefghijklmnopqrstuvwxyz"
                    ),
                );
                store.append(&[ev]).unwrap();
            }
            assert!(!store.seal_wal().unwrap().is_empty());
            assert!(Arc::ptr_eq(&cold_before, &store.read.catalog.load().cold));
            assert_catalog_matches_manifest(&store, &sample_queries);
        }

        verify_l2_to_l3_cow_sharing(&store, &sample_queries);
        assert!(store.read.catalog.load().cold.total_segments > 0);

        let evict_target = store
            .manifest
            .live_segments()
            .unwrap()
            .into_iter()
            .find(|s| s.bucket.is_some())
            .unwrap();
        store
            .manifest
            .update_segment_replicas_fenced(1, evict_target.seg_id, 0)
            .unwrap();
        assert!(store.evict_local_segment(evict_target.seg_id, &evict_target.rel_path));
        assert!(!dir.path().join(&evict_target.rel_path).exists());
        assert_catalog_matches_manifest(&store, &sample_queries);

        verify_fenced_batch_seal_rollback(&store, dir.path(), &sample_queries);
        drop(store);

        let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
        assert_catalog_matches_manifest(&reopened, &sample_queries);
    }

    fn run_concurrent_reader_loop(store: &Store, done: &AtomicBool) {
        let sid = StreamId {
            source: InstanceName::try_from("src-0").unwrap(),
            stream: Stream::try_from("st-0").unwrap(),
        };
        let key = Key::try_from("key-0").unwrap();
        let mut key_set = HashSet::new();
        key_set.insert(key.clone());
        while !done.load(Ordering::Acquire) {
            let _ = store
                .query(&Query {
                    kind: Some(Kind::try_from("post").unwrap()),
                    limit: 20,
                    ..Query::default()
                })
                .unwrap();
            let _ = store
                .latest(&sid, None, NonZeroUsize::new(10).unwrap())
                .unwrap();
            let _ = store.find(&sid, &key).unwrap();
            let _ = store.newest_of(&sid, &key_set).unwrap();
            let _ = store.streams().unwrap();
            let _ = store.health();
        }
    }

    #[test]
    fn concurrent_writes_seals_compactions_and_queries_keep_catalog_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 512;
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 2;
        cfg.l2_bucket_compaction_trigger = 2;
        let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());
        let done = Arc::new(AtomicBool::new(false));

        let total_events = 240i64;
        let s_write = Arc::clone(&store);
        let d_write = Arc::clone(&done);
        let writer = std::thread::spawn(move || {
            for i in 0..total_events {
                let ev = mk_store_event(
                    if i % 2 == 0 { "src-0" } else { "src-1" },
                    &format!("st-{}", i % 4),
                    if i % 3 == 0 { "post" } else { "reply" },
                    Some(&format!("key-{}", i % 20)),
                    10_000 + i,
                    None,
                    &format!("concurrent event body {i:04} 0123456789abcdef"),
                );
                s_write.append(&[ev]).unwrap();
            }
            d_write.store(true, Ordering::Release);
        });

        let s_seal = Arc::clone(&store);
        let d_seal = Arc::clone(&done);
        let sealer = std::thread::spawn(move || {
            while !d_seal.load(Ordering::Acquire) {
                let _ = s_seal.seal_wal().unwrap();
                std::thread::yield_now();
            }
        });

        let s_compact = Arc::clone(&store);
        let d_compact = Arc::clone(&done);
        let compactor = std::thread::spawn(move || {
            while !d_compact.load(Ordering::Acquire) {
                let _ = s_compact.compact_step().unwrap();
                std::thread::yield_now();
            }
        });

        let s_read = Arc::clone(&store);
        let d_read = Arc::clone(&done);
        let reader = std::thread::spawn(move || run_concurrent_reader_loop(&s_read, &d_read));

        writer.join().unwrap();
        sealer.join().unwrap();
        compactor.join().unwrap();
        reader.join().unwrap();

        let _ = store.seal_wal().unwrap();
        while store.compact_step().unwrap() {}
        let queries = vec![
            Query {
                kind: Some(Kind::try_from("post").unwrap()),
                ..Query::default()
            },
            Query {
                source: Some(InstanceName::try_from("src-1").unwrap()),
                ..Query::default()
            },
        ];
        assert_catalog_matches_manifest(&store, &queries);

        let all = store
            .read_after(
                None,
                NonZeroUsize::new(1_000).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(all.len(), usize::try_from(total_events).unwrap());
        drop(store);

        let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
        assert_catalog_matches_manifest(&reopened, &queries);
        let all_reopened = reopened
            .read_after(
                None,
                NonZeroUsize::new(1_000).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(all_reopened.len(), usize::try_from(total_events).unwrap());
    }

    fn codecs_with_chat_all() -> Arc<Codecs> {
        let mut codecs = Codecs::default();
        codec::register(&mut codecs).unwrap();
        Arc::new(codecs)
    }

    fn seed_q5_store_events(store: &Store, target_parent: kernel::Origin) {
        let mut batch = Vec::new();
        for i in 0..80i64 {
            let kind = if i % 15 == 14 { "post.deleted" } else { "post" };
            let key = format!("k-{}", i % 25);
            let sender = if i < 6 { 101 } else { 202 };
            let tag = if i < 6 { "rarealpha" } else { "commonbeta" };
            let parent = (i == 2 || i == 40).then_some(target_parent);
            let mut ev = mk_store_event(
                "src-a",
                "room-1",
                kind,
                Some(&key),
                10_000 + i * 50,
                parent,
                &format!("s={sender}|t={tag} message body number {i:03} padding text"),
            );
            ev.ingested_at = Timestamp::from_millis(20_000 + i * 100);
            batch.push(ev);
        }
        for chunk in batch.chunks(20) {
            store.append(chunk).unwrap();
            let _ = store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();
        let tail = mk_store_event(
            "src-a",
            "room-1",
            "post",
            Some("k-0"),
            19_000,
            None,
            "s=101|t=rarealpha hot overlay update",
        );
        store.append(&[tail]).unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cold_lazy_vs_hot_soa_equivalence_across_codecs_overlays_and_selective_bypass() {
        let target_parent = kernel::Origin {
            node: NodeId::from_public_key(b"q5-store-parent"),
            sequence: Sequence::new(NonZeroU64::new(7).unwrap()),
        };
        let stream = StreamId {
            source: InstanceName::try_from("src-a").unwrap(),
            stream: Stream::try_from("room-1").unwrap(),
        };
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
        let codecs = codecs_with_chat_all();

        for text_codec in ["chat-1", "chat-2"] {
            let dir_hot = tempfile::tempdir().unwrap();
            let dir_cold = tempfile::tempdir().unwrap();
            let mut cfg_hot = StoreConfig::new(dir_hot.path());
            cfg_hot.block_events = 32;
            cfg_hot.l0_compaction_trigger = 2;
            cfg_hot.l1_compaction_trigger = 2;
            cfg_hot.l2_bucket_compaction_trigger = 2;
            cfg_hot.text_codec = text_codec.to_owned();
            cfg_hot.block_cache_entries = 1_024;

            let mut cfg_cold = cfg_hot.clone();
            cfg_cold.data_dir = dir_cold.path().to_path_buf();
            cfg_cold.block_cache_entries = 0;

            let hot = Store::open(cfg_hot, Arc::clone(&codecs), shapes.clone()).unwrap();
            let cold = Store::open(cfg_cold, Arc::clone(&codecs), shapes.clone()).unwrap();
            seed_q5_store_events(&hot, target_parent);
            seed_q5_store_events(&cold, target_parent);

            let queries = vec![
                Query {
                    text: Some("rarealpha".to_owned()),
                    ..Query::default()
                },
                Query {
                    text: Some("commonbeta".to_owned()),
                    ..Query::default()
                },
                Query {
                    sender: Some(101),
                    text: Some("rarealpha".to_owned()),
                    ..Query::default()
                },
                Query {
                    parent: Some(target_parent),
                    ..Query::default()
                },
                Query {
                    kind: Some(Kind::try_from("post.deleted").unwrap()),
                    ..Query::default()
                },
                Query {
                    since: Some(Timestamp::from_millis(10_500)),
                    until: Some(Timestamp::from_millis(12_000)),
                    ingested_since: Some(Timestamp::from_millis(21_000)),
                    ingested_until: Some(Timestamp::from_millis(24_000)),
                    ..Query::default()
                },
            ];

            for q in &queries {
                assert_eq!(hot.query(q).unwrap(), cold.query(q).unwrap());
            }

            let k0 = Key::try_from("k-0").unwrap();
            assert_eq!(
                hot.find(&stream, &k0).unwrap(),
                cold.find(&stream, &k0).unwrap()
            );

            let key_set: HashSet<Key> = ["k-0", "k-14", "k-24", "k-absent"]
                .into_iter()
                .map(|k| Key::try_from(k).unwrap())
                .collect();
            assert_eq!(
                hot.newest_of(&stream, &key_set).unwrap(),
                cold.newest_of(&stream, &key_set).unwrap()
            );

            assert_eq!(
                hot.latest(&stream, None, NonZeroUsize::new(25).unwrap())
                    .unwrap(),
                cold.latest(&stream, None, NonZeroUsize::new(25).unwrap())
                    .unwrap()
            );

            let _ = hot.seal_wal().unwrap();
            hot.read.blocks.remove_where(|_| true);
            let selective_res = hot
                .query(&Query {
                    parent: Some(target_parent),
                    ..Query::default()
                })
                .unwrap();
            assert_eq!(selective_res.len(), 2);
            let segs = hot.manifest.live_segments().unwrap();
            for seg in &segs {
                for bid in 0..8u32 {
                    assert!(
                        hot.read
                            .blocks
                            .get((seg.seg_id, bid), hash_seg_u32(seg.seg_id, bid))
                            .is_none()
                    );
                }
            }

            let broad_res = hot
                .query(&Query {
                    text: Some("commonbeta".to_owned()),
                    ..Query::default()
                })
                .unwrap();
            assert!(broad_res.len() > SELECTIVE_BYPASS_MAX);
            let mut cached_any = false;
            for seg in &segs {
                for bid in 0..8u32 {
                    if hot
                        .read
                        .blocks
                        .get((seg.seg_id, bid), hash_seg_u32(seg.seg_id, bid))
                        .is_some()
                    {
                        cached_any = true;
                    }
                }
            }
            assert!(cached_any);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn backfill_latest_and_newest_of_early_stop_without_opening_older_segments() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 2;
        cfg.l2_bucket_compaction_trigger = 2;
        let store = Store::open(cfg, codecs, Vec::new()).unwrap();
        let stream = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("room").unwrap(),
        };

        for round in 0..8i64 {
            let mut batch = Vec::new();
            for j in 0..4i64 {
                let idx = round * 4 + j;
                let key = if idx == 0 {
                    "k1".to_owned()
                } else if idx == 1 {
                    "k2".to_owned()
                } else {
                    format!("old-{idx}")
                };
                batch.push(mk_store_event(
                    "src",
                    "room",
                    "post",
                    Some(&key),
                    2_000 + idx,
                    None,
                    &format!("l3-val-{idx}"),
                ));
            }
            store.append(&batch).unwrap();
            let _ = store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();
        let l3_segs: Vec<SegmentId> = store
            .manifest
            .live_segments()
            .unwrap()
            .into_iter()
            .map(|m| m.seg_id)
            .collect();
        assert_eq!(l3_segs.len(), 1);
        let l3_seg_id = l3_segs[0];

        let mut backfill = Vec::new();
        for i in 0..10i64 {
            let key = if i == 5 {
                "k1".to_owned()
            } else {
                format!("bf-{i}")
            };
            backfill.push(mk_store_event(
                "src",
                "room",
                "post",
                Some(&key),
                500 + i,
                None,
                &format!("backfill-val-{i}"),
            ));
        }
        store.append(&backfill).unwrap();
        let l0_seg_id = store.seal_wal().unwrap()[0];

        store.read.readers.remove_where(|_| true);
        let k1 = Key::try_from("k1").unwrap();
        let k2 = Key::try_from("k2").unwrap();
        let only_k1: HashSet<Key> = [k1.clone()].into_iter().collect();
        let res_k1 = store.newest_of(&stream, &only_k1).unwrap();
        assert_eq!(
            res_k1.get(&k1).unwrap().event.payload.as_ref(),
            b"backfill-val-5"
        );
        assert!(
            store
                .read
                .readers
                .get(l3_seg_id, hash_seg_id(l3_seg_id))
                .is_none()
        );

        let both_keys: HashSet<Key> = [k1.clone(), k2.clone()].into_iter().collect();
        let res_both = store.newest_of(&stream, &both_keys).unwrap();
        assert_eq!(
            res_both.get(&k1).unwrap().event.payload.as_ref(),
            b"backfill-val-5"
        );
        assert_eq!(
            res_both.get(&k2).unwrap().event.payload.as_ref(),
            b"l3-val-1"
        );

        store.read.readers.remove_where(|_| true);
        let top5 = store
            .latest(&stream, None, NonZeroUsize::new(5).unwrap())
            .unwrap();
        let ats: Vec<i64> = top5.iter().map(|s| s.event.at.as_millis()).collect();
        assert_eq!(ats, vec![2_031, 2_030, 2_029, 2_028, 2_027]);
        assert!(
            store
                .read
                .readers
                .get(l0_seg_id, hash_seg_id(l0_seg_id))
                .is_none()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn query_locality_coordinated_early_stop_and_ingested_fine_bloom_tightening() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.reader_cache_entries = 128;
        let store = Store::open(cfg, codecs, Vec::new()).unwrap();

        let mut remote_seg_ids = Vec::new();
        for s in 0..45i64 {
            let mut batch = Vec::new();
            for j in 0..3i64 {
                let mut ev = mk_store_event(
                    "src",
                    "room",
                    "post",
                    None,
                    1_000 + s * 100 + j,
                    None,
                    &format!("matchtoken seg {s:02} row {j}"),
                );
                ev.ingested_at = Timestamp::from_millis(10_000 + s * 10_000 + j);
                batch.push(ev);
            }
            store.append(&batch).unwrap();
            let seg_id = store.seal_wal().unwrap()[0];
            if s < 5 {
                remote_seg_ids.push(seg_id);
            }
        }

        let conn = rusqlite::Connection::open(dir.path().join("manifest.db")).unwrap();
        for seg_id in &remote_seg_ids {
            let rel: String = conn
                .query_row(
                    "SELECT path FROM segments WHERE seg_id = ?1",
                    rusqlite::params![seg_id.0.cast_signed()],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute(
                "UPDATE segments SET replicas = 0 WHERE seg_id = ?1",
                rusqlite::params![seg_id.0.cast_signed()],
            )
            .unwrap();
            let _ = fs::remove_file(dir.path().join(rel));
        }
        drop(conn);
        store.rebuild_catalog_from_manifest().unwrap();
        store.read.readers.remove_where(|_| true);

        let q = Query {
            text: Some("matchtoken".to_owned()),
            limit: 5,
            ..Query::default()
        };
        let mut local_hits = Vec::new();
        let mut remote_hits = Vec::new();
        store.read.catalog.load().select_segments(
            &q,
            &QueryPlan::build(&q),
            &mut local_hits,
            &mut remote_hits,
        );
        assert_eq!(local_hits.len(), 40);
        assert_eq!(remote_hits.len(), 5);
        for w in local_hits.windows(2) {
            assert!(w[0].meta.max_seq >= w[1].meta.max_seq);
        }

        let got = store.query(&q).unwrap();
        assert_eq!(got.len(), 5);
        for w in got.windows(2) {
            assert!(w[0].sequence < w[1].sequence);
        }
        let opened_local = local_hits
            .iter()
            .filter(|e| {
                store
                    .read
                    .readers
                    .get(e.meta.seg_id, hash_seg_id(e.meta.seg_id))
                    .is_some()
            })
            .count();
        assert!(
            opened_local < 20,
            "expected early-stop to open far fewer than 40 segments, opened {opened_local}"
        );
        for seg_id in &remote_seg_ids {
            assert!(
                store
                    .read
                    .readers
                    .get(*seg_id, hash_seg_id(*seg_id))
                    .is_none()
            );
        }

        let mut fine_only_hits_local = Vec::new();
        let mut fine_only_hits_remote = Vec::new();
        let narrow_miss_q = Query {
            ingested_since: Some(Timestamp::from_millis(10_500)),
            ingested_until: Some(Timestamp::from_millis(10_550)),
            ..Query::default()
        };
        store.read.catalog.load().select_segments(
            &narrow_miss_q,
            &QueryPlan::build(&narrow_miss_q),
            &mut fine_only_hits_local,
            &mut fine_only_hits_remote,
        );
        assert!(store.query(&narrow_miss_q).unwrap().is_empty());
    }

    fn linear_query_oracle(
        all_events: &[StoredEvent],
        shapes: &[Arc<dyn Shape>],
        query: &Query,
    ) -> Vec<StoredEvent> {
        let needle_lower = query
            .text
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let mut extracted = Extracted::default();
        let mut matched = Vec::new();
        for stored in all_events {
            let ev = &stored.event;
            if let Some(src) = &query.source
                && &ev.source != src
            {
                continue;
            }
            if let Some(stream) = &query.stream
                && !stream.holds(ev)
            {
                continue;
            }
            if let Some(kind) = &query.kind
                && &ev.kind != kind
            {
                continue;
            }
            if let Some(since) = query.since
                && ev.at < since
            {
                continue;
            }
            if let Some(until) = query.until
                && ev.at > until
            {
                continue;
            }
            if let Some(since) = query.ingested_since
                && ev.ingested_at < since
            {
                continue;
            }
            if let Some(until) = query.ingested_until
                && ev.ingested_at > until
            {
                continue;
            }
            if let Some(parent) = query.parent
                && ev.parent != Some(parent)
            {
                continue;
            }
            if query.sender.is_some() || needle_lower.is_some() {
                extracted.clear();
                let payload = ev.payload.as_ref();
                let mut matched_shape = false;
                for shape in shapes {
                    if shape.kind().matches(&ev.kind, ev.version) {
                        shape.extract(payload, &mut extracted);
                        matched_shape = true;
                        break;
                    }
                }
                if let Some(sender) = query.sender
                    && extracted.sender != Some(sender)
                {
                    continue;
                }
                if let Some(needle) = &needle_lower {
                    let text_ok = if matched_shape {
                        extracted.text_spans.iter().any(|span| {
                            payload
                                .get(span.clone())
                                .and_then(|s| std::str::from_utf8(s).ok())
                                .is_some_and(|t| t.to_lowercase().contains(needle))
                        })
                    } else {
                        std::str::from_utf8(payload)
                            .is_ok_and(|t| t.to_lowercase().contains(needle))
                    };
                    if !text_ok {
                        continue;
                    }
                }
            }
            matched.push(stored.clone());
        }
        matched
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cost_ordered_intersection_mixed_heavy_row_sender_and_ingested_gates() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
        let mut cfg = StoreConfig::new(dir.path());
        cfg.block_events = 128;
        let store = Store::open(cfg, codecs, shapes.clone()).unwrap();

        let target_parent = kernel::Origin {
            node: NodeId::from_public_key(b"q7-parent"),
            sequence: Sequence::new(NonZeroU64::new(33).unwrap()),
        };

        let mut events = Vec::new();
        for i in 0..1_200i64 {
            let stream = format!("room-{}", i % 6);
            let sender = if i % 100 == 0 {
                7_001
            } else if i % 3 == 0 {
                7_002
            } else {
                7_003
            };
            let rare_fts = if i == 100 || i == 101 || i == 200 {
                "ultrascarcekey"
            } else {
                ""
            };
            let medium_fts = if i % 20 == 0 { "midtermword" } else { "" };
            let heavy_fts = if i % 2 == 0 {
                "heavystopword"
            } else {
                "otherword"
            };
            let parent = (i == 100 || i == 600).then_some(target_parent);
            let mut ev = mk_store_event(
                "src",
                &stream,
                "post",
                None,
                10_000 + i * 10,
                parent,
                &format!("s={sender}|t={heavy_fts} {medium_fts} {rare_fts} row{i:04}"),
            );
            ev.ingested_at = Timestamp::from_millis(50_000 + i * 100);
            events.push(ev);
        }
        store.append(&events).unwrap();
        let _ = store.seal_wal().unwrap();

        let all = store
            .read_after(
                None,
                NonZeroUsize::new(2_000).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(all.len(), 1_200);

        let room4 = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("room-4").unwrap(),
        };
        let room_absent = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("room-999").unwrap(),
        };

        let test_queries = vec![
            Query {
                sender: Some(7_002),
                text: Some("ultrascarcekey".to_owned()),
                ..Query::default()
            },
            Query {
                sender: Some(7_001),
                text: Some("heavystopword midtermword".to_owned()),
                ..Query::default()
            },
            Query {
                stream: Some(room4.clone()),
                text: Some("heavystopword".to_owned()),
                ..Query::default()
            },
            Query {
                stream: Some(room4),
                sender: Some(7_001),
                text: Some("heavystopword".to_owned()),
                ingested_since: Some(Timestamp::from_millis(55_000)),
                ingested_until: Some(Timestamp::from_millis(120_000)),
                ..Query::default()
            },
            Query {
                parent: Some(target_parent),
                text: Some("heavystopword".to_owned()),
                ingested_since: Some(Timestamp::from_millis(55_000)),
                ingested_until: Some(Timestamp::from_millis(65_000)),
                ..Query::default()
            },
            Query {
                ingested_since: Some(Timestamp::from_millis(52_000)),
                ingested_until: Some(Timestamp::from_millis(54_000)),
                ..Query::default()
            },
            Query {
                text: Some("heavystopword".to_owned()),
                ingested_since: Some(Timestamp::from_millis(60_000)),
                ingested_until: Some(Timestamp::from_millis(160_000)),
                ..Query::default()
            },
            Query {
                stream: Some(room_absent),
                text: Some("heavystopword".to_owned()),
                ..Query::default()
            },
            Query {
                text: Some("heavystopword nonexistenttokenxyz".to_owned()),
                ..Query::default()
            },
        ];

        for q in &test_queries {
            let expected = linear_query_oracle(&all, &shapes, q);
            let actual = store.query(q).unwrap();
            assert_eq!(actual, expected);
        }

        let wide_bounded_q = Query {
            ingested_since: Some(Timestamp::from_millis(60_000)),
            ingested_until: Some(Timestamp::from_millis(160_000)),
            limit: 10,
            ..Query::default()
        };
        let wide_got = store.query(&wide_bounded_q).unwrap();
        assert_eq!(wide_got.len(), 10);
        for row in &wide_got {
            assert!(row.event.ingested_at.as_millis() >= 60_000);
            assert!(row.event.ingested_at.as_millis() <= 160_000);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn streaming_visitors_early_exit_and_paginated_segment_order() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.block_events = 8;
        let store = Store::open(cfg, codecs, Vec::new()).unwrap();
        let oracle = kernel::MemoryJournal::default();

        for seg_idx in 0..8i64 {
            let mut batch = Vec::new();
            for j in 0..10i64 {
                let stream = if seg_idx == 7 && j < 5 {
                    "empty-latest-other".to_owned()
                } else {
                    format!("room-{}", j % 3)
                };
                let at = if seg_idx == 5 {
                    1_000 + j * 3
                } else if seg_idx == 7 {
                    50_000 + j
                } else {
                    5_000 + seg_idx * 500 + j * 17
                };
                batch.push(mk_store_event(
                    "src",
                    &stream,
                    "post",
                    Some(&format!("k-{seg_idx}-{j}")),
                    at,
                    None,
                    &format!("stream payload {seg_idx}-{j}"),
                ));
            }
            store.append(&batch).unwrap();
            oracle.append(&batch).unwrap();
            let _ = store.seal_wal().unwrap();
        }
        let hot_batch: Vec<Event> = (0..6i64)
            .map(|j| {
                mk_store_event(
                    "src",
                    "room-0",
                    "post",
                    Some(&format!("kh-{j}")),
                    6_200 + j * 40,
                    None,
                    &format!("hot stream payload {j}"),
                )
            })
            .collect();
        store.append(&hot_batch).unwrap();
        oracle.append(&hot_batch).unwrap();

        let room0 = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("room-0").unwrap(),
        };
        let expected_latest = oracle
            .latest(&room0, None, NonZeroUsize::new(100).unwrap())
            .unwrap();
        let mut got_latest = Vec::new();
        store
            .visit_latest(&room0, None, NonZeroUsize::new(100).unwrap(), &mut |s| {
                got_latest.push(s.clone());
                true
            })
            .unwrap();
        assert_eq!(got_latest, expected_latest);

        let mid_cursor = Cursor::of(&expected_latest[5]);
        assert_eq!(
            store
                .latest(&room0, Some(mid_cursor), NonZeroUsize::new(12).unwrap())
                .unwrap(),
            oracle
                .latest(&room0, Some(mid_cursor), NonZeroUsize::new(12).unwrap())
                .unwrap()
        );

        let mut early_latest = Vec::new();
        store
            .visit_latest(&room0, None, NonZeroUsize::new(50).unwrap(), &mut |s| {
                early_latest.push(s.clone());
                early_latest.len() < 3
            })
            .unwrap();
        assert_eq!(early_latest, expected_latest[..3].to_vec());

        let q = Query {
            text: Some("payload".to_owned()),
            ..Query::default()
        };
        let mut visited_q = Vec::new();
        store
            .visit_query(&q, &mut |s| {
                visited_q.push(s.clone());
                true
            })
            .unwrap();
        visited_q.sort_unstable_by_key(|s| s.sequence);
        assert_eq!(visited_q, store.query(&q).unwrap());

        let mut early_q = 0usize;
        store
            .visit_query(&q, &mut |_| {
                early_q += 1;
                early_q < 4
            })
            .unwrap();
        assert_eq!(early_q, 4);

        let mut full_seg_order = Vec::new();
        store
            .visit_after(
                None,
                NonZeroUsize::MAX,
                ReplayOrder::SegmentOrder,
                &mut |s| {
                    full_seg_order.push(s.sequence.get());
                    true
                },
            )
            .unwrap();
        assert_eq!(full_seg_order.len(), 86);
        full_seg_order.sort_unstable();
        let expected_seqs: Vec<u64> = (1..=86).collect();
        assert_eq!(full_seg_order, expected_seqs);

        let mut early_seg_order = 0usize;
        store
            .visit_after(
                None,
                NonZeroUsize::MAX,
                ReplayOrder::SegmentOrder,
                &mut |_| {
                    early_seg_order += 1;
                    early_seg_order < 5
                },
            )
            .unwrap();
        assert_eq!(early_seg_order, 5);

        let mut early_strict = Vec::new();
        store
            .visit_after(
                None,
                NonZeroUsize::new(100).unwrap(),
                ReplayOrder::StrictSequence,
                &mut |s| {
                    early_strict.push(s.sequence.get());
                    early_strict.len() < 9
                },
            )
            .unwrap();
        assert_eq!(early_strict, (1..=9).collect::<Vec<u64>>());

        let mut pos = None;
        let mut paged_seqs = Vec::new();
        loop {
            let page = store
                .read_after(
                    pos,
                    NonZeroUsize::new(7).unwrap(),
                    ReplayOrder::SegmentOrder,
                )
                .unwrap();
            if page.is_empty() {
                break;
            }
            for ev in &page {
                paged_seqs.push(ev.sequence.get());
            }
            pos = Some(page.last().unwrap().sequence);
        }
        assert_eq!(paged_seqs, expected_seqs);
    }

    fn verify_concurrent_visitor_snapshot(store: &Store, stream: &StreamId, key: &Key) {
        let floor = JournalReader::last(store).unwrap().map_or(0, Sequence::get);
        let mut strict_seqs = Vec::new();
        store
            .visit_after(
                None,
                NonZeroUsize::MAX,
                ReplayOrder::StrictSequence,
                &mut |s| {
                    strict_seqs.push(s.sequence.get());
                    true
                },
            )
            .unwrap();
        for w in strict_seqs.windows(2) {
            assert!(w[0] < w[1]);
        }
        if floor > 0 {
            assert!(strict_seqs.len() >= usize::try_from(floor).unwrap());
            for expected in 1..=floor {
                assert_eq!(
                    strict_seqs[usize::try_from(expected - 1).unwrap()],
                    expected
                );
            }
        }

        let mut seg_seqs = Vec::new();
        store
            .visit_after(
                None,
                NonZeroUsize::MAX,
                ReplayOrder::SegmentOrder,
                &mut |s| {
                    seg_seqs.push(s.sequence.get());
                    true
                },
            )
            .unwrap();
        let raw_len = seg_seqs.len();
        seg_seqs.sort_unstable();
        seg_seqs.dedup();
        assert_eq!(seg_seqs.len(), raw_len);
        if floor > 0 {
            assert!(seg_seqs.len() >= usize::try_from(floor).unwrap());
            for expected in 1..=floor {
                assert_eq!(seg_seqs[usize::try_from(expected - 1).unwrap()], expected);
            }
        }

        let mut latest_seqs = HashSet::new();
        store
            .visit_latest(stream, None, NonZeroUsize::new(64).unwrap(), &mut |s| {
                assert!(latest_seqs.insert(s.sequence));
                true
            })
            .unwrap();

        let mut q_seqs = HashSet::new();
        store
            .visit_query(
                &Query {
                    stream: Some(stream.clone()),
                    ..Query::default()
                },
                &mut |s| {
                    assert!(q_seqs.insert(s.sequence));
                    true
                },
            )
            .unwrap();

        let mut find_seqs = HashSet::new();
        store
            .visit_find(stream, key, &mut |s| {
                assert!(find_seqs.insert(s.sequence));
                true
            })
            .unwrap();
    }

    #[test]
    fn concurrent_seal_visibility_zero_miss_zero_dup() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 256;
        cfg.block_events = 8;
        let store = Arc::new(Store::open(cfg, codecs, Vec::new()).unwrap());
        let done = Arc::new(AtomicBool::new(false));
        let stream = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("hot-stream").unwrap(),
        };
        let key = Key::try_from("shared-k").unwrap();

        let s_write = Arc::clone(&store);
        let d_write = Arc::clone(&done);
        let writer = std::thread::spawn(move || {
            for i in 0..120i64 {
                let ev = mk_store_event(
                    "src",
                    "hot-stream",
                    "post",
                    Some("shared-k"),
                    1_000 + i,
                    None,
                    &format!("concurrent seal payload {i:04} 0123456789abcdef"),
                );
                s_write.append(&[ev]).unwrap();
            }
            d_write.store(true, Ordering::Release);
        });

        let s_seal = Arc::clone(&store);
        let d_seal = Arc::clone(&done);
        let sealer = std::thread::spawn(move || {
            while !d_seal.load(Ordering::Acquire) {
                let _ = s_seal.seal_wal();
                std::thread::yield_now();
            }
            let _ = s_seal.seal_wal();
        });

        let s_read = Arc::clone(&store);
        let d_read = Arc::clone(&done);
        let stream_r = stream.clone();
        let key_r = key.clone();
        let reader = std::thread::spawn(move || {
            for _ in 0..24 {
                verify_concurrent_visitor_snapshot(&s_read, &stream_r, &key_r);
                if d_read.load(Ordering::Acquire) {
                    break;
                }
                std::thread::yield_now();
            }
        });

        writer.join().unwrap();
        sealer.join().unwrap();
        reader.join().unwrap();
        verify_concurrent_visitor_snapshot(&store, &stream, &key);
    }

    #[test]
    fn probe_ingested_fine_bloom_not_loosened_by_coarse_hit() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let store = Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap();

        let mut e1 = mk_store_event("src", "room", "post", None, 10_000, None, "a");
        e1.ingested_at = Timestamp::from_millis(10_000);
        let mut e2 = mk_store_event("src", "room", "post", None, 12_000, None, "b");
        e2.ingested_at = Timestamp::from_millis(12_000);
        store.append(&[e1, e2]).unwrap();
        let _ = store.seal_wal().unwrap();

        let q = Query {
            ingested_since: Some(Timestamp::from_millis(10_500)),
            ingested_until: Some(Timestamp::from_millis(10_550)),
            ..Query::default()
        };
        let plan = QueryPlan::build(&q);
        assert!(matches!(
            plan.ingested_probes,
            IngestedWindowProbes::FineOrCoarse { .. }
        ));
        let mut local_hits = Vec::new();
        let mut remote_hits = Vec::new();
        store
            .read
            .catalog
            .load()
            .select_segments(&q, &plan, &mut local_hits, &mut remote_hits);
        assert!(local_hits.is_empty());
        assert!(remote_hits.is_empty());
    }

    fn text_query(needle: &str) -> Query {
        Query {
            text: Some(needle.to_owned()),
            ..Query::default()
        }
    }

    #[test]
    fn short_text_unigram_bigram_and_ascii_mask_prune_without_opening_segments() {
        let dir = tempfile::tempdir().unwrap();
        let mut codecs = Codecs::default();
        codec::register(&mut codecs).unwrap();
        let codecs = Arc::new(codecs);
        let mut cfg = StoreConfig::new(dir.path());
        cfg.block_events = 32;
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 2;
        cfg.l2_bucket_compaction_trigger = 2;
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

        for seg_idx in 0..8usize {
            let batch: Vec<_> = (0..40usize)
                .map(|row| {
                    let body = format!("alpha beta message {seg_idx} row {row} line\\nnext");
                    let at = i64::try_from(seg_idx * 100 + row).unwrap();
                    mk_store_event(
                        "src",
                        &format!("ch-{seg_idx}"),
                        "post",
                        None,
                        at,
                        None,
                        &body,
                    )
                })
                .collect();
            store.append(&batch).unwrap();
            let _ = store.seal_wal().unwrap();
        }

        let specials = [
            mk_store_event(
                "src",
                "ch-special",
                "post",
                None,
                10_000,
                None,
                "hello ㅤ world",
            ),
            mk_store_event(
                "src",
                "ch-special",
                "post",
                None,
                10_001,
                None,
                "pair ㅤㅤ filler",
            ),
        ];
        store.append(&specials).unwrap();
        let _ = store.seal_wal().unwrap();
        store.compact_all().unwrap();
        drop(store);

        let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
        let segs = reopened.manifest.live_segments().unwrap();
        assert!(segs.len() >= 2);

        let nl_q = text_query("\n");
        let nl_plan = QueryPlan::build(&nl_q);
        let mut local_hits = Vec::new();
        let mut remote_hits = Vec::new();
        reopened.read.catalog.load().select_segments(
            &nl_q,
            &nl_plan,
            &mut local_hits,
            &mut remote_hits,
        );
        assert!(local_hits.is_empty());
        assert!(reopened.query(&nl_q).unwrap().is_empty());
        for seg in &segs {
            assert!(
                reopened
                    .read
                    .readers
                    .get(seg.seg_id, hash_seg_id(seg.seg_id))
                    .is_none()
            );
        }

        let bi_q = text_query("ㅤㅤ");
        let bi_plan = QueryPlan::build(&bi_q);
        local_hits.clear();
        reopened.read.catalog.load().select_segments(
            &bi_q,
            &bi_plan,
            &mut local_hits,
            &mut remote_hits,
        );
        assert_eq!(local_hits.len(), 1);
        assert_eq!(reopened.query(&bi_q).unwrap().len(), 1);
        assert_eq!(reopened.query(&text_query("ㅤ")).unwrap().len(), 2);
        assert_eq!(reopened.query(&text_query("\\n")).unwrap().len(), 320);
        let mixed_h = reopened.query(&text_query("h")).unwrap();
        assert!(
            mixed_h
                .iter()
                .any(|r| r.event.payload.as_ref() == b"hello \xe3\x85\xa4 world")
        );
    }

    #[test]
    fn short_text_unicode_folding_and_legacy_segment_coexistence() {
        let dir = tempfile::tempdir().unwrap();
        let mut codecs = Codecs::default();
        codec::register(&mut codecs).unwrap();
        let codecs = Arc::new(codecs);
        let mut cfg = StoreConfig::new(dir.path());
        cfg.block_events = 16;
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

        let cases = [
            "dotted İ only",
            "greek ς end",
            "cjk 你好 test",
            "score_under bar",
            "unit \u{212a} only",
        ];
        for (idx, body) in cases.iter().enumerate() {
            let at = i64::try_from(idx + 1).unwrap();
            store
                .append(&[mk_store_event(
                    "src",
                    &format!("ch-{idx}"),
                    "post",
                    None,
                    at,
                    None,
                    body,
                )])
                .unwrap();
            let _ = store.seal_wal().unwrap();
        }
        let segs = store.manifest.live_segments().unwrap();
        assert_eq!(segs.len(), 5);
        drop(store);

        let manifest_path = dir.path().join("manifest.db");
        strip_manifest_segment_filters(&manifest_path, segs[0].seg_id, segs[1].seg_id);

        let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
        let ascii_i = reopened.query(&text_query("i")).unwrap();
        assert!(
            !ascii_i
                .iter()
                .any(|r| std::str::from_utf8(r.event.payload.as_ref()).unwrap() == "dotted İ only")
        );
        assert_eq!(reopened.query(&text_query("İ")).unwrap().len(), 1);
        assert_eq!(reopened.query(&text_query("σ")).unwrap().len(), 1);
        assert_eq!(reopened.query(&text_query("你好")).unwrap().len(), 1);
        assert_eq!(reopened.query(&text_query("_")).unwrap().len(), 1);
        assert_eq!(reopened.query(&text_query("k")).unwrap().len(), 2);
        assert_eq!(reopened.query(&text_query("\u{212a}")).unwrap().len(), 3);
    }

    #[test]
    fn cached_block_slab_bmh_handles_row_boundaries_and_json_key_isolation() {
        struct BodyOnlyShape;
        impl Shape for BodyOnlyShape {
            fn kind(&self) -> kernel::KindVersion {
                kernel::KindVersion::static_new("msg", 1)
            }
            fn extract(&self, payload: &[u8], out: &mut kernel::Extracted) {
                let Ok(s) = std::str::from_utf8(payload) else {
                    return;
                };
                if let Some(start) = s.find("\"body\":\"") {
                    let body_start = start + 8;
                    if let Some(rel_end) = s[body_start..].find('"') {
                        out.text_spans.push(body_start..body_start + rel_end);
                    }
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut codecs = Codecs::default();
        codec::register(&mut codecs).unwrap();
        let codecs = Arc::new(codecs);
        let mut cfg = StoreConfig::new(dir.path());
        cfg.block_events = 64;
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(BodyOnlyShape)];
        let store = Store::open(cfg, codecs, shapes).unwrap();

        let mut batch = Vec::new();
        for i in 0..30usize {
            let body = match i {
                5 => "ends with so".to_owned(),
                6 => "ld prefix and real SOLD hit".to_owned(),
                12 => "only key test without target".to_owned(),
                18 => "cjk 你好 match".to_owned(),
                _ => format!("plain row {i}"),
            };
            let payload = format!("{{\"sender_id\":{i},\"body\":\"{body}\"}}");
            batch.push(mk_store_event(
                "src",
                "ch-1",
                "msg",
                None,
                i64::try_from(i + 1).unwrap(),
                None,
                &payload,
            ));
        }
        store.append(&batch).unwrap();
        let _ = store.seal_wal().unwrap();

        for _ in 0..3 {
            let sold = store.query(&text_query("SOLD")).unwrap();
            assert_eq!(sold.len(), 1);
            assert!(
                std::str::from_utf8(sold[0].event.payload.as_ref())
                    .unwrap()
                    .contains("real SOLD hit")
            );
            assert!(store.query(&text_query("sender_id")).unwrap().is_empty());
            assert_eq!(store.query(&text_query("你好")).unwrap().len(), 1);
        }
    }
}
