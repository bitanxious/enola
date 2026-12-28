use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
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
    QueryTerms, TextMatcher, bloom2048_bits_u64, bloom4096_bits_u64, hash_bytes_u64, hash_i64_u64,
    hash_origin, ingested_coarse_hash, ingested_fine_hash, quick_text_contains_ci, splitmix64,
    stream_bucket, stream_bucket_parts,
};
use crate::manifest::{
    LeaseTable, ManifestDb, ManifestError, ManifestSnapshot, PartitionSpec, SegmentId,
    SegmentLease, SegmentLevel, SegmentMeta,
};
use crate::object::ObjectKey;
use crate::placement::DistributedStorage;
use crate::postings::{
    DecodedIngestedPage, DecodedPostingPage, DeltaIds, PostingLookup, intersect_sorted_into,
};
use crate::segment::{
    BlockMeta, ColumnKind, IndexConfig, PostingSectionKind, SegmentError, SegmentFilter,
    SegmentReader, SegmentSummary, SegmentWriteOptions, compact_segments_streaming,
    write_segment_from_unsorted_ref, write_segment_presorted,
};
use crate::state::StateDb;
use crate::wal::{ActiveWal, WalError, sync_dir};

type SealableWal = (u64, PathBuf, Arc<[StoredEvent]>);
type BucketWriteTask = (u8, SegmentId, String, PathBuf, Vec<StoredEvent>);
type BucketWriteResult = Result<(SegmentMeta, Vec<u8>, PathBuf), StoreError>;

const DEFAULT_WAL_ROTATE_BYTES: u64 = 16 << 20;
const DEFAULT_BLOCK_EVENTS: usize = 512;
const DEFAULT_COMPACTION_TRIGGER: usize = 4;
const DEFAULT_READER_CACHE: usize = 256;
const DEFAULT_BLOCK_CACHE: usize = 512;
const DEFAULT_HYDRATED_CACHE_MAX_BYTES: u64 = 512 << 20;
const MAX_GROUP_COMMIT_BYTES: usize = 16 << 20;
const MAX_LEADER_DRAIN_ROUNDS: usize = 32;
const REMOTE_HYDRATE_TIMEOUT: Duration = Duration::from_secs(30);
const REPLICA_BIT_LOCAL: u64 = 1;
const STACK_KEY_SPECS: usize = 32;
const ROW_VERIFY_BMH_THRESHOLD: usize = 4;
const PARALLEL_COLD_SEG_THRESHOLD: usize = 16;
const PARALLEL_COLD_MISS_THRESHOLD: usize = 8;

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
    pub text_codec: String,
    pub index: IndexConfig,
    pub reader_cache_entries: usize,
    pub block_cache_entries: usize,
    pub hydrated_cache_max_bytes: u64,
    pub initial_epoch: u64,
}

struct WalBuffer {
    wal_id: u64,
    path: PathBuf,
    events: Vec<StoredEvent>,
    frozen: Option<Arc<[StoredEvent]>>,
}

struct LiveCatalog {
    metas: Box<[SegmentMeta]>,
    earliest_at: Box<[i64]>,
    latest_at: Box<[i64]>,
    earliest_ingested: Box<[i64]>,
    latest_ingested: Box<[i64]>,
    by_bucket: Box<[Box<[u32]>]>,
    words: usize,
    fts_planes: Box<[u64]>,
    no_fts_mask: Box<[u64]>,
    sender_planes: Box<[u64]>,
    no_senders_mask: Box<[u64]>,
    parent_planes: Box<[u64]>,
    has_parents_mask: Box<[u64]>,
    ingested_planes: Box<[u64]>,
    no_ingested_fine_mask: Box<[u64]>,
    no_ingested_coarse_mask: Box<[u64]>,
    _leases: Box<[SegmentLease]>,
}

struct CachedBlock {
    rows: Box<[StoredEvent]>,
    key_hashes: OnceLock<Box<[(u64, u32)]>>,
}

struct HealthErrors {
    last_seal: Option<String>,
    last_merge: Option<String>,
}

struct GroupCommitWaiter {
    events: Vec<Event>,
    approx_bytes: usize,
    result: Option<Result<Sequence, StorageError>>,
    handoff: bool,
    done: bool,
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
    ids_b: Vec<u32>,
    row_buf: Vec<usize>,
}

enum SegmentMatchIds {
    ExactDocs(Vec<u32>),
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
    group_commit: Mutex<GroupCommitQueue>,
    hot: RwLock<VecDeque<WalBuffer>>,
    l2_dirs_ready: [AtomicBool; 256],
    l3_dirs_ready: [AtomicBool; 256],
}

#[repr(align(128))]
struct ReadHot {
    catalog: ArcSwap<LiveCatalog>,
    readers: ShardedArcCache<SegmentId, SegmentReader, 64>,
    blocks: ShardedArcCache<(SegmentId, u32), CachedBlock, 128>,
    posting_pages: ShardedArcCache<(SegmentId, u8, u32), DecodedPostingPage, 64>,
    ingested_pages: ShardedArcCache<(SegmentId, u32), DecodedIngestedPage, 32>,
    key_filters: ShardedArcCache<(SegmentId, u32), Box<[Bloom4096]>, 32>,
}

struct DistributedStoreBridge {
    storage: Arc<DistributedStorage>,
    runtime: tokio::runtime::Handle,
}

pub struct Store {
    config: StoreConfig,
    codecs: Arc<Codecs>,
    shapes: Vec<Arc<dyn Shape>>,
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
            text_codec: "chat-1".to_owned(),
            index: IndexConfig::default(),
            reader_cache_entries: DEFAULT_READER_CACHE,
            block_cache_entries: DEFAULT_BLOCK_CACHE,
            hydrated_cache_max_bytes: DEFAULT_HYDRATED_CACHE_MAX_BYTES,
            initial_epoch: 1,
        }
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

impl LiveCatalog {
    fn build(items: Vec<(SegmentMeta, Option<SegmentFilter>)>, leases: &Arc<LeaseTable>) -> Self {
        let n = items.len();
        let words = n.div_ceil(64);
        let mut metas = Vec::with_capacity(n);
        let mut earliest_at = Vec::with_capacity(n);
        let mut latest_at = Vec::with_capacity(n);
        let mut earliest_ingested = Vec::with_capacity(n);
        let mut latest_ingested = Vec::with_capacity(n);
        let mut by_bucket_vecs: Vec<Vec<u32>> = vec![Vec::new(); 256];
        let mut pinned_leases = Vec::with_capacity(n);

        let mut fts_planes = vec![0u64; 4096 * words];
        let mut no_fts_mask = vec![0u64; words];
        let mut sender_planes = vec![0u64; 2048 * words];
        let mut no_senders_mask = vec![0u64; words];
        let mut parent_planes = vec![0u64; 2048 * words];
        let mut has_parents_mask = vec![0u64; words];
        let mut ingested_planes = vec![0u64; 4096 * words];
        let mut no_ingested_fine_mask = vec![0u64; words];
        let mut no_ingested_coarse_mask = vec![0u64; words];

        for (idx, (meta, filter_opt)) in items.into_iter().enumerate() {
            let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
            let w = idx / 64;
            let bit_mask = 1u64 << (idx % 64);
            if meta.replicas & REPLICA_BIT_LOCAL != 0 {
                pinned_leases.push(leases.acquire(meta.seg_id));
            }
            earliest_at.push(meta.earliest_at.as_millis());
            latest_at.push(meta.latest_at.as_millis());
            earliest_ingested.push(meta.earliest_ingested_at.as_millis());
            latest_ingested.push(meta.latest_ingested_at.as_millis());
            if let Some(bucket) = meta.bucket {
                by_bucket_vecs[usize::from(bucket)].push(idx_u32);
            } else {
                for slot in &mut by_bucket_vecs {
                    slot.push(idx_u32);
                }
            }
            if let Some(filter) = filter_opt {
                populate_filter_planes(
                    w,
                    bit_mask,
                    words,
                    &filter,
                    &mut fts_planes,
                    &mut no_fts_mask,
                    &mut sender_planes,
                    &mut no_senders_mask,
                    &mut parent_planes,
                    &mut has_parents_mask,
                    &mut ingested_planes,
                    &mut no_ingested_fine_mask,
                    &mut no_ingested_coarse_mask,
                );
            } else {
                no_fts_mask[w] |= bit_mask;
                no_senders_mask[w] |= bit_mask;
                has_parents_mask[w] |= bit_mask;
                for b in 0..2048 {
                    parent_planes[b * words + w] |= bit_mask;
                }
                no_ingested_fine_mask[w] |= bit_mask;
                no_ingested_coarse_mask[w] |= bit_mask;
            }
            metas.push(meta);
        }

        let by_bucket: Box<[Box<[u32]>]> = by_bucket_vecs
            .into_iter()
            .map(Vec::into_boxed_slice)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            metas: metas.into_boxed_slice(),
            earliest_at: earliest_at.into_boxed_slice(),
            latest_at: latest_at.into_boxed_slice(),
            earliest_ingested: earliest_ingested.into_boxed_slice(),
            latest_ingested: latest_ingested.into_boxed_slice(),
            by_bucket,
            words,
            fts_planes: fts_planes.into_boxed_slice(),
            no_fts_mask: no_fts_mask.into_boxed_slice(),
            sender_planes: sender_planes.into_boxed_slice(),
            no_senders_mask: no_senders_mask.into_boxed_slice(),
            parent_planes: parent_planes.into_boxed_slice(),
            has_parents_mask: has_parents_mask.into_boxed_slice(),
            ingested_planes: ingested_planes.into_boxed_slice(),
            no_ingested_fine_mask: no_ingested_fine_mask.into_boxed_slice(),
            no_ingested_coarse_mask: no_ingested_coarse_mask.into_boxed_slice(),
            _leases: pinned_leases.into_boxed_slice(),
        }
    }

    fn probe_ingested_word(&self, w: usize, probes: &IngestedWindowProbes) -> u64 {
        let words = self.words;
        match probes {
            IngestedWindowProbes::None => u64::MAX,
            IngestedWindowProbes::FineOrCoarse {
                fine,
                fine_len,
                coarse,
                coarse_len,
            } => {
                let mut fine_hit = 0u64;
                for &h in &fine[..*fine_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    fine_hit |= self.ingested_planes[b0 * words + w]
                        & self.ingested_planes[b1 * words + w]
                        & self.ingested_planes[b2 * words + w];
                }
                let mut coarse_hit = 0u64;
                for &h in &coarse[..*coarse_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    coarse_hit |= self.ingested_planes[b0 * words + w]
                        & self.ingested_planes[b1 * words + w]
                        & self.ingested_planes[b2 * words + w];
                }
                let no_fine = self.no_ingested_fine_mask[w];
                let no_coarse = self.no_ingested_coarse_mask[w];
                (no_fine & no_coarse) | (!no_fine & fine_hit) | (!no_coarse & coarse_hit)
            }
            IngestedWindowProbes::CoarseOnly { coarse, coarse_len } => {
                let mut coarse_hit = 0u64;
                for &h in &coarse[..*coarse_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    coarse_hit |= self.ingested_planes[b0 * words + w]
                        & self.ingested_planes[b1 * words + w]
                        & self.ingested_planes[b2 * words + w];
                }
                self.no_ingested_coarse_mask[w] | coarse_hit
            }
        }
    }

    fn select_segments(&self, query: &Query, plan: &QueryPlan<'_>, out: &mut Vec<usize>) {
        out.clear();
        if let Some(stream) = &query.stream {
            let bucket = usize::from(stream_bucket(stream));
            for &idx_u32 in &self.by_bucket[bucket] {
                let idx = idx_u32 as usize;
                if self.segment_matches_bounds(idx, query) && self.segment_matches_planes(idx, plan)
                {
                    out.push(idx);
                }
            }
            return;
        }
        let n = self.metas.len();
        let words = self.words;
        for w in 0..words {
            let rem = n - w * 64;
            let mut mask = if rem >= 64 {
                u64::MAX
            } else {
                (1u64 << rem) - 1
            };
            if let Some(ph) = plan.parent_hash {
                let [b0, b1, b2] = bloom2048_bits_u64(ph);
                mask &= self.has_parents_mask[w]
                    & self.parent_planes[b0 * words + w]
                    & self.parent_planes[b1 * words + w]
                    & self.parent_planes[b2 * words + w];
                if mask == 0 {
                    continue;
                }
            }
            if let Some(sh) = plan.sender_hash {
                let [b0, b1, b2] = bloom2048_bits_u64(sh);
                let hit = self.sender_planes[b0 * words + w]
                    & self.sender_planes[b1 * words + w]
                    & self.sender_planes[b2 * words + w];
                mask &= self.no_senders_mask[w] | hit;
                if mask == 0 {
                    continue;
                }
            }
            let fts_terms = plan.fts_terms.as_slice();
            if !fts_terms.is_empty() {
                let no_fts = self.no_fts_mask[w];
                let mut fts_hit = mask;
                for &term in fts_terms {
                    let [b0, b1, b2] = bloom4096_bits_u64(term);
                    fts_hit &= self.fts_planes[b0 * words + w]
                        & self.fts_planes[b1 * words + w]
                        & self.fts_planes[b2 * words + w];
                    if fts_hit == 0 {
                        break;
                    }
                }
                mask &= no_fts | fts_hit;
                if mask == 0 {
                    continue;
                }
            }
            mask &= self.probe_ingested_word(w, &plan.ingested_probes);
            if mask == 0 {
                continue;
            }
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = w * 64 + bit;
                if self.segment_matches_bounds(idx, query) {
                    out.push(idx);
                }
            }
        }
    }

    #[inline]
    fn segment_matches_bounds(&self, idx: usize, query: &Query) -> bool {
        if let Some(since) = query.since
            && self.latest_at[idx] < since.as_millis()
        {
            return false;
        }
        if let Some(until) = query.until
            && self.earliest_at[idx] > until.as_millis()
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && self.latest_ingested[idx] < since.as_millis()
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && self.earliest_ingested[idx] > until.as_millis()
        {
            return false;
        }
        true
    }

    fn segment_matches_planes(&self, idx: usize, plan: &QueryPlan<'_>) -> bool {
        let w = idx / 64;
        let bit = 1u64 << (idx % 64);
        let words = self.words;
        if let Some(ph) = plan.parent_hash {
            let [b0, b1, b2] = bloom2048_bits_u64(ph);
            let ok = self.has_parents_mask[w]
                & self.parent_planes[b0 * words + w]
                & self.parent_planes[b1 * words + w]
                & self.parent_planes[b2 * words + w];
            if ok & bit == 0 {
                return false;
            }
        }
        if let Some(sh) = plan.sender_hash
            && self.no_senders_mask[w] & bit == 0
        {
            let [b0, b1, b2] = bloom2048_bits_u64(sh);
            let ok = self.sender_planes[b0 * words + w]
                & self.sender_planes[b1 * words + w]
                & self.sender_planes[b2 * words + w];
            if ok & bit == 0 {
                return false;
            }
        }
        let terms = plan.fts_terms.as_slice();
        if !terms.is_empty() && self.no_fts_mask[w] & bit == 0 {
            for &term in terms {
                let [b0, b1, b2] = bloom4096_bits_u64(term);
                let ok = self.fts_planes[b0 * words + w]
                    & self.fts_planes[b1 * words + w]
                    & self.fts_planes[b2 * words + w];
                if ok & bit == 0 {
                    return false;
                }
            }
        }
        match &plan.ingested_probes {
            IngestedWindowProbes::None => {}
            IngestedWindowProbes::FineOrCoarse {
                fine,
                fine_len,
                coarse,
                coarse_len,
            } => {
                let has_fine = self.no_ingested_fine_mask[w] & bit == 0;
                let has_coarse = self.no_ingested_coarse_mask[w] & bit == 0;
                if has_fine || has_coarse {
                    let fine_matched = has_fine
                        && fine[..*fine_len].iter().any(|&h| {
                            let [b0, b1, b2] = bloom4096_bits_u64(h);
                            let ok = self.ingested_planes[b0 * words + w]
                                & self.ingested_planes[b1 * words + w]
                                & self.ingested_planes[b2 * words + w];
                            ok & bit != 0
                        });
                    let coarse_matched = has_coarse
                        && coarse[..*coarse_len].iter().any(|&h| {
                            let [b0, b1, b2] = bloom4096_bits_u64(h);
                            let ok = self.ingested_planes[b0 * words + w]
                                & self.ingested_planes[b1 * words + w]
                                & self.ingested_planes[b2 * words + w];
                            ok & bit != 0
                        });
                    if !fine_matched && !coarse_matched {
                        return false;
                    }
                }
            }
            IngestedWindowProbes::CoarseOnly { coarse, coarse_len } => {
                if self.no_ingested_coarse_mask[w] & bit == 0 {
                    let matched = coarse[..*coarse_len].iter().any(|&h| {
                        let [b0, b1, b2] = bloom4096_bits_u64(h);
                        let ok = self.ingested_planes[b0 * words + w]
                            & self.ingested_planes[b1 * words + w]
                            & self.ingested_planes[b2 * words + w];
                        ok & bit != 0
                    });
                    if !matched {
                        return false;
                    }
                }
            }
        }
        true
    }
}

#[inline]
fn set_planes_from_u64_words(
    words_src: &[u64],
    planes: &mut [u64],
    num_words: usize,
    w: usize,
    bit_mask: u64,
) {
    for (wi, &raw) in words_src.iter().enumerate() {
        let mut word = raw;
        let base_bit = wi * 64;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            word &= word - 1;
            planes[(base_bit + tz) * num_words + w] |= bit_mask;
        }
    }
}

#[inline]
fn set_planes_from_bytes(
    bytes: &[u8; 256],
    planes: &mut [u64],
    num_words: usize,
    w: usize,
    bit_mask: u64,
) {
    for (wi, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let base_bit = wi * 64;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            word &= word - 1;
            planes[(base_bit + tz) * num_words + w] |= bit_mask;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn populate_filter_planes(
    w: usize,
    bit_mask: u64,
    words: usize,
    filter: &SegmentFilter,
    fts_planes: &mut [u64],
    no_fts_mask: &mut [u64],
    sender_planes: &mut [u64],
    no_senders_mask: &mut [u64],
    parent_planes: &mut [u64],
    has_parents_mask: &mut [u64],
    ingested_planes: &mut [u64],
    no_ingested_fine_mask: &mut [u64],
    no_ingested_coarse_mask: &mut [u64],
) {
    if filter.has_fts {
        set_planes_from_u64_words(filter.fts_bloom.as_words(), fts_planes, words, w, bit_mask);
    } else {
        no_fts_mask[w] |= bit_mask;
    }
    if filter.has_senders {
        set_planes_from_bytes(
            filter.sender_bloom.as_bytes(),
            sender_planes,
            words,
            w,
            bit_mask,
        );
    } else {
        no_senders_mask[w] |= bit_mask;
    }
    if filter.has_parents {
        has_parents_mask[w] |= bit_mask;
        set_planes_from_bytes(
            filter.parent_bloom.as_bytes(),
            parent_planes,
            words,
            w,
            bit_mask,
        );
    }
    if let Some(bloom) = &filter.ingested_bloom {
        set_planes_from_u64_words(bloom.as_words(), ingested_planes, words, w, bit_mask);
        if !filter.has_ingested_fine {
            no_ingested_fine_mask[w] |= bit_mask;
        }
        if !filter.has_ingested_coarse {
            no_ingested_coarse_mask[w] |= bit_mask;
        }
    } else {
        no_ingested_fine_mask[w] |= bit_mask;
        no_ingested_coarse_mask[w] |= bit_mask;
    }
}

impl CachedBlock {
    fn new(rows: Vec<StoredEvent>) -> Self {
        Self {
            rows: rows.into_boxed_slice(),
            key_hashes: OnceLock::new(),
        }
    }

    #[inline]
    fn rows(&self) -> &[StoredEvent] {
        &self.rows
    }

    fn key_hashes(&self) -> &[(u64, u32)] {
        self.key_hashes.get_or_init(|| {
            let mut pairs = Vec::with_capacity(self.rows.len());
            for (idx, stored) in self.rows.iter().enumerate() {
                if let Some(key) = &stored.event.key {
                    let hash = hash_bytes_u64(key.as_ref().as_bytes());
                    pairs.push((hash, u32::try_from(idx).unwrap_or(u32::MAX)));
                }
            }
            pairs.sort_unstable_by_key(|&(hash, idx)| (hash, idx));
            pairs.into_boxed_slice()
        })
    }

    fn visit_key(
        &self,
        key: &Key,
        key_hash: u64,
        mut visit: impl FnMut(&StoredEvent) -> bool,
    ) -> bool {
        let hashes = self.key_hashes();
        let start = hashes.partition_point(|&(h, _)| h < key_hash);
        for &(h, idx) in &hashes[start..] {
            if h != key_hash {
                break;
            }
            if let Some(stored) = self.rows.get(idx as usize)
                && stored.event.key.as_ref() == Some(key)
                && !visit(stored)
            {
                return false;
            }
        }
        true
    }

    fn newest_for_key(&self, key: &Key, key_hash: u64, found: &mut HashMap<Key, StoredEvent>) {
        let hashes = self.key_hashes();
        let start = hashes.partition_point(|&(h, _)| h < key_hash);
        for &(h, idx) in &hashes[start..] {
            if h != key_hash {
                break;
            }
            if let Some(stored) = self.rows.get(idx as usize)
                && stored.event.key.as_ref() == Some(key)
            {
                insert_if_newer(found, stored.clone());
            }
        }
    }
}

impl<'a> QueryPlan<'a> {
    fn build(query: &'a Query) -> Self {
        let raw_text = query.text.as_deref().filter(|s| !s.is_empty());
        let fts_terms =
            raw_text.map_or_else(|| QueryTerms::from_needle(""), QueryTerms::from_needle);
        let ingested_probes =
            build_ingested_window_probes(query.ingested_since, query.ingested_until);
        Self {
            raw_text,
            fts_terms,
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
            ids_b: Vec::new(),
            row_buf: Vec::new(),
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
        let catalog = LiveCatalog::build(live_items, &leases);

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
                hot_count = hot_count.saturating_add(entry.events.len());
                buffers.push_back(WalBuffer {
                    wal_id: entry.wal_id,
                    path: entry.path,
                    events: entry.events,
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
        let readers_enabled = config.reader_cache_entries > 0;
        let blocks_enabled = config.block_cache_entries > 0;
        Ok(Self {
            config,
            codecs,
            shapes,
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
                group_commit: Mutex::default(),
                hot: RwLock::new(buffers),
                l2_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
                l3_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
            },
            read: ReadHot {
                catalog: ArcSwap::from_pointee(catalog),
                readers: ShardedArcCache::new(readers_enabled),
                blocks: ShardedArcCache::new(blocks_enabled),
                posting_pages: ShardedArcCache::new(true),
                ingested_pages: ShardedArcCache::new(true),
                key_filters: ShardedArcCache::new(true),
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
        let _ = self.refresh_catalog(&[]);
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
            let slice = buf.frozen.as_deref().unwrap_or(buf.events.as_slice());
            for stored in slice {
                if let Some(origin) = stored.event.origin {
                    hwms.entry(origin.node)
                        .and_modify(|mark| *mark = (*mark).max(origin.sequence))
                        .or_insert(origin.sequence);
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
        let mut created = Vec::with_capacity(to_seal.len());
        if !to_seal.is_empty() {
            let _ = self.state.sync();
        }
        for (wal_id, path, events) in to_seal {
            if events.is_empty() {
                {
                    let mut hot = self.write.hot.write();
                    hot.retain(|entry| entry.wal_id != wal_id);
                }
                let _ = fs::remove_file(&path);
                continue;
            }
            match self.seal_single_wal(wal_id, &path, &events) {
                Ok(seg_id) => created.push(seg_id),
                Err(error) => {
                    self.health_errors.lock().last_seal = Some(error.to_string());
                    return Err(error);
                }
            }
        }
        if !created.is_empty() {
            self.health_errors.lock().last_seal = None;
        }
        Ok(created)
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

    fn refresh_catalog(&self, retired: &[SegmentMeta]) -> Result<(), StoreError> {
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
        let next = Arc::new(LiveCatalog::build(items, &self.leases));
        let prev = self.read.catalog.swap(next);
        for seg in retired {
            let _ = self
                .leases
                .retire(seg.seg_id, self.config.data_dir.join(&seg.rel_path));
            self.hydrated_cache.remove(seg.seg_id);
        }
        drop(prev);
        Ok(())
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
        let mut wal = self.write.wal.lock();
        let active_id = wal.wal_id();
        let active_has_events = self
            .write
            .hot
            .read()
            .iter()
            .any(|buf| buf.wal_id == active_id && !buf.events.is_empty());
        if active_has_events {
            let _ = wal.rotate()?;
        }
        let new_active_id = wal.wal_id();
        drop(wal);

        let mut hot = self.write.hot.write();
        let mut ready = Vec::new();
        for buf in hot.iter_mut() {
            if buf.wal_id < new_active_id {
                let frozen = if let Some(existing) = &buf.frozen {
                    Arc::clone(existing)
                } else {
                    let arc: Arc<[StoredEvent]> = Arc::from(std::mem::take(&mut buf.events));
                    buf.frozen = Some(Arc::clone(&arc));
                    arc
                };
                ready.push((buf.wal_id, buf.path.clone(), frozen));
            }
        }
        Ok(ready)
    }

    fn seal_single_wal(
        &self,
        wal_id: u64,
        wal_path: &PathBuf,
        events: &[StoredEvent],
    ) -> Result<SegmentId, StoreError> {
        let seg_id = self.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(SegmentLevel::L0, None, seg_id);
        let abs_path = self.config.data_dir.join(&rel_path);
        let opts = self.write_options_for(SegmentLevel::L0, true);
        let summary = write_segment_from_unsorted_ref(&abs_path, events, &opts)?;
        let epoch = self.writer_epoch();
        let meta = meta_from_summary(seg_id, SegmentLevel::L0, None, rel_path, epoch, &summary);
        if let Err(error) =
            self.manifest
                .commit_sealed_wal(epoch, wal_id, &meta, &summary.filter_blob)
        {
            let _ = fs::remove_file(&abs_path);
            return Err(StoreError::Manifest(error));
        }
        self.refresh_catalog(&[])?;
        {
            let mut hot = self.write.hot.write();
            hot.retain(|entry| entry.wal_id != wal_id);
            let remaining: usize = hot
                .iter()
                .map(|entry| {
                    entry
                        .frozen
                        .as_ref()
                        .map_or(entry.events.len(), |f| f.len())
                })
                .sum();
            self.write.hot_events.store(remaining, Ordering::Release);
        }
        if fs::remove_file(wal_path).is_ok()
            && let Some(parent) = wal_path.parent()
        {
            let _ = sync_dir(parent);
        }
        Ok(seg_id)
    }

    fn run_compaction_once(&self) -> Result<bool, StoreError> {
        let live = self.manifest.live_segments()?;
        let l0: Vec<SegmentMeta> = live
            .iter()
            .filter(|seg| seg.level == SegmentLevel::L0)
            .cloned()
            .collect();
        if l0.len() >= self.config.l0_compaction_trigger {
            self.compact_into_single(&l0, SegmentLevel::L1, None)?;
            return Ok(true);
        }

        let l1: Vec<SegmentMeta> = live
            .iter()
            .filter(|seg| seg.level == SegmentLevel::L1)
            .cloned()
            .collect();
        if l1.len() >= self.config.l1_compaction_trigger {
            self.compact_l1_to_l2_buckets(&l1)?;
            return Ok(true);
        }

        let mut l2_by_bucket: BTreeMap<u8, Vec<SegmentMeta>> = BTreeMap::new();
        for seg in live.iter().filter(|seg| seg.level == SegmentLevel::L2) {
            if let Some(bucket) = seg.bucket {
                l2_by_bucket.entry(bucket).or_default().push(seg.clone());
            }
        }
        for (bucket, mut group) in l2_by_bucket {
            if group.len() >= self.config.l2_bucket_compaction_trigger {
                for seg in live
                    .iter()
                    .filter(|s| s.level == SegmentLevel::L3 && s.bucket == Some(bucket))
                {
                    group.push(seg.clone());
                }
                self.compact_into_single(&group, SegmentLevel::L3, Some(bucket))?;
                return Ok(true);
            }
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
        let mut readers = Vec::with_capacity(inputs.len());
        for seg in inputs {
            readers.push(self.open_segment(seg)?);
        }
        let seg_id = self.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(target_level, target_bucket, seg_id);
        let abs_path = self.config.data_dir.join(&rel_path);
        if let Some(bucket) = target_bucket {
            self.ensure_bucket_dir(target_level, bucket)?;
        }
        let opts = self.write_options_for(target_level, true);
        let summary_opt = compact_segments_streaming(&abs_path, &readers, &opts, fold_duplicates)?;
        let retire_ids: Vec<SegmentId> = inputs.iter().map(|seg| seg.seg_id).collect();
        let epoch = self.writer_epoch();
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
                let _ = fs::remove_file(&abs_path);
                return Err(StoreError::Manifest(error));
            }
        } else {
            self.manifest.commit_compaction(epoch, &retire_ids, &[])?;
        }
        self.refresh_catalog(inputs)?;
        self.evict_segment_caches(inputs);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn compact_l1_to_l2_buckets(&self, inputs: &[SegmentMeta]) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut by_bucket: BTreeMap<u8, Vec<StoredEvent>> = BTreeMap::new();
        {
            let mut raw_buf = Vec::new();
            let mut buf = Vec::new();
            for seg in inputs {
                let reader = self.open_segment(seg)?;
                reader.for_each_all_blocks(|block| {
                    buf.clear();
                    reader.read_block_into(block, &mut raw_buf, &mut buf)?;
                    for stored in buf.drain(..) {
                        let bucket = stream_bucket_parts(
                            stored.event.source.as_ref(),
                            stored.event.stream.as_ref(),
                        );
                        by_bucket.entry(bucket).or_default().push(stored);
                    }
                    Ok::<bool, SegmentError>(true)
                })?;
            }
        }

        let mut tasks: Vec<(u8, SegmentId, String, PathBuf, Vec<StoredEvent>)> =
            Vec::with_capacity(by_bucket.len());
        for (bucket, bucket_events) in by_bucket {
            self.ensure_bucket_dir(SegmentLevel::L2, bucket)?;
            let seg_id = self.manifest.alloc_segment_id();
            let rel_path = segment_rel_path(SegmentLevel::L2, Some(bucket), seg_id);
            let abs_path = self.config.data_dir.join(&rel_path);
            tasks.push((bucket, seg_id, rel_path, abs_path, bucket_events));
        }

        let opts = self.write_options_for(SegmentLevel::L2, true);
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(1)
            .min(tasks.len().max(1));

        let mut results: Vec<BucketWriteResult> = Vec::with_capacity(tasks.len());
        let epoch = self.writer_epoch();
        if workers <= 1 || tasks.len() < 4 {
            for (bucket, seg_id, rel_path, abs_path, evs) in tasks {
                results.push(write_bucket_segment(
                    bucket, seg_id, rel_path, abs_path, evs, epoch, &opts,
                ));
            }
        } else {
            let chunk_size = tasks.len().div_ceil(workers);
            let mut buckets_chunks: Vec<Vec<BucketWriteTask>> = Vec::with_capacity(workers);
            let mut iter = tasks.into_iter();
            loop {
                let chunk: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if chunk.is_empty() {
                    break;
                }
                buckets_chunks.push(chunk);
            }
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(buckets_chunks.len());
                for chunk in buckets_chunks {
                    let opts_ref = &opts;
                    handles.push(scope.spawn(move || {
                        let mut part = Vec::with_capacity(chunk.len());
                        for (bucket, seg_id, rel_path, abs_path, evs) in chunk {
                            part.push(write_bucket_segment(
                                bucket, seg_id, rel_path, abs_path, evs, epoch, opts_ref,
                            ));
                        }
                        part
                    }));
                }
                for handle in handles {
                    match handle.join() {
                        Ok(part) => results.extend(part),
                        Err(_) => results.push(Err(StoreError::Io(io::Error::other(
                            "compaction worker panicked",
                        )))),
                    }
                }
            });
        }

        let mut created: Vec<(SegmentMeta, Vec<u8>, PathBuf)> = Vec::with_capacity(results.len());
        let mut first_err = None;
        for res in results {
            match res {
                Ok(item) => created.push(item),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(error) = first_err {
            for (_, _, path) in created {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }

        let retire_ids: Vec<SegmentId> = inputs.iter().map(|seg| seg.seg_id).collect();
        let add_refs: Vec<(&SegmentMeta, &[u8])> = created
            .iter()
            .map(|(meta, blob, _)| (meta, blob.as_slice()))
            .collect();
        if let Err(error) = self
            .manifest
            .commit_compaction(epoch, &retire_ids, &add_refs)
        {
            for (_, _, path) in created {
                let _ = fs::remove_file(path);
            }
            return Err(StoreError::Manifest(error));
        }
        self.refresh_catalog(inputs)?;
        self.evict_segment_caches(inputs);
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
        let block = Arc::new(CachedBlock::new(reader.read_block(meta)?));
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
    ) -> Result<Option<(Arc<DecodedPostingPage>, usize)>, StoreError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(None);
        };
        let Some(page_idx) = dir.find_page(target) else {
            return Ok(None);
        };
        let Some(page) = self.load_posting_page(seg_id, reader, kind, page_idx)? else {
            return Ok(None);
        };
        if page.lookup(target).is_some() {
            return Ok(Some((page, page_idx)));
        }
        Ok(None)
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

    fn write_options_for(&self, level: SegmentLevel, sync_file: bool) -> SegmentWriteOptions<'_> {
        let (text_codec, zstd_level) = match level {
            SegmentLevel::L0 | SegmentLevel::L1 => (None, 1),
            SegmentLevel::L2 | SegmentLevel::L3 => (Some(self.config.text_codec.as_str()), 3),
        };
        SegmentWriteOptions {
            codecs: &self.codecs,
            text_codec,
            zstd_level,
            shapes: &self.shapes,
            block_events: self.config.block_events,
            index: self.config.index,
            sync_file,
        }
    }

    fn for_each_hot_event(&self, mut visit: impl FnMut(&StoredEvent) -> bool) {
        if !self.has_hot() {
            return;
        }
        let hot = self.write.hot.read();
        for buf in hot.iter() {
            let slice = buf.frozen.as_deref().unwrap_or(buf.events.as_slice());
            for stored in slice {
                if !visit(stored) {
                    return;
                }
            }
        }
    }

    fn for_each_hot_event_from(
        &self,
        min_wanted: Sequence,
        mut visit: impl FnMut(&StoredEvent) -> bool,
    ) {
        if !self.has_hot() {
            return;
        }
        let hot = self.write.hot.read();
        for buf in hot.iter() {
            let slice = buf.frozen.as_deref().unwrap_or(buf.events.as_slice());
            if slice.last().is_none_or(|e| e.sequence < min_wanted) {
                continue;
            }
            let start = slice.partition_point(|e| e.sequence < min_wanted);
            for stored in &slice[start..] {
                if !visit(stored) {
                    return;
                }
            }
        }
    }

    fn row_matches_full(
        &self,
        stored: &StoredEvent,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
    ) -> bool {
        let event = &stored.event;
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
            return self.row_matches_extracted(
                event,
                query.sender,
                plan.raw_text,
                scratch,
                use_bmh,
            );
        }
        true
    }

    fn row_matches_extracted(
        &self,
        event: &Event,
        wanted_sender: Option<i64>,
        raw_text: Option<&str>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
    ) -> bool {
        let payload = event.payload.as_ref();
        scratch.extracted.clear();
        let mut matched_shape = false;
        for shape in &self.shapes {
            if shape.kind().matches(&event.kind, event.version) {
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
            return text_matches_extracted(payload, matched_shape, needle, scratch, use_bmh);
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
        let mut docs: Option<Vec<u32>> = None;
        let mut blocks: Option<Vec<u32>> = None;

        if let Some(ph) = plan.parent_hash
            && reader.posting_dir(PostingSectionKind::Parents)?.is_some()
        {
            let Some((page, _)) =
                self.lookup_posting(seg.seg_id, reader, PostingSectionKind::Parents, ph)?
            else {
                return Ok(SegmentMatchIds::Empty);
            };
            let Some(hit) = page.lookup(ph) else {
                return Ok(SegmentMatchIds::Empty);
            };
            let list: Vec<u32> = DeltaIds::new(hit.bytes).collect();
            if list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            docs = Some(list);
        }

        if let Some(sh) = plan.sender_hash
            && reader.posting_dir(PostingSectionKind::Senders)?.is_some()
        {
            let Some((page, _)) =
                self.lookup_posting(seg.seg_id, reader, PostingSectionKind::Senders, sh)?
            else {
                return Ok(SegmentMatchIds::Empty);
            };
            let Some(hit) = page.lookup(sh) else {
                return Ok(SegmentMatchIds::Empty);
            };
            let list: Vec<u32> = DeltaIds::new(hit.bytes).collect();
            if list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            docs = Some(match docs {
                None => list,
                Some(prev) => {
                    intersect_sorted_into(&prev, &list, &mut scratch.ids_a);
                    if scratch.ids_a.is_empty() {
                        return Ok(SegmentMatchIds::Empty);
                    }
                    std::mem::take(&mut scratch.ids_a)
                }
            });
        }

        if (query.ingested_since.is_some() || query.ingested_until.is_some())
            && let Some(dir) = reader.ingested_dir()?
        {
            let since_ms = query.ingested_since.map_or(i64::MIN, Timestamp::as_millis);
            let until_ms = query.ingested_until.map_or(i64::MAX, Timestamp::as_millis);
            let mut ing_docs = Vec::new();
            for (page_idx, page_ref) in dir.pages.iter().enumerate() {
                if page_ref.last_ts < since_ms || page_ref.first_ts > until_ms {
                    continue;
                }
                if let Some(page) = self.load_ingested_page(seg.seg_id, reader, page_idx)? {
                    page.collect_range(query.ingested_since, query.ingested_until, &mut ing_docs);
                }
            }
            if ing_docs.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            ing_docs.sort_unstable();
            ing_docs.dedup();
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

        let terms = plan.fts_terms.as_slice();
        if !terms.is_empty() && reader.posting_dir(PostingSectionKind::Fts)?.is_some() {
            let mut lookups: Vec<(Arc<DecodedPostingPage>, u64, bool, usize)> =
                Vec::with_capacity(terms.len());
            for &term in terms {
                let Some((page, _)) =
                    self.lookup_posting(seg.seg_id, reader, PostingSectionKind::Fts, term)?
                else {
                    return Ok(SegmentMatchIds::Empty);
                };
                let Some(PostingLookup {
                    is_row_level,
                    bytes,
                }) = page.lookup(term)
                else {
                    return Ok(SegmentMatchIds::Empty);
                };
                let byte_len = bytes.len();
                lookups.push((page, term, is_row_level, byte_len));
            }
            lookups.sort_unstable_by_key(|&(_, _, is_row, byte_len)| (!is_row, byte_len));
            for (page, term, is_row_level, _) in lookups {
                if let Some(cur_docs) = &docs
                    && cur_docs.len() <= ROW_VERIFY_BMH_THRESHOLD
                {
                    break;
                }
                let Some(hit) = page.lookup(term) else {
                    return Ok(SegmentMatchIds::Empty);
                };
                if is_row_level {
                    scratch.ids_b.clear();
                    scratch.ids_b.extend(DeltaIds::new(hit.bytes));
                    if scratch.ids_b.is_empty() {
                        return Ok(SegmentMatchIds::Empty);
                    }
                    docs = Some(match docs {
                        None => std::mem::take(&mut scratch.ids_b),
                        Some(prev) => {
                            intersect_sorted_into(&prev, &scratch.ids_b, &mut scratch.ids_a);
                            if scratch.ids_a.is_empty() {
                                return Ok(SegmentMatchIds::Empty);
                            }
                            std::mem::take(&mut scratch.ids_a)
                        }
                    });
                } else {
                    scratch.ids_b.clear();
                    scratch.ids_b.extend(DeltaIds::new(hit.bytes));
                    if scratch.ids_b.is_empty() {
                        return Ok(SegmentMatchIds::Empty);
                    }
                    blocks = Some(match blocks {
                        None => std::mem::take(&mut scratch.ids_b),
                        Some(prev) => {
                            intersect_sorted_into(&prev, &scratch.ids_b, &mut scratch.ids_a);
                            if scratch.ids_a.is_empty() {
                                return Ok(SegmentMatchIds::Empty);
                            }
                            std::mem::take(&mut scratch.ids_a)
                        }
                    });
                }
            }
        }

        if let Some(mut doc_list) = docs {
            if let Some(allowed_blocks) = blocks {
                let shift = reader.row_bits();
                doc_list.retain(|&doc_id| allowed_blocks.binary_search(&(doc_id >> shift)).is_ok());
            }
            if let Some(stream) = &query.stream {
                let Some(wanted_sidx) = reader.stream_index(stream) else {
                    return Ok(SegmentMatchIds::Empty);
                };
                let shift = reader.row_bits();
                let mut filtered = Vec::with_capacity(doc_list.len());
                for doc_id in doc_list {
                    if let Some(meta) = reader.block_meta_by_id(doc_id >> shift)?
                        && meta.stream_idx == wanted_sidx
                    {
                        filtered.push(doc_id);
                    }
                }
                doc_list = filtered;
            }
            if doc_list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            return Ok(SegmentMatchIds::ExactDocs(doc_list));
        }
        if let Some(block_list) = blocks {
            if block_list.is_empty() {
                return Ok(SegmentMatchIds::Empty);
            }
            return Ok(SegmentMatchIds::BlockIds(block_list));
        }
        Ok(SegmentMatchIds::AllBlocks)
    }

    #[allow(clippy::too_many_arguments)]
    fn query_segment(
        &self,
        seg: &SegmentMeta,
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        scratch: &mut ScanScratch,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), StoreError> {
        let reader = self.open_segment(seg)?;
        if let Some(source) = &query.source
            && !reader.has_source(source)
        {
            return Ok(());
        }
        let wanted_kind_idx = match &query.kind {
            Some(kind) => match reader.kind_index(kind) {
                Some(idx) => Some(idx),
                None => return Ok(()),
            },
            None => None,
        };
        let matched = self.resolve_segment_matches(seg, &reader, query, plan, scratch)?;
        match matched {
            SegmentMatchIds::Empty => Ok(()),
            SegmentMatchIds::ExactDocs(doc_ids) => self.materialize_exact_docs(
                seg,
                &reader,
                &doc_ids,
                query,
                wanted_kind_idx,
                plan,
                limit,
                scratch,
                out,
            ),
            SegmentMatchIds::BlockIds(ids) => {
                let mut visit = |meta: &BlockMeta| -> Result<bool, StoreError> {
                    self.query_candidate_block(
                        seg,
                        &reader,
                        meta,
                        query,
                        wanted_kind_idx,
                        plan,
                        limit,
                        scratch,
                        out,
                    )
                };
                if let Some(sid) = &query.stream {
                    reader.for_each_stream_block(sid, |meta| {
                        if ids.binary_search(&meta.block_id).is_ok() {
                            visit(meta)
                        } else {
                            Ok(true)
                        }
                    })
                } else {
                    reader.for_each_block_by_ids(&ids, visit)
                }
            }
            SegmentMatchIds::AllBlocks => {
                let visit = |meta: &BlockMeta| -> Result<bool, StoreError> {
                    self.query_candidate_block(
                        seg,
                        &reader,
                        meta,
                        query,
                        wanted_kind_idx,
                        plan,
                        limit,
                        scratch,
                        out,
                    )
                };
                if let Some(sid) = &query.stream {
                    reader.for_each_stream_block(sid, visit)
                } else {
                    reader.for_each_all_blocks(visit)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn materialize_exact_docs(
        &self,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        doc_ids: &[u32],
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        limit: usize,
        scratch: &mut ScanScratch,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), StoreError> {
        let use_bmh = doc_ids.len() > ROW_VERIFY_BMH_THRESHOLD;
        let skip_sender_extract =
            query.sender.is_some() && reader.posting_dir(PostingSectionKind::Senders)?.is_some();
        let mut i = 0usize;
        while i < doc_ids.len() && out.len() < limit {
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
            let row_indices = std::mem::take(&mut scratch.row_buf);
            let owned_block;
            let hit = self.read.blocks.get_borrowed((seg.seg_id, block_id), hash);
            let cached: &CachedBlock = if let Some(b) = hit.as_ref().and_then(|h| h.get()) {
                b
            } else {
                owned_block = self.read_block_cached(seg.seg_id, reader, &meta)?;
                owned_block.as_ref()
            };
            let rows = cached.rows();
            for &ridx in &row_indices {
                if let Some(stored) = rows.get(ridx)
                    && self.row_matches_exact_doc(
                        stored,
                        query,
                        plan,
                        scratch,
                        use_bmh,
                        skip_sender_extract,
                    )
                {
                    out.push(stored.clone());
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            scratch.row_buf = row_indices;
        }
        Ok(())
    }

    fn row_matches_exact_doc(
        &self,
        stored: &StoredEvent,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
        skip_sender_extract: bool,
    ) -> bool {
        let event = &stored.event;
        if let Some(source) = &query.source
            && &event.source != source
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
        let check_sender = if skip_sender_extract {
            None
        } else {
            query.sender
        };
        if check_sender.is_some() || plan.raw_text.is_some() {
            return self.row_matches_extracted(
                event,
                check_sender,
                plan.raw_text,
                scratch,
                use_bmh,
            );
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn query_candidate_block(
        &self,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        meta: &BlockMeta,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        limit: usize,
        scratch: &mut ScanScratch,
        out: &mut Vec<StoredEvent>,
    ) -> Result<bool, StoreError> {
        if out.len() >= limit {
            return Ok(false);
        }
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
            self.scan_cached_block(cached, query, plan, limit, scratch, out);
            return Ok(out.len() < limit);
        }
        if !block_passes_cold_column_filters(reader, meta, query, plan, scratch)? {
            return Ok(true);
        }
        let cached = self.read_block_cached(seg.seg_id, reader, meta)?;
        self.scan_cached_block(&cached, query, plan, limit, scratch, out);
        Ok(out.len() < limit)
    }

    fn scan_cached_block(
        &self,
        block: &CachedBlock,
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        scratch: &mut ScanScratch,
        out: &mut Vec<StoredEvent>,
    ) {
        let rows = block.rows();
        let lo = query.since.map_or(0, |since| {
            rows.partition_point(|stored| stored.event.at < since)
        });
        let hi = query.until.map_or(rows.len(), |until| {
            rows.partition_point(|stored| stored.event.at <= until)
        });
        if lo >= hi {
            return;
        }
        let use_bmh = hi - lo > ROW_VERIFY_BMH_THRESHOLD;
        for stored in &rows[lo..hi] {
            if self.row_matches_full(stored, query, plan, scratch, use_bmh) {
                out.push(stored.clone());
                if out.len() >= limit {
                    break;
                }
            }
        }
    }

    fn replay_strict(
        &self,
        catalog: &LiveCatalog,
        min_wanted: Sequence,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let Some(global_max) = self.load_last_seq() else {
            return Ok(Vec::new());
        };
        if min_wanted > global_max {
            return Ok(Vec::new());
        }
        let mut span = (limit as u64).saturating_add((limit as u64 / 4).max(256));
        loop {
            let window_hi = Sequence::new(
                NonZeroU64::new(min_wanted.get().saturating_add(span).min(global_max.get()))
                    .unwrap_or(NonZeroU64::MIN),
            );
            let found = self.replay_strict_window(catalog, min_wanted, window_hi, limit)?;
            if found.len() >= limit || window_hi >= global_max {
                return Ok(found);
            }
            span = span.saturating_mul(4);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn replay_strict_window(
        &self,
        catalog: &LiveCatalog,
        min_wanted: Sequence,
        window_hi: Sequence,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut block_tasks: Vec<(SegmentId, Arc<SegmentReader>, BlockMeta)> = Vec::new();
        for seg in &catalog.metas {
            if seg.max_seq < min_wanted || seg.min_seq > window_hi {
                continue;
            }
            let reader = self
                .open_segment(seg)
                .map_err(|error| to_storage_err("open segment", error))?;
            let blocks = reader
                .blocks_in_sequence_range(min_wanted, window_hi)
                .map_err(|error| to_storage_err("read sequence map", error))?;
            for block in blocks {
                block_tasks.push((seg.seg_id, Arc::clone(&reader), block));
            }
        }

        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(1);
        let mut out = Vec::with_capacity(limit.min(32_768));

        if workers <= 1 || block_tasks.len() < 8 {
            let mut raw_buf = Vec::new();
            let mut tmp = Vec::new();
            for (seg_id, reader, block) in block_tasks {
                collect_strict_block(
                    &self.read.blocks,
                    seg_id,
                    &reader,
                    &block,
                    min_wanted,
                    window_hi,
                    &mut raw_buf,
                    &mut tmp,
                    &mut out,
                )
                .map_err(|error| to_storage_err("read segment block", error))?;
            }
        } else {
            let chunk_size = block_tasks.len().div_ceil(workers);
            let mut parts: Vec<Result<Vec<StoredEvent>, SegmentError>> =
                Vec::with_capacity(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for slice in block_tasks.chunks(chunk_size) {
                    let blocks_cache = &self.read.blocks;
                    handles.push(
                        scope.spawn(move || -> Result<Vec<StoredEvent>, SegmentError> {
                            let mut raw_buf = Vec::new();
                            let mut tmp = Vec::new();
                            let mut part = Vec::with_capacity(limit / workers + 64);
                            for (seg_id, reader, block) in slice {
                                collect_strict_block(
                                    blocks_cache,
                                    *seg_id,
                                    reader,
                                    block,
                                    min_wanted,
                                    window_hi,
                                    &mut raw_buf,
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

        self.for_each_hot_event_from(min_wanted, |stored| {
            if stored.sequence <= window_hi {
                out.push(stored.clone());
            }
            stored.sequence <= window_hi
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
                let rows = cached.rows();
                let end = before.map_or(rows.len(), |cursor| {
                    rows.partition_point(|stored| Cursor::of(stored) < cursor)
                });
                let take_count = (limit - emitted).min(end);
                for stored in rows[end - take_count..end].iter().rev() {
                    emitted += 1;
                    if !visit(stored) || emitted >= limit {
                        return Ok(false);
                    }
                }
                Ok(emitted < limit)
            })
            .map_err(|error| to_storage_err("read stream blocks", error))?;
        Ok(())
    }

    fn append_committed_batch(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        let mut wal = self.write.wal.lock();
        let first = self
            .load_last_seq()
            .map_or(Sequence::FIRST, |seq| seq.plus(1));
        let wal_size = wal
            .append(first, events)
            .map_err(|error| to_storage_err("append wal batch", error))?;
        let wal_id = wal.wal_id();
        let wal_path = wal.path().to_path_buf();

        let added = events.len();
        let stored: Vec<StoredEvent> = events
            .iter()
            .enumerate()
            .map(|(offset, event)| StoredEvent {
                sequence: first.plus(offset as u64),
                event: event.clone(),
            })
            .collect();
        let last = first.plus((added - 1) as u64);
        {
            let mut hot = self.write.hot.write();
            if let Some(back) = hot.back_mut()
                && back.wal_id == wal_id
                && back.frozen.is_none()
            {
                back.events.extend(stored);
            } else {
                hot.push_back(WalBuffer {
                    wal_id,
                    path: wal_path,
                    events: stored,
                    frozen: None,
                });
            }
            self.write.hot_events.fetch_add(added, Ordering::Release);
        }
        self.write.last_seq.store(last.get(), Ordering::Release);
        if wal_size >= self.config.wal_rotate_bytes
            && let Err(error) = wal.rotate()
        {
            self.health_errors.lock().last_seal = Some(format!("rotate wal file: {error}"));
        }
        drop(wal);
        Ok(first)
    }

    fn append_leader_drain(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        let mut leader_guard = LeaderGuard {
            queue: &self.write.group_commit,
            active: true,
        };
        let leader_res = self.append_committed_batch(events);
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
                let mut bytes = 0usize;
                while let Some(front) = gc.waiters.front() {
                    let entry_bytes = front.0.lock().approx_bytes;
                    if !batch.is_empty()
                        && bytes.saturating_add(entry_bytes) > MAX_GROUP_COMMIT_BYTES
                    {
                        break;
                    }
                    if let Some(item) = gc.waiters.pop_front() {
                        bytes = bytes.saturating_add(entry_bytes);
                        batch.push(item);
                    }
                }
                batch
            };
            rounds += 1;
            let mut combined = Vec::new();
            let mut offsets = Vec::with_capacity(drained.len());
            for waiter in &drained {
                let guard = waiter.0.lock();
                offsets.push(combined.len() as u64);
                combined.extend_from_slice(&guard.events);
            }
            let batch_res = self.append_committed_batch(&combined);
            for (waiter, offset) in drained.into_iter().zip(offsets) {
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
}

impl JournalWriter for Store {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        let full_partition =
            self.config.partition.bucket_start == 0 && self.config.partition.bucket_end == u8::MAX;
        if !full_partition {
            for event in events {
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

        let approx_bytes: usize = events
            .iter()
            .map(|e| e.payload.as_ref().len().saturating_add(128))
            .sum();
        loop {
            let waiter = {
                let mut gc = self.write.group_commit.lock();
                if gc.leader_active {
                    let entry = Arc::new((
                        Mutex::new(GroupCommitWaiter {
                            events: events.to_vec(),
                            approx_bytes,
                            result: None,
                            handoff: false,
                            done: false,
                        }),
                        Condvar::new(),
                    ));
                    gc.waiters.push_back(Arc::clone(&entry));
                    Some(entry)
                } else {
                    gc.leader_active = true;
                    None
                }
            };

            if let Some(entry) = waiter {
                let mut guard = entry.0.lock();
                while !guard.done {
                    entry.1.wait(&mut guard);
                }
                if guard.handoff {
                    continue;
                }
                return guard.result.take().unwrap_or_else(|| {
                    Err(StorageError::Failed {
                        action: "group commit wal",
                        source: Box::new(io::Error::other("missing group commit result")),
                    })
                });
            }
            return self.append_leader_drain(events);
        }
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
        let catalog = self.read.catalog.load();
        match order {
            ReplayOrder::StrictSequence | ReplayOrder::SegmentOrder => {
                self.replay_strict(&catalog, min_wanted, limit.get())
            }
        }
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let cap = limit.get();
        let bucket = usize::from(stream_bucket(stream));
        let catalog = self.read.catalog.load();
        let bucket_segs = &catalog.by_bucket[bucket];
        if !self.has_hot() && bucket_segs.len() == 1 {
            let mut found = Vec::with_capacity(cap);
            self.visit_latest_single_segment(
                &catalog.metas[bucket_segs[0] as usize],
                stream,
                before,
                cap,
                |stored| {
                    found.push(stored.clone());
                    true
                },
            )?;
            return Ok(found);
        }

        let mut top: BTreeMap<Cursor, StoredEvent> = BTreeMap::new();
        self.for_each_hot_event(|stored| {
            if stream.holds(&stored.event)
                && before.is_none_or(|cursor| Cursor::of(stored) < cursor)
            {
                push_top_latest(&mut top, stored, cap);
            }
            true
        });

        let mut seg_order: Vec<usize> = bucket_segs.iter().map(|&idx| idx as usize).collect();
        seg_order.sort_unstable_by_key(|&idx| Reverse(catalog.latest_at[idx]));

        for idx in seg_order {
            let seg = &catalog.metas[idx];
            if before.is_some_and(|cursor| seg.earliest_at > cursor.at) {
                continue;
            }
            if top.len() >= cap
                && top
                    .first_key_value()
                    .is_some_and(|(min_c, _)| seg.latest_at < min_c.at)
            {
                continue;
            }
            let reader = self
                .open_segment(seg)
                .map_err(|error| to_storage_err("open segment", error))?;
            reader
                .for_each_stream_block_rev(stream, |block| -> Result<bool, StoreError> {
                    if before.is_some_and(|cursor| block.earliest_at > cursor.at) {
                        return Ok(true);
                    }
                    if top.len() >= cap
                        && top
                            .first_key_value()
                            .is_some_and(|(min_c, _)| block.latest_at < min_c.at)
                    {
                        return Ok(false);
                    }
                    let cached = self.read_block_cached(seg.seg_id, &reader, block)?;
                    let rows = cached.rows();
                    let end = before.map_or(rows.len(), |cursor| {
                        rows.partition_point(|stored| Cursor::of(stored) < cursor)
                    });
                    for stored in rows[..end].iter().rev() {
                        let cursor = Cursor::of(stored);
                        if top.len() >= cap
                            && top
                                .first_key_value()
                                .is_some_and(|(&oldest, _)| cursor <= oldest)
                        {
                            break;
                        }
                        push_top_latest(&mut top, stored, cap);
                    }
                    Ok(true)
                })
                .map_err(|error| to_storage_err("read stream blocks", error))?;
        }
        Ok(top.into_values().rev().collect())
    }

    fn visit_latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let bucket = usize::from(stream_bucket(stream));
        let catalog = self.read.catalog.load();
        let bucket_segs = &catalog.by_bucket[bucket];
        if !self.has_hot() && bucket_segs.len() == 1 {
            return self.visit_latest_single_segment(
                &catalog.metas[bucket_segs[0] as usize],
                stream,
                before,
                limit.get(),
                visit,
            );
        }
        for stored in self.latest(stream, before, limit)? {
            if !visit(&stored) {
                break;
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

    fn visit_find(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(&StoredEvent) -> bool,
    ) -> Result<(), StorageError> {
        let probe = BlockBloomProbe::for_bytes(key.as_ref().as_bytes());
        let bucket = usize::from(stream_bucket(stream));
        let catalog = self.read.catalog.load();
        let mut keep_going = true;
        for &idx in &catalog.by_bucket[bucket] {
            if !keep_going {
                break;
            }
            let seg = &catalog.metas[idx as usize];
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
                .for_each_stream_block_with_page(
                    stream,
                    |page_idx, slot, block| -> Result<bool, StoreError> {
                        let kf_hash =
                            hash_seg_u32(seg.seg_id, u32::try_from(page_idx).unwrap_or(0));
                        let kf_key = (seg.seg_id, u32::try_from(page_idx).unwrap_or(0));
                        let owned_kf;
                        let kf_hit = self.read.key_filters.get_borrowed(kf_key, kf_hash);
                        let filters: &[Bloom4096] = if let Some(f) =
                            kf_hit.as_ref().and_then(|h| h.get())
                        {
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
                            keep_going = cached.visit_key(key, probe.hash, &mut *visit);
                            return Ok(keep_going);
                        }
                        if !reader.block_has_key_raw(block, key)? {
                            return Ok(true);
                        }
                        let cached = self.read_block_cached(seg.seg_id, reader, block)?;
                        keep_going = cached.visit_key(key, probe.hash, &mut *visit);
                        Ok(keep_going)
                    },
                )
                .map_err(|error| to_storage_err("find key in segment", error))?;
        }
        if keep_going {
            self.for_each_hot_event(|stored| {
                if stream.holds(&stored.event) && stored.event.key.as_ref() == Some(key) {
                    return visit(stored);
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
        let mut stack_specs: [Option<(&Key, BlockBloomProbe)>; STACK_KEY_SPECS] =
            [None; STACK_KEY_SPECS];
        let mut heap_specs: Vec<(&Key, BlockBloomProbe)> = Vec::new();
        let use_stack = keys.len() <= STACK_KEY_SPECS;
        let mut spec_len = 0usize;
        if use_stack {
            for key in keys {
                stack_specs[spec_len] =
                    Some((key, BlockBloomProbe::for_bytes(key.as_ref().as_bytes())));
                spec_len += 1;
            }
        } else {
            heap_specs.reserve(keys.len());
            for key in keys {
                heap_specs.push((key, BlockBloomProbe::for_bytes(key.as_ref().as_bytes())));
            }
        }

        let mut found: HashMap<Key, StoredEvent> = HashMap::with_capacity(keys.len());
        let bucket = usize::from(stream_bucket(stream));
        let catalog = self.read.catalog.load();
        for &idx in &catalog.by_bucket[bucket] {
            let seg = &catalog.metas[idx as usize];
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
                .for_each_stream_block_with_page(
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
                        let mut matched_keys: [Option<(&Key, u64)>; STACK_KEY_SPECS] =
                            [None; STACK_KEY_SPECS];
                        let mut matched_n = 0usize;
                        let mut matched_heap: Vec<(&Key, u64)> = Vec::new();
                        if use_stack {
                            for spec in stack_specs[..spec_len].iter().flatten() {
                                if bloom.is_none_or(|b| b.matches_probe(spec.1)) {
                                    matched_keys[matched_n] = Some((spec.0, spec.1.hash));
                                    matched_n += 1;
                                }
                            }
                            if matched_n == 0 {
                                return Ok(true);
                            }
                        } else {
                            for &(key, probe) in &heap_specs {
                                if bloom.is_none_or(|b| b.matches_probe(probe)) {
                                    matched_heap.push((key, probe.hash));
                                }
                            }
                            if matched_heap.is_empty() {
                                return Ok(true);
                            }
                        }
                        let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                        let owned_block;
                        let bhit = self
                            .read
                            .blocks
                            .get_borrowed((seg.seg_id, block.block_id), bhash);
                        let cached: &CachedBlock =
                            if let Some(b) = bhit.as_ref().and_then(|h| h.get()) {
                                b
                            } else {
                                owned_block = self.read_block_cached(seg.seg_id, reader, block)?;
                                owned_block.as_ref()
                            };
                        if use_stack {
                            for &(key, hash) in matched_keys[..matched_n].iter().flatten() {
                                cached.newest_for_key(key, hash, &mut found);
                            }
                        } else {
                            for (key, hash) in matched_heap {
                                cached.newest_for_key(key, hash, &mut found);
                            }
                        }
                        Ok(true)
                    },
                )
                .map_err(|error| to_storage_err("read stream blocks", error))?;
        }
        self.for_each_hot_event(|stored| {
            if stream.holds(&stored.event)
                && stored
                    .event
                    .key
                    .as_ref()
                    .is_some_and(|key| keys.contains(key))
            {
                insert_if_newer(&mut found, stored.clone());
            }
            true
        });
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
        let catalog = self.read.catalog.load();
        let mut hits = Vec::with_capacity(32);
        catalog.select_segments(query, &plan, &mut hits);

        let mut out = Vec::new();
        let cold_misses = if hits.len() >= PARALLEL_COLD_SEG_THRESHOLD {
            hits.iter()
                .take(32)
                .filter(|&&idx| {
                    let seg_id = catalog.metas[idx].seg_id;
                    self.read
                        .readers
                        .get_borrowed(seg_id, hash_seg_id(seg_id))
                        .is_none()
                })
                .count()
        } else {
            0
        };

        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(1);
        let run_parallel = workers > 1
            && hits.len() >= PARALLEL_COLD_SEG_THRESHOLD
            && cold_misses >= PARALLEL_COLD_MISS_THRESHOLD;
        if run_parallel {
            let chunk_size = hits.len().div_ceil(workers);
            let mut parts: Vec<Result<Vec<StoredEvent>, StoreError>> = Vec::with_capacity(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for slice in hits.chunks(chunk_size) {
                    let cat_ref = &catalog;
                    let plan_ref = &plan;
                    handles.push(
                        scope.spawn(move || -> Result<Vec<StoredEvent>, StoreError> {
                            let mut scratch = ScanScratch::new();
                            let mut local = Vec::new();
                            for &idx in slice {
                                if local.len() >= limit {
                                    break;
                                }
                                self.query_segment(
                                    &cat_ref.metas[idx],
                                    query,
                                    plan_ref,
                                    limit,
                                    &mut scratch,
                                    &mut local,
                                )?;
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
        } else {
            let mut scratch = ScanScratch::new();
            for &idx in &hits {
                if out.len() >= limit {
                    break;
                }
                self.query_segment(
                    &catalog.metas[idx],
                    query,
                    &plan,
                    limit,
                    &mut scratch,
                    &mut out,
                )
                .map_err(|error| to_storage_err("query segment", error))?;
            }
        }

        if out.len() < limit {
            let mut scratch = ScanScratch::new();
            self.for_each_hot_event(|stored| {
                if self.row_matches_full(stored, query, &plan, &mut scratch, false) {
                    out.push(stored.clone());
                }
                out.len() < limit
            });
        }

        if out.len() > 1 {
            out.sort_unstable_by_key(|entry| entry.sequence);
            out.dedup_by_key(|entry| entry.sequence);
        }
        out.truncate(limit);
        Ok(out)
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        let catalog = self.read.catalog.load();
        let mut set = HashSet::new();
        for seg in &catalog.metas {
            let reader = self
                .open_segment(seg)
                .map_err(|error| to_storage_err("open segment", error))?;
            for stream in reader.streams() {
                set.insert(stream.clone());
            }
        }
        self.for_each_hot_event(|stored| {
            set.insert(StreamId::of(&stored.event));
            true
        });
        let mut list: Vec<StreamId> = set.into_iter().collect();
        list.sort();
        Ok(list)
    }

    fn health(&self) -> StoreHealth {
        let sealed_segments = self.read.catalog.load().metas.len();
        let (waiting_logs, unsealed_events) = {
            let hot = self.write.hot.read();
            let waiting = hot.len().saturating_sub(1);
            let count = hot
                .iter()
                .map(|buf| buf.frozen.as_ref().map_or(buf.events.len(), |f| f.len()))
                .sum();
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

fn write_bucket_segment(
    bucket: u8,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
    bucket_events: Vec<StoredEvent>,
    epoch: u64,
    opts: &SegmentWriteOptions<'_>,
) -> Result<(SegmentMeta, Vec<u8>, PathBuf), StoreError> {
    let mut folded = fold_duplicates(bucket_events);
    folded.sort_by(|a, b| {
        a.event
            .source
            .cmp(&b.event.source)
            .then_with(|| a.event.stream.cmp(&b.event.stream))
            .then_with(|| a.event.at.cmp(&b.event.at))
            .then_with(|| a.sequence.cmp(&b.sequence))
    });
    let summary = write_segment_presorted(&abs_path, &folded, opts)?;
    let meta = meta_from_summary(
        seg_id,
        SegmentLevel::L2,
        Some(bucket),
        rel_path,
        epoch,
        &summary,
    );
    Ok((meta, summary.filter_blob, abs_path))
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

fn block_passes_cold_column_filters(
    reader: &SegmentReader,
    meta: &BlockMeta,
    query: &Query,
    plan: &QueryPlan<'_>,
    scratch: &mut ScanScratch,
) -> Result<bool, StoreError> {
    if (query.ingested_since.is_some() || query.ingested_until.is_some())
        && !reader.block_has_time_in_range(
            meta,
            ColumnKind::IngestedTimes,
            query.ingested_since,
            query.ingested_until,
        )?
    {
        return Ok(false);
    }
    if (query.since.is_some() || query.until.is_some())
        && !reader.block_has_time_in_range(meta, ColumnKind::Times, query.since, query.until)?
    {
        return Ok(false);
    }
    if let Some(needle) = plan.raw_text {
        let matcher = scratch.ensure_matcher(needle).clone();
        if !reader.block_text_contains(meta, &matcher, &mut scratch.lower)? {
            return Ok(false);
        }
    }
    Ok(true)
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

fn push_top_latest(top: &mut BTreeMap<Cursor, StoredEvent>, stored: &StoredEvent, cap: usize) {
    let cursor = Cursor::of(stored);
    if top.contains_key(&cursor) {
        return;
    }
    if top.len() < cap {
        top.insert(cursor, stored.clone());
    } else if let Some((&oldest, _)) = top.first_key_value()
        && cursor > oldest
    {
        top.pop_first();
        top.insert(cursor, stored.clone());
    }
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
fn collect_strict_block(
    blocks_cache: &ShardedArcCache<(SegmentId, u32), CachedBlock, 128>,
    seg_id: SegmentId,
    reader: &SegmentReader,
    block: &BlockMeta,
    min_wanted: Sequence,
    window_hi: Sequence,
    raw_buf: &mut Vec<u8>,
    tmp: &mut Vec<StoredEvent>,
    out: &mut Vec<StoredEvent>,
) -> Result<(), SegmentError> {
    let hash = hash_seg_u32(seg_id, block.block_id);
    if let Some(hit) = blocks_cache.get_borrowed((seg_id, block.block_id), hash)
        && let Some(cached) = hit.get()
    {
        let rows = cached.rows();
        if block.seq_sorted {
            let start = rows.partition_point(|e| e.sequence < min_wanted);
            for stored in &rows[start..] {
                if stored.sequence > window_hi {
                    break;
                }
                out.push(stored.clone());
            }
        } else {
            for stored in rows {
                if stored.sequence >= min_wanted && stored.sequence <= window_hi {
                    out.push(stored.clone());
                }
            }
        }
        return Ok(());
    }
    tmp.clear();
    reader.read_block_into(block, raw_buf, tmp)?;
    if block.seq_sorted {
        let start = tmp.partition_point(|e| e.sequence < min_wanted);
        let end = tmp[start..].partition_point(|e| e.sequence <= window_hi) + start;
        out.extend(tmp.drain(start..end));
    } else {
        for stored in tmp.drain(..) {
            if stored.sequence >= min_wanted && stored.sequence <= window_hi {
                out.push(stored);
            }
        }
    }
    Ok(())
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
