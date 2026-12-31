//! Core columnar event [`Store`] engine, lifecycle, segment caches, and catalog coordination.

mod aggregate;
mod bitemporal;
mod catalog;
mod compact;
mod context;
mod filter;
mod lineage;
mod query;
#[cfg(test)]
mod tests;
mod write;

pub use filter::{CompiledFilter, FilterEvalScratch};

use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(feature = "mesh")]
use std::fs::OpenOptions;
use std::io;
#[cfg(feature = "mesh")]
use std::io::Write;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use kernel::{
    AggregateQuery, AggregateResult, Codecs, ContextQuery, ContextWindow, Cursor, Event, FileHash,
    FilterQuery, JournalReader, JournalWriter, Key, LineageGraph, LineageQuery, NodeId,
    PartialAggregate, Query, Sequence, Shape, StorageError, StoredEvent, StreamId,
};
use parking_lot::{Condvar, Mutex, RwLock};

use crate::cache::{ShardedArcCache, SharedByteBudget};
#[cfg(feature = "files")]
use crate::files::FileStore;
use crate::index::{FastBuildHasher, splitmix64};
#[cfg(feature = "mesh")]
use crate::manifest::DictMeta;
use crate::manifest::{
    LeaseTable, ManifestDb, ManifestError, ManifestSnapshot, PackId, PartitionSpec, SegmentId,
    SegmentLease, SegmentLevel, SegmentMeta,
};
#[cfg(feature = "mesh")]
use crate::object::ObjectKey;
#[cfg(feature = "mesh")]
use crate::placement::{DistributedStorage, run_sync_bridge};
use crate::pool::{PoolHandle, segment_pool};
use crate::postings::{DecodedIngestedPage, DecodedPostingPage};
use crate::retention::RetentionPolicy;
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, DEFAULT_OPEN_SEGMENT_FILES, IndexConfig, KeyFilterPage,
    LazyBlock, OwnedWriteOptions, PostingSectionKind, SegmentError, SegmentFilePool, SegmentFilter,
    SegmentReader,
};
use crate::snapshot::{BranchOptions, BranchReport, SnapshotError, branch_from_manifest};
#[cfg(feature = "mesh")]
use crate::snapshot::{
    DEFAULT_LATEST_SNAPSHOT_KEY, LatestSnapshotPointer, decode_filters_zst,
    validate_latest_pointer_paths, validate_snapshot_paths, verify_ed25519_snapshot_sig,
    verify_pointer_matches_snapshot,
};
use crate::state::StateDb;
use crate::wal::{ActiveWal, WalError, sync_dir};

use catalog::LiveCatalog;
use write::{GroupCommitQueue, HotState, StandbyState};
pub(crate) use write::{WalChunk, WalFrozen};

const DEFAULT_WAL_ROTATE_BYTES: u64 = 16 << 20;
/// Default soft/hard hot-WAL memory budget (`128 MiB`) before background sealing and write backpressure engage.
pub const DEFAULT_MAX_HOT_BYTES: u64 = 128 << 20;
const MAX_CONSECUTIVE_SEAL_FAILURES: usize = 10;
const SEAL_RETRY_BACKOFF: Duration = Duration::from_millis(100);
const HOT_COMPACT_YIELD_INTERVAL: Duration = Duration::from_millis(2);
const DEFAULT_BLOCK_EVENTS: usize = 512;
const DEFAULT_COMPACTION_TRIGGER: usize = 4;
const DEFAULT_L3_TARGET_BYTES: u64 = 256 << 20;
const DEFAULT_READER_CACHE: usize = 4_096;
const DEFAULT_BLOCK_CACHE: usize = 8_192;
const DEFAULT_POSTING_PAGE_CACHE: usize = 8_192;
const DEFAULT_INGESTED_PAGE_CACHE: usize = 4_096;
const DEFAULT_KEY_FILTER_CACHE: usize = 4_096;
/// Default byte budget for cached segment readers (`512 MiB`).
pub const DEFAULT_READER_CACHE_MAX_BYTES: usize = 512 << 20;
/// Default byte budget for cached decoded columnar blocks (`256 MiB`).
pub const DEFAULT_BLOCK_CACHE_MAX_BYTES: usize = 256 << 20;
/// Default byte budget for cached decoded posting pages (`256 MiB`).
pub const DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES: usize = 256 << 20;
/// Default byte budget for cached decoded ingested-time pages (`32 MiB`).
pub const DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES: usize = 32 << 20;
/// Default byte budget for cached per-block key filter pages (`32 MiB`).
pub const DEFAULT_KEY_FILTER_CACHE_MAX_BYTES: usize = 32 << 20;
/// Default unified byte budget across all five read caches (`384 MiB`).
pub const DEFAULT_SHARED_CACHE_MAX_BYTES: usize = 384 << 20;
#[cfg(feature = "mesh")]
const DEFAULT_HYDRATED_CACHE_MAX_BYTES: u64 = 512 << 20;
#[cfg(feature = "mesh")]
const REMOTE_HYDRATE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "mesh")]
const DEFAULT_REMOTE_POLL_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(feature = "mesh")]
const DEFAULT_REMOTE_MAX_CONCURRENT_FETCHES: usize = 64;

/// Unified error type for segment block/page callbacks that can surface either
/// a [`StorageError`] (budget/timeout/IO) or a [`SegmentError`].
pub(super) enum SegmentWalkErr {
    Storage(StorageError),
    Segment(SegmentError),
}

impl From<SegmentError> for SegmentWalkErr {
    fn from(err: SegmentError) -> Self {
        Self::Segment(err)
    }
}

impl From<StorageError> for SegmentWalkErr {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl SegmentWalkErr {
    pub(super) fn into_storage(self, action: &'static str) -> StorageError {
        match self {
            Self::Storage(err) => err,
            Self::Segment(err) => to_storage_err(action, err),
        }
    }
}

/// Errors returned by [`Store`] lifecycle, sealing, and compaction operations.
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
    #[error("snapshot error")]
    Snapshot(#[from] SnapshotError),
    #[error("store is opened in read-only remote-reader mode")]
    ReadOnly,
    #[error("stream {stream} belongs to bucket {bucket}, outside partition {partition_id}")]
    WrongPartition {
        stream: StreamId,
        bucket: u8,
        partition_id: u16,
    },
}

/// Configuration for a stateless remote-only object-store [`Store`] reader.
#[cfg(feature = "mesh")]
#[derive(Debug, Clone)]
pub struct RemoteReaderConfig {
    pub latest_key: String,
    pub poll_interval: Duration,
    pub snapshot_public_key: Option<[u8; 32]>,
    pub max_concurrent_fetches: usize,
    pub reader_cache_entries: usize,
    pub block_cache_entries: usize,
    pub posting_page_cache_entries: usize,
    pub ingested_page_cache_entries: usize,
    pub key_filter_cache_entries: usize,
    pub reader_cache_max_bytes: usize,
    pub block_cache_max_bytes: usize,
    pub posting_page_cache_max_bytes: usize,
    pub ingested_page_cache_max_bytes: usize,
    pub key_filter_cache_max_bytes: usize,
    pub shared_cache_max_bytes: usize,
}

#[cfg(feature = "mesh")]
impl Default for RemoteReaderConfig {
    fn default() -> Self {
        Self {
            latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
            poll_interval: DEFAULT_REMOTE_POLL_INTERVAL,
            snapshot_public_key: None,
            max_concurrent_fetches: DEFAULT_REMOTE_MAX_CONCURRENT_FETCHES,
            reader_cache_entries: DEFAULT_READER_CACHE,
            block_cache_entries: DEFAULT_BLOCK_CACHE,
            posting_page_cache_entries: DEFAULT_POSTING_PAGE_CACHE,
            ingested_page_cache_entries: DEFAULT_INGESTED_PAGE_CACHE,
            key_filter_cache_entries: DEFAULT_KEY_FILTER_CACHE,
            reader_cache_max_bytes: DEFAULT_READER_CACHE_MAX_BYTES,
            block_cache_max_bytes: DEFAULT_BLOCK_CACHE_MAX_BYTES,
            posting_page_cache_max_bytes: DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES,
            ingested_page_cache_max_bytes: DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES,
            key_filter_cache_max_bytes: DEFAULT_KEY_FILTER_CACHE_MAX_BYTES,
            shared_cache_max_bytes: DEFAULT_SHARED_CACHE_MAX_BYTES,
        }
    }
}

/// Callback hook resolving referenced [`FileHash`]es into backing [`PackId`]s at seal and compaction time.
pub type PackRefResolver = Arc<dyn Fn(&[FileHash]) -> Result<Vec<PackId>, String> + Send + Sync>;

/// Configuration parameters for opening and tuning a [`Store`] instance.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub data_dir: PathBuf,
    pub partition: PartitionSpec,
    pub wal_rotate_bytes: u64,
    /// Approximate unsealed hot-WAL byte ceiling (`0` disables automatic sealing/backpressure).
    pub max_hot_bytes: u64,
    pub block_events: usize,
    pub l0_compaction_trigger: usize,
    pub l1_compaction_trigger: usize,
    pub l2_bucket_compaction_trigger: usize,
    pub l3_target_bytes: u64,
    pub compaction_workers: usize,
    pub text_codec: String,
    pub index: IndexConfig,
    pub retention: RetentionPolicy,
    pub reader_cache_entries: usize,
    /// Maximum number of open segment file descriptors held simultaneously by cached readers.
    pub max_open_segment_files: usize,
    pub block_cache_entries: usize,
    pub posting_page_cache_entries: usize,
    pub ingested_page_cache_entries: usize,
    pub key_filter_cache_entries: usize,
    pub reader_cache_max_bytes: usize,
    pub block_cache_max_bytes: usize,
    pub posting_page_cache_max_bytes: usize,
    pub ingested_page_cache_max_bytes: usize,
    pub key_filter_cache_max_bytes: usize,
    /// Unified byte budget across all five read caches (`0` disables the shared cap).
    pub shared_cache_max_bytes: usize,
    #[cfg(feature = "mesh")]
    pub hydrated_cache_max_bytes: u64,
    pub initial_epoch: u64,
}

/// Point-in-time approximate byte usage across the five [`Store`] read caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheUsage {
    /// Approximate bytes held by cached segment readers.
    pub readers_bytes: usize,
    /// Approximate bytes held by cached decoded columnar blocks.
    pub blocks_bytes: usize,
    /// Approximate bytes held by cached decoded posting pages.
    pub posting_pages_bytes: usize,
    /// Approximate bytes held by cached decoded ingested-time pages.
    pub ingested_pages_bytes: usize,
    /// Approximate bytes held by cached per-block key filter pages.
    pub key_filters_bytes: usize,
}

struct HealthErrors {
    last_seal: Option<String>,
    last_merge: Option<String>,
}

#[cfg(feature = "mesh")]
struct HydratedCacheState {
    entries: HashMap<SegmentId, (PathBuf, u64, u64)>,
    total_bytes: u64,
    clock: u64,
    in_flight: HashMap<SegmentId, Arc<Mutex<()>>>,
}

#[cfg(feature = "mesh")]
struct HydratedSegmentCache {
    dir: PathBuf,
    max_bytes: u64,
    state: Mutex<HydratedCacheState>,
    tmp_seq: AtomicU64,
}

#[derive(Default)]
struct HotMaintState {
    seal_pending: bool,
    compact_pending: bool,
    shutdown: bool,
}

pub(crate) struct HotMaintenanceControl {
    state: Mutex<HotMaintState>,
    seal_notified: AtomicBool,
    seal_worker_alive: AtomicBool,
    consecutive_seal_failures: AtomicUsize,
    seal_cv: Condvar,
    compact_cv: Condvar,
    space_cv: Condvar,
    seal_worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    compact_worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl HotMaintenanceControl {
    fn new() -> Self {
        Self {
            state: Mutex::new(HotMaintState::default()),
            seal_notified: AtomicBool::new(false),
            seal_worker_alive: AtomicBool::new(true),
            consecutive_seal_failures: AtomicUsize::new(0),
            seal_cv: Condvar::new(),
            compact_cv: Condvar::new(),
            space_cv: Condvar::new(),
            seal_worker: Mutex::new(None),
            compact_worker: Mutex::new(None),
        }
    }

    pub(crate) fn notify_work(&self) {
        if self.seal_notified.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut st = self.state.lock();
        if !st.shutdown {
            st.seal_pending = true;
            self.seal_cv.notify_one();
        }
    }

    pub(crate) fn notify_space(&self) {
        self.consecutive_seal_failures.store(0, Ordering::Release);
        let _st = self.state.lock();
        self.space_cv.notify_all();
    }

    fn notify_compact(&self) {
        let mut st = self.state.lock();
        if !st.shutdown {
            st.compact_pending = true;
            self.compact_cv.notify_one();
        }
    }

    fn mark_seal_worker_dead(&self) {
        self.seal_worker_alive.store(false, Ordering::Release);
        let _st = self.state.lock();
        self.space_cv.notify_all();
    }

    pub(crate) fn wait_for_hot_space(&self, hot_bytes: &AtomicU64, max_hot_bytes: u64) {
        if max_hot_bytes == 0
            || !self.seal_worker_alive.load(Ordering::Acquire)
            || hot_bytes.load(Ordering::Acquire) < max_hot_bytes
        {
            return;
        }
        let mut st = self.state.lock();
        while !st.shutdown
            && self.seal_worker_alive.load(Ordering::Acquire)
            && self.consecutive_seal_failures.load(Ordering::Acquire)
                < MAX_CONSECUTIVE_SEAL_FAILURES
            && hot_bytes.load(Ordering::Acquire) >= max_hot_bytes
        {
            st.seal_pending = true;
            self.seal_notified.store(true, Ordering::Release);
            self.seal_cv.notify_one();
            let _ = self.space_cv.wait_for(&mut st, Duration::from_millis(25));
        }
    }

    fn is_shutdown(&self) -> bool {
        self.state.lock().shutdown
    }

    fn shutdown_and_join(&self) {
        {
            let mut st = self.state.lock();
            st.shutdown = true;
            self.seal_cv.notify_all();
            self.compact_cv.notify_all();
            self.space_cv.notify_all();
        }
        let seal_handle = self.seal_worker.lock().take();
        if let Some(h) = seal_handle {
            let _ = h.join();
        }
        let compact_handle = self.compact_worker.lock().take();
        if let Some(h) = compact_handle {
            let _ = h.join();
        }
    }
}

#[repr(align(128))]
struct WriteHot {
    writer_epoch: AtomicU64,
    hot_events: AtomicUsize,
    hot_bytes: AtomicU64,
    wal: Mutex<ActiveWal>,
    standby_slot: Arc<Mutex<StandbyState>>,
    group_commit: Mutex<GroupCommitQueue>,
    hot: ArcSwap<HotState>,
    hot_mu: Mutex<()>,
    l2_dir_ready: AtomicBool,
    l3_root_ready: AtomicBool,
    l3_dirs_ready: [AtomicBool; 256],
}

#[derive(Debug)]
pub(crate) enum CachedBlockEntry {
    TextOnly { text: Box<[u8]> },
    Block(Box<CachedBlock>),
}

impl CachedBlockEntry {
    #[inline]
    pub(crate) fn as_block(&self) -> Option<&CachedBlock> {
        match self {
            Self::Block(block) => Some(block.as_ref()),
            Self::TextOnly { .. } => None,
        }
    }

    #[inline]
    pub(crate) fn approx_bytes(&self) -> usize {
        match self {
            Self::TextOnly { text } => std::mem::size_of::<Self>() + text.len(),
            Self::Block(block) => {
                std::mem::size_of::<Self>()
                    + std::mem::size_of::<CachedBlock>()
                    + block.approx_heap_bytes()
                    + block.key_hashes_bytes()
            }
        }
    }
}

#[repr(align(128))]
pub(crate) struct ReadHot {
    pub(crate) last_seq: AtomicU64,
    pub(crate) retention_floor_seq: AtomicU64,
    pub(crate) active_queries: AtomicUsize,
    empty_hot: Arc<HotState>,
    catalog: ArcSwap<LiveCatalog>,
    open_files: Arc<SegmentFilePool>,
    readers: ShardedArcCache<SegmentId, SegmentReader>,
    blocks: ShardedArcCache<(SegmentId, u32), CachedBlockEntry>,
    posting_pages: ShardedArcCache<(SegmentId, u8, u32), DecodedPostingPage>,
    ingested_pages: ShardedArcCache<(SegmentId, u32), DecodedIngestedPage>,
    key_filters: ShardedArcCache<(SegmentId, u32), KeyFilterPage>,
}

#[cfg(feature = "mesh")]
struct DistributedStoreBridge {
    storage: Arc<DistributedStorage>,
    runtime: tokio::runtime::Handle,
}

pub(crate) struct LocalWriteHandle {
    pub(crate) config: StoreConfig,
    pub(crate) manifest: Arc<ManifestDb>,
    pub(crate) state: Arc<StateDb>,
    leases: Arc<LeaseTable>,
    boot_gen: u64,
    orphan_sweep: Mutex<Option<PoolHandle>>,
    #[cfg(feature = "mesh")]
    hydrated_cache: HydratedSegmentCache,
    seal_mu: Mutex<()>,
    pub(crate) compact_mu: Mutex<()>,
    pub(crate) catalog_mu: Mutex<()>,
    pub(crate) hot_maint: Arc<HotMaintenanceControl>,
    pack_ref_resolver: RwLock<Option<PackRefResolver>>,
    #[cfg(feature = "mesh")]
    distributed: RwLock<Option<DistributedStoreBridge>>,
    write: WriteHot,
}

#[cfg(feature = "mesh")]
struct RemoteReaderState {
    config: RemoteReaderConfig,
    storage: Arc<DistributedStorage>,
    runtime: tokio::runtime::Handle,
    fetch_sem: Arc<tokio::sync::Semaphore>,
    refresh_lock: tokio::sync::Mutex<()>,
    cancel: tokio_util::sync::CancellationToken,
    latest_etag: Mutex<Option<String>>,
    current_generation: AtomicU64,
    live_dicts: Arc<ArcSwap<Vec<DictMeta>>>,
    live_pack_count: AtomicUsize,
    current_snapshot: ArcSwap<ManifestSnapshot>,
}

enum StoreMode {
    Local(Box<LocalWriteHandle>),
    #[cfg(feature = "mesh")]
    RemoteReader(Box<RemoteReaderState>),
}

/// Embedded columnar event store backed by write-ahead logs and tiered immutable segments,
/// or a stateless remote-only reader over versioned object-store snapshots.
pub struct Store {
    pub(crate) inner: Arc<StoreInner>,
}

pub(crate) struct StoreInner {
    codecs: Arc<Codecs>,
    shapes: Arc<[Arc<dyn Shape>]>,
    mode: StoreMode,
    pub(crate) read: ReadHot,
    health_errors: Mutex<HealthErrors>,
}

impl StoreConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            partition: PartitionSpec::default(),
            wal_rotate_bytes: DEFAULT_WAL_ROTATE_BYTES,
            max_hot_bytes: DEFAULT_MAX_HOT_BYTES,
            block_events: DEFAULT_BLOCK_EVENTS,
            l0_compaction_trigger: DEFAULT_COMPACTION_TRIGGER,
            l1_compaction_trigger: DEFAULT_COMPACTION_TRIGGER,
            l2_bucket_compaction_trigger: DEFAULT_COMPACTION_TRIGGER,
            l3_target_bytes: DEFAULT_L3_TARGET_BYTES,
            compaction_workers: 0,
            text_codec: "zstd".to_owned(),
            index: IndexConfig::default(),
            retention: RetentionPolicy::default(),
            reader_cache_entries: DEFAULT_READER_CACHE,
            max_open_segment_files: DEFAULT_OPEN_SEGMENT_FILES,
            block_cache_entries: DEFAULT_BLOCK_CACHE,
            posting_page_cache_entries: DEFAULT_POSTING_PAGE_CACHE,
            ingested_page_cache_entries: DEFAULT_INGESTED_PAGE_CACHE,
            key_filter_cache_entries: DEFAULT_KEY_FILTER_CACHE,
            reader_cache_max_bytes: DEFAULT_READER_CACHE_MAX_BYTES,
            block_cache_max_bytes: DEFAULT_BLOCK_CACHE_MAX_BYTES,
            posting_page_cache_max_bytes: DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES,
            ingested_page_cache_max_bytes: DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES,
            key_filter_cache_max_bytes: DEFAULT_KEY_FILTER_CACHE_MAX_BYTES,
            shared_cache_max_bytes: DEFAULT_SHARED_CACHE_MAX_BYTES,
            #[cfg(feature = "mesh")]
            hydrated_cache_max_bytes: DEFAULT_HYDRATED_CACHE_MAX_BYTES,
            initial_epoch: 1,
        }
    }
}

impl CacheUsage {
    /// Returns the saturating sum of approximate cached bytes across all five caches.
    pub const fn total_bytes(self) -> usize {
        self.readers_bytes
            .saturating_add(self.blocks_bytes)
            .saturating_add(self.posting_pages_bytes)
            .saturating_add(self.ingested_pages_bytes)
            .saturating_add(self.key_filters_bytes)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        match &self.inner.mode {
            StoreMode::Local(local) => {
                local.hot_maint.shutdown_and_join();
                let worker = local.write.standby_slot.lock().worker.take();
                if let Some(handle) = worker {
                    let _ = handle.join();
                }
                let _ = local.write.standby_slot.lock().ready.take();
                let sweep_done = local
                    .orphan_sweep
                    .lock()
                    .take()
                    .is_none_or(|handle| handle.cancel_and_join());
                if sweep_done {
                    let _ = local.manifest.mark_clean_shutdown();
                } else {
                    let _ = local.manifest.flush_pending_purges();
                }
            }
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(remote) => {
                remote.cancel.cancel();
            }
        }
    }
}

#[cfg(feature = "mesh")]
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
            let bytes = run_sync_bridge(runtime, async move {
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

impl Store {
    /// Opens or recovers a [`Store`] in `data_dir` with default settings, codecs, and no shapes.
    pub fn open_default(data_dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Self::open_with_config(StoreConfig::new(data_dir))
    }

    /// Opens or recovers a [`Store`] using `config` with default codecs and no shapes.
    pub fn open_with_config(config: StoreConfig) -> Result<Self, StoreError> {
        Self::open(config, Arc::new(Codecs::default()), Vec::new())
    }

    /// Opens or recovers a [`Store`] from `config.data_dir`.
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
        let boot = manifest.begin_store_boot()?;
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

        let open_files = Arc::new(SegmentFilePool::new(config.max_open_segment_files));
        let leases = LeaseTable::new();
        {
            let manifest_for_hook = Arc::clone(&manifest);
            let open_files_for_hook = Arc::clone(&open_files);
            leases.set_unlink_hook(Arc::new(move |seg_id| {
                open_files_for_hook.remove(seg_id.0);
                manifest_for_hook.enqueue_retired_purge(seg_id);
            }));
        }
        let live_metas = manifest.live_segments_unordered()?;
        let crash_sweep_ids: Option<HashSet<u64, FastBuildHasher>> = (!boot.was_clean).then(|| {
            let mut ids = HashSet::with_capacity_and_hasher(live_metas.len(), FastBuildHasher);
            for meta in &live_metas {
                ids.insert(meta.seg_id.0);
            }
            ids
        });
        let meta_max_seq = manifest.meta_max_assigned_seq()?;
        let seg_max_seq = live_metas
            .iter()
            .map(|meta| meta.max_seq.get())
            .max()
            .unwrap_or(0);
        let mut last_seq = NonZeroU64::new(meta_max_seq.max(seg_max_seq)).map(Sequence::new);
        let hot_ids: Vec<SegmentId> = live_metas
            .iter()
            .filter(|meta| meta.bucket.is_none())
            .map(|meta| meta.seg_id)
            .collect();
        let hot_filters = manifest.filter_blobs_for(&hot_ids)?;
        let catalog = LiveCatalog::from_boot_metas(live_metas, hot_filters, &leases);

        let wal_dir = config.data_dir.join("wal");
        sweep_orphan_wal_temps(&wal_dir);
        let sealed_wals = manifest.sealed_wals()?;
        let min_wal_id = sealed_wals
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let (recovered, active_wal) =
            ActiveWal::open_unsealed_chunks(&wal_dir, min_wal_id, &sealed_wals)?;

        let mut recovered_unsealed = Vec::new();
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
            if let Some(max_ev) = entry.max_seq {
                last_seq = Some(last_seq.map_or(max_ev, |prev| prev.max(max_ev)));
            }
            if entry.event_count > 0 {
                recovered_unsealed.push((
                    entry.wal_id,
                    entry.path,
                    entry.chunks,
                    entry.event_count,
                ));
            }
        }
        let hot_state = HotState::from_recovered_wal_chunks(recovered_unsealed);
        let hot_count = hot_state.total_events;
        let hot_bytes = hot_state.total_bytes;
        if removed_sealed {
            let _ = sync_dir(&wal_dir);
        }
        if all_sealed_removed && active_wal.wal_id() > 1 {
            let _ = manifest.prune_sealed_wals(active_wal.wal_id());
        }

        #[cfg(feature = "mesh")]
        let hydrated_cache = HydratedSegmentCache::open(
            config.data_dir.join("cache/segments"),
            config.hydrated_cache_max_bytes,
        );
        let cache_spec = ReadCacheSpec {
            reader_entries: config.reader_cache_entries,
            reader_max_bytes: config.reader_cache_max_bytes,
            block_entries: config.block_cache_entries,
            block_max_bytes: config.block_cache_max_bytes,
            posting_entries: config.posting_page_cache_entries,
            posting_max_bytes: config.posting_page_cache_max_bytes,
            ingested_entries: config.ingested_page_cache_entries,
            ingested_max_bytes: config.ingested_page_cache_max_bytes,
            key_filter_entries: config.key_filter_cache_entries,
            key_filter_max_bytes: config.key_filter_cache_max_bytes,
            shared_max_bytes: config.shared_cache_max_bytes,
        };
        let (readers, blocks, posting_pages, ingested_pages, key_filters) =
            build_read_caches(&cache_spec);
        let retention_floor = manifest.retention_floor_seq()?;
        let orphan_sweep = crash_sweep_ids.map(|live_ids| {
            let data_dir = config.data_dir.clone();
            let floor = boot.seg_id_floor;
            let boot_gen = boot.boot_gen;
            segment_pool().spawn_background(move |cancel| {
                sweep_orphan_segment_files_bg(&data_dir, &live_ids, floor, boot_gen, cancel)
            })
        });
        let max_hot_bytes = config.max_hot_bytes;
        let hot_maint = Arc::new(HotMaintenanceControl::new());
        let local = Box::new(LocalWriteHandle {
            config,
            manifest,
            state,
            leases,
            boot_gen: boot.boot_gen,
            orphan_sweep: Mutex::new(orphan_sweep),
            #[cfg(feature = "mesh")]
            hydrated_cache,
            seal_mu: Mutex::new(()),
            compact_mu: Mutex::new(()),
            catalog_mu: Mutex::new(()),
            hot_maint: Arc::clone(&hot_maint),
            pack_ref_resolver: RwLock::new(None),
            #[cfg(feature = "mesh")]
            distributed: RwLock::new(None),
            write: WriteHot {
                writer_epoch: AtomicU64::new(epoch),
                hot_events: AtomicUsize::new(hot_count),
                hot_bytes: AtomicU64::new(hot_bytes),
                wal: Mutex::new(active_wal),
                standby_slot: Arc::new(Mutex::new(StandbyState::default())),
                group_commit: Mutex::default(),
                hot: ArcSwap::from_pointee(hot_state),
                hot_mu: Mutex::new(()),
                l2_dir_ready: AtomicBool::new(false),
                l3_root_ready: AtomicBool::new(false),
                l3_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
            },
        });
        let inner = Arc::new(StoreInner {
            codecs,
            shapes: Arc::from(shapes),
            mode: StoreMode::Local(local),
            read: ReadHot {
                last_seq: AtomicU64::new(last_seq.map_or(0, Sequence::get)),
                retention_floor_seq: AtomicU64::new(retention_floor),
                active_queries: AtomicUsize::new(0),
                empty_hot: Arc::new(HotState::default()),
                catalog: ArcSwap::from_pointee(catalog),
                open_files,
                readers,
                blocks,
                posting_pages,
                ingested_pages,
                key_filters,
            },
            health_errors: Mutex::new(HealthErrors {
                last_seal: None,
                last_merge: None,
            }),
        });
        if max_hot_bytes > 0 {
            spawn_hot_maintenance_worker(Arc::downgrade(&inner), &hot_maint, max_hot_bytes);
        }
        Ok(Self { inner })
    }

    /// Opens a stateless remote-only [`Store`] directly from a versioned object-store snapshot
    /// with zero local data directory, zero `DataDirLock`, zero WAL, and zero `SQLite`.
    #[cfg(feature = "mesh")]
    pub async fn open_remote_reader(
        cfg: RemoteReaderConfig,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
        codecs: Arc<Codecs>,
        shapes: Vec<Arc<dyn Shape>>,
    ) -> Result<Self, StoreError> {
        let fetched = fetch_remote_snapshot_bundle(
            &storage,
            &cfg.latest_key,
            None,
            None,
            cfg.snapshot_public_key.as_ref(),
        )
        .await?
        .ok_or_else(|| {
            StoreError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("remote snapshot pointer {} unavailable", cfg.latest_key),
            ))
        })?;

        let last_seq = fetched
            .snapshot
            .max_assigned_seq
            .unwrap_or_else(|| fetched.catalog.max_seq().map_or(0, Sequence::get));
        let retention_floor = fetched.snapshot.retention_floor_seq.unwrap_or(0);
        let generation = fetched.snapshot.generation;
        let pack_count = fetched.snapshot.packs.len();
        let dicts = fetched.snapshot.dicts.clone();
        let cancel = tokio_util::sync::CancellationToken::new();
        let poll_interval = cfg.poll_interval;
        let fetch_limit = cfg.max_concurrent_fetches.max(1);
        let read = build_remote_read_hot(&cfg, fetched.catalog, last_seq, retention_floor);

        let remote = Box::new(RemoteReaderState {
            config: cfg,
            storage,
            runtime: runtime.clone(),
            fetch_sem: Arc::new(tokio::sync::Semaphore::new(fetch_limit)),
            refresh_lock: tokio::sync::Mutex::new(()),
            cancel: cancel.clone(),
            latest_etag: Mutex::new(fetched.etag),
            current_generation: AtomicU64::new(generation),
            live_dicts: Arc::new(ArcSwap::from_pointee(dicts)),
            live_pack_count: AtomicUsize::new(pack_count),
            current_snapshot: ArcSwap::from_pointee(fetched.snapshot),
        });
        let inner = Arc::new(StoreInner {
            codecs,
            shapes: Arc::from(shapes),
            mode: StoreMode::RemoteReader(remote),
            read,
            health_errors: Mutex::new(HealthErrors {
                last_seal: None,
                last_merge: None,
            }),
        });

        spawn_remote_poll_loop(&inner, &runtime, poll_interval, cancel);
        Ok(Self { inner })
    }

    /// Triggers an immediate singleflight `If-None-Match` refresh on a remote-reader [`Store`].
    ///
    /// Returns `Ok(true)` when a newer generation was atomically swapped in, or `Ok(false)` on 304/no-op.
    #[cfg(feature = "mesh")]
    pub async fn refresh_now(&self) -> Result<bool, StoreError> {
        self.inner.refresh_remote_now().await
    }

    /// Returns the live dictionary catalog updated atomically on remote snapshot refreshes.
    #[cfg(feature = "mesh")]
    pub fn live_dicts_arc(&self) -> Option<Arc<ArcSwap<Vec<DictMeta>>>> {
        match &self.inner.mode {
            StoreMode::Local(_) => None,
            StoreMode::RemoteReader(remote) => Some(Arc::clone(&remote.live_dicts)),
        }
    }

    /// Returns the current snapshot generation on a remote-reader [`Store`].
    #[cfg(feature = "mesh")]
    pub fn remote_generation(&self) -> Option<u64> {
        match &self.inner.mode {
            StoreMode::Local(_) => None,
            StoreMode::RemoteReader(remote) => {
                Some(remote.current_generation.load(Ordering::Acquire))
            }
        }
    }

    /// Returns `true` when this [`Store`] is opened in read-only remote-reader mode.
    pub fn is_read_only(&self) -> bool {
        match &self.inner.mode {
            StoreMode::Local(_) => false,
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(_) => true,
        }
    }

    /// Returns the local data directory path, or `None` in stateless remote-reader mode.
    pub fn data_dir(&self) -> Option<&Path> {
        self.inner.local().map(|l| l.config.data_dir.as_path())
    }

    /// Returns the count of live file packs across local or remote-reader modes.
    pub fn live_pack_count(&self) -> usize {
        match &self.inner.mode {
            StoreMode::Local(local) => local.manifest.live_pack_count(),
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(remote) => remote.live_pack_count.load(Ordering::Acquire),
        }
    }

    /// Returns the count of live compression dictionaries across local or remote-reader modes.
    pub fn live_dict_count(&self) -> usize {
        match &self.inner.mode {
            StoreMode::Local(local) => local.manifest.live_dict_count(),
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(remote) => remote.live_dicts.load().len(),
        }
    }

    /// Updates the in-memory and persistent retention floor sequence.
    pub fn set_retention_floor_seq(&self, floor: u64) -> Result<(), StoreError> {
        let local = self.inner.require_local()?;
        local.manifest.set_retention_floor_seq(floor)?;
        self.inner
            .read
            .retention_floor_seq
            .fetch_max(floor, Ordering::AcqRel);
        Ok(())
    }

    /// Creates a zero-copy hardlink branch of this online store into `target_dir`.
    pub fn branch_to(
        &self,
        target_dir: &Path,
        options: BranchOptions,
    ) -> Result<BranchReport, SnapshotError> {
        let Some(local) = self.inner.local() else {
            return Err(SnapshotError::Unsupported(
                "cannot branch from read-only remote-reader store".to_owned(),
            ));
        };
        let min_seq = self.inner.load_last_seq().map(Sequence::get);
        branch_from_manifest(
            &local.config.data_dir,
            &local.manifest,
            target_dir,
            options,
            min_seq,
        )
    }

    /// Returns point-in-time approximate byte usage across all five read caches.
    pub fn cache_usage(&self) -> CacheUsage {
        CacheUsage {
            readers_bytes: self.inner.read.readers.approx_bytes(),
            blocks_bytes: self.inner.read.blocks.approx_bytes(),
            posting_pages_bytes: self.inner.read.posting_pages.approx_bytes(),
            ingested_pages_bytes: self.inner.read.ingested_pages.approx_bytes(),
            key_filters_bytes: self.inner.read.key_filters.approx_bytes(),
        }
    }

    /// Appends a batch of events to the write-ahead log and returns the first assigned sequence.
    pub fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        <Self as JournalWriter>::append(self, events)
    }

    /// Executes a filtered event query across hot WAL buffers and sealed columnar segments.
    pub fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        <Self as JournalReader>::query(self, query)
    }

    /// Executes a composable boolean [`FilterQuery`] with bi-temporal view and execution budget.
    pub fn query_filter(&self, query: &FilterQuery) -> Result<Vec<StoredEvent>, StorageError> {
        <Self as JournalReader>::query_filter(self, query)
    }

    /// Executes a context-window search (`grep -C N`) returning merged per-stream windows.
    pub fn search_context(&self, query: &ContextQuery) -> Result<Vec<ContextWindow>, StorageError> {
        <Self as JournalReader>::search_context(self, query)
    }

    /// Computes a mergeable [`PartialAggregate`] monoid state for `query`.
    pub fn aggregate_partial(
        &self,
        query: &AggregateQuery,
    ) -> Result<PartialAggregate, StorageError> {
        <Self as JournalReader>::aggregate_partial(self, query)
    }

    /// Executes a columnar pushdown aggregation and returns the finalized [`AggregateResult`].
    pub fn aggregate(&self, query: &AggregateQuery) -> Result<AggregateResult, StorageError> {
        <Self as JournalReader>::aggregate(self, query)
    }

    /// Traverses provenance links around `query.root` and returns a bounded [`LineageGraph`].
    pub fn lineage(&self, query: &LineageQuery) -> Result<LineageGraph, StorageError> {
        <Self as JournalReader>::lineage(self, query)
    }

    /// Returns up to `limit` newest events in `stream`, optionally strictly older than `before`.
    pub fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        <Self as JournalReader>::latest(self, stream, before, limit)
    }

    /// Looks up all events matching `key` within `stream`.
    pub fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        <Self as JournalReader>::find(self, stream, key)
    }

    /// Lists all indexed `(source, stream)` pairs present in the store.
    pub fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        <Self as JournalReader>::streams(self)
    }

    /// Returns the highest assigned sequence number in the store, if any events exist.
    pub fn last(&self) -> Result<Option<Sequence>, StorageError> {
        <Self as JournalReader>::last(self)
    }

    /// Attaches a custom `FileHash -> PackId` resolver hook used to maintain `segment_pack_refs`.
    pub fn attach_pack_ref_resolver(&self, resolver: PackRefResolver) {
        if let Some(local) = self.inner.local() {
            *local.pack_ref_resolver.write() = Some(resolver);
        }
    }

    /// Attaches a [`FileStore`] to automatically resolve `segment_pack_refs` on WAL seals and compactions.
    #[cfg(feature = "files")]
    pub fn attach_file_store(&self, files: FileStore) {
        self.attach_pack_ref_resolver(Arc::new(move |hashes| {
            files
                .resolve_pack_ids_for_hashes(hashes)
                .map_err(|err| err.to_string())
        }));
    }

    #[cfg(feature = "mesh")]
    pub fn attach_distributed(
        &self,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
    ) {
        if let Some(local) = self.inner.local() {
            *local.distributed.write() = Some(DistributedStoreBridge { storage, runtime });
        }
    }

    #[cfg(feature = "mesh")]
    pub fn distributed_storage(&self) -> Option<(Arc<DistributedStorage>, tokio::runtime::Handle)> {
        self.inner.distributed_storage()
    }

    pub fn evict_local_segment(&self, seg_id: SegmentId, rel_path: &str) -> bool {
        self.inner.evict_local_segment(seg_id, rel_path)
    }

    /// Evicts multiple locally stored segments after manifest replica updates, rebuilding the catalog once.
    pub fn evict_local_segments(&self, segments: &[(SegmentId, String)]) -> usize {
        self.inner.evict_local_segments(segments)
    }

    pub fn state(&self) -> Option<Arc<StateDb>> {
        self.inner.local().map(|l| Arc::clone(&l.state))
    }

    pub fn manifest(&self) -> Option<&ManifestDb> {
        self.inner.manifest_opt()
    }

    pub fn manifest_arc(&self) -> Option<Arc<ManifestDb>> {
        self.inner.local().map(|l| Arc::clone(&l.manifest))
    }

    pub fn wal_origin_hwms(&self) -> HashMap<NodeId, Sequence> {
        self.inner.wal_origin_hwms()
    }

    pub fn snapshot(&self) -> Result<ManifestSnapshot, StoreError> {
        match &self.inner.mode {
            StoreMode::Local(local) => Ok(local.manifest.snapshot()?),
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(remote) => Ok((**remote.current_snapshot.load()).clone()),
        }
    }

    pub fn set_writer_epoch(&self, epoch: u64) {
        if let Some(local) = self.inner.local() {
            local.write.writer_epoch.store(epoch, Ordering::SeqCst);
        }
    }

    pub fn writer_epoch(&self) -> u64 {
        self.inner.writer_epoch()
    }

    pub fn acquire_lease(&self, seg_id: SegmentId) -> Option<SegmentLease> {
        self.inner.local().map(|l| l.leases.acquire(seg_id))
    }

    /// Rotates and seals unsealed WAL files into immutable L0 segment files.
    pub fn seal_wal(&self) -> Result<Vec<SegmentId>, StoreError> {
        self.inner.seal_wal()
    }

    /// Executes a single L0→L1, L1→L2, L2→L3, or L3→L3 compaction step, returning `true` if work was done.
    pub fn compact_step(&self) -> Result<bool, StoreError> {
        self.inner.compact_step()
    }

    /// Executes a single throttled background compaction step, returning `true` if work was done.
    pub fn compact_step_background(&self) -> Result<bool, StoreError> {
        self.inner.compact_step_background()
    }

    /// Seals all pending WAL data and runs compaction steps until quiescent.
    pub fn compact_all(&self) -> Result<(), StoreError> {
        self.inner.compact_all()
    }
}

impl StoreInner {
    #[inline]
    #[cfg_attr(not(feature = "mesh"), allow(clippy::unnecessary_wraps))]
    fn local(&self) -> Option<&LocalWriteHandle> {
        match &self.mode {
            StoreMode::Local(local) => Some(local),
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(_) => None,
        }
    }

    #[inline]
    pub(crate) fn require_local(&self) -> Result<&LocalWriteHandle, StoreError> {
        self.local().ok_or(StoreError::ReadOnly)
    }

    pub(super) fn resolve_pack_refs(
        local: &LocalWriteHandle,
        hashes: &[FileHash],
    ) -> Result<Vec<PackId>, StoreError> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let resolver = local.pack_ref_resolver.read().clone();
        let Some(resolve) = resolver else {
            return Ok(Vec::new());
        };
        resolve(hashes).map_err(|msg| StoreError::Io(io::Error::other(msg)))
    }

    #[inline]
    pub(super) fn manifest_opt(&self) -> Option<&ManifestDb> {
        self.local().map(|l| l.manifest.as_ref())
    }

    #[inline]
    pub(super) fn state_opt(&self) -> Option<&StateDb> {
        self.local().map(|l| l.state.as_ref())
    }

    pub(crate) fn writer_epoch(&self) -> u64 {
        self.local()
            .map_or(0, |l| l.write.writer_epoch.load(Ordering::SeqCst))
    }

    #[cfg(feature = "mesh")]
    pub(super) fn distributed_storage(
        &self,
    ) -> Option<(Arc<DistributedStorage>, tokio::runtime::Handle)> {
        match &self.mode {
            StoreMode::Local(local) => {
                let guard = local.distributed.read();
                guard
                    .as_ref()
                    .map(|bridge| (Arc::clone(&bridge.storage), bridge.runtime.clone()))
            }
            StoreMode::RemoteReader(remote) => {
                Some((Arc::clone(&remote.storage), remote.runtime.clone()))
            }
        }
    }

    #[cfg(feature = "mesh")]
    async fn refresh_remote_now(&self) -> Result<bool, StoreError> {
        let StoreMode::RemoteReader(remote) = &self.mode else {
            return Ok(false);
        };
        let _guard = remote.refresh_lock.lock().await;
        let prev_etag = remote.latest_etag.lock().clone();
        let cur_gen = remote.current_generation.load(Ordering::Acquire);
        let Some(fetched) = fetch_remote_snapshot_bundle(
            &remote.storage,
            &remote.config.latest_key,
            prev_etag.as_deref(),
            Some(cur_gen),
            remote.config.snapshot_public_key.as_ref(),
        )
        .await?
        else {
            return Ok(false);
        };

        let new_ids = fetched.catalog.segment_ids();
        let new_last_seq = fetched
            .snapshot
            .max_assigned_seq
            .unwrap_or_else(|| fetched.catalog.max_seq().map_or(0, Sequence::get));
        let new_floor = fetched.snapshot.retention_floor_seq.unwrap_or(0);
        let new_gen = fetched.snapshot.generation;
        let new_packs = fetched.snapshot.packs.len();
        let new_dicts = fetched.snapshot.dicts.clone();

        let prev_catalog = self.read.catalog.swap(Arc::new(fetched.catalog));
        self.read.last_seq.store(new_last_seq, Ordering::Release);
        self.read
            .retention_floor_seq
            .store(new_floor, Ordering::Release);
        remote.live_dicts.store(Arc::new(new_dicts));
        remote.live_pack_count.store(new_packs, Ordering::Release);
        remote.current_snapshot.store(Arc::new(fetched.snapshot));
        remote.current_generation.store(new_gen, Ordering::Release);
        *remote.latest_etag.lock() = fetched.etag;

        let mut retired_ids: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        prev_catalog.for_each_segment(|entry| {
            if !new_ids.contains(&entry.meta.seg_id) {
                retired_ids.insert(entry.meta.seg_id);
            }
            true
        });
        drop(prev_catalog);
        if !retired_ids.is_empty() {
            self.evict_segment_id_set(&retired_ids);
        }
        Ok(true)
    }

    fn evict_local_segment(&self, seg_id: SegmentId, rel_path: &str) -> bool {
        let Some(local) = self.local() else {
            return false;
        };
        let _ = self.rebuild_catalog_from_manifest();
        self.evict_segment_id_caches(seg_id);
        let abs_path = local.config.data_dir.join(rel_path);
        if !abs_path.exists() {
            return false;
        }
        let unlinked = local.leases.retire(seg_id, abs_path.clone());
        if unlinked {
            return true;
        }
        self.read.readers.remove(seg_id, hash_seg_id(seg_id));
        self.read.open_files.remove(seg_id.0);
        !abs_path.exists()
    }

    fn evict_local_segments(&self, segments: &[(SegmentId, String)]) -> usize {
        let Some(local) = self.local() else {
            return 0;
        };
        if segments.is_empty() {
            return 0;
        }
        let _ = self.rebuild_catalog_from_manifest();
        let mut set: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(segments.len(), FastBuildHasher);
        for (seg_id, _) in segments {
            set.insert(*seg_id);
        }
        self.evict_segment_id_set(&set);
        let mut retired = 0usize;
        for (seg_id, rel_path) in segments {
            let abs_path = local.config.data_dir.join(rel_path);
            if abs_path.exists() {
                if local.leases.retire(*seg_id, abs_path.clone()) {
                    retired += 1;
                } else {
                    self.read.readers.remove(*seg_id, hash_seg_id(*seg_id));
                    self.read.open_files.remove(seg_id.0);
                    if !abs_path.exists() {
                        retired += 1;
                    }
                }
            }
        }
        retired
    }

    fn wal_origin_hwms(&self) -> HashMap<NodeId, Sequence> {
        let mut hwms: HashMap<NodeId, Sequence> = HashMap::new();
        let hot = self.capture_hot_snapshot();
        hot.for_each_entry(|_, event| {
            if let Some(origin) = event.origin {
                hwms.entry(origin.node)
                    .and_modify(|mark| *mark = (*mark).max(origin.sequence))
                    .or_insert(origin.sequence);
            }
            true
        });
        hwms
    }

    pub(super) fn rebuild_catalog_from_manifest(&self) -> Result<(), StoreError> {
        let local = self.require_local()?;
        let prev = {
            let _catalog_guard = local.catalog_mu.lock();
            let live_metas = local.manifest.live_segments_unordered()?;
            let hot_ids: Vec<SegmentId> = live_metas
                .iter()
                .filter(|meta| meta.bucket.is_none())
                .map(|meta| meta.seg_id)
                .collect();
            let hot_filters = local.manifest.filter_blobs_for(&hot_ids)?;
            let next = Arc::new(LiveCatalog::from_boot_metas(
                live_metas,
                hot_filters,
                &local.leases,
            ));
            self.read.catalog.swap(next)
        };
        drop(prev);
        Ok(())
    }

    fn apply_catalog_delta_locked(
        &self,
        local: &LocalWriteHandle,
        retired: &[SegmentMeta],
        added: Vec<(SegmentMeta, Option<SegmentFilter>)>,
    ) -> Arc<LiveCatalog> {
        let next = {
            let current = self.read.catalog.load();
            Arc::new(current.apply_delta(retired, added, &local.leases))
        };
        self.read.catalog.swap(next)
    }

    fn retire_catalog_entries(
        &self,
        local: &LocalWriteHandle,
        retired: &[SegmentMeta],
        prev: Arc<LiveCatalog>,
    ) {
        for seg in retired {
            let _ = local
                .leases
                .retire(seg.seg_id, local.config.data_dir.join(&seg.rel_path));
            self.read
                .readers
                .remove(seg.seg_id, hash_seg_id(seg.seg_id));
            self.read.open_files.remove(seg.seg_id.0);
            #[cfg(feature = "mesh")]
            local.hydrated_cache.remove(seg.seg_id);
        }
        drop(prev);
    }

    pub(crate) fn run_retention_under_catalog_lock(
        &self,
        local: &LocalWriteHandle,
        run: impl FnOnce(Option<Sequence>) -> Result<(Vec<SegmentMeta>, u64, u64, usize), StoreError>,
    ) -> Result<(usize, u64, u64, usize), StoreError> {
        let (expired, old_floor, new_floor, queued, prev) = {
            let catalog_guard = local.catalog_mu.lock();
            let hot_min_seq = self.capture_hot_snapshot().min_seq;
            let (expired, old_floor, new_floor, queued) = run(hot_min_seq)?;
            if expired.is_empty() {
                drop(catalog_guard);
                return Ok((0, old_floor, new_floor, queued));
            }
            if new_floor > 0 {
                self.read
                    .retention_floor_seq
                    .fetch_max(new_floor, Ordering::AcqRel);
            }
            let prev = self.apply_catalog_delta_locked(local, &expired, Vec::new());
            drop(catalog_guard);
            (expired, old_floor, new_floor, queued, prev)
        };
        let dropped = expired.len();
        self.evict_segment_caches(&expired);
        self.retire_catalog_entries(local, &expired, prev);
        Ok((dropped, old_floor, new_floor, queued))
    }

    #[inline]
    fn load_last_seq(&self) -> Option<Sequence> {
        NonZeroU64::new(self.read.last_seq.load(Ordering::Acquire)).map(Sequence::new)
    }

    #[inline]
    pub(super) fn load_retention_floor(&self) -> Option<Sequence> {
        NonZeroU64::new(self.read.retention_floor_seq.load(Ordering::Acquire)).map(Sequence::new)
    }

    fn evict_segment_id_caches(&self, seg_id: SegmentId) {
        self.read.readers.remove(seg_id, hash_seg_id(seg_id));
        self.read.open_files.remove(seg_id.0);
        self.read.blocks.evict_retired_where(|(id, _)| id == seg_id);
        self.read
            .posting_pages
            .evict_retired_where(|(id, _, _)| id == seg_id);
        self.read
            .ingested_pages
            .evict_retired_where(|(id, _)| id == seg_id);
        self.read
            .key_filters
            .evict_retired_where(|(id, _)| id == seg_id);
    }

    fn evict_segment_id_set(&self, set: &HashSet<SegmentId, FastBuildHasher>) {
        for &seg_id in set {
            self.read.readers.remove(seg_id, hash_seg_id(seg_id));
            self.read.open_files.remove(seg_id.0);
        }
        self.read
            .blocks
            .evict_retired_where(|(id, _)| set.contains(&id));
        self.read
            .posting_pages
            .evict_retired_where(|(id, _, _)| set.contains(&id));
        self.read
            .ingested_pages
            .evict_retired_where(|(id, _)| set.contains(&id));
        self.read
            .key_filters
            .evict_retired_where(|(id, _)| set.contains(&id));
    }

    fn evict_segment_caches(&self, retired: &[SegmentMeta]) {
        let mut set: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(retired.len(), FastBuildHasher);
        for seg in retired {
            set.insert(seg.seg_id);
        }
        self.evict_segment_id_set(&set);
    }

    fn open_segment(&self, meta: &SegmentMeta) -> Result<Arc<SegmentReader>, StoreError> {
        let hash = hash_seg_id(meta.seg_id);
        if let Some(cached) = self.read.readers.get(meta.seg_id, hash) {
            return Ok(cached);
        }
        let reader = match &self.mode {
            StoreMode::Local(local) => {
                let lease = local.leases.acquire(meta.seg_id);
                let abs_path = local.config.data_dir.join(&meta.rel_path);
                match SegmentReader::open_pooled_with_size(
                    &abs_path,
                    meta.size_bytes,
                    Arc::clone(&self.codecs),
                    Arc::clone(&self.read.open_files),
                    meta.seg_id.0,
                    lease,
                ) {
                    Ok(reader) => reader,
                    Err(SegmentError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => {
                        #[cfg(feature = "mesh")]
                        if let Some((storage, runtime)) = self.distributed_storage() {
                            let key =
                                ObjectKey::try_from(meta.rel_path.as_str()).map_err(|_| {
                                    StoreError::Io(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "invalid segment object key",
                                    ))
                                })?;
                            SegmentReader::open_remote(
                                key,
                                meta.size_bytes,
                                storage,
                                runtime,
                                Arc::clone(&self.codecs),
                                None,
                            )?
                        } else {
                            return Err(StoreError::Segment(SegmentError::Io(io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("segment missing: {}", abs_path.display()),
                            ))));
                        }
                        #[cfg(not(feature = "mesh"))]
                        return Err(StoreError::Segment(SegmentError::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("segment missing: {}", abs_path.display()),
                        ))));
                    }
                    Err(err) => return Err(StoreError::Segment(err)),
                }
            }
            #[cfg(feature = "mesh")]
            StoreMode::RemoteReader(remote) => {
                let key = ObjectKey::try_from(meta.rel_path.as_str()).map_err(|_| {
                    StoreError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid segment object key",
                    ))
                })?;
                SegmentReader::open_remote(
                    key,
                    meta.size_bytes,
                    Arc::clone(&remote.storage),
                    remote.runtime.clone(),
                    Arc::clone(&self.codecs),
                    Some(Arc::clone(&remote.fetch_sem)),
                )?
            }
        };
        let reader = Arc::new(reader);
        let bytes = reader.approx_bytes();
        self.read
            .readers
            .insert_sized(meta.seg_id, hash, Arc::clone(&reader), bytes);
        if self
            .local()
            .is_some_and(|local| local.leases.is_retired(meta.seg_id))
        {
            self.read.readers.remove(meta.seg_id, hash);
            self.read.open_files.remove(meta.seg_id.0);
        }
        Ok(reader)
    }

    fn record_seal_error(&self, err: &StoreError) {
        self.health_errors.lock().last_seal = Some(err.to_string());
    }

    pub(crate) fn open_segment_for_compaction(
        &self,
        meta: &SegmentMeta,
    ) -> Result<Arc<SegmentReader>, StoreError> {
        let local = self.require_local()?;
        let _lease = local.leases.acquire(meta.seg_id);
        let abs_path = local.config.data_dir.join(&meta.rel_path);
        match SegmentReader::open_for_compaction(
            &abs_path,
            meta.size_bytes,
            Arc::clone(&self.codecs),
        ) {
            Ok(reader) => Ok(Arc::new(reader)),
            Err(SegmentError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => {
                #[cfg(feature = "mesh")]
                if let Some((storage, runtime)) = self.distributed_storage() {
                    let hydrated = local
                        .hydrated_cache
                        .get_or_hydrate(meta, &storage, &runtime)?;
                    let reader = SegmentReader::open_for_compaction(
                        &hydrated,
                        meta.size_bytes,
                        Arc::clone(&self.codecs),
                    )?;
                    return Ok(Arc::new(reader));
                }
                Err(StoreError::Segment(SegmentError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("segment missing: {}", abs_path.display()),
                ))))
            }
            Err(err) => Err(StoreError::Segment(err)),
        }
    }

    fn read_block_cached(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
    ) -> Result<Arc<CachedBlockEntry>, StoreError> {
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        let preloaded_text = if let Some(cached) = self.read.blocks.get(key, hash) {
            match cached.as_ref() {
                CachedBlockEntry::Block(_) => return Ok(cached),
                CachedBlockEntry::TextOnly { text } => Some(text.clone()),
            }
        } else {
            None
        };
        let block = if let Some(text) = preloaded_text {
            LazyBlock::open_with_preloaded_text(reader, meta, BlockReadHint::MetadataPrefix, text)?
                .into_cached_block()?
        } else {
            reader.decode_block_soa(meta)?
        };
        let entry = Arc::new(CachedBlockEntry::Block(Box::new(block)));
        let bytes = entry.approx_bytes();
        self.read
            .blocks
            .insert_sized(key, hash, Arc::clone(&entry), bytes);
        Ok(entry)
    }

    fn load_key_filter_page(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        page_idx: usize,
    ) -> Result<Arc<KeyFilterPage>, StoreError> {
        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
        let key = (seg_id, p_u32);
        let hash = hash_seg_u32(seg_id, p_u32);
        if let Some(cached) = self.read.key_filters.get(key, hash) {
            return Ok(cached);
        }
        let filters = Arc::new(reader.read_key_filter_page(page_idx)?);
        let bytes = filters.approx_bytes();
        self.read
            .key_filters
            .insert_sized(key, hash, Arc::clone(&filters), bytes);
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
        let bytes = page.approx_bytes();
        self.read
            .posting_pages
            .insert_sized(key, hash, Arc::clone(&page), bytes);
        Ok(Some(page))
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
        let bytes = page.approx_bytes();
        self.read
            .ingested_pages
            .insert_sized(key, hash, Arc::clone(&page), bytes);
        Ok(Some(page))
    }

    fn owned_write_options_for(
        &self,
        local: &LocalWriteHandle,
        level: SegmentLevel,
        sync_file: bool,
        sync_parent_dir: bool,
    ) -> Arc<OwnedWriteOptions> {
        let (text_codec, fast_text_codec, zstd_level) = match level {
            SegmentLevel::L0 | SegmentLevel::L1 => (None, false, 1),
            SegmentLevel::L2 => (Some(Arc::from(local.config.text_codec.as_str())), true, 3),
            SegmentLevel::L3 => (Some(Arc::from(local.config.text_codec.as_str())), false, 5),
        };
        Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&self.codecs),
            text_codec,
            fast_text_codec,
            zstd_level,
            shapes: Arc::clone(&self.shapes),
            block_events: local.config.block_events,
            index: local.config.index,
            sync_file,
            sync_parent_dir,
            boot_gen: local.boot_gen,
        })
    }
}

#[cfg(feature = "mesh")]
struct FetchedRemoteBundle {
    snapshot: ManifestSnapshot,
    catalog: LiveCatalog,
    etag: Option<String>,
}

#[cfg(feature = "mesh")]
async fn fetch_remote_snapshot_bundle(
    storage: &Arc<DistributedStorage>,
    latest_key_str: &str,
    if_none_match: Option<&str>,
    min_greater_than_gen: Option<u64>,
    snapshot_public_key: Option<&[u8; 32]>,
) -> Result<Option<FetchedRemoteBundle>, StoreError> {
    let latest_key = ObjectKey::try_from(latest_key_str)
        .map_err(|err| StoreError::Snapshot(SnapshotError::InvalidPath(err.to_string())))?;
    let Some((latest_raw, etag)) = storage
        .get_all_if_none_match(&latest_key, if_none_match)
        .await
        .map_err(SnapshotError::Object)?
    else {
        return Ok(None);
    };
    let pointer: LatestSnapshotPointer =
        serde_json::from_slice(&latest_raw).map_err(SnapshotError::Json)?;
    validate_latest_pointer_paths(&pointer)?;
    if min_greater_than_gen.is_some_and(|cur| pointer.generation <= cur) {
        return Ok(None);
    }

    let snap_key =
        ObjectKey::try_from(pointer.snapshot_rel_path.as_str()).map_err(SnapshotError::Object)?;
    let snap_raw = storage
        .get_all_verified(&snap_key, pointer.snapshot_sha256)
        .await
        .map_err(SnapshotError::Object)?;

    if let Some(pk) = snapshot_public_key {
        let sig_rel = pointer
            .sig_rel_path
            .as_deref()
            .ok_or(SnapshotError::MissingSignature)?;
        let sig_key = ObjectKey::try_from(sig_rel).map_err(SnapshotError::Object)?;
        let (sig_raw, _) = storage
            .get_all_if_none_match(&sig_key, None)
            .await
            .map_err(SnapshotError::Object)?
            .ok_or(SnapshotError::MissingSignature)?;
        let sig: [u8; 64] = sig_raw.try_into().map_err(|_| {
            SnapshotError::InvalidSignature("signature must be 64 bytes".to_owned())
        })?;
        verify_ed25519_snapshot_sig(pk, &pointer.snapshot_sha256, &sig)?;
    }

    let snapshot: ManifestSnapshot =
        serde_json::from_slice(&snap_raw).map_err(SnapshotError::Json)?;
    validate_snapshot_paths(&snapshot)?;
    verify_pointer_matches_snapshot(&pointer, &snapshot, &pointer.snapshot_rel_path)?;
    if min_greater_than_gen.is_some_and(|cur| snapshot.generation <= cur) {
        return Ok(None);
    }

    let mut filter_map: HashMap<SegmentId, SegmentFilter> = HashMap::new();
    if let Some(rel) = snapshot.filters_rel_path.as_deref() {
        let sha = snapshot
            .filters_sha256
            .ok_or(SnapshotError::CorruptFilters(
                "snapshot filters_rel_path missing required filters_sha256",
            ))?;
        let f_key = ObjectKey::try_from(rel).map_err(SnapshotError::Object)?;
        let f_raw = storage
            .get_all_verified(&f_key, sha)
            .await
            .map_err(SnapshotError::Object)?;
        let blobs = decode_filters_zst(&f_raw, Some(sha))?;
        filter_map.reserve(blobs.len());
        for (seg_id, blob) in blobs {
            if let Some(decoded) = SegmentFilter::decode(&blob) {
                filter_map.insert(seg_id, decoded);
            }
        }
    }

    let items: Vec<(SegmentMeta, Option<SegmentFilter>)> = snapshot
        .segments
        .iter()
        .cloned()
        .map(|meta| {
            let filter = filter_map.remove(&meta.seg_id);
            (meta, filter)
        })
        .collect();
    let catalog = LiveCatalog::from_hydrated_items(items, None);
    Ok(Some(FetchedRemoteBundle {
        snapshot,
        catalog,
        etag,
    }))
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

fn strip_ascii_suffix_ci<'a>(text: &'a str, ascii_suffix: &str) -> Option<&'a str> {
    let prefix_len = text.len().checked_sub(ascii_suffix.len())?;
    let tail = text.as_bytes().get(prefix_len..)?;
    if tail.eq_ignore_ascii_case(ascii_suffix.as_bytes()) {
        text.get(..prefix_len)
    } else {
        None
    }
}

fn should_remove_orphan_tmp(name: &str, current_boot_gen: u64) -> bool {
    let Some(stem) = strip_ascii_suffix_ci(name, ".tmp") else {
        return false;
    };
    if let Some(dot_g) = stem.rfind(".g") {
        let hex = &stem[dot_g + 2..];
        if !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(gen_id) = u64::from_str_radix(hex, 16)
        {
            return gen_id < current_boot_gen;
        }
    }
    true
}

fn sweep_orphan_segment_files_bg(
    data_dir: &Path,
    live_ids: &HashSet<u64, FastBuildHasher>,
    seg_id_floor: u64,
    boot_gen: u64,
    cancel: &AtomicBool,
) -> bool {
    fn walk(
        dir: &Path,
        live_ids: &HashSet<u64, FastBuildHasher>,
        seg_id_floor: u64,
        boot_gen: u64,
        cancel: &AtomicBool,
    ) -> bool {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return true;
        };
        for entry in entries.flatten() {
            if cancel.load(Ordering::Acquire) {
                return false;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if !walk(&entry.path(), live_ids, seg_id_floor, boot_gen, cancel) {
                    return false;
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if should_remove_orphan_tmp(name, boot_gen) {
                let _ = fs::remove_file(entry.path());
                continue;
            }
            if let Some(stem) = strip_ascii_suffix_ci(name, ".eblk")
                && !stem.is_empty()
                && stem.bytes().all(|b| b.is_ascii_digit())
                && let Ok(seg_id) = stem.parse::<u64>()
                && seg_id < seg_id_floor
                && !live_ids.contains(&seg_id)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
        true
    }
    if cancel.load(Ordering::Acquire) {
        return false;
    }
    walk(
        &data_dir.join("blocks"),
        live_ids,
        seg_id_floor,
        boot_gen,
        cancel,
    )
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
        (SegmentLevel::L2, _) => format!("blocks/L2/{:08}.eblk", seg_id.0),
        (SegmentLevel::L3, Some(b)) => format!("blocks/L3/b{b:02x}/{:08}.eblk", seg_id.0),
        (SegmentLevel::L3, None) => format!("blocks/L3/{:08}.eblk", seg_id.0),
    }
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

struct ReadCacheSpec {
    reader_entries: usize,
    reader_max_bytes: usize,
    block_entries: usize,
    block_max_bytes: usize,
    posting_entries: usize,
    posting_max_bytes: usize,
    ingested_entries: usize,
    ingested_max_bytes: usize,
    key_filter_entries: usize,
    key_filter_max_bytes: usize,
    shared_max_bytes: usize,
}

type ReadCacheTuple = (
    ShardedArcCache<SegmentId, SegmentReader>,
    ShardedArcCache<(SegmentId, u32), CachedBlockEntry>,
    ShardedArcCache<(SegmentId, u8, u32), DecodedPostingPage>,
    ShardedArcCache<(SegmentId, u32), DecodedIngestedPage>,
    ShardedArcCache<(SegmentId, u32), KeyFilterPage>,
);

fn build_read_caches(spec: &ReadCacheSpec) -> ReadCacheTuple {
    if spec.shared_max_bytes == 0 {
        return (
            ShardedArcCache::with_capacity_and_bytes(spec.reader_entries, spec.reader_max_bytes),
            ShardedArcCache::with_capacity_and_bytes(spec.block_entries, spec.block_max_bytes),
            ShardedArcCache::with_capacity_and_bytes(spec.posting_entries, spec.posting_max_bytes),
            ShardedArcCache::with_capacity_and_bytes(
                spec.ingested_entries,
                spec.ingested_max_bytes,
            ),
            ShardedArcCache::with_capacity_and_bytes(
                spec.key_filter_entries,
                spec.key_filter_max_bytes,
            ),
        );
    }

    let extra_above_default = spec
        .reader_max_bytes
        .saturating_sub(DEFAULT_READER_CACHE_MAX_BYTES)
        .saturating_add(
            spec.block_max_bytes
                .saturating_sub(DEFAULT_BLOCK_CACHE_MAX_BYTES),
        )
        .saturating_add(
            spec.posting_max_bytes
                .saturating_sub(DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES),
        )
        .saturating_add(
            spec.ingested_max_bytes
                .saturating_sub(DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES),
        )
        .saturating_add(
            spec.key_filter_max_bytes
                .saturating_sub(DEFAULT_KEY_FILTER_CACHE_MAX_BYTES),
        );
    let effective_shared = if spec.shared_max_bytes == DEFAULT_SHARED_CACHE_MAX_BYTES {
        spec.shared_max_bytes.saturating_add(extra_above_default)
    } else {
        spec.shared_max_bytes
    };

    let shared = Arc::new(SharedByteBudget::new(effective_shared));
    let reader_floor = (effective_shared / 4).min(spec.reader_max_bytes);
    let block_floor = (effective_shared / 6).min(spec.block_max_bytes);
    let posting_floor = (effective_shared / 6).min(spec.posting_max_bytes);
    let ingested_floor = (effective_shared / 24).min(spec.ingested_max_bytes);
    let key_filter_floor = (effective_shared / 24).min(spec.key_filter_max_bytes);

    (
        ShardedArcCache::with_shared_budget(
            spec.reader_entries,
            spec.reader_max_bytes,
            Arc::clone(&shared),
            reader_floor,
        ),
        ShardedArcCache::with_shared_budget(
            spec.block_entries,
            spec.block_max_bytes,
            Arc::clone(&shared),
            block_floor,
        ),
        ShardedArcCache::with_shared_budget(
            spec.posting_entries,
            spec.posting_max_bytes,
            Arc::clone(&shared),
            posting_floor,
        ),
        ShardedArcCache::with_shared_budget(
            spec.ingested_entries,
            spec.ingested_max_bytes,
            Arc::clone(&shared),
            ingested_floor,
        ),
        ShardedArcCache::with_shared_budget(
            spec.key_filter_entries,
            spec.key_filter_max_bytes,
            shared,
            key_filter_floor,
        ),
    )
}

#[cfg(feature = "mesh")]
fn build_remote_read_hot(
    cfg: &RemoteReaderConfig,
    catalog: LiveCatalog,
    last_seq: u64,
    retention_floor: u64,
) -> ReadHot {
    let spec = ReadCacheSpec {
        reader_entries: cfg.reader_cache_entries,
        reader_max_bytes: cfg.reader_cache_max_bytes,
        block_entries: cfg.block_cache_entries,
        block_max_bytes: cfg.block_cache_max_bytes,
        posting_entries: cfg.posting_page_cache_entries,
        posting_max_bytes: cfg.posting_page_cache_max_bytes,
        ingested_entries: cfg.ingested_page_cache_entries,
        ingested_max_bytes: cfg.ingested_page_cache_max_bytes,
        key_filter_entries: cfg.key_filter_cache_entries,
        key_filter_max_bytes: cfg.key_filter_cache_max_bytes,
        shared_max_bytes: cfg.shared_cache_max_bytes,
    };
    let (readers, blocks, posting_pages, ingested_pages, key_filters) = build_read_caches(&spec);
    ReadHot {
        last_seq: AtomicU64::new(last_seq),
        retention_floor_seq: AtomicU64::new(retention_floor),
        active_queries: AtomicUsize::new(0),
        empty_hot: Arc::new(HotState::default()),
        catalog: ArcSwap::from_pointee(catalog),
        open_files: Arc::new(SegmentFilePool::new(DEFAULT_OPEN_SEGMENT_FILES)),
        readers,
        blocks,
        posting_pages,
        ingested_pages,
        key_filters,
    }
}

struct SealWorkerExitGuard<'a>(&'a HotMaintenanceControl);

impl Drop for SealWorkerExitGuard<'_> {
    fn drop(&mut self) {
        self.0.mark_seal_worker_dead();
    }
}

fn spawn_hot_maintenance_worker(
    weak: Weak<StoreInner>,
    maint: &Arc<HotMaintenanceControl>,
    max_hot_bytes: u64,
) {
    let seal_maint = Arc::clone(maint);
    let seal_weak = weak.clone();
    let trigger_bytes = (max_hot_bytes / 2).max(1);
    match std::thread::Builder::new()
        .name("enola-hot-seal".to_owned())
        .spawn(move || run_hot_seal_loop(&seal_weak, &seal_maint, trigger_bytes))
    {
        Ok(handle) => {
            *maint.seal_worker.lock() = Some(handle);
        }
        Err(_) => {
            maint.mark_seal_worker_dead();
        }
    }

    let compact_maint = Arc::clone(maint);
    if let Ok(handle) = std::thread::Builder::new()
        .name("enola-hot-compact".to_owned())
        .spawn(move || run_hot_compact_loop(&weak, &compact_maint, trigger_bytes))
    {
        *maint.compact_worker.lock() = Some(handle);
    }
}

fn run_hot_seal_loop(weak: &Weak<StoreInner>, maint: &HotMaintenanceControl, trigger_bytes: u64) {
    let _exit_guard = SealWorkerExitGuard(maint);
    loop {
        {
            let mut st = maint.state.lock();
            while !st.seal_pending && !st.shutdown {
                let hot_over = weak.upgrade().is_some_and(|s| {
                    s.local()
                        .is_some_and(|l| l.write.hot_bytes.load(Ordering::Acquire) >= trigger_bytes)
                });
                if hot_over {
                    break;
                }
                maint.seal_cv.wait(&mut st);
            }
            if st.shutdown {
                break;
            }
            st.seal_pending = false;
        }
        let Some(strong) = weak.upgrade() else {
            break;
        };
        maint.seal_notified.store(false, Ordering::Release);
        match strong.seal_wal() {
            Ok(sealed) => {
                maint.consecutive_seal_failures.store(0, Ordering::Release);
                maint.notify_space();
                if !sealed.is_empty() {
                    maint.notify_compact();
                }
            }
            Err(err) => handle_hot_seal_failure(&strong, maint, trigger_bytes, &err),
        }
    }
}

fn handle_hot_seal_failure(
    store: &StoreInner,
    maint: &HotMaintenanceControl,
    trigger_bytes: u64,
    err: &StoreError,
) {
    store.record_seal_error(err);
    let failures = maint
        .consecutive_seal_failures
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            Some(n.saturating_add(1))
        })
        .map_or(MAX_CONSECUTIVE_SEAL_FAILURES, |prev| prev.saturating_add(1));
    let mut st = maint.state.lock();
    if failures >= MAX_CONSECUTIVE_SEAL_FAILURES {
        maint.space_cv.notify_all();
    }
    let retry_at = Instant::now() + SEAL_RETRY_BACKOFF;
    while !st.shutdown {
        let remaining = retry_at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = maint.seal_cv.wait_for(&mut st, remaining);
    }
    if !st.shutdown
        && store
            .local()
            .is_some_and(|l| l.write.hot_bytes.load(Ordering::Acquire) >= trigger_bytes)
    {
        st.seal_pending = true;
    }
}

fn run_hot_compact_loop(
    weak: &Weak<StoreInner>,
    maint: &HotMaintenanceControl,
    trigger_bytes: u64,
) {
    loop {
        {
            let mut st = maint.state.lock();
            while !st.compact_pending && !st.shutdown {
                maint.compact_cv.wait(&mut st);
            }
            if st.shutdown {
                break;
            }
            st.compact_pending = false;
        }
        let Some(strong) = weak.upgrade() else {
            break;
        };
        while !maint.is_shutdown() {
            let hot_busy = strong
                .local()
                .is_some_and(|l| l.write.hot_bytes.load(Ordering::Acquire) >= trigger_bytes);
            if hot_busy {
                let mut st = maint.state.lock();
                let until = Instant::now() + HOT_COMPACT_YIELD_INTERVAL;
                while !st.shutdown
                    && strong
                        .local()
                        .is_some_and(|l| l.write.hot_bytes.load(Ordering::Acquire) >= trigger_bytes)
                {
                    let remaining = until.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let _ = maint.compact_cv.wait_for(&mut st, remaining);
                }
                if st.shutdown {
                    break;
                }
            }
            match strong.compact_step_background() {
                Ok(true) => {}
                Ok(false) | Err(_) => break,
            }
        }
    }
}

#[cfg(feature = "mesh")]
fn spawn_remote_poll_loop(
    inner: &Arc<StoreInner>,
    runtime: &tokio::runtime::Handle,
    poll_interval: std::time::Duration,
    cancel: tokio_util::sync::CancellationToken,
) {
    if poll_interval.is_zero() {
        return;
    }
    let weak = Arc::downgrade(inner);
    runtime.spawn(async move {
        let mut tick = tokio::time::interval(poll_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let Some(strong) = weak.upgrade() else {
                        break;
                    };
                    if let Err(error) = strong.refresh_remote_now().await {
                        tracing::warn!(%error, "remote snapshot poll refresh failed");
                    }
                }
                () = cancel.cancelled() => break,
            }
        }
    });
}
