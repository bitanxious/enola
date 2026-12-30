//! Core columnar event [`Store`] engine, lifecycle, segment caches, and catalog coordination.

mod catalog;
mod compact;
mod query;
#[cfg(test)]
mod tests;
mod write;

use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(feature = "mesh")]
use std::fs::OpenOptions;
use std::io;
#[cfg(feature = "mesh")]
use std::io::Write;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "mesh")]
use std::time::Duration;

use arc_swap::ArcSwap;
use kernel::{
    Codecs, Cursor, Event, JournalReader, JournalWriter, Key, NodeId, Query, Sequence, Shape,
    StorageError, StoredEvent, StreamId,
};
use parking_lot::Mutex;
#[cfg(feature = "mesh")]
use parking_lot::RwLock;

use crate::cache::ShardedArcCache;
use crate::index::{FastBuildHasher, splitmix64};
use crate::manifest::{
    LeaseTable, ManifestDb, ManifestError, ManifestSnapshot, PartitionSpec, SegmentId,
    SegmentLease, SegmentLevel, SegmentMeta,
};
#[cfg(feature = "mesh")]
use crate::object::ObjectKey;
#[cfg(feature = "mesh")]
use crate::placement::{DistributedStorage, run_sync_bridge};
use crate::pool::{PoolHandle, segment_pool};
use crate::postings::{DecodedIngestedPage, DecodedPostingPage};
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, IndexConfig, KeyFilterPage, LazyBlock,
    OwnedWriteOptions, PostingSectionKind, SegmentError, SegmentFilter, SegmentReader,
};
use crate::state::StateDb;
use crate::wal::{ActiveWal, WalError, sync_dir};

use catalog::LiveCatalog;
use write::{GroupCommitQueue, HotState, StandbyState};
pub(crate) use write::{WalChunk, WalFrozen};

const DEFAULT_WAL_ROTATE_BYTES: u64 = 16 << 20;
const DEFAULT_BLOCK_EVENTS: usize = 512;
const DEFAULT_COMPACTION_TRIGGER: usize = 4;
const DEFAULT_L3_TARGET_BYTES: u64 = 256 << 20;
const DEFAULT_READER_CACHE: usize = 512;
const DEFAULT_BLOCK_CACHE: usize = 4_096;
const DEFAULT_POSTING_PAGE_CACHE: usize = 512;
const DEFAULT_INGESTED_PAGE_CACHE: usize = 256;
const DEFAULT_KEY_FILTER_CACHE: usize = 256;
/// Default byte budget for cached segment readers (`128 MiB`).
pub const DEFAULT_READER_CACHE_MAX_BYTES: usize = 128 << 20;
/// Default byte budget for cached decoded columnar blocks (`256 MiB`).
pub const DEFAULT_BLOCK_CACHE_MAX_BYTES: usize = 256 << 20;
/// Default byte budget for cached decoded posting pages (`64 MiB`).
pub const DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES: usize = 64 << 20;
/// Default byte budget for cached decoded ingested-time pages (`32 MiB`).
pub const DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES: usize = 32 << 20;
/// Default byte budget for cached per-block key filter pages (`32 MiB`).
pub const DEFAULT_KEY_FILTER_CACHE_MAX_BYTES: usize = 32 << 20;
#[cfg(feature = "mesh")]
const DEFAULT_HYDRATED_CACHE_MAX_BYTES: u64 = 512 << 20;
#[cfg(feature = "mesh")]
const REMOTE_HYDRATE_TIMEOUT: Duration = Duration::from_secs(30);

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
    #[error("stream {stream} belongs to bucket {bucket}, outside partition {partition_id}")]
    WrongPartition {
        stream: StreamId,
        bucket: u8,
        partition_id: u16,
    },
}

/// Configuration parameters for opening and tuning a [`Store`] instance.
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
    pub reader_cache_max_bytes: usize,
    pub block_cache_max_bytes: usize,
    pub posting_page_cache_max_bytes: usize,
    pub ingested_page_cache_max_bytes: usize,
    pub key_filter_cache_max_bytes: usize,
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

#[repr(align(128))]
struct WriteHot {
    writer_epoch: AtomicU64,
    last_seq: AtomicU64,
    hot_events: AtomicUsize,
    wal: Mutex<ActiveWal>,
    standby_slot: Arc<Mutex<StandbyState>>,
    group_commit: Mutex<GroupCommitQueue>,
    hot: ArcSwap<HotState>,
    hot_mu: Mutex<()>,
    l2_dirs_ready: [AtomicBool; 256],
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
struct ReadHot {
    catalog: ArcSwap<LiveCatalog>,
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

/// Embedded columnar event store backed by write-ahead logs and tiered immutable segments.
pub struct Store {
    inner: Arc<StoreInner>,
}

struct StoreInner {
    config: StoreConfig,
    codecs: Arc<Codecs>,
    shapes: Arc<[Arc<dyn Shape>]>,
    manifest: Arc<ManifestDb>,
    state: Arc<StateDb>,
    leases: Arc<LeaseTable>,
    boot_gen: u64,
    orphan_sweep: Mutex<Option<PoolHandle>>,
    #[cfg(feature = "mesh")]
    hydrated_cache: HydratedSegmentCache,
    seal_mu: Mutex<()>,
    compact_mu: Mutex<()>,
    catalog_mu: Mutex<()>,
    #[cfg(feature = "mesh")]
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
            text_codec: "zstd".to_owned(),
            index: IndexConfig::default(),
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
        let worker = self.inner.write.standby_slot.lock().worker.take();
        if let Some(handle) = worker {
            let _ = handle.join();
        }
        let _ = self.inner.write.standby_slot.lock().ready.take();
        let sweep_done = self
            .inner
            .orphan_sweep
            .lock()
            .take()
            .is_none_or(|handle| handle.cancel_and_join());
        if sweep_done {
            let _ = self.inner.manifest.mark_clean_shutdown();
        } else {
            let _ = self.inner.manifest.flush_pending_purges();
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

        let leases = LeaseTable::new();
        {
            let manifest_for_hook = Arc::clone(&manifest);
            leases.set_unlink_hook(Arc::new(move |seg_id| {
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
        let (recovered, active_wal) = ActiveWal::open_unsealed(&wal_dir, min_wal_id, &sealed_wals)?;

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
            if let Some(max_ev) = entry.events.last().map(|stored| stored.sequence) {
                last_seq = Some(last_seq.map_or(max_ev, |prev| prev.max(max_ev)));
            }
            if !entry.events.is_empty() {
                recovered_unsealed.push((entry.wal_id, entry.path, entry.events));
            }
        }
        let hot_state = HotState::from_recovered_wals(recovered_unsealed);
        let hot_count = hot_state.total_events;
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
        let reader_cap = config.reader_cache_entries;
        let reader_max_bytes = config.reader_cache_max_bytes;
        let block_cap = config.block_cache_entries;
        let block_max_bytes = config.block_cache_max_bytes;
        let posting_cap = config.posting_page_cache_entries;
        let posting_max_bytes = config.posting_page_cache_max_bytes;
        let ingested_cap = config.ingested_page_cache_entries;
        let ingested_max_bytes = config.ingested_page_cache_max_bytes;
        let key_filter_cap = config.key_filter_cache_entries;
        let key_filter_max_bytes = config.key_filter_cache_max_bytes;
        let orphan_sweep = crash_sweep_ids.map(|live_ids| {
            let data_dir = config.data_dir.clone();
            let floor = boot.seg_id_floor;
            let boot_gen = boot.boot_gen;
            segment_pool().spawn_background(move |cancel| {
                sweep_orphan_segment_files_bg(&data_dir, &live_ids, floor, boot_gen, cancel)
            })
        });
        Ok(Self {
            inner: Arc::new(StoreInner {
                config,
                codecs,
                shapes: Arc::from(shapes),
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
                #[cfg(feature = "mesh")]
                distributed: RwLock::new(None),
                write: WriteHot {
                    writer_epoch: AtomicU64::new(epoch),
                    last_seq: AtomicU64::new(last_seq.map_or(0, Sequence::get)),
                    hot_events: AtomicUsize::new(hot_count),
                    wal: Mutex::new(active_wal),
                    standby_slot: Arc::new(Mutex::new(StandbyState::default())),
                    group_commit: Mutex::default(),
                    hot: ArcSwap::from_pointee(hot_state),
                    hot_mu: Mutex::new(()),
                    l2_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
                    l3_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
                },
                read: ReadHot {
                    catalog: ArcSwap::from_pointee(catalog),
                    readers: ShardedArcCache::with_capacity_and_bytes(reader_cap, reader_max_bytes),
                    blocks: ShardedArcCache::with_capacity_and_bytes(block_cap, block_max_bytes),
                    posting_pages: ShardedArcCache::with_capacity_and_bytes(
                        posting_cap,
                        posting_max_bytes,
                    ),
                    ingested_pages: ShardedArcCache::with_capacity_and_bytes(
                        ingested_cap,
                        ingested_max_bytes,
                    ),
                    key_filters: ShardedArcCache::with_capacity_and_bytes(
                        key_filter_cap,
                        key_filter_max_bytes,
                    ),
                },
                health_errors: Mutex::new(HealthErrors {
                    last_seal: None,
                    last_merge: None,
                }),
            }),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.inner.config.data_dir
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

    #[cfg(feature = "mesh")]
    pub fn attach_distributed(
        &self,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
    ) {
        *self.inner.distributed.write() = Some(DistributedStoreBridge { storage, runtime });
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

    pub fn state(&self) -> Arc<StateDb> {
        Arc::clone(&self.inner.state)
    }

    pub fn manifest(&self) -> &ManifestDb {
        &self.inner.manifest
    }

    pub fn manifest_arc(&self) -> Arc<ManifestDb> {
        Arc::clone(&self.inner.manifest)
    }

    pub fn wal_origin_hwms(&self) -> HashMap<NodeId, Sequence> {
        self.inner.wal_origin_hwms()
    }

    pub fn snapshot(&self) -> Result<ManifestSnapshot, StoreError> {
        Ok(self.inner.manifest.snapshot()?)
    }

    pub fn set_writer_epoch(&self, epoch: u64) {
        self.inner.write.writer_epoch.store(epoch, Ordering::SeqCst);
    }

    pub fn writer_epoch(&self) -> u64 {
        self.inner.writer_epoch()
    }

    pub fn acquire_lease(&self, seg_id: SegmentId) -> SegmentLease {
        self.inner.leases.acquire(seg_id)
    }

    /// Rotates and seals unsealed WAL files into immutable L0 segment files.
    pub fn seal_wal(&self) -> Result<Vec<SegmentId>, StoreError> {
        self.inner.seal_wal()
    }

    /// Executes a single L0→L1, L1→L2, L2→L3, or L3→L3 compaction step, returning `true` if work was done.
    pub fn compact_step(&self) -> Result<bool, StoreError> {
        self.inner.compact_step()
    }

    /// Seals all pending WAL data and runs compaction steps until quiescent.
    pub fn compact_all(&self) -> Result<(), StoreError> {
        self.inner.compact_all()
    }
}

impl StoreInner {
    pub(super) fn writer_epoch(&self) -> u64 {
        self.write.writer_epoch.load(Ordering::SeqCst)
    }

    #[cfg(feature = "mesh")]
    pub(super) fn distributed_storage(
        &self,
    ) -> Option<(Arc<DistributedStorage>, tokio::runtime::Handle)> {
        let guard = self.distributed.read();
        guard
            .as_ref()
            .map(|bridge| (Arc::clone(&bridge.storage), bridge.runtime.clone()))
    }

    fn evict_local_segment(&self, seg_id: SegmentId, rel_path: &str) -> bool {
        let _ = self.rebuild_catalog_from_manifest();
        self.evict_segment_id_caches(seg_id);
        let abs_path = self.config.data_dir.join(rel_path);
        if !abs_path.exists() {
            return false;
        }
        self.leases.retire(seg_id, abs_path)
    }

    fn evict_local_segments(&self, segments: &[(SegmentId, String)]) -> usize {
        if segments.is_empty() {
            return 0;
        }
        let _ = self.rebuild_catalog_from_manifest();
        let mut set: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(segments.len(), FastBuildHasher);
        for (seg_id, _) in segments {
            set.insert(*seg_id);
            self.read.readers.remove(*seg_id, hash_seg_id(*seg_id));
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
        let mut retired = 0usize;
        for (seg_id, rel_path) in segments {
            let abs_path = self.config.data_dir.join(rel_path);
            if abs_path.exists() && self.leases.retire(*seg_id, abs_path) {
                retired += 1;
            }
        }
        retired
    }

    fn wal_origin_hwms(&self) -> HashMap<NodeId, Sequence> {
        let mut hwms: HashMap<NodeId, Sequence> = HashMap::new();
        let hot = self.write.hot.load();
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
        let prev = {
            let _catalog_guard = self.catalog_mu.lock();
            let live_metas = self.manifest.live_segments_unordered()?;
            let hot_ids: Vec<SegmentId> = live_metas
                .iter()
                .filter(|meta| meta.bucket.is_none())
                .map(|meta| meta.seg_id)
                .collect();
            let hot_filters = self.manifest.filter_blobs_for(&hot_ids)?;
            let next = Arc::new(LiveCatalog::from_boot_metas(
                live_metas,
                hot_filters,
                &self.leases,
            ));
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
            #[cfg(feature = "mesh")]
            self.hydrated_cache.remove(seg.seg_id);
        }
        drop(prev);
    }

    #[inline]
    fn load_last_seq(&self) -> Option<Sequence> {
        NonZeroU64::new(self.write.last_seq.load(Ordering::Acquire)).map(Sequence::new)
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
                #[cfg(feature = "mesh")]
                if let Some((storage, runtime)) = self.distributed_storage() {
                    let key = ObjectKey::try_from(meta.rel_path.as_str()).map_err(|_| {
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
        };
        let reader = Arc::new(reader);
        let bytes = reader.approx_bytes();
        self.read
            .readers
            .insert_sized(meta.seg_id, hash, Arc::clone(&reader), bytes);
        Ok(reader)
    }

    pub(crate) fn open_segment_for_compaction(
        &self,
        meta: &SegmentMeta,
    ) -> Result<Arc<SegmentReader>, StoreError> {
        let hash = hash_seg_id(meta.seg_id);
        if let Some(cached) = self.read.readers.get(meta.seg_id, hash)
            && cached.is_local()
        {
            return Ok(cached);
        }
        let _lease = self.leases.acquire(meta.seg_id);
        let abs_path = self.config.data_dir.join(&meta.rel_path);
        match SegmentReader::open_with_size(&abs_path, meta.size_bytes, Arc::clone(&self.codecs)) {
            Ok(reader) => {
                let reader = Arc::new(reader);
                let bytes = reader.approx_bytes();
                self.read
                    .readers
                    .insert_sized(meta.seg_id, hash, Arc::clone(&reader), bytes);
                Ok(reader)
            }
            Err(SegmentError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => {
                #[cfg(feature = "mesh")]
                if let Some((storage, runtime)) = self.distributed_storage() {
                    let hydrated = self
                        .hydrated_cache
                        .get_or_hydrate(meta, &storage, &runtime)?;
                    let reader = SegmentReader::open_with_size(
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
            boot_gen: self.boot_gen,
        })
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
        (SegmentLevel::L2, Some(b)) => format!("blocks/L2/b{b:02x}/{:08}.eblk", seg_id.0),
        (SegmentLevel::L3, Some(b)) => format!("blocks/L3/b{b:02x}/{:08}.eblk", seg_id.0),
        (SegmentLevel::L2, None) => format!("blocks/L2/{:08}.eblk", seg_id.0),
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
