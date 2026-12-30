use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use kernel::{
    Codec, CodecError, CodecId, Codecs, FileHash, FileMeta, FileReader, Files, MediaHint, Raw,
    SavedFile, StorageError,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};

use crate::cache::ShardedArcCache;
use crate::index::splitmix64;
use crate::manifest::{ManifestDb, PackId, PackMeta, REPLICA_BIT_LOCAL, hash_file_path_streaming};
#[cfg(feature = "mesh")]
use crate::object::ObjectKey;
#[cfg(feature = "mesh")]
use crate::pack::read_sealed_pack_footer_bytes;
use crate::pack::{
    ActivePackWriter, BlobLocation, ChunkManifest, ChunkRef, DEFAULT_CHUNK_SIZE,
    DEFAULT_LARGE_BLOB_THRESHOLD, DEFAULT_PACK_TARGET_BYTES, FLAG_CHUNK_MEMBER, FLAG_CHUNKED,
    FLAG_CLOSE_COPY, PackError, SealedPackSummary, ShardTableReader, read_exact_at,
    read_sealed_pack_footer, write_shard_table,
};
#[cfg(feature = "mesh")]
use crate::placement::{DistributedStorage, run_sync_bridge};
use crate::pool::{PoolHandle, segment_pool};
use crate::postings::{zstd_compress_tl, zstd_decompress_tl};
use crate::wal::sync_dir;

const DEFAULT_SHARD_COMPACT_TRIGGER: usize = 4;
const MAX_SHARD_FLUSH_WORKERS: usize = 16;
const SHARD_TIER_BUCKETS: usize = 32;
const PREFETCH_DEPTH: usize = 4;
const ZSTD_CODEC: CodecId = CodecId(1);
const ZSTD_MIN_BYTES: usize = 128;
const ZSTD_MEDIA_LEVEL: i32 = 3;

#[derive(Debug, Clone)]
pub struct FileStoreConfig {
    pub data_dir: PathBuf,
    pub pack_target_bytes: u64,
    pub large_blob_threshold: usize,
    pub chunk_size: usize,
    pub shard_compaction_trigger: usize,
    pub sync_per_blob: bool,
    pub pack_epoch_ms: Option<i64>,
}

struct PackLeaseSlot {
    count: usize,
    retired_path: Option<PathBuf>,
}

pub struct PackLeaseTable {
    slots: Mutex<HashMap<PackId, PackLeaseSlot>>,
}

pub struct PackLease {
    pack_id: PackId,
    table: Arc<PackLeaseTable>,
}

struct ShardState {
    loaded: bool,
    tables: Arc<[Arc<ShardTableReader>]>,
    next_gen: u64,
}

impl Default for ShardState {
    fn default() -> Self {
        Self {
            loaded: false,
            tables: Arc::from([]),
            next_gen: 0,
        }
    }
}

struct ShardIndex {
    shards: Box<[RwLock<ShardState>; 256]>,
    load_locks: Box<[Mutex<()>; 256]>,
    compact_locks: Box<[Mutex<()>; 256]>,
    data_dir: PathBuf,
    shard_compaction_trigger: usize,
    queued: [AtomicBool; 256],
    live_packs: Option<Arc<ArcSwap<HashSet<PackId>>>>,
    live_packs_mu: Mutex<()>,
}

struct ActivePackState {
    writer: Option<ActivePackWriter>,
    opened_epoch: Option<i64>,
    next_pack_id: u64,
}

#[cfg(feature = "mesh")]
struct DistributedBridge {
    storage: Arc<DistributedStorage>,
    runtime: tokio::runtime::Handle,
}

struct FileStoreInner {
    config: FileStoreConfig,
    codecs: Arc<Codecs>,
    manifest: Option<Arc<ManifestDb>>,
    #[cfg(feature = "mesh")]
    distributed: Option<DistributedBridge>,
    active: Mutex<ActivePackState>,
    active_entries: RwLock<HashMap<FileHash, BlobLocation>>,
    shard_index: Arc<ShardIndex>,
    compact_tx: Mutex<Option<Sender<u8>>>,
    compact_worker: Mutex<Option<JoinHandle<()>>>,
    hot_cache: ShardedArcCache<FileHash, BlobLocation>,
    open_packs: ShardedArcCache<u64, File>,
    pack_leases: Arc<PackLeaseTable>,
}

#[derive(Clone)]
pub struct FileStore {
    inner: Arc<FileStoreInner>,
}

struct PrefetchSlot {
    chunk_idx: usize,
    handle: PoolHandle,
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
}

struct ChunkedFileReader {
    store: FileStore,
    manifest: ChunkManifest,
    pos: u64,
    cached_chunk_idx: Option<usize>,
    cached_chunk: Vec<u8>,
    prefetch: VecDeque<PrefetchSlot>,
}

impl FileStoreConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            pack_target_bytes: DEFAULT_PACK_TARGET_BYTES,
            large_blob_threshold: DEFAULT_LARGE_BLOB_THRESHOLD,
            chunk_size: DEFAULT_CHUNK_SIZE,
            shard_compaction_trigger: DEFAULT_SHARD_COMPACT_TRIGGER,
            sync_per_blob: true,
            pack_epoch_ms: None,
        }
    }
}

impl PackLeaseTable {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::default(),
        })
    }

    pub fn acquire(self: &Arc<Self>, pack_id: PackId) -> PackLease {
        let mut slots = self.slots.lock();
        let slot = slots.entry(pack_id).or_insert(PackLeaseSlot {
            count: 0,
            retired_path: None,
        });
        slot.count = slot.count.saturating_add(1);
        PackLease {
            pack_id,
            table: Arc::clone(self),
        }
    }

    pub fn retire(&self, pack_id: PackId, abs_path: PathBuf) -> bool {
        let unlink_now = {
            let mut slots = self.slots.lock();
            if let Some(slot) = slots.get_mut(&pack_id) {
                if slot.count > 0 {
                    slot.retired_path = Some(abs_path);
                    None
                } else {
                    slots.remove(&pack_id);
                    Some(abs_path)
                }
            } else {
                Some(abs_path)
            }
        };
        if let Some(path) = unlink_now {
            return match fs::remove_file(&path) {
                Ok(()) => true,
                Err(err) => err.kind() == io::ErrorKind::NotFound,
            };
        }
        false
    }

    fn release(&self, pack_id: PackId) {
        let unlink_path = {
            let mut slots = self.slots.lock();
            let mut remove_key = false;
            let mut path = None;
            if let Some(slot) = slots.get_mut(&pack_id) {
                slot.count = slot.count.saturating_sub(1);
                if slot.count == 0 {
                    path = slot.retired_path.take();
                    remove_key = true;
                }
            }
            if remove_key {
                slots.remove(&pack_id);
            }
            path
        };
        if let Some(path) = unlink_path {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for PackLease {
    fn drop(&mut self) {
        self.table.release(self.pack_id);
    }
}

impl PackLease {
    pub const fn pack_id(&self) -> PackId {
        self.pack_id
    }
}

impl FileStore {
    /// Opens or recovers a [`FileStore`] in `data_dir` with default settings and codecs.
    pub fn open_default(data_dir: impl Into<PathBuf>) -> Result<Self, PackError> {
        Self::open(FileStoreConfig::new(data_dir), Arc::new(Codecs::default()))
    }

    pub fn open(config: FileStoreConfig, codecs: Arc<Codecs>) -> Result<Self, PackError> {
        Self::open_internal(
            config,
            codecs,
            None,
            #[cfg(feature = "mesh")]
            None,
        )
    }

    pub fn open_with_manifest(
        config: FileStoreConfig,
        codecs: Arc<Codecs>,
        manifest: Arc<ManifestDb>,
    ) -> Result<Self, PackError> {
        Self::open_internal(
            config,
            codecs,
            Some(manifest),
            #[cfg(feature = "mesh")]
            None,
        )
    }

    #[cfg(feature = "mesh")]
    pub fn open_distributed(
        config: FileStoreConfig,
        codecs: Arc<Codecs>,
        manifest: Option<Arc<ManifestDb>>,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, PackError> {
        Self::open_internal(
            config,
            codecs,
            manifest,
            Some(DistributedBridge { storage, runtime }),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn open_internal(
        config: FileStoreConfig,
        codecs: Arc<Codecs>,
        manifest: Option<Arc<ManifestDb>>,
        #[cfg(feature = "mesh")] distributed: Option<DistributedBridge>,
    ) -> Result<Self, PackError> {
        let packs_dir = config.data_dir.join("files/packs");
        let index_dir = config.data_dir.join("files/index");
        fs::create_dir_all(&packs_dir)?;
        fs::create_dir_all(&index_dir)?;

        let mut max_pack_id = 0u64;
        let mut active_candidates: Vec<(u64, PathBuf)> = Vec::new();
        let mut sealed_on_disk: Vec<(PackId, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&packs_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
            {
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Some(id) = parse_active_pack_id(name) {
                max_pack_id = max_pack_id.max(id);
                active_candidates.push((id, path));
            } else if let Some(id) = parse_sealed_pack_id(name) {
                max_pack_id = max_pack_id.max(id);
                sealed_on_disk.push((PackId(id), path));
            }
        }
        active_candidates.sort_by_key(|(id, _)| *id);

        if let Some(m) = &manifest {
            m.advance_pack_id(max_pack_id.saturating_add(1));
        }

        let mut active_entries = HashMap::new();
        let mut recovered_writer = None;
        let mut newly_sealed: Vec<(PackId, PathBuf, Vec<BlobLocation>)> = Vec::new();
        let total_active = active_candidates.len();
        for (idx, (id, path)) in active_candidates.into_iter().enumerate() {
            let pack_id = PackId(id);
            match ActivePackWriter::open_recover(&path, pack_id, config.sync_per_blob) {
                Ok(writer) => {
                    if idx + 1 == total_active {
                        for &loc in writer.entries() {
                            active_entries.insert(loc.hash, loc);
                        }
                        recovered_writer = Some(writer);
                    } else if writer.entry_count() == 0 {
                        drop(writer);
                        let _ = fs::remove_file(&path);
                    } else {
                        let (_, entries) = writer.seal()?;
                        let sealed_path = packs_dir.join(sealed_pack_filename(pack_id));
                        fs::rename(&path, &sealed_path)?;
                        sync_dir(&packs_dir)?;
                        newly_sealed.push((pack_id, sealed_path.clone(), entries));
                        sealed_on_disk.push((pack_id, sealed_path));
                    }
                }
                Err(PackError::AlreadySealed { .. }) => {
                    let sealed_path = packs_dir.join(sealed_pack_filename(pack_id));
                    fs::rename(&path, &sealed_path)?;
                    sync_dir(&packs_dir)?;
                    let (_, entries) = read_sealed_pack_footer(&sealed_path)?;
                    newly_sealed.push((pack_id, sealed_path.clone(), entries));
                    sealed_on_disk.push((pack_id, sealed_path));
                }
                Err(err) => return Err(err),
            }
        }

        let (live_packs, manifest_live_ids, rebuild_shards) = if let Some(m) = &manifest {
            let mut initial = HashSet::new();
            let mut manifest_live = HashSet::new();
            let live = m
                .live_packs()
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            for pack in live {
                initial.insert(pack.pack_id);
                manifest_live.insert(pack.pack_id);
            }
            let known = m
                .known_pack_ids()
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            for &(pack_id, _, _) in &newly_sealed {
                initial.insert(pack_id);
            }
            for &(pack_id, _) in &sealed_on_disk {
                if !known.contains(&pack_id) {
                    initial.insert(pack_id);
                }
            }
            if let Some(writer) = &recovered_writer {
                initial.insert(writer.pack_id());
            }
            let dirty = m
                .shard_index_dirty()
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            let has_local_live = sealed_on_disk
                .iter()
                .any(|(id, _)| manifest_live.contains(id));
            let rebuild = dirty || (has_local_live && !index_dir_has_shards(&index_dir));
            if rebuild && index_dir.exists() {
                let _ = fs::remove_dir_all(&index_dir);
                fs::create_dir_all(&index_dir)?;
            }
            (
                Some(Arc::new(ArcSwap::from_pointee(initial))),
                manifest_live,
                rebuild,
            )
        } else {
            (None, HashSet::new(), false)
        };

        let shard_index = ShardIndex::new(
            config.data_dir.clone(),
            config.shard_compaction_trigger,
            live_packs,
        )?;
        let (tx, rx) = mpsc::channel::<u8>();
        let worker_index = Arc::clone(&shard_index);
        let compact_worker = thread::Builder::new()
            .name("file-shard-compact".to_owned())
            .spawn(move || {
                while let Ok(shard_idx) = rx.recv() {
                    worker_index.queued[usize::from(shard_idx)].store(false, Ordering::Release);
                    let _ = worker_index.compact_shard_if_needed(usize::from(shard_idx));
                }
            })
            .ok();
        let compact_tx = compact_worker.is_some().then_some(tx);
        let initial_opened_epoch = recovered_writer.as_ref().and_then(|_| {
            config
                .pack_epoch_ms
                .filter(|&v| v > 0)
                .map(|em| now_epoch_ms().div_euclid(em))
        });

        let store = Self {
            inner: Arc::new(FileStoreInner {
                config,
                codecs,
                manifest,
                #[cfg(feature = "mesh")]
                distributed,
                active: Mutex::new(ActivePackState {
                    writer: recovered_writer,
                    opened_epoch: initial_opened_epoch,
                    next_pack_id: max_pack_id.saturating_add(1).max(1),
                }),
                active_entries: RwLock::new(active_entries),
                shard_index,
                compact_tx: Mutex::new(compact_tx),
                compact_worker: Mutex::new(compact_worker),
                hot_cache: ShardedArcCache::with_capacity(512),
                open_packs: ShardedArcCache::with_capacity(64),
                pack_leases: PackLeaseTable::new(),
            }),
        };

        let mut flushed_ids = HashSet::new();
        for (pack_id, sealed_path, entries) in newly_sealed {
            store.inner.flush_entries_to_shards(&entries)?;
            store
                .inner
                .reconcile_manifest_pack(pack_id, &sealed_path, entries.len())?;
            flushed_ids.insert(pack_id);
        }

        if let Some(m) = &store.inner.manifest {
            let known = m
                .known_pack_ids()
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            sealed_on_disk.sort_by_key(|(id, _)| *id);
            for (pack_id, sealed_path) in sealed_on_disk {
                if flushed_ids.contains(&pack_id) {
                    continue;
                }
                if !known.contains(&pack_id) {
                    let (_, entries) = read_sealed_pack_footer(&sealed_path)?;
                    store.inner.flush_entries_to_shards(&entries)?;
                    store
                        .inner
                        .reconcile_manifest_pack(pack_id, &sealed_path, entries.len())?;
                } else if rebuild_shards && manifest_live_ids.contains(&pack_id) {
                    let (_, entries) = read_sealed_pack_footer(&sealed_path)?;
                    store.inner.flush_entries_to_shards(&entries)?;
                }
            }
            if rebuild_shards {
                m.clear_shard_index_dirty()
                    .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            }
        }

        Ok(store)
    }

    pub fn data_dir(&self) -> &Path {
        &self.inner.config.data_dir
    }

    pub fn codecs(&self) -> &Arc<Codecs> {
        &self.inner.codecs
    }

    pub fn manifest(&self) -> Option<&Arc<ManifestDb>> {
        self.inner.manifest.as_ref()
    }

    #[cfg(feature = "mesh")]
    pub fn distributed_storage(
        &self,
    ) -> Option<(&Arc<DistributedStorage>, &tokio::runtime::Handle)> {
        self.inner
            .distributed
            .as_ref()
            .map(|bridge| (&bridge.storage, &bridge.runtime))
    }

    pub fn acquire_pack_lease(&self, pack_id: PackId) -> PackLease {
        self.inner.pack_leases.acquire(pack_id)
    }

    pub fn lookup_location(&self, hash: &FileHash) -> Result<Option<BlobLocation>, PackError> {
        self.inner.lookup_location(hash)
    }

    /// Returns the ID of the currently open unsealed active pack, if any.
    pub fn active_pack_id(&self) -> Option<PackId> {
        self.inner
            .active
            .lock()
            .writer
            .as_ref()
            .map(ActivePackWriter::pack_id)
    }

    /// Seals the active pack if `pack_epoch_ms` is configured and `now_ms` crossed an epoch boundary.
    pub fn seal_active_pack_if_epoch_changed(
        &self,
        now_ms: i64,
    ) -> Result<Option<SealedPackSummary>, PackError> {
        self.inner.seal_active_pack_if_epoch_changed(now_ms)
    }

    /// Resolves every pack ID backing `hashes`, expanding `FLAG_CHUNKED` manifests to member chunks.
    pub fn resolve_pack_ids_for_hashes(
        &self,
        hashes: &[FileHash],
    ) -> Result<Vec<PackId>, PackError> {
        self.inner.resolve_pack_ids_for_hashes(hashes)
    }

    pub fn seal_active_pack(&self) -> Result<Option<SealedPackSummary>, PackError> {
        self.inner.seal_active_pack()
    }

    pub fn compact_shards_sync(&self) -> Result<(), PackError> {
        self.inner.shard_index.compact_all_sync()
    }

    pub fn evict_local_pack(&self, pack_id: PackId) -> bool {
        self.inner.evict_local_pack(pack_id)
    }

    /// Permanently removes a retired pack from live-pack index filtering, hot cache, and local disk.
    pub fn evict_retired_pack(&self, pack_id: PackId) -> bool {
        self.inner.evict_retired_pack(pack_id)
    }

    pub fn read_pack_entries(
        &self,
        pack_id: PackId,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<Vec<BlobLocation>, PackError> {
        self.inner.read_pack_entries(pack_id, expected_sha256)
    }

    pub fn read_decoded_entry(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        self.inner.read_and_decode_blob(loc)
    }

    pub fn read_raw_entry(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        self.inner.read_packed_bytes(loc)
    }

    pub fn retire_pack(&self, pack_id: PackId) -> Result<bool, PackError> {
        if let Some(manifest) = &self.inner.manifest {
            let epoch = manifest
                .epoch()
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            manifest
                .retire_pack(epoch, pack_id)
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
        }
        Ok(self.inner.evict_retired_pack(pack_id))
    }

    fn read_and_decode_blob(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        self.inner.read_and_decode_blob(loc)
    }
}

impl ShardIndex {
    fn new(
        data_dir: PathBuf,
        shard_compaction_trigger: usize,
        live_packs: Option<Arc<ArcSwap<HashSet<PackId>>>>,
    ) -> Result<Arc<Self>, PackError> {
        let shards_vec: Vec<RwLock<ShardState>> = (0..256)
            .map(|_| RwLock::new(ShardState::default()))
            .collect();
        let shards: Box<[RwLock<ShardState>; 256]> = shards_vec
            .into_boxed_slice()
            .try_into()
            .map_err(|_| io::Error::other("shard array initialization failed"))?;
        let load_locks_vec: Vec<Mutex<()>> = (0..256).map(|_| Mutex::new(())).collect();
        let load_locks: Box<[Mutex<()>; 256]> = load_locks_vec
            .into_boxed_slice()
            .try_into()
            .map_err(|_| io::Error::other("shard load lock array initialization failed"))?;
        let locks_vec: Vec<Mutex<()>> = (0..256).map(|_| Mutex::new(())).collect();
        let compact_locks: Box<[Mutex<()>; 256]> = locks_vec
            .into_boxed_slice()
            .try_into()
            .map_err(|_| io::Error::other("shard lock array initialization failed"))?;
        Ok(Arc::new(Self {
            shards,
            load_locks,
            compact_locks,
            data_dir,
            shard_compaction_trigger,
            queued: std::array::from_fn(|_| AtomicBool::new(false)),
            live_packs,
            live_packs_mu: Mutex::new(()),
        }))
    }

    fn mark_pack_live(&self, pack_id: PackId) {
        let Some(live_packs) = &self.live_packs else {
            return;
        };
        let _guard = self.live_packs_mu.lock();
        let current = live_packs.load();
        if current.contains(&pack_id) {
            return;
        }
        let mut next = (**current).clone();
        next.insert(pack_id);
        live_packs.store(Arc::new(next));
    }

    fn mark_pack_retired(&self, pack_id: PackId) {
        let Some(live_packs) = &self.live_packs else {
            return;
        };
        let _guard = self.live_packs_mu.lock();
        let current = live_packs.load();
        if !current.contains(&pack_id) {
            return;
        }
        let mut next = (**current).clone();
        next.remove(&pack_id);
        live_packs.store(Arc::new(next));
    }

    fn shard_dir(&self, shard_idx: usize) -> PathBuf {
        self.data_dir.join(format!("files/index/s{shard_idx:02x}"))
    }

    fn ensure_shard_loaded(&self, shard_idx: usize) -> Result<(), PackError> {
        if self.shards[shard_idx].read().loaded {
            return Ok(());
        }
        let _load_guard = self.load_locks[shard_idx].lock();
        if self.shards[shard_idx].read().loaded {
            return Ok(());
        }
        let dir = self.shard_dir(shard_idx);
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        if dir.exists() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if name.len() >= 4
                    && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".tmp")
                    && entry.file_type().is_ok_and(|ft| ft.is_file())
                {
                    let _ = fs::remove_file(entry.path());
                    continue;
                }
                if let Some(gen_id) = parse_idx_gen(name) {
                    found.push((gen_id, entry.path()));
                }
            }
        }
        found.sort_by(|a, b| b.0.cmp(&a.0));
        let max_gen = found.first().map_or(0, |(gen_id, _)| *gen_id);
        let tables = open_shard_tables(found)?;
        let mut shard = self.shards[shard_idx].write();
        shard.tables = Arc::from(tables);
        shard.next_gen = max_gen.saturating_add(1).max(1);
        shard.loaded = true;
        Ok(())
    }

    fn lookup(&self, hash: &FileHash) -> Result<Option<BlobLocation>, PackError> {
        let shard_idx = usize::from(hash.as_bytes()[0]);
        self.ensure_shard_loaded(shard_idx)?;
        let tables = Arc::clone(&self.shards[shard_idx].read().tables);
        let live = self.live_packs.as_ref().map(|lp| lp.load());
        let mut best: Option<BlobLocation> = None;
        for table in tables.iter() {
            if let Some(loc) = table.lookup(hash)? {
                if live.as_ref().is_some_and(|set| !set.contains(&loc.pack_id)) {
                    continue;
                }
                match best {
                    None => best = Some(loc),
                    Some(cur) if loc.pack_id > cur.pack_id => best = Some(loc),
                    Some(_) => {}
                }
            }
        }
        Ok(best)
    }

    fn pick_compaction_tier(&self, tables: &[Arc<ShardTableReader>]) -> Option<usize> {
        let trigger = self.shard_compaction_trigger.max(2);
        let mut counts = [0usize; SHARD_TIER_BUCKETS];
        for table in tables {
            let tier = shard_table_tier(table.entry_count()).min(SHARD_TIER_BUCKETS - 1);
            counts[tier] += 1;
        }
        counts.iter().position(|&count| count >= trigger)
    }

    fn flush_single_shard(
        &self,
        shard_idx: usize,
        mut batch: Vec<BlobLocation>,
    ) -> Result<bool, PackError> {
        self.ensure_shard_loaded(shard_idx)?;
        let dir = self.shard_dir(shard_idx);
        let gen_id = {
            let mut shard = self.shards[shard_idx].write();
            let id = shard.next_gen;
            shard.next_gen = shard.next_gen.saturating_add(1);
            id
        };
        let idx_path = dir.join(format!("t{gen_id:016x}.idx"));
        write_shard_table(&idx_path, &mut batch)?;
        let reader = match ShardTableReader::open(&idx_path, gen_id) {
            Ok(reader) => Arc::new(reader),
            Err(err) => {
                let _ = fs::remove_file(&idx_path);
                return Err(err);
            }
        };
        let mut shard = self.shards[shard_idx].write();
        let mut updated = Vec::with_capacity(shard.tables.len() + 1);
        updated.extend(shard.tables.iter().cloned());
        updated.push(reader);
        updated.sort_by_key(|t| std::cmp::Reverse(t.gen_id()));
        let needs_compact = self.pick_compaction_tier(&updated).is_some();
        shard.tables = Arc::from(updated);
        Ok(needs_compact)
    }

    fn compact_shard_if_needed(&self, shard_idx: usize) -> Result<bool, PackError> {
        let _compact_guard = self.compact_locks[shard_idx].lock();
        self.ensure_shard_loaded(shard_idx)?;
        let dir = self.shard_dir(shard_idx);
        let mut compacted_any = false;
        loop {
            let (inputs, compact_gen) = {
                let mut shard = self.shards[shard_idx].write();
                let Some(tier) = self.pick_compaction_tier(&shard.tables) else {
                    break;
                };
                let inputs: Vec<Arc<ShardTableReader>> = shard
                    .tables
                    .iter()
                    .filter(|t| {
                        shard_table_tier(t.entry_count()).min(SHARD_TIER_BUCKETS - 1) == tier
                    })
                    .cloned()
                    .collect();
                let compact_gen = shard.next_gen;
                shard.next_gen = shard.next_gen.saturating_add(1);
                (inputs, compact_gen)
            };

            let mut merged = Vec::new();
            for table in &inputs {
                merged.extend(table.read_all_entries()?);
            }
            if let Some(live_packs) = &self.live_packs {
                let live = live_packs.load();
                merged.retain(|loc| live.contains(&loc.pack_id));
            }
            let compact_path = dir.join(format!("t{compact_gen:016x}.idx"));
            let compact_reader = if merged.is_empty() {
                None
            } else {
                write_shard_table(&compact_path, &mut merged)?;
                match ShardTableReader::open(&compact_path, compact_gen) {
                    Ok(reader) => Some(Arc::new(reader)),
                    Err(err) => {
                        let _ = fs::remove_file(&compact_path);
                        return Err(err);
                    }
                }
            };

            let input_gens: HashSet<u64> = inputs.iter().map(|t| t.gen_id()).collect();
            let old_paths: Vec<PathBuf> = {
                let mut shard = self.shards[shard_idx].write();
                let present = shard
                    .tables
                    .iter()
                    .filter(|t| input_gens.contains(&t.gen_id()))
                    .count();
                if present != input_gens.len() {
                    drop(shard);
                    if compact_reader.is_some() {
                        let _ = fs::remove_file(&compact_path);
                    }
                    continue;
                }
                let mut removed = Vec::with_capacity(inputs.len());
                let mut updated =
                    Vec::with_capacity(shard.tables.len().saturating_sub(inputs.len()) + 1);
                for table in shard.tables.iter() {
                    if input_gens.contains(&table.gen_id()) {
                        removed.push(table.path().to_path_buf());
                    } else {
                        updated.push(Arc::clone(table));
                    }
                }
                if let Some(reader) = compact_reader {
                    updated.push(reader);
                }
                updated.sort_by_key(|t| std::cmp::Reverse(t.gen_id()));
                shard.tables = Arc::from(updated);
                removed
            };
            for old in old_paths {
                let _ = fs::remove_file(old);
            }
            let _ = sync_dir(&dir);
            compacted_any = true;
        }
        Ok(compacted_any)
    }

    fn compact_all_sync(&self) -> Result<(), PackError> {
        for shard_idx in 0..256 {
            let should_check =
                self.shards[shard_idx].read().loaded || self.shard_dir(shard_idx).exists();
            if should_check {
                let _ = self.compact_shard_if_needed(shard_idx)?;
            }
        }
        Ok(())
    }
}

impl Drop for FileStoreInner {
    fn drop(&mut self) {
        let tx = self.compact_tx.lock().take();
        drop(tx);
        if let Some(handle) = self.compact_worker.lock().take() {
            let _ = handle.join();
        }
    }
}

impl FileStoreInner {
    fn reconcile_manifest_pack(
        &self,
        pack_id: PackId,
        sealed_abs: &Path,
        entry_count: usize,
    ) -> Result<(), PackError> {
        let Some(manifest) = &self.manifest else {
            return Ok(());
        };
        let (size_bytes, sha256) = hash_file_path_streaming(sealed_abs)?;
        let epoch = manifest
            .epoch()
            .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
        let meta = PackMeta {
            pack_id,
            rel_path: sealed_pack_rel_path(pack_id),
            epoch,
            size_bytes,
            sha256,
            entry_count: u32::try_from(entry_count).unwrap_or(u32::MAX),
            replicas: REPLICA_BIT_LOCAL,
            created_at_ms: now_epoch_ms(),
        };
        manifest
            .commit_sealed_pack(epoch, &meta)
            .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
        Ok(())
    }

    fn lookup_location(&self, hash: &FileHash) -> Result<Option<BlobLocation>, PackError> {
        let cache_hash = hash_file_hash(hash);
        if let Some(hit) = self.hot_cache.get(*hash, cache_hash) {
            return Ok(Some(*hit));
        }
        if let Some(&loc) = self.active_entries.read().get(hash) {
            self.hot_cache.insert(*hash, cache_hash, Arc::new(loc));
            return Ok(Some(loc));
        }
        let best = self.shard_index.lookup(hash)?;
        if let Some(loc) = best {
            self.hot_cache.insert(*hash, cache_hash, Arc::new(loc));
        }
        Ok(best)
    }

    pub fn seal_active_pack(&self) -> Result<Option<SealedPackSummary>, PackError> {
        let (writer, entries_snapshot) = {
            let mut active = self.active.lock();
            let Some(writer_ref) = active.writer.as_mut() else {
                active.opened_epoch = None;
                return Ok(None);
            };
            if writer_ref.entry_count() == 0 {
                if let Some(empty) = active.writer.take() {
                    let path = empty.path().to_path_buf();
                    drop(empty);
                    let _ = fs::remove_file(path);
                }
                active.opened_epoch = None;
                return Ok(None);
            }
            if self.config.sync_per_blob {
                writer_ref.sync_data_if_dirty()?;
            }
            let Some(writer) = active.writer.take() else {
                active.opened_epoch = None;
                return Ok(None);
            };
            active.opened_epoch = None;
            let entries = writer.entries().to_vec();
            (writer, entries)
        };

        let pack_id = writer.pack_id();
        let active_path = writer.path().to_path_buf();
        let (summary, sorted_entries) = writer.seal()?;
        let sealed_rel = sealed_pack_rel_path(pack_id);
        let sealed_abs = self.config.data_dir.join(&sealed_rel);
        fs::rename(&active_path, &sealed_abs)?;
        if let Some(parent) = sealed_abs.parent() {
            sync_dir(parent)?;
        }
        self.open_packs.remove(pack_id.0, splitmix64(pack_id.0));

        self.flush_entries_to_shards(&sorted_entries)?;
        {
            let mut active_map = self.active_entries.write();
            for entry in &entries_snapshot {
                if active_map
                    .get(&entry.hash)
                    .is_some_and(|cur| cur.pack_id == pack_id)
                {
                    active_map.remove(&entry.hash);
                }
            }
        }

        #[cfg(feature = "mesh")]
        let replicas = self.replicate_sealed_pack(&sealed_rel, &sealed_abs, &summary)?;
        #[cfg(not(feature = "mesh"))]
        let replicas = REPLICA_BIT_LOCAL;
        self.commit_manifest_pack(pack_id, sealed_rel, &summary, replicas)?;
        Ok(Some(summary))
    }

    #[cfg(feature = "mesh")]
    fn replicate_sealed_pack(
        &self,
        sealed_rel: &str,
        sealed_abs: &Path,
        summary: &SealedPackSummary,
    ) -> Result<u64, PackError> {
        let mut replicas = REPLICA_BIT_LOCAL;
        if let Some(bridge) = &self.distributed {
            let key = ObjectKey::try_from(sealed_rel).map_err(|_| PackError::Corrupt {
                path: sealed_abs.to_path_buf(),
                reason: "invalid pack object key",
            })?;
            let storage = Arc::clone(&bridge.storage);
            let path = sealed_abs.to_path_buf();
            let size = summary.size_bytes;
            let sha = summary.sha256;
            let report = run_sync_bridge(&bridge.runtime, async move {
                storage.put_file_immutable(&key, &path, size, sha).await
            })?
            .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            replicas |= report.replica_mask;
        }
        Ok(replicas)
    }

    fn commit_manifest_pack(
        &self,
        pack_id: PackId,
        sealed_rel: String,
        summary: &SealedPackSummary,
        replicas: u64,
    ) -> Result<(), PackError> {
        if let Some(manifest) = &self.manifest {
            let epoch = manifest
                .epoch()
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            let meta = PackMeta {
                pack_id,
                rel_path: sealed_rel,
                epoch,
                size_bytes: summary.size_bytes,
                sha256: summary.sha256,
                entry_count: summary.entry_count,
                replicas,
                created_at_ms: now_epoch_ms(),
            };
            manifest
                .commit_sealed_pack(epoch, &meta)
                .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
        }
        Ok(())
    }

    fn read_pack_entries(
        &self,
        pack_id: PackId,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<Vec<BlobLocation>, PackError> {
        let _lease = self.pack_leases.acquire(pack_id);
        let rel = sealed_pack_rel_path(pack_id);
        let abs = self.config.data_dir.join(&rel);
        match read_sealed_pack_footer(&abs) {
            Ok((_, entries)) => return Ok(entries),
            Err(PackError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        #[cfg(feature = "mesh")]
        if let Some(bridge) = &self.distributed
            && let Some(sha) = expected_sha256
        {
            let key = ObjectKey::try_from(rel.as_str()).map_err(|_| PackError::Corrupt {
                path: abs.clone(),
                reason: "invalid pack object key",
            })?;
            let storage = Arc::clone(&bridge.storage);
            let bytes = run_sync_bridge(&bridge.runtime, async move {
                storage.get_all_verified(&key, sha).await
            })?
            .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            let (_, entries) = read_sealed_pack_footer_bytes(&bytes, &abs)?;
            return Ok(entries);
        }
        #[cfg(not(feature = "mesh"))]
        let _ = expected_sha256;
        Err(PackError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("pack {} not found", pack_id.0),
        )))
    }

    fn evict_local_pack(&self, pack_id: PackId) -> bool {
        let sealed_abs = self.config.data_dir.join(sealed_pack_rel_path(pack_id));
        self.open_packs.remove(pack_id.0, splitmix64(pack_id.0));
        if !sealed_abs.exists() {
            return false;
        }
        self.pack_leases.retire(pack_id, sealed_abs)
    }

    fn evict_retired_pack(&self, pack_id: PackId) -> bool {
        self.shard_index.mark_pack_retired(pack_id);
        self.hot_cache
            .remove_where_value(|loc| loc.pack_id == pack_id);
        self.active_entries
            .write()
            .retain(|_, loc| loc.pack_id != pack_id);
        self.evict_local_pack(pack_id)
    }

    fn seal_active_pack_if_epoch_changed(
        &self,
        now_ms: i64,
    ) -> Result<Option<SealedPackSummary>, PackError> {
        let Some(epoch_ms) = self.config.pack_epoch_ms.filter(|&v| v > 0) else {
            return Ok(None);
        };
        let cur_epoch = now_ms.div_euclid(epoch_ms);
        let needs_rotate = {
            let active = self.active.lock();
            active.writer.is_some()
                && active
                    .opened_epoch
                    .is_some_and(|opened| opened != cur_epoch)
        };
        if needs_rotate {
            self.seal_active_pack()
        } else {
            Ok(None)
        }
    }

    fn resolve_pack_ids_for_hashes(&self, hashes: &[FileHash]) -> Result<Vec<PackId>, PackError> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut pack_ids: HashSet<PackId> = HashSet::new();
        for hash in hashes {
            let Some(loc) = self.lookup_location(hash)? else {
                continue;
            };
            pack_ids.insert(loc.pack_id);
            if loc.is_chunked() {
                let raw = self.read_and_decode_blob(&loc)?;
                let Some(manifest) = ChunkManifest::decode(&raw) else {
                    return Err(PackError::Corrupt {
                        path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                        reason: "malformed chunk manifest during pack ref resolution",
                    });
                };
                for chunk in &manifest.chunks {
                    if let Some(chunk_loc) = self.lookup_location(&chunk.hash)? {
                        pack_ids.insert(chunk_loc.pack_id);
                    }
                }
            }
        }
        let mut out: Vec<PackId> = pack_ids.into_iter().collect();
        out.sort_unstable();
        Ok(out)
    }

    fn enqueue_shard_compaction(&self, shard_idx: u8) {
        let idx = usize::from(shard_idx);
        if self.shard_index.queued[idx].swap(true, Ordering::AcqRel) {
            return;
        }
        let sent = {
            let guard = self.compact_tx.lock();
            guard.as_ref().is_some_and(|tx| tx.send(shard_idx).is_ok())
        };
        if !sent {
            self.shard_index.queued[idx].store(false, Ordering::Release);
        }
    }

    fn flush_entries_to_shards(&self, entries: &[BlobLocation]) -> Result<(), PackError> {
        let mut buckets: [Vec<BlobLocation>; 256] = std::array::from_fn(|_| Vec::new());
        for &entry in entries {
            buckets[usize::from(entry.hash.as_bytes()[0])].push(entry);
        }
        let work: Vec<(u8, Vec<BlobLocation>)> = buckets
            .into_iter()
            .enumerate()
            .filter_map(|(idx, batch)| {
                (!batch.is_empty())
                    .then(|| u8::try_from(idx).ok().map(|shard_idx| (shard_idx, batch)))
                    .flatten()
            })
            .collect();
        if work.is_empty() {
            return Ok(());
        }

        let workers = crate::pool::effective_threads(MAX_SHARD_FLUSH_WORKERS).min(work.len());
        let mut to_compact = Vec::new();
        if workers <= 1 {
            for (shard_idx, batch) in work {
                if self
                    .shard_index
                    .flush_single_shard(usize::from(shard_idx), batch)?
                {
                    to_compact.push(shard_idx);
                }
            }
        } else {
            let queue = Mutex::new(work);
            let first_err: Mutex<Option<PackError>> = Mutex::new(None);
            let compact_list: Mutex<Vec<u8>> = Mutex::new(Vec::new());
            let shard_index = &self.shard_index;
            thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        loop {
                            if first_err.lock().is_some() {
                                break;
                            }
                            let next = queue.lock().pop();
                            let Some((shard_idx, batch)) = next else {
                                break;
                            };
                            match shard_index.flush_single_shard(usize::from(shard_idx), batch) {
                                Ok(true) => compact_list.lock().push(shard_idx),
                                Ok(false) => {}
                                Err(err) => {
                                    let mut slot = first_err.lock();
                                    if slot.is_none() {
                                        *slot = Some(err);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            if let Some(err) = first_err.into_inner() {
                return Err(err);
            }
            to_compact = compact_list.into_inner();
        }

        for shard_idx in to_compact {
            self.enqueue_shard_compaction(shard_idx);
        }
        Ok(())
    }

    fn sync_active_if_dirty(&self, pack_id: PackId) -> Result<(), PackError> {
        if !self.config.sync_per_blob {
            return Ok(());
        }
        let mut active = self.active.lock();
        if let Some(writer) = active.writer.as_mut()
            && writer.pack_id() == pack_id
            && writer.has_unsynced()
        {
            writer.sync_data_if_dirty()?;
        }
        Ok(())
    }

    fn append_record(
        &self,
        hash: FileHash,
        raw_size: u64,
        codec: CodecId,
        flags: u16,
        packed: &[u8],
    ) -> Result<BlobLocation, PackError> {
        self.append_record_with_sync(
            hash,
            raw_size,
            codec,
            flags,
            packed,
            self.config.sync_per_blob,
        )
    }

    fn append_record_with_sync(
        &self,
        hash: FileHash,
        raw_size: u64,
        codec: CodecId,
        flags: u16,
        packed: &[u8],
        sync: bool,
    ) -> Result<BlobLocation, PackError> {
        let cur_epoch = self
            .config
            .pack_epoch_ms
            .filter(|&v| v > 0)
            .map(|epoch_ms| now_epoch_ms().div_euclid(epoch_ms));
        if cur_epoch.is_some() {
            let _ = self.seal_active_pack_if_epoch_changed(now_epoch_ms())?;
        }
        let data_crc = crc32c::crc32c(packed);
        let should_seal;
        let loc = {
            let mut active = self.active.lock();
            if active.writer.is_none() {
                let pack_id = self.alloc_next_pack_id(&mut active);
                self.shard_index.mark_pack_live(pack_id);
                let path = self
                    .config
                    .data_dir
                    .join("files/packs")
                    .join(active_pack_filename(pack_id));
                active.writer = Some(ActivePackWriter::create(
                    path,
                    pack_id,
                    self.config.sync_per_blob,
                )?);
                active.opened_epoch = cur_epoch;
            }
            let Some(writer) = active.writer.as_mut() else {
                return Err(PackError::Io(io::Error::other("active pack unavailable")));
            };
            let loc = writer
                .append_with_sync_crc(hash, raw_size, codec, flags, packed, data_crc, sync)?;
            should_seal = writer.size_bytes() >= self.config.pack_target_bytes;
            self.active_entries.write().insert(hash, loc);
            self.hot_cache
                .insert(hash, hash_file_hash(&hash), Arc::new(loc));
            loc
        };
        if should_seal {
            let _ = self.seal_active_pack()?;
        }
        Ok(loc)
    }

    fn alloc_next_pack_id(&self, active: &mut ActivePackState) -> PackId {
        if let Some(manifest) = &self.manifest {
            let id = manifest.alloc_pack_id();
            active.next_pack_id = active.next_pack_id.max(id.0.saturating_add(1));
            return id;
        }
        let id = PackId(active.next_pack_id);
        active.next_pack_id = active.next_pack_id.saturating_add(1);
        id
    }

    fn read_packed_bytes(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        if loc.packed_size == 0 {
            if loc.crc32c != 0 {
                return Err(PackError::Corrupt {
                    path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                    reason: "empty blob crc32c mismatch",
                });
            }
            return Ok(Vec::new());
        }
        let _lease = self.pack_leases.acquire(loc.pack_id);
        if let Some(bytes) = self.try_read_local_pack(loc)? {
            if crc32c::crc32c(&bytes) == loc.crc32c {
                return Ok(bytes);
            }
            #[cfg(feature = "mesh")]
            if self.distributed.is_some() {
                tracing::warn!(
                    pack_id = loc.pack_id.0,
                    hash = %loc.hash,
                    "local pack crc32c failed; failing over to distributed replicas"
                );
            } else {
                return Err(PackError::Corrupt {
                    path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                    reason: "blob crc32c mismatch",
                });
            }
            #[cfg(not(feature = "mesh"))]
            return Err(PackError::Corrupt {
                path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                reason: "blob crc32c mismatch",
            });
        }

        #[cfg(feature = "mesh")]
        if let Some(bridge) = &self.distributed {
            let rel = sealed_pack_rel_path(loc.pack_id);
            let key = ObjectKey::try_from(rel.as_str()).map_err(|_| PackError::Corrupt {
                path: self.config.data_dir.join(&rel),
                reason: "invalid pack object key",
            })?;
            let storage = Arc::clone(&bridge.storage);
            let offset = loc.data_offset;
            let len = loc.packed_size;
            let crc = loc.crc32c;
            let bytes = run_sync_bridge(&bridge.runtime, async move {
                storage
                    .get_range_verified(&key, offset, len, Some(crc))
                    .await
            })?
            .map_err(|error| PackError::Io(io::Error::other(error.to_string())))?;
            return Ok(bytes);
        }

        Err(PackError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("pack {} not found", loc.pack_id.0),
        )))
    }

    fn try_read_local_pack(&self, loc: &BlobLocation) -> Result<Option<Vec<u8>>, PackError> {
        let pack_hash = splitmix64(loc.pack_id.0);
        if let Some(file) = self.open_packs.get(loc.pack_id.0, pack_hash) {
            let mut buf = vec![0u8; loc.packed_size as usize];
            if read_exact_at(&file, loc.data_offset, &mut buf).is_ok() {
                return Ok(Some(buf));
            }
            self.open_packs.remove(loc.pack_id.0, pack_hash);
        }

        let sealed_path = self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id));
        if let Ok(file) = File::open(&sealed_path) {
            let arc = Arc::new(file);
            self.open_packs
                .insert(loc.pack_id.0, pack_hash, Arc::clone(&arc));
            let mut buf = vec![0u8; loc.packed_size as usize];
            read_exact_at(&arc, loc.data_offset, &mut buf)?;
            return Ok(Some(buf));
        }

        let active_path = self
            .config
            .data_dir
            .join("files/packs")
            .join(active_pack_filename(loc.pack_id));
        if let Ok(file) = File::open(&active_path) {
            let mut buf = vec![0u8; loc.packed_size as usize];
            read_exact_at(&file, loc.data_offset, &mut buf)?;
            return Ok(Some(buf));
        }

        if let Ok(file) = File::open(&sealed_path) {
            let arc = Arc::new(file);
            self.open_packs
                .insert(loc.pack_id.0, pack_hash, Arc::clone(&arc));
            let mut buf = vec![0u8; loc.packed_size as usize];
            read_exact_at(&arc, loc.data_offset, &mut buf)?;
            return Ok(Some(buf));
        }
        Ok(None)
    }

    fn read_and_decode_blob(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        let packed = self.read_packed_bytes(loc)?;
        if loc.flags & FLAG_CLOSE_COPY != 0 {
            let close = self
                .codecs
                .close_by_id(loc.codec)
                .ok_or(PackError::Codec(CodecError::UnknownId(loc.codec)))?;
            return close.restore(&packed).map_err(PackError::Codec);
        }
        if loc.codec == Raw.id() {
            return Ok(packed);
        }
        let raw_len = if loc.is_chunked() {
            usize::try_from(loc.packed_size).map_err(|_| PackError::TooLarge(usize::MAX))?
        } else {
            usize::try_from(loc.raw_size).map_err(|_| PackError::TooLarge(usize::MAX))?
        };
        if loc.codec == ZSTD_CODEC {
            return zstd_decompress_tl(&packed, raw_len).ok_or_else(|| PackError::Corrupt {
                path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                reason: "zstd blob decode failed",
            });
        }
        self.codecs
            .decode(loc.codec, &packed, raw_len)
            .map_err(PackError::Codec)
    }

    fn pack_blob_bytes<'a>(
        &self,
        raw: &'a [u8],
        hint: MediaHint,
        skip_compress: bool,
    ) -> (CodecId, Cow<'a, [u8]>) {
        let is_jpeg = raw.len() >= 3 && raw[0] == 0xff && raw[1] == 0xd8 && raw[2] == 0xff;
        if (hint == MediaHint::Photo || (hint == MediaHint::Auto && is_jpeg))
            && let Some(photo) = self
                .codecs
                .named("photo-2")
                .or_else(|| self.codecs.named("photo-1"))
            && let Ok(packed) = photo.encode(raw)
            && packed.len() < raw.len()
        {
            return (photo.id(), Cow::Owned(packed));
        }
        if !skip_compress
            && hint != MediaHint::Raw
            && raw.len() >= ZSTD_MIN_BYTES
            && !looks_precompressed(raw)
            && !looks_incompressible_probe(raw)
            && let Some(packed) = zstd_compress_tl(raw, ZSTD_MEDIA_LEVEL)
            && packed.len() < raw.len()
        {
            return (ZSTD_CODEC, Cow::Owned(packed));
        }
        (Raw.id(), Cow::Borrowed(raw))
    }

    fn put_small_blob(&self, raw: &[u8], hint: MediaHint) -> Result<SavedFile, PackError> {
        let hash = FileHash::of(raw);
        if let Some(existing) = self.lookup_location(&hash)?
            && existing.is_exact()
        {
            self.sync_active_if_dirty(existing.pack_id)?;
            return Ok(SavedFile {
                hash,
                packed_size: u64::from(existing.packed_size),
                is_new: false,
            });
        }
        let (codec, packed) = self.pack_blob_bytes(raw, hint, false);
        let loc = self.append_record(hash, raw.len() as u64, codec, 0, &packed)?;
        Ok(SavedFile {
            hash,
            packed_size: u64::from(loc.packed_size),
            is_new: true,
        })
    }

    fn put_chunked_stream(
        &self,
        initial: Vec<u8>,
        reader: &mut dyn Read,
        hint: MediaHint,
    ) -> Result<SavedFile, PackError> {
        let chunk_size = self.config.chunk_size.max(4_096);
        let precompressed_container = looks_precompressed(&initial);
        let mut whole_hasher = Sha256::new();
        let mut total_size = 0u64;
        let mut total_packed = 0u64;
        let mut chunks: Vec<ChunkRef> = Vec::new();

        let mut offset = 0usize;
        while initial.len().saturating_sub(offset) >= chunk_size {
            let slice = &initial[offset..offset + chunk_size];
            whole_hasher.update(slice);
            total_size += slice.len() as u64;
            let (chunk_ref, packed_len) = self.store_chunk(slice, hint, precompressed_container)?;
            total_packed += packed_len;
            chunks.push(chunk_ref);
            offset += chunk_size;
        }
        let mut buf = vec![0u8; chunk_size];
        let mut filled = initial.len() - offset;
        if filled > 0 {
            buf[..filled].copy_from_slice(&initial[offset..]);
        }
        drop(initial);

        loop {
            let n = read_full_chunk(reader, &mut buf[filled..])?;
            let valid = filled + n;
            filled = 0;
            if valid == 0 {
                break;
            }
            let slice = &buf[..valid];
            whole_hasher.update(slice);
            total_size += slice.len() as u64;
            let (chunk_ref, packed_len) = self.store_chunk(slice, hint, precompressed_container)?;
            total_packed += packed_len;
            chunks.push(chunk_ref);
            if valid < chunk_size {
                break;
            }
        }

        let whole_hash = FileHash::from(<[u8; 32]>::from(whole_hasher.finalize()));
        if let Some(existing) = self.lookup_location(&whole_hash)?
            && existing.is_exact()
        {
            self.sync_active_if_dirty(existing.pack_id)?;
            return Ok(SavedFile {
                hash: whole_hash,
                packed_size: u64::from(existing.packed_size),
                is_new: false,
            });
        }
        let manifest = ChunkManifest {
            raw_size: total_size,
            chunk_size: u32::try_from(chunk_size).unwrap_or(u32::MAX),
            chunks,
        };
        let encoded = manifest.encode();
        let loc = self.append_record_with_sync(
            whole_hash,
            total_size,
            Raw.id(),
            FLAG_CHUNKED,
            &encoded,
            self.config.sync_per_blob,
        )?;
        Ok(SavedFile {
            hash: whole_hash,
            packed_size: total_packed + u64::from(loc.packed_size),
            is_new: true,
        })
    }

    fn store_chunk(
        &self,
        chunk: &[u8],
        hint: MediaHint,
        skip_compress: bool,
    ) -> Result<(ChunkRef, u64), PackError> {
        let hash = FileHash::of(chunk);
        let raw_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
        if let Some(existing) = self.lookup_location(&hash)?
            && existing.is_exact()
        {
            self.sync_active_if_dirty(existing.pack_id)?;
            return Ok((ChunkRef { hash, raw_len }, u64::from(existing.packed_size)));
        }
        let chunk_hint = match hint {
            MediaHint::Photo => MediaHint::Auto,
            other => other,
        };
        let (codec, packed) = self.pack_blob_bytes(chunk, chunk_hint, skip_compress);
        let loc = self.append_record_with_sync(
            hash,
            chunk.len() as u64,
            codec,
            FLAG_CHUNK_MEMBER,
            &packed,
            false,
        )?;
        Ok((ChunkRef { hash, raw_len }, u64::from(loc.packed_size)))
    }
}

impl Files for FileStore {
    fn exists(&self, hash: &FileHash) -> Result<Option<FileMeta>, StorageError> {
        Ok(self
            .inner
            .lookup_location(hash)
            .map_err(|err| to_storage_err("check file existence", err))?
            .map(BlobLocation::to_file_meta))
    }

    fn put_stream(
        &self,
        reader: &mut dyn Read,
        hint: MediaHint,
    ) -> Result<SavedFile, StorageError> {
        let threshold = self.inner.config.large_blob_threshold.max(4_096);
        let mut initial = Vec::with_capacity(threshold.min(64 << 10));
        let mut temp = vec![0u8; 64 << 10];
        let mut hit_large = false;
        while initial.len() <= threshold {
            let need = (threshold + 1 - initial.len()).min(temp.len());
            let n = reader
                .read(&mut temp[..need])
                .map_err(|err| to_storage_err("read upload stream", err))?;
            if n == 0 {
                break;
            }
            initial.extend_from_slice(&temp[..n]);
            if initial.len() > threshold {
                hit_large = true;
                break;
            }
        }
        if hit_large {
            self.inner
                .put_chunked_stream(initial, reader, hint)
                .map_err(|err| to_storage_err("store chunked file", err))
        } else {
            self.inner
                .put_small_blob(&initial, hint)
                .map_err(|err| to_storage_err("store packed file", err))
        }
    }

    fn open(&self, hash: &FileHash) -> Result<Option<FileReader>, StorageError> {
        let Some(loc) = self
            .inner
            .lookup_location(hash)
            .map_err(|err| to_storage_err("lookup file hash", err))?
        else {
            return Ok(None);
        };
        if loc.is_chunked() {
            let raw_manifest = self
                .inner
                .read_and_decode_blob(&loc)
                .map_err(|err| to_storage_err("read chunk manifest", err))?;
            let manifest = ChunkManifest::decode(&raw_manifest).ok_or_else(|| {
                to_storage_err(
                    "decode chunk manifest",
                    PackError::Corrupt {
                        path: self.inner.config.data_dir.clone(),
                        reason: "malformed chunk manifest",
                    },
                )
            })?;
            let reader = ChunkedFileReader {
                store: self.clone(),
                manifest,
                pos: 0,
                cached_chunk_idx: None,
                cached_chunk: Vec::new(),
                prefetch: VecDeque::with_capacity(PREFETCH_DEPTH),
            };
            return Ok(Some(FileReader::new(loc.to_file_meta(), Box::new(reader))));
        }

        let decoded = self
            .inner
            .read_and_decode_blob(&loc)
            .map_err(|err| to_storage_err("read blob", err))?;
        let mut meta = loc.to_file_meta();
        if !meta.is_exact {
            meta.raw_size = decoded.len() as u64;
        }
        Ok(Some(FileReader::new(meta, Box::new(Cursor::new(decoded)))))
    }
}

impl ChunkedFileReader {
    fn clear_prefetch(&mut self) {
        for slot in &self.prefetch {
            slot.handle.cancel();
        }
        while let Some(slot) = self.prefetch.pop_front() {
            let _ = slot.handle.cancel_and_join();
        }
    }

    fn load_chunk(&mut self, chunk_idx: usize) -> io::Result<()> {
        while let Some(front) = self.prefetch.front() {
            if front.chunk_idx < chunk_idx {
                if let Some(stale) = self.prefetch.pop_front() {
                    let _ = stale.handle.cancel_and_join();
                }
            } else {
                break;
            }
        }
        let decoded = if self
            .prefetch
            .front()
            .is_some_and(|slot| slot.chunk_idx == chunk_idx)
        {
            if let Some(slot) = self.prefetch.pop_front() {
                match slot.rx.recv() {
                    Ok(res) => res?,
                    Err(_) => read_chunk_sync(&self.store, &self.manifest, chunk_idx)?,
                }
            } else {
                read_chunk_sync(&self.store, &self.manifest, chunk_idx)?
            }
        } else {
            self.clear_prefetch();
            read_chunk_sync(&self.store, &self.manifest, chunk_idx)?
        };
        self.cached_chunk = decoded;
        self.cached_chunk_idx = Some(chunk_idx);
        self.schedule_prefetch(chunk_idx);
        Ok(())
    }

    fn schedule_prefetch(&mut self, current_idx: usize) {
        let next_start = self
            .prefetch
            .back()
            .map_or(current_idx.saturating_add(1), |slot| {
                slot.chunk_idx.saturating_add(1)
            });
        let target_end = current_idx
            .saturating_add(1 + PREFETCH_DEPTH)
            .min(self.manifest.chunks.len());
        for idx in next_start..target_end {
            let chunk_ref = self.manifest.chunks[idx];
            let store = self.store.clone();
            let (tx, rx) = mpsc::sync_channel(1);
            let handle = segment_pool().spawn_background(move |cancel| {
                if cancel.load(Ordering::Acquire) {
                    return false;
                }
                let res = read_chunk_ref_sync(&store, chunk_ref);
                let _ = tx.send(res);
                true
            });
            self.prefetch.push_back(PrefetchSlot {
                chunk_idx: idx,
                handle,
                rx,
            });
        }
    }
}

impl Drop for ChunkedFileReader {
    fn drop(&mut self) {
        self.clear_prefetch();
    }
}

impl Read for ChunkedFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.manifest.raw_size {
            return Ok(0);
        }
        let chunk_size = u64::from(self.manifest.chunk_size);
        let chunk_idx = usize::try_from(self.pos / chunk_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk index overflow"))?;
        let chunk_offset = usize::try_from(self.pos % chunk_size).unwrap_or(0);
        if self.cached_chunk_idx != Some(chunk_idx) {
            self.load_chunk(chunk_idx)?;
        }
        let avail = self.cached_chunk.get(chunk_offset..).unwrap_or(&[]);
        if avail.is_empty() {
            return Ok(0);
        }
        let take = avail.len().min(buf.len());
        buf[..take].copy_from_slice(&avail[..take]);
        self.pos += take as u64;
        Ok(take)
    }
}

impl Seek for ChunkedFileReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::End(delta) => self
                .manifest
                .raw_size
                .checked_add_signed(delta)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?,
            SeekFrom::Current(delta) => self
                .pos
                .checked_add_signed(delta)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?,
        };
        if next != self.pos {
            let chunk_size = u64::from(self.manifest.chunk_size);
            let next_chunk = usize::try_from(next / chunk_size).ok();
            let sequential_in_chunk = next > self.pos && next_chunk == self.cached_chunk_idx;
            if !sequential_in_chunk {
                self.clear_prefetch();
            }
            self.pos = next;
        }
        Ok(self.pos)
    }
}

fn open_shard_tables(found: Vec<(u64, PathBuf)>) -> Result<Vec<Arc<ShardTableReader>>, PackError> {
    if found.len() < 2 {
        let mut tables = Vec::with_capacity(found.len());
        for (gen_id, path) in found {
            tables.push(Arc::new(ShardTableReader::open(path, gen_id)?));
        }
        return Ok(tables);
    }
    let found = Arc::new(found);
    let found_ref = Arc::clone(&found);
    let workers = crate::pool::effective_threads(MAX_SHARD_FLUSH_WORKERS).min(found.len());
    let opened = segment_pool()
        .run_collect(found.len(), workers, move |idx| {
            let (gen_id, ref path) = found_ref[idx];
            ShardTableReader::open(path.clone(), gen_id).map(Arc::new)
        })
        .map_err(|_| PackError::Io(io::Error::other("shard table load worker panicked")))?;
    let mut tables = Vec::with_capacity(opened.len());
    for res in opened {
        tables.push(res?);
    }
    Ok(tables)
}

fn read_chunk_sync(
    store: &FileStore,
    manifest: &ChunkManifest,
    chunk_idx: usize,
) -> io::Result<Vec<u8>> {
    let chunk_ref = manifest
        .chunks
        .get(chunk_idx)
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing chunk"))?;
    read_chunk_ref_sync(store, chunk_ref)
}

fn read_chunk_ref_sync(store: &FileStore, chunk_ref: ChunkRef) -> io::Result<Vec<u8>> {
    let loc = store
        .lookup_location(&chunk_ref.hash)
        .map_err(|err| io::Error::other(err.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "chunk missing from index"))?;
    let decoded = store
        .read_and_decode_blob(&loc)
        .map_err(|err| io::Error::other(err.to_string()))?;
    if decoded.len() != chunk_ref.raw_len as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk size mismatch",
        ));
    }
    Ok(decoded)
}

fn read_full_chunk(reader: &mut dyn Read, buf: &mut [u8]) -> Result<usize, io::Error> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = reader.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn looks_precompressed(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    bytes.starts_with(&[0xff, 0xd8, 0xff])
        || bytes.starts_with(&[0x89, b'P', b'N', b'G'])
        || bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || bytes.starts_with(&[0x1f, 0x8b])
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(&[0x1a, 0x45, 0xdf, 0xa3])
        || bytes.starts_with(b"OggS")
        || bytes.starts_with(b"fLaC")
        || bytes.starts_with(b"ID3")
        || (bytes[0] == 0xff && matches!(bytes[1], 0xfb | 0xfa | 0xf3 | 0xf2))
        || bytes.starts_with(&[0x04, 0x22, 0x4d, 0x18])
        || (bytes.starts_with(b"BZh") && matches!(bytes[3], b'1'..=b'9'))
        || (bytes.len() >= 6
            && (bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00])
                || bytes.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])
                || bytes.starts_with(b"Rar!\x1a\x07")
                || bytes.starts_with(b"GIF87a")
                || bytes.starts_with(b"GIF89a")))
        || (bytes.len() >= 8 && &bytes[4..8] == b"ftyp")
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
}

fn looks_incompressible_probe(raw: &[u8]) -> bool {
    const PROBE_MIN_RAW: usize = 64 << 10;
    const PROBE_BYTES: usize = 16 << 10;
    const PROBE_SLICES: usize = 8;
    const PROBE_SLICE_LEN: usize = PROBE_BYTES / PROBE_SLICES;
    const PROBE_SAVINGS_LIMIT: usize = PROBE_BYTES - (PROBE_BYTES / 32);

    if raw.len() < PROBE_MIN_RAW {
        return false;
    }
    let mut sample = [0u8; PROBE_BYTES];
    let step = (raw.len() - PROBE_SLICE_LEN) / (PROBE_SLICES - 1);
    for i in 0..PROBE_SLICES {
        let src_start = i * step;
        let dst_start = i * PROBE_SLICE_LEN;
        sample[dst_start..dst_start + PROBE_SLICE_LEN]
            .copy_from_slice(&raw[src_start..src_start + PROBE_SLICE_LEN]);
    }
    zstd_compress_tl(&sample, 1).is_none_or(|packed| packed.len() >= PROBE_SAVINGS_LIMIT)
}

fn index_dir_has_shards(index_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(index_dir) else {
        return false;
    };
    for sub in entries.flatten() {
        let sub_path = sub.path();
        if !sub_path.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&sub_path) else {
            continue;
        };
        for file in files.flatten() {
            if file
                .path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("idx"))
            {
                return true;
            }
        }
    }
    false
}

fn active_pack_filename(pack_id: PackId) -> String {
    format!("p{:016x}.pack.active", pack_id.0)
}

fn sealed_pack_filename(pack_id: PackId) -> String {
    format!("p{:016x}.pack", pack_id.0)
}

pub fn sealed_pack_rel_path(pack_id: PackId) -> String {
    format!("files/packs/p{:016x}.pack", pack_id.0)
}

fn parse_active_pack_id(name: &str) -> Option<u64> {
    let hex = name.strip_prefix('p')?.strip_suffix(".pack.active")?;
    u64::from_str_radix(hex, 16).ok()
}

fn parse_sealed_pack_id(name: &str) -> Option<u64> {
    let hex = name.strip_prefix('p')?.strip_suffix(".pack")?;
    u64::from_str_radix(hex, 16).ok()
}

fn parse_idx_gen(name: &str) -> Option<u64> {
    let hex = name.strip_prefix('t')?.strip_suffix(".idx")?;
    u64::from_str_radix(hex, 16).ok()
}

#[inline]
fn hash_file_hash(hash: &FileHash) -> u64 {
    let b = hash.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn now_epoch_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX)
}

#[inline]
const fn shard_table_tier(entry_count: usize) -> usize {
    let clamped = if entry_count == 0 { 1 } else { entry_count };
    (clamped.ilog2() / 2) as usize
}

fn to_storage_err(
    action: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> StorageError {
    StorageError::Failed {
        action,
        source: Box::new(source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_loc(shard: u8, id: u64, pack_id: u64) -> BlobLocation {
        let mut raw = *FileHash::of(&id.to_be_bytes()).as_bytes();
        raw[0] = shard;
        BlobLocation {
            hash: FileHash::from(raw),
            pack_id: PackId(pack_id),
            data_offset: 60 + id * 16,
            raw_size: 16,
            packed_size: 16,
            codec: Raw.id(),
            flags: 0,
            crc32c: u32::try_from(id).unwrap(),
        }
    }

    #[test]
    fn size_tiered_compaction_merges_tier0_without_rewriting_tier3_and_keeps_max_pack_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = FileStoreConfig::new(dir.path());
        cfg.shard_compaction_trigger = 4;
        cfg.sync_per_blob = false;
        let store = FileStore::open(cfg, Arc::new(Codecs::default())).unwrap();
        let shard = 0x3cu8;

        let large_batch: Vec<BlobLocation> = (0..80u64).map(|i| make_loc(shard, i, 1)).collect();
        let dup_target = large_batch[5].hash;
        store
            .inner
            .shard_index
            .flush_single_shard(usize::from(shard), large_batch.clone())
            .unwrap();
        let tier3_gen = store.inner.shard_index.shards[usize::from(shard)]
            .read()
            .tables[0]
            .gen_id();
        assert_eq!(shard_table_tier(80), 3);

        for pack_idx in 0..4u64 {
            let mut small = vec![make_loc(shard, 1_000 + pack_idx, 10 + pack_idx)];
            if pack_idx == 2 {
                small.push(BlobLocation {
                    hash: dup_target,
                    pack_id: PackId(99),
                    data_offset: 777,
                    raw_size: 16,
                    packed_size: 16,
                    codec: Raw.id(),
                    flags: 0,
                    crc32c: 99,
                });
            }
            let _ = store
                .inner
                .shard_index
                .flush_single_shard(usize::from(shard), small)
                .unwrap();
        }
        store.compact_shards_sync().unwrap();

        let tables = store.inner.shard_index.shards[usize::from(shard)]
            .read()
            .tables
            .clone();
        assert_eq!(tables.len(), 2);
        assert!(
            tables
                .iter()
                .any(|t| t.gen_id() == tier3_gen && t.entry_count() == 80)
        );
        assert!(
            tables
                .iter()
                .any(|t| t.gen_id() != tier3_gen && t.entry_count() == 5)
        );
        for loc in &large_batch {
            let got = store.lookup_location(&loc.hash).unwrap().unwrap();
            if loc.hash == dup_target {
                assert_eq!(got.pack_id, PackId(99));
                assert_eq!(got.data_offset, 777);
            } else {
                assert_eq!(got, *loc);
            }
        }
        for pack_idx in 0..4u64 {
            let expected = make_loc(shard, 1_000 + pack_idx, 10 + pack_idx);
            assert_eq!(
                store.lookup_location(&expected.hash).unwrap(),
                Some(expected)
            );
        }

        for extra_pack in 0..16u64 {
            let batch = vec![
                make_loc(shard, 2_000 + extra_pack * 2, 100 + extra_pack),
                make_loc(shard, 2_000 + extra_pack * 2 + 1, 100 + extra_pack),
            ];
            store.inner.flush_entries_to_shards(&batch).unwrap();
        }
        store.compact_shards_sync().unwrap();
        for extra_pack in 0..16u64 {
            let e0 = make_loc(shard, 2_000 + extra_pack * 2, 100 + extra_pack);
            let e1 = make_loc(shard, 2_000 + extra_pack * 2 + 1, 100 + extra_pack);
            assert_eq!(store.lookup_location(&e0.hash).unwrap(), Some(e0));
            assert_eq!(store.lookup_location(&e1.hash).unwrap(), Some(e1));
        }
        drop(store);
        let reopened = FileStore::open(
            FileStoreConfig::new(dir.path()),
            Arc::new(Codecs::default()),
        )
        .unwrap();
        assert_eq!(
            reopened
                .lookup_location(&dup_target)
                .unwrap()
                .unwrap()
                .pack_id,
            PackId(99)
        );
    }

    #[test]
    fn coalesced_chunk_sync_dedup_durability_empty_crc_and_reopen_verify() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = FileStoreConfig::new(dir.path());
        cfg.large_blob_threshold = 8_192;
        cfg.chunk_size = 4_096;
        cfg.sync_per_blob = true;
        let mut codecs = Codecs::default();
        codecs.add(codec::Zstd::default()).unwrap();
        let codecs = Arc::new(codecs);
        let store = FileStore::open(cfg.clone(), Arc::clone(&codecs)).unwrap();

        let empty_saved = store
            .put_stream(&mut Cursor::new(b""), MediaHint::Raw)
            .unwrap();
        let mut empty_out = Vec::new();
        store
            .open(&empty_saved.hash)
            .unwrap()
            .unwrap()
            .read_to_end(&mut empty_out)
            .unwrap();
        assert!(empty_out.is_empty());

        let mut bad_empty = store.lookup_location(&empty_saved.hash).unwrap().unwrap();
        bad_empty.crc32c = 0xdead_beef;
        assert!(matches!(
            store.read_raw_entry(&bad_empty),
            Err(PackError::Corrupt { .. })
        ));

        let exact_boundary: Vec<u8> = (0..12_288usize)
            .map(|i| i.wrapping_mul(31).to_le_bytes()[0])
            .collect();
        let saved_boundary = store
            .put_stream(&mut Cursor::new(&exact_boundary), MediaHint::Raw)
            .unwrap();
        assert_eq!(saved_boundary.hash, FileHash::of(&exact_boundary));
        {
            let active = store.inner.active.lock();
            assert!(!active.writer.as_ref().unwrap().has_unsynced());
        }

        let chunk_payload: Vec<u8> = (0..4_096usize)
            .map(|i| i.wrapping_mul(17).to_le_bytes()[0])
            .collect();
        let (chunk_ref, _) = store
            .inner
            .store_chunk(&chunk_payload, MediaHint::Raw, false)
            .unwrap();
        {
            let active = store.inner.active.lock();
            assert!(active.writer.as_ref().unwrap().has_unsynced());
        }
        let dedup_small = store
            .put_stream(&mut Cursor::new(&chunk_payload), MediaHint::Raw)
            .unwrap();
        assert_eq!(dedup_small.hash, chunk_ref.hash);
        assert!(!dedup_small.is_new);
        {
            let active = store.inner.active.lock();
            assert!(!active.writer.as_ref().unwrap().has_unsynced());
        }

        let multi: Vec<u8> = (0..26_000usize)
            .map(|i| i.wrapping_mul(73).to_le_bytes()[0])
            .collect();
        let saved_multi = store
            .put_stream(&mut Cursor::new(&multi), MediaHint::Auto)
            .unwrap();
        assert_eq!(saved_multi.hash, FileHash::of(&multi));
        {
            let active = store.inner.active.lock();
            assert!(!active.writer.as_ref().unwrap().has_unsynced());
        }

        let summary = store.seal_active_pack().unwrap().unwrap();
        let sealed_path = dir.path().join(sealed_pack_rel_path(summary.pack_id));
        let (disk_size, disk_sha) = hash_file_path_streaming(&sealed_path).unwrap();
        assert_eq!(summary.size_bytes, disk_size);
        assert_eq!(summary.sha256, disk_sha);
        drop(store);

        let reopened = FileStore::open(cfg, codecs).unwrap();
        for (hash, expected) in [
            (empty_saved.hash, &[][..]),
            (saved_boundary.hash, exact_boundary.as_slice()),
            (saved_multi.hash, multi.as_slice()),
        ] {
            let mut got = Vec::new();
            reopened
                .open(&hash)
                .unwrap()
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn seal_active_pack_syncs_dirty_chunks_before_release_and_cross_pack_dedup_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = FileStoreConfig::new(dir.path());
        cfg.pack_target_bytes = 12_000;
        cfg.large_blob_threshold = 8_192;
        cfg.chunk_size = 4_096;
        cfg.sync_per_blob = true;

        let mut codecs = Codecs::default();
        codecs.add(codec::Zstd::default()).unwrap();
        let codecs = Arc::new(codecs);

        let store = FileStore::open(cfg.clone(), Arc::clone(&codecs)).unwrap();
        let dirty_chunk: Vec<u8> = (0..4_096usize)
            .map(|i| i.wrapping_mul(41).to_le_bytes()[0])
            .collect();
        let (chunk_ref, _) = store
            .inner
            .store_chunk(&dirty_chunk, MediaHint::Raw, false)
            .unwrap();
        {
            let active = store.inner.active.lock();
            assert!(active.writer.as_ref().unwrap().has_unsynced());
        }
        let sealed = store.seal_active_pack().unwrap().unwrap();
        assert!(store.inner.active.lock().writer.is_none());
        let sealed_path = dir.path().join(sealed_pack_rel_path(sealed.pack_id));
        let (disk_len, disk_sha) = hash_file_path_streaming(&sealed_path).unwrap();
        assert_eq!(sealed.size_bytes, disk_len);
        assert_eq!(sealed.sha256, disk_sha);
        assert_eq!(
            store
                .lookup_location(&chunk_ref.hash)
                .unwrap()
                .unwrap()
                .pack_id,
            sealed.pack_id
        );

        let mut rotated_file = Vec::with_capacity(20_480);
        for chunk_idx in 0..5usize {
            for j in 0..4_096usize {
                let byte = (chunk_idx.wrapping_mul(131) ^ j.wrapping_mul(17)).to_le_bytes()[0];
                rotated_file.push(byte);
            }
        }
        let saved_first = store
            .put_stream(&mut Cursor::new(&rotated_file), MediaHint::Raw)
            .unwrap();
        assert_eq!(saved_first.hash, FileHash::of(&rotated_file));
        if let Some(writer) = store.inner.active.lock().writer.as_ref() {
            assert!(!writer.has_unsynced());
        }

        let mut shared_file = Vec::with_capacity(16_384);
        shared_file.extend_from_slice(&dirty_chunk);
        shared_file.extend_from_slice(&rotated_file[4_096..12_288]);
        shared_file.extend_from_slice(&rotated_file[16_384..20_480]);
        let saved_second = store
            .put_stream(&mut Cursor::new(&shared_file), MediaHint::Raw)
            .unwrap();
        assert_eq!(saved_second.hash, FileHash::of(&shared_file));
        if let Some(writer) = store.inner.active.lock().writer.as_ref() {
            assert!(!writer.has_unsynced());
        }

        let dedup_chunk = store
            .put_stream(&mut Cursor::new(&dirty_chunk), MediaHint::Raw)
            .unwrap();
        assert_eq!(dedup_chunk.hash, chunk_ref.hash);
        assert!(!dedup_chunk.is_new);
        drop(store);

        let reopened = FileStore::open(cfg, codecs).unwrap();
        for (hash, expected) in [
            (saved_first.hash, rotated_file.as_slice()),
            (saved_second.hash, shared_file.as_slice()),
            (dedup_chunk.hash, dirty_chunk.as_slice()),
        ] {
            let mut got = Vec::new();
            reopened
                .open(&hash)
                .unwrap()
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn zstd_blob_round_trips_with_default_codecs_and_missing_codec_hints_surface() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::open(
            FileStoreConfig::new(dir.path()),
            Arc::new(Codecs::default()),
        )
        .unwrap();

        let payload = b"highly compressible enola file store payload repeated ".repeat(32);
        assert!(payload.len() >= ZSTD_MIN_BYTES);
        let saved = store.put_bytes(&payload, MediaHint::Auto).unwrap();
        let loc = store.lookup_location(&saved.hash).unwrap().unwrap();
        assert_eq!(loc.codec, ZSTD_CODEC);
        assert!(u64::from(loc.packed_size) < loc.raw_size);

        let loaded = store.get_bytes(&saved.hash).unwrap().unwrap();
        assert_eq!(loaded.bytes, payload);

        let _ = store.seal_active_pack().unwrap().unwrap();
        drop(store);

        let reopened = FileStore::open(
            FileStoreConfig::new(dir.path()),
            Arc::new(Codecs::default()),
        )
        .unwrap();
        let loaded_after_reopen = reopened.get_bytes(&saved.hash).unwrap().unwrap();
        assert_eq!(loaded_after_reopen.bytes, payload);

        let mut missing_exact = loc;
        missing_exact.codec = CodecId(6);
        let exact_err = reopened.read_decoded_entry(&missing_exact).unwrap_err();
        assert!(matches!(
            exact_err,
            PackError::Codec(CodecError::UnknownId(CodecId(6)))
        ));
        assert!(exact_err.to_string().contains("mycroft"));

        let mut missing_close = loc;
        missing_close.codec = CodecId(4);
        missing_close.flags |= FLAG_CLOSE_COPY;
        let close_err = reopened.read_decoded_entry(&missing_close).unwrap_err();
        assert!(matches!(
            close_err,
            PackError::Codec(CodecError::UnknownId(CodecId(4)))
        ));
        assert!(close_err.to_string().contains("mycroft"));
    }

    #[test]
    fn file_store_open_default_round_trips_zstd_blob() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::open_default(dir.path()).unwrap();
        let payload = b"embedded default file store zstd round-trip payload ".repeat(16);
        assert!(payload.len() >= ZSTD_MIN_BYTES);

        let saved = store.put_bytes(&payload, MediaHint::Auto).unwrap();
        let loc = store.lookup_location(&saved.hash).unwrap().unwrap();
        assert_eq!(loc.codec, ZSTD_CODEC);
        assert_eq!(
            store.get_bytes(&saved.hash).unwrap().unwrap().bytes,
            payload
        );

        let _ = store.seal_active_pack().unwrap().unwrap();
        drop(store);

        let reopened = FileStore::open_default(dir.path()).unwrap();
        assert_eq!(
            reopened.get_bytes(&saved.hash).unwrap().unwrap().bytes,
            payload
        );
    }

    #[test]
    fn lazy_shard_tmp_cleanup_removes_orphans_only_on_first_shard_touch() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::open_default(dir.path()).unwrap();

        let payload_a = b"lazy-shard-cleanup-blob-alpha".to_vec();
        let saved_a = store.put_bytes(&payload_a, MediaHint::Raw).unwrap();
        let shard_a = usize::from(saved_a.hash.as_bytes()[0]);

        let mut payload_b = Vec::new();
        let mut saved_b = None;
        for attempt in 0..256u32 {
            let candidate = format!("lazy-shard-cleanup-blob-beta-{attempt}").into_bytes();
            let hash = FileHash::of(&candidate);
            if usize::from(hash.as_bytes()[0]) != shard_a {
                payload_b = candidate;
                saved_b = Some(store.put_bytes(&payload_b, MediaHint::Raw).unwrap());
                break;
            }
        }
        let saved_b = saved_b.unwrap();
        let shard_b = usize::from(saved_b.hash.as_bytes()[0]);
        assert_ne!(shard_a, shard_b);

        let _ = store.seal_active_pack().unwrap().unwrap();
        drop(store);

        let tmp_a = dir
            .path()
            .join(format!("files/index/s{shard_a:02x}/00000099.idx.tmp"));
        let tmp_b = dir
            .path()
            .join(format!("files/index/s{shard_b:02x}/00000099.idx.TMP"));
        fs::write(&tmp_a, b"orphan-tmp-a").unwrap();
        fs::write(&tmp_b, b"orphan-tmp-b").unwrap();

        let reopened = FileStore::open_default(dir.path()).unwrap();
        assert!(tmp_a.exists());
        assert!(tmp_b.exists());

        let got_a = reopened.get_bytes(&saved_a.hash).unwrap().unwrap();
        assert_eq!(got_a.bytes, payload_a);
        assert!(!tmp_a.exists());
        assert!(tmp_b.exists());

        let got_b = reopened.get_bytes(&saved_b.hash).unwrap().unwrap();
        assert_eq!(got_b.bytes, payload_b);
        assert!(!tmp_b.exists());
    }

    #[test]
    fn precompressed_magic_strided_probe_and_chunk0_propagation_skip_recompression() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = FileStoreConfig::new(dir.path());
        cfg.large_blob_threshold = 8_192;
        cfg.chunk_size = 4_096;
        cfg.sync_per_blob = false;
        let store = FileStore::open(cfg, Arc::new(Codecs::default())).unwrap();

        // Expanded precompressed magics are detected.
        for magic in [
            b"\xff\xd8\xff\xe0xxxx".as_slice(),
            b"\x89PNG\r\n\x1a\n",
            b"\x28\xb5\x2f\xfdxxxx",
            b"\x1f\x8b\x08\x00xxxx",
            b"PK\x03\x04xxxx",
            b"RIFF\x00\x00\x00\x00WEBP",
            b"\x00\x00\x00\x18ftypmp42",
            b"\x1a\x45\xdf\xa3xxxx",
            b"OggSxxxx",
            b"fLaCxxxx",
            b"ID3\x04xxxx",
            b"\xff\xfb\x90\x00xxxx",
            b"\xfd7zXZ\x00xx",
            b"BZh9xxxx",
            b"\x04\x22\x4d\x18xxxx",
            b"\x37\x7a\xbc\xaf\x27\x1c",
            b"Rar!\x1a\x07\x01\x00",
            b"GIF89axx",
        ] {
            assert!(
                looks_precompressed(magic),
                "expected magic match for {magic:?}"
            );
        }
        assert!(!looks_precompressed(b"plain text log payload"));
        assert!(!looks_precompressed(&[0xff, 0xff, 0xff, 0xff]));

        // 16 KiB strided probe identifies pseudo-random >= 64 KiB payloads as incompressible
        // while allowing compressible >= 64 KiB payloads to use Zstd.
        let mut random_big = vec![0u8; 80 << 10];
        let mut state = 0x1234_5678_9abc_def0u64;
        for chunk in random_big.chunks_exact_mut(8) {
            state = splitmix64(state.wrapping_add(1));
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        assert!(looks_incompressible_probe(&random_big));
        let (codec_rand, cow_rand) =
            store
                .inner
                .pack_blob_bytes(&random_big, MediaHint::Auto, false);
        assert_eq!(codec_rand, Raw.id());
        assert!(matches!(cow_rand, Cow::Borrowed(_)));

        let comp_big = b"compressible structured log payload repeated ".repeat(2_000);
        assert!(!looks_incompressible_probe(&comp_big));
        let (codec_comp, cow_comp) = store
            .inner
            .pack_blob_bytes(&comp_big, MediaHint::Auto, false);
        assert_eq!(codec_comp, ZSTD_CODEC);
        assert!(matches!(cow_comp, Cow::Owned(_)));
        assert!(cow_comp.len() < comp_big.len());

        // Chunk-0 precompressed container header propagates skip_compress to later chunks
        // even when later chunks contain repetitive compressible bytes.
        let mut fake_mp4 = vec![b'A'; 16_384];
        fake_mp4[0..8].copy_from_slice(b"\x00\x00\x00\x18ftyp");
        let saved = store
            .put_stream(&mut Cursor::new(&fake_mp4), MediaHint::Auto)
            .unwrap();
        let manifest_loc = store.lookup_location(&saved.hash).unwrap().unwrap();
        assert!(manifest_loc.is_chunked());
        let manifest_raw = store.read_decoded_entry(&manifest_loc).unwrap();
        let manifest = ChunkManifest::decode(&manifest_raw).unwrap();
        assert_eq!(manifest.chunks.len(), 4);
        for chunk_ref in &manifest.chunks {
            let chunk_loc = store.lookup_location(&chunk_ref.hash).unwrap().unwrap();
            assert_eq!(chunk_loc.codec, Raw.id());
        }
        let mut restored = Vec::new();
        store
            .open(&saved.hash)
            .unwrap()
            .unwrap()
            .read_to_end(&mut restored)
            .unwrap();
        assert_eq!(restored, fake_mp4);
    }

    #[test]
    fn chunked_file_reader_qd4_prefetch_and_non_sequential_seek_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = FileStoreConfig::new(dir.path());
        cfg.large_blob_threshold = 8_192;
        cfg.chunk_size = 4_096;
        cfg.sync_per_blob = false;
        let store = FileStore::open(cfg, Arc::new(Codecs::default())).unwrap();

        // 10 chunks (40 KiB) so QD=4 prefetch queues ahead across multiple waves.
        let payload: Vec<u8> = (0..40_960usize)
            .map(|i| u8::try_from((i * 131 + (i >> 8)) & 0xff).unwrap())
            .collect();
        let saved = store
            .put_stream(&mut Cursor::new(&payload), MediaHint::Raw)
            .unwrap();
        let _ = store.seal_active_pack().unwrap();

        // Full sequential read exercises QD=4 prefetch across all 10 chunks.
        let mut reader = store.open(&saved.hash).unwrap().unwrap();
        let mut sequential = Vec::new();
        reader.read_to_end(&mut sequential).unwrap();
        assert_eq!(sequential, payload);

        // Non-sequential seeks (jump forward, backward, stream_position, end-relative) stay exact.
        let mut buf = [0u8; 512];
        assert_eq!(reader.seek(SeekFrom::Start(0)).unwrap(), 0);
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &payload[..512]);
        // Same-position seek preserves position.
        assert_eq!(reader.stream_position().unwrap(), 512);
        // Forward jump across chunks.
        assert_eq!(reader.seek(SeekFrom::Start(30_000)).unwrap(), 30_000);
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &payload[30_000..30_512]);
        // Backward jump to an earlier chunk.
        assert_eq!(reader.seek(SeekFrom::Start(5_000)).unwrap(), 5_000);
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &payload[5_000..5_512]);
        // End-relative seek.
        assert_eq!(reader.seek(SeekFrom::End(-512)).unwrap(), 40_448);
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &payload[40_448..40_960]);
        // Drop reader with active prefetches in flight (must clean up cleanly).
        assert_eq!(reader.seek(SeekFrom::Start(0)).unwrap(), 0);
        reader.read_exact(&mut buf).unwrap();
        drop(reader);
    }
}
