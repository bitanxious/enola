use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use kernel::{
    Codec, CodecId, Codecs, FileHash, FileMeta, FileReader, Files, MediaHint, Raw, SavedFile,
    StorageError,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};

use crate::cache::ShardedArcCache;
use crate::index::splitmix64;
use crate::manifest::{ManifestDb, PackMeta};
use crate::object::ObjectKey;
use crate::pack::{
    ActivePackWriter, BlobLocation, ChunkManifest, ChunkRef, DEFAULT_CHUNK_SIZE,
    DEFAULT_LARGE_BLOB_THRESHOLD, DEFAULT_PACK_TARGET_BYTES, FLAG_CHUNKED, FLAG_CLOSE_COPY,
    PackError, PackId, SealedPackSummary, ShardTableReader, read_exact_at, read_sealed_pack_footer,
    read_sealed_pack_footer_bytes, write_shard_table,
};
use crate::placement::{DistributedStorage, REPLICA_BIT_LOCAL};
use crate::postings::zstd_compress_tl;

const DEFAULT_SHARD_COMPACT_TRIGGER: usize = 4;
const ZSTD_CODEC: CodecId = CodecId(1);
const ZSTD_MIN_BYTES: usize = 128;
const ZSTD_MEDIA_LEVEL: i32 = 1;

#[derive(Debug, Clone)]
pub struct FileStoreConfig {
    pub data_dir: PathBuf,
    pub pack_target_bytes: u64,
    pub large_blob_threshold: usize,
    pub chunk_size: usize,
    pub shard_compaction_trigger: usize,
    pub sync_per_blob: bool,
}

#[derive(Default)]
struct PackLeaseSlot {
    count: AtomicUsize,
    retired: AtomicBool,
    path: Mutex<Option<PathBuf>>,
}

pub struct PackLeaseTable {
    slots: Mutex<HashMap<PackId, Arc<PackLeaseSlot>>>,
}

pub struct PackLease {
    pack_id: PackId,
    slot: Arc<PackLeaseSlot>,
    table: Arc<PackLeaseTable>,
}

#[derive(Default)]
struct ShardState {
    loaded: bool,
    tables: Vec<Arc<ShardTableReader>>,
    next_gen: u64,
}

struct ActivePackState {
    writer: Option<ActivePackWriter>,
    next_pack_id: u64,
}

struct DistributedBridge {
    storage: Arc<DistributedStorage>,
    runtime: tokio::runtime::Handle,
}

struct FileStoreInner {
    config: FileStoreConfig,
    codecs: Arc<Codecs>,
    manifest: Option<Arc<ManifestDb>>,
    distributed: Option<DistributedBridge>,
    active: Mutex<ActivePackState>,
    active_entries: RwLock<HashMap<FileHash, BlobLocation>>,
    shards: Box<[RwLock<ShardState>; 256]>,
    hot_cache: ShardedArcCache<FileHash, BlobLocation, 64>,
    open_packs: ShardedArcCache<u64, File, 8>,
    pack_leases: Arc<PackLeaseTable>,
}

#[derive(Clone)]
pub struct FileStore {
    inner: Arc<FileStoreInner>,
}

struct ChunkedFileReader {
    store: FileStore,
    manifest: ChunkManifest,
    pos: u64,
    cached_chunk_idx: Option<usize>,
    cached_chunk: Vec<u8>,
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
        let slot = {
            let mut slots = self.slots.lock();
            let slot = Arc::clone(slots.entry(pack_id).or_default());
            slot.count.fetch_add(1, Ordering::AcqRel);
            slot
        };
        PackLease {
            pack_id,
            slot,
            table: Arc::clone(self),
        }
    }

    pub fn retire(&self, pack_id: PackId, abs_path: PathBuf) -> bool {
        let slot = {
            let slots = self.slots.lock();
            slots.get(&pack_id).cloned()
        };
        let Some(slot) = slot else {
            let _ = fs::remove_file(abs_path);
            return true;
        };
        *slot.path.lock() = Some(abs_path);
        slot.retired.store(true, Ordering::Release);
        if slot.count.load(Ordering::Acquire) == 0 {
            return self.try_unlink(pack_id, &slot);
        }
        false
    }

    fn try_unlink(&self, pack_id: PackId, slot: &PackLeaseSlot) -> bool {
        let path = {
            let mut guard = slot.path.lock();
            if slot.count.load(Ordering::Acquire) > 0 {
                return false;
            }
            guard.take()
        };
        if let Some(path) = path {
            let _ = fs::remove_file(path);
            let mut slots = self.slots.lock();
            if slots
                .get(&pack_id)
                .is_some_and(|cur| cur.count.load(Ordering::Acquire) == 0)
            {
                slots.remove(&pack_id);
            }
            return true;
        }
        false
    }
}

impl Drop for PackLease {
    fn drop(&mut self) {
        let prev = self.slot.count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && self.slot.retired.load(Ordering::Acquire) {
            self.table.try_unlink(self.pack_id, &self.slot);
        }
    }
}

impl PackLease {
    pub const fn pack_id(&self) -> PackId {
        self.pack_id
    }
}

impl FileStore {
    pub fn open(config: FileStoreConfig, codecs: Arc<Codecs>) -> Result<Self, PackError> {
        Self::open_internal(config, codecs, None, None)
    }

    pub fn open_with_manifest(
        config: FileStoreConfig,
        codecs: Arc<Codecs>,
        manifest: Arc<ManifestDb>,
    ) -> Result<Self, PackError> {
        Self::open_internal(config, codecs, Some(manifest), None)
    }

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

    fn open_internal(
        config: FileStoreConfig,
        codecs: Arc<Codecs>,
        manifest: Option<Arc<ManifestDb>>,
        distributed: Option<DistributedBridge>,
    ) -> Result<Self, PackError> {
        let packs_dir = config.data_dir.join("files/packs");
        let index_dir = config.data_dir.join("files/index");
        fs::create_dir_all(&packs_dir)?;
        fs::create_dir_all(&index_dir)?;

        let mut max_pack_id = 0u64;
        let mut active_candidates: Vec<(u64, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&packs_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(id) = parse_active_pack_id(name) {
                max_pack_id = max_pack_id.max(id);
                active_candidates.push((id, path));
            } else if let Some(id) = parse_sealed_pack_id(name) {
                max_pack_id = max_pack_id.max(id);
            }
        }
        active_candidates.sort_by_key(|(id, _)| *id);

        let mut active_entries = HashMap::new();
        let mut recovered_writer = None;
        for (idx, (id, path)) in active_candidates.iter().enumerate() {
            let writer = ActivePackWriter::open_recover(path, PackId(*id), config.sync_per_blob)?;
            for &loc in writer.entries() {
                active_entries.insert(loc.hash, loc);
            }
            if idx + 1 == active_candidates.len() {
                recovered_writer = Some(writer);
            } else {
                let _ = writer.seal()?;
                let sealed_path = packs_dir.join(sealed_pack_filename(PackId(*id)));
                fs::rename(path, sealed_path)?;
            }
        }

        let shards_vec: Vec<RwLock<ShardState>> = (0..256)
            .map(|_| RwLock::new(ShardState::default()))
            .collect();
        let shards: Box<[RwLock<ShardState>; 256]> = shards_vec
            .into_boxed_slice()
            .try_into()
            .map_err(|_| io::Error::other("shard array initialization failed"))?;

        Ok(Self {
            inner: Arc::new(FileStoreInner {
                config,
                codecs,
                manifest,
                distributed,
                active: Mutex::new(ActivePackState {
                    writer: recovered_writer,
                    next_pack_id: max_pack_id.saturating_add(1).max(1),
                }),
                active_entries: RwLock::new(active_entries),
                shards,
                hot_cache: ShardedArcCache::new(true),
                open_packs: ShardedArcCache::new(true),
                pack_leases: PackLeaseTable::new(),
            }),
        })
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

    pub fn seal_active_pack(&self) -> Result<Option<SealedPackSummary>, PackError> {
        self.inner.seal_active_pack()
    }

    pub fn evict_local_pack(&self, pack_id: PackId) -> bool {
        self.inner.evict_local_pack(pack_id)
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

    pub fn write_replacement_pack(
        &self,
        records: &[(FileHash, u64, CodecId, u16, Vec<u8>)],
    ) -> Result<Option<SealedPackSummary>, PackError> {
        self.inner.write_replacement_pack(records)
    }

    pub fn retire_pack(&self, pack_id: PackId) -> Result<bool, PackError> {
        if let Some(manifest) = &self.inner.manifest {
            let epoch = manifest.epoch().unwrap_or(1);
            let _ = manifest.retire_pack(epoch, pack_id);
        }
        Ok(self.inner.evict_local_pack(pack_id))
    }

    fn read_and_decode_blob(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        self.inner.read_and_decode_blob(loc)
    }
}

impl FileStoreInner {
    fn lookup_location(&self, hash: &FileHash) -> Result<Option<BlobLocation>, PackError> {
        let cache_hash = hash_file_hash(hash);
        if let Some(hit) = self.hot_cache.get(*hash, cache_hash) {
            return Ok(Some(*hit));
        }
        if let Some(&loc) = self.active_entries.read().get(hash) {
            self.hot_cache.insert(*hash, cache_hash, Arc::new(loc));
            return Ok(Some(loc));
        }
        let shard_idx = usize::from(hash.as_bytes()[0]);
        self.ensure_shard_loaded(shard_idx)?;
        let shard = self.shards[shard_idx].read();
        for table in &shard.tables {
            if let Some(loc) = table.lookup(hash)? {
                self.hot_cache.insert(*hash, cache_hash, Arc::new(loc));
                return Ok(Some(loc));
            }
        }
        Ok(None)
    }

    pub fn seal_active_pack(&self) -> Result<Option<SealedPackSummary>, PackError> {
        let (writer, entries_snapshot) = {
            let mut active = self.active.lock();
            let Some(writer) = active.writer.take() else {
                return Ok(None);
            };
            if writer.entry_count() == 0 {
                let path = writer.path().to_path_buf();
                drop(writer);
                let _ = fs::remove_file(path);
                return Ok(None);
            }
            let entries = writer.entries().to_vec();
            (writer, entries)
        };

        let pack_id = writer.pack_id();
        let active_path = writer.path().to_path_buf();
        let (summary, sorted_entries) = writer.seal()?;
        let sealed_rel = sealed_pack_rel_path(pack_id);
        let sealed_abs = self.config.data_dir.join(&sealed_rel);
        fs::rename(&active_path, &sealed_abs)?;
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

        let mut replicas = REPLICA_BIT_LOCAL;
        if let Some(bridge) = &self.distributed
            && let Ok(key) = ObjectKey::try_from(sealed_rel.as_str())
        {
            let pack_bytes = fs::read(&sealed_abs)?;
            let storage = Arc::clone(&bridge.storage);
            let sha = summary.sha256;
            let report = run_async(&bridge.runtime, async move {
                storage.put_immutable(&key, &pack_bytes, sha).await
            });
            if let Ok(rep) = report {
                replicas |= rep.replica_mask;
            }
        }

        if let Some(manifest) = &self.manifest {
            let epoch = manifest.epoch().unwrap_or(1);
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
            let _ = manifest.commit_sealed_pack(epoch, &meta);
        }

        Ok(Some(summary))
    }

    fn read_pack_entries(
        &self,
        pack_id: PackId,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<Vec<BlobLocation>, PackError> {
        let _lease = self.pack_leases.acquire(pack_id);
        let rel = sealed_pack_rel_path(pack_id);
        let abs = self.config.data_dir.join(&rel);
        if abs.exists() {
            let (_, entries) = read_sealed_pack_footer(&abs)?;
            return Ok(entries);
        }
        if let Some(bridge) = &self.distributed
            && let Some(sha) = expected_sha256
        {
            let key = ObjectKey::try_from(rel.as_str()).map_err(|_| PackError::Corrupt {
                path: abs.clone(),
                reason: "invalid pack object key",
            })?;
            let storage = Arc::clone(&bridge.storage);
            let bytes = run_async(&bridge.runtime, async move {
                storage.get_all_verified(&key, sha).await
            })
            .map_err(|err| PackError::Io(io::Error::other(err.to_string())))?;
            let (_, entries) = read_sealed_pack_footer_bytes(&bytes, &abs)?;
            return Ok(entries);
        }
        Err(PackError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("pack {} not found", pack_id.0),
        )))
    }

    fn write_replacement_pack(
        &self,
        records: &[(FileHash, u64, CodecId, u16, Vec<u8>)],
    ) -> Result<Option<SealedPackSummary>, PackError> {
        if records.is_empty() {
            return Ok(None);
        }
        let pack_id = {
            let mut active = self.active.lock();
            self.alloc_next_pack_id(&mut active)
        };
        let active_path = self
            .config
            .data_dir
            .join("files/packs")
            .join(active_pack_filename(pack_id));
        let mut writer = ActivePackWriter::create(&active_path, pack_id, false)?;
        for (hash, raw_size, codec, flags, packed) in records {
            writer.append(*hash, *raw_size, *codec, *flags, packed)?;
        }
        let (summary, sorted_entries) = writer.seal()?;
        let sealed_rel = sealed_pack_rel_path(pack_id);
        let sealed_abs = self.config.data_dir.join(&sealed_rel);
        fs::rename(&active_path, &sealed_abs)?;
        self.open_packs.remove(pack_id.0, splitmix64(pack_id.0));

        self.flush_entries_to_shards(&sorted_entries)?;
        for &entry in &sorted_entries {
            self.hot_cache
                .insert(entry.hash, hash_file_hash(&entry.hash), Arc::new(entry));
        }

        let mut replicas = REPLICA_BIT_LOCAL;
        if let Some(bridge) = &self.distributed
            && let Ok(key) = ObjectKey::try_from(sealed_rel.as_str())
        {
            let pack_bytes = fs::read(&sealed_abs)?;
            let storage = Arc::clone(&bridge.storage);
            let sha = summary.sha256;
            let report = run_async(&bridge.runtime, async move {
                storage.put_immutable(&key, &pack_bytes, sha).await
            });
            if let Ok(rep) = report {
                replicas |= rep.replica_mask;
            }
        }

        if let Some(manifest) = &self.manifest {
            let epoch = manifest.epoch().unwrap_or(1);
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
            let _ = manifest.commit_sealed_pack(epoch, &meta);
        }

        Ok(Some(summary))
    }

    fn evict_local_pack(&self, pack_id: PackId) -> bool {
        let sealed_abs = self.config.data_dir.join(sealed_pack_rel_path(pack_id));
        self.open_packs.remove(pack_id.0, splitmix64(pack_id.0));
        if !sealed_abs.exists() {
            return false;
        }
        self.pack_leases.retire(pack_id, sealed_abs)
    }

    fn ensure_shard_loaded(&self, shard_idx: usize) -> Result<(), PackError> {
        if self.shards[shard_idx].read().loaded {
            return Ok(());
        }
        let mut shard = self.shards[shard_idx].write();
        if shard.loaded {
            return Ok(());
        }
        let dir = self.shard_dir(shard_idx);
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        if dir.exists() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && let Some(gen_id) = parse_idx_gen(name)
                {
                    found.push((gen_id, path));
                }
            }
        }
        found.sort_by(|a, b| b.0.cmp(&a.0));
        let mut max_gen = 0u64;
        let mut tables = Vec::with_capacity(found.len());
        for (gen_id, path) in found {
            max_gen = max_gen.max(gen_id);
            tables.push(Arc::new(ShardTableReader::open(path, gen_id)?));
        }
        shard.tables = tables;
        shard.next_gen = max_gen.saturating_add(1).max(1);
        shard.loaded = true;
        Ok(())
    }

    fn flush_entries_to_shards(&self, entries: &[BlobLocation]) -> Result<(), PackError> {
        let mut by_shard: HashMap<usize, Vec<BlobLocation>> = HashMap::new();
        for &entry in entries {
            let shard_idx = usize::from(entry.hash.as_bytes()[0]);
            by_shard.entry(shard_idx).or_default().push(entry);
        }
        for (shard_idx, mut batch) in by_shard {
            self.ensure_shard_loaded(shard_idx)?;
            let dir = self.shard_dir(shard_idx);
            let mut shard = self.shards[shard_idx].write();
            let gen_id = shard.next_gen;
            shard.next_gen = shard.next_gen.saturating_add(1);
            let idx_path = dir.join(format!("t{gen_id:016x}.idx"));
            write_shard_table(&idx_path, &mut batch)?;
            let reader = Arc::new(ShardTableReader::open(&idx_path, gen_id)?);
            shard.tables.insert(0, reader);

            if shard.tables.len() >= self.config.shard_compaction_trigger {
                let mut merged = Vec::new();
                for table in &shard.tables {
                    merged.extend(table.read_all_entries()?);
                }
                let compact_gen = shard.next_gen;
                shard.next_gen = shard.next_gen.saturating_add(1);
                let compact_path = dir.join(format!("t{compact_gen:016x}.idx"));
                write_shard_table(&compact_path, &mut merged)?;
                let compact_reader = Arc::new(ShardTableReader::open(&compact_path, compact_gen)?);
                let old_paths: Vec<PathBuf> = shard
                    .tables
                    .iter()
                    .map(|t| t.path().to_path_buf())
                    .collect();
                shard.tables = vec![compact_reader];
                drop(shard);
                for old in old_paths {
                    let _ = fs::remove_file(old);
                }
            }
        }
        Ok(())
    }

    fn shard_dir(&self, shard_idx: usize) -> PathBuf {
        self.config
            .data_dir
            .join(format!("files/index/s{shard_idx:02x}"))
    }

    fn append_record(
        &self,
        hash: FileHash,
        raw_size: u64,
        codec: CodecId,
        flags: u16,
        packed: &[u8],
    ) -> Result<BlobLocation, PackError> {
        let should_seal;
        let loc = {
            let mut active = self.active.lock();
            if active.writer.is_none() {
                let pack_id = self.alloc_next_pack_id(&mut active);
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
            }
            let Some(writer) = active.writer.as_mut() else {
                return Err(PackError::Io(io::Error::other("active pack unavailable")));
            };
            let loc = writer.append(hash, raw_size, codec, flags, packed)?;
            should_seal = writer.size_bytes() >= self.config.pack_target_bytes;
            loc
        };
        self.active_entries.write().insert(hash, loc);
        self.hot_cache
            .insert(hash, hash_file_hash(&hash), Arc::new(loc));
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
            return Ok(Vec::new());
        }
        let _lease = self.pack_leases.acquire(loc.pack_id);
        if let Some(bytes) = self.try_read_local_pack(loc)? {
            if crc32c::crc32c(&bytes) == loc.crc32c {
                return Ok(bytes);
            }
            if self.distributed.is_none() {
                return Err(PackError::Corrupt {
                    path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                    reason: "blob crc32c mismatch",
                });
            }
            tracing::warn!(
                pack_id = loc.pack_id.0,
                hash = %loc.hash,
                "local pack crc32c failed; failing over to distributed replicas"
            );
        }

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
            let bytes = run_async(&bridge.runtime, async move {
                storage
                    .get_range_verified(&key, offset, len, Some(crc))
                    .await
            })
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
        Ok(None)
    }

    fn read_and_decode_blob(&self, loc: &BlobLocation) -> Result<Vec<u8>, PackError> {
        let packed = self.read_packed_bytes(loc)?;
        if crc32c::crc32c(&packed) != loc.crc32c {
            return Err(PackError::Corrupt {
                path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                reason: "blob checksum mismatch",
            });
        }
        if loc.flags & FLAG_CLOSE_COPY != 0 {
            let close = self
                .codecs
                .close_by_id(loc.codec)
                .ok_or_else(|| PackError::Corrupt {
                    path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                    reason: "unknown close codec",
                })?;
            return close.restore(&packed).map_err(|_| PackError::Corrupt {
                path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                reason: "close codec decode failed",
            });
        }
        if loc.codec == Raw.id() {
            return Ok(packed);
        }
        let raw_len = if loc.is_chunked() {
            let decoded = self
                .codecs
                .decode(loc.codec, &packed, loc.packed_size as usize)
                .map_err(|_| PackError::Corrupt {
                    path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                    reason: "chunk manifest decode failed",
                })?;
            return Ok(decoded);
        } else {
            usize::try_from(loc.raw_size).map_err(|_| PackError::TooLarge(usize::MAX))?
        };
        self.codecs
            .decode(loc.codec, &packed, raw_len)
            .map_err(|_| PackError::Corrupt {
                path: self.config.data_dir.join(sealed_pack_rel_path(loc.pack_id)),
                reason: "exact codec decode failed",
            })
    }

    fn pack_blob_bytes(&self, raw: &[u8], hint: MediaHint) -> (CodecId, Vec<u8>) {
        let is_jpeg = raw.len() >= 3 && raw[0] == 0xff && raw[1] == 0xd8 && raw[2] == 0xff;
        if (hint == MediaHint::Photo || (hint == MediaHint::Auto && is_jpeg))
            && let Some(photo) = self
                .codecs
                .named("photo-2")
                .or_else(|| self.codecs.named("photo-1"))
            && let Ok(packed) = photo.encode(raw)
            && packed.len() < raw.len()
        {
            return (photo.id(), packed);
        }
        if hint != MediaHint::Raw
            && raw.len() >= ZSTD_MIN_BYTES
            && !looks_precompressed(raw)
            && let Some(packed) = zstd_compress_tl(raw, ZSTD_MEDIA_LEVEL)
            && packed.len() < raw.len()
        {
            return (ZSTD_CODEC, packed);
        }
        (Raw.id(), raw.to_vec())
    }

    fn put_small_blob(&self, raw: &[u8], hint: MediaHint) -> Result<SavedFile, PackError> {
        let hash = FileHash::of(raw);
        if let Some(existing) = self.lookup_location(&hash)? {
            return Ok(SavedFile {
                hash,
                packed_size: u64::from(existing.packed_size),
                is_new: false,
            });
        }
        let (codec, packed) = self.pack_blob_bytes(raw, hint);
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
        let mut whole_hasher = Sha256::new();
        let mut total_size = 0u64;
        let mut total_packed = 0u64;
        let mut chunks: Vec<ChunkRef> = Vec::new();

        let mut offset = 0usize;
        while initial.len().saturating_sub(offset) >= chunk_size {
            let slice = &initial[offset..offset + chunk_size];
            whole_hasher.update(slice);
            total_size += slice.len() as u64;
            let (chunk_ref, packed_len) = self.store_chunk(slice, hint)?;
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
            let (chunk_ref, packed_len) = self.store_chunk(slice, hint)?;
            total_packed += packed_len;
            chunks.push(chunk_ref);
            if valid < chunk_size {
                break;
            }
        }

        let whole_hash = FileHash::from(<[u8; 32]>::from(whole_hasher.finalize()));
        if let Some(existing) = self.lookup_location(&whole_hash)? {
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
        let loc = self.append_record(whole_hash, total_size, Raw.id(), FLAG_CHUNKED, &encoded)?;
        Ok(SavedFile {
            hash: whole_hash,
            packed_size: total_packed + u64::from(loc.packed_size),
            is_new: true,
        })
    }

    fn store_chunk(&self, chunk: &[u8], hint: MediaHint) -> Result<(ChunkRef, u64), PackError> {
        let hash = FileHash::of(chunk);
        let raw_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
        if let Some(existing) = self.lookup_location(&hash)? {
            return Ok((ChunkRef { hash, raw_len }, u64::from(existing.packed_size)));
        }
        let chunk_hint = match hint {
            MediaHint::Photo => MediaHint::Auto,
            other => other,
        };
        let (codec, packed) = self.pack_blob_bytes(chunk, chunk_hint);
        let loc = self.append_record(hash, chunk.len() as u64, codec, 0, &packed)?;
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
            };
            return Ok(Some(FileReader::new(loc.to_file_meta(), Box::new(reader))));
        }

        let decoded = self
            .inner
            .read_and_decode_blob(&loc)
            .map_err(|err| to_storage_err("read blob", err))?;
        Ok(Some(FileReader::new(
            loc.to_file_meta(),
            Box::new(Cursor::new(decoded)),
        )))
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
            let chunk_ref = self
                .manifest
                .chunks
                .get(chunk_idx)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing chunk"))?;
            let loc = self
                .store
                .lookup_location(&chunk_ref.hash)
                .map_err(|err| io::Error::other(err.to_string()))?
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "chunk missing from index")
                })?;
            let decoded = self
                .store
                .read_and_decode_blob(&loc)
                .map_err(|err| io::Error::other(err.to_string()))?;
            if decoded.len() != chunk_ref.raw_len as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk size mismatch",
                ));
            }
            self.cached_chunk = decoded;
            self.cached_chunk_idx = Some(chunk_idx);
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
        self.pos = next;
        Ok(self.pos)
    }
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
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
        || (bytes.len() >= 8 && &bytes[4..8] == b"ftyp")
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

fn run_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        handle.block_on(fut)
    }
}

fn now_epoch_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX)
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
