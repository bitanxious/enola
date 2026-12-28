use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use bus::NodeSecret;
use codec::{DictFetcher, DictId, DictStore, Photo2, TrainConfig, train_chat_dict};
use kernel::Codecs;
use media::Quality;
use sha2::{Digest, Sha256};
use store::{
    CloudflareR2Backend, DictMeta, DiskReadCache, DistributedStorage, FileStore, FileStoreConfig,
    LocalFsBackend, LocalObjectHandler, ManifestDb, ManifestSnapshot, ObjectBackend, ObjectKey,
    REPLICA_BIT_LOCAL, SegmentReader, ShardTableReader, Store, hash_file_path_streaming,
    read_sealed_pack_footer,
};

use crate::config::NodeConfig;

pub const ALLOWED_OBJECT_PREFIXES: &[&str] = &["blocks/", "files/packs/", "dicts/"];

const DEFAULT_DICT_CACHE: usize = 32;
const DICT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SAMPLE_DEPTH: usize = 16;
const MAX_SAMPLE_FILES: usize = 50_000;
const MAX_SAMPLE_BYTES: usize = 256 << 20;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct DataDirLock {
    _file: File,
    path: PathBuf,
}

pub struct DistributedDictFetcher {
    storage: Arc<DistributedStorage>,
    manifest: Arc<ManifestDb>,
    runtime: tokio::runtime::Handle,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub segments_verified: usize,
    pub packs_verified: usize,
    pub shards_verified: usize,
    pub dicts_verified: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub segments_restored: usize,
    pub packs_restored: usize,
    pub dicts_restored: usize,
}

impl DataDirLock {
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create {}", data_dir.display()))?;
        let lock_path = data_dir.join("LOCK");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open lock file {}", lock_path.display()))?;
        file.try_lock().map_err(|_| {
            anyhow!(
                "data directory {} is already locked by another enola process",
                data_dir.display()
            )
        })?;
        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.sync_all();
        Ok(Self {
            _file: file,
            path: lock_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl DistributedDictFetcher {
    pub fn new(
        storage: Arc<DistributedStorage>,
        manifest: Arc<ManifestDb>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            storage,
            manifest,
            runtime,
        }
    }
}

impl DictFetcher for DistributedDictFetcher {
    fn fetch(&self, id: DictId) -> Option<Vec<u8>> {
        let dicts = self.manifest.live_dicts().ok()?;
        let meta = dicts.into_iter().find(|d| d.dict_id == id.0)?;
        let key = ObjectKey::try_from(meta.rel_path.as_str()).ok()?;
        let sha = meta.sha256;
        let storage = Arc::clone(&self.storage);
        let fut = async move {
            tokio::time::timeout(DICT_FETCH_TIMEOUT, storage.get_all_verified(&key, sha)).await
        };
        let result = run_ops_async(&self.runtime, fut).ok()?;
        result.ok()?.ok()
    }
}

pub fn install_media_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if media::is_contained() {
            return;
        }
        default_hook(info);
    }));
}

pub fn scoped_local_object_handler(data_dir: &Path) -> Result<Arc<LocalObjectHandler>> {
    let local_fs = Arc::new(
        LocalFsBackend::new(data_dir)
            .with_context(|| format!("failed to open object root at {}", data_dir.display()))?,
    );
    let prefixes = ALLOWED_OBJECT_PREFIXES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    Ok(Arc::new(LocalObjectHandler::with_allowed_prefixes(
        local_fs, prefixes,
    )))
}

pub fn build_distributed_storage(
    cfg: &NodeConfig,
    data_dir: &Path,
    secret: &Arc<NodeSecret>,
) -> Result<Option<Arc<DistributedStorage>>> {
    let peers = cfg.build_peer_targets(secret);
    let r2_backend: Option<Arc<dyn ObjectBackend>> = if let Some(r2_cfg) = cfg.build_r2_config()? {
        Some(Arc::new(
            CloudflareR2Backend::new(r2_cfg).context("failed to initialize r2 backend")?,
        ))
    } else {
        None
    };
    if peers.is_empty() && r2_backend.is_none() {
        return Ok(None);
    }
    let local = Arc::new(
        LocalFsBackend::new(data_dir)
            .with_context(|| format!("failed to open local backend at {}", data_dir.display()))?,
    );
    let cache = if cfg.storage.read_cache_max_bytes > 0 {
        Some(Arc::new(
            DiskReadCache::open(
                data_dir.join("cache/ranges"),
                cfg.storage.read_cache_max_bytes,
            )
            .context("failed to open distributed disk read cache")?,
        ))
    } else {
        None
    };
    let policy = cfg.build_placement_policy();
    Ok(Some(Arc::new(DistributedStorage::new(
        Some(local),
        peers,
        r2_backend,
        cache,
        policy,
    ))))
}

pub fn build_codecs(
    data_dir: Option<&Path>,
    still_quality: u8,
    active_dict: Option<DictId>,
) -> Result<(Codecs, Option<Arc<DictStore>>)> {
    let mut codecs = Codecs::default();
    let dict_store = if let Some(dir) = data_dir {
        let dicts_dir = dir.join("dicts");
        let dicts = Arc::new(
            DictStore::open(&dicts_dir, DEFAULT_DICT_CACHE)
                .with_context(|| format!("failed to open {}", dicts_dir.display()))?,
        );
        let photo2 = Photo2::open_or_cache_zstd(&dicts_dir.join("photo-2.zst"))
            .unwrap_or_else(|_| Photo2::new());
        codec::register_with_dicts(&mut codecs, Arc::clone(&dicts), active_dict, photo2)
            .context("failed to register exact codecs")?;
        Some(dicts)
    } else {
        codec::register(&mut codecs).context("failed to register exact codecs")?;
        None
    };
    let quality = Quality::new(still_quality)
        .ok_or_else(|| anyhow!("invalid still quality {still_quality}"))?;
    media::register(&mut codecs, quality).context("failed to register close codecs")?;
    Ok((codecs, dict_store))
}

pub fn register_active_dict(
    store: &Store,
    data_dir: &Path,
    dict_id: DictId,
    distributed: Option<&Arc<DistributedStorage>>,
    runtime: Option<&tokio::runtime::Handle>,
) -> Result<()> {
    let rel_path = format!("dicts/{}", dict_id.filename());
    let abs_path = data_dir.join(&rel_path);
    let existing = store
        .manifest()
        .live_dicts()
        .context("failed to read manifest dicts")?
        .into_iter()
        .find(|d| d.dict_id == dict_id.0);

    if !abs_path.exists() {
        if existing.is_some() {
            return Ok(());
        }
        return Err(anyhow!(
            "active chat-2 dictionary {dict_id} not found at {}",
            abs_path.display()
        ));
    }

    let (size_bytes, sha256) = hash_file_path_streaming(&abs_path)
        .with_context(|| format!("failed to hash {}", abs_path.display()))?;
    if sha256[..8] != dict_id.0 {
        return Err(anyhow!(
            "active chat-2 dictionary {dict_id} checksum mismatch at {}",
            abs_path.display()
        ));
    }

    let mut replicas = existing.as_ref().map_or(0, |d| d.replicas) | REPLICA_BIT_LOCAL;
    let mut needs_commit = existing.as_ref().is_none_or(|d| {
        d.rel_path != rel_path
            || d.size_bytes != size_bytes
            || d.sha256 != sha256
            || (d.replicas & REPLICA_BIT_LOCAL) == 0
    });

    if (replicas & !REPLICA_BIT_LOCAL) == 0
        && let (Some(dist), Some(rt)) = (distributed, runtime)
    {
        let remote_mask =
            replicate_dict_object(dist, rt, &rel_path, &abs_path, size_bytes, sha256)?;
        let updated = replicas | remote_mask;
        if updated != replicas {
            replicas = updated;
            needs_commit = true;
        }
    }

    if needs_commit {
        let created_at_ms = existing
            .as_ref()
            .map_or_else(now_epoch_ms, |d| d.created_at_ms);
        let meta = DictMeta {
            dict_id: dict_id.0,
            rel_path,
            size_bytes,
            sha256,
            replicas,
            created_at_ms,
        };
        store
            .manifest()
            .commit_dict(store.writer_epoch(), &meta)
            .context("failed to register active chat-2 dictionary in manifest")?;
    }
    Ok(())
}

fn replicate_dict_object(
    dist: &Arc<DistributedStorage>,
    rt: &tokio::runtime::Handle,
    rel_path: &str,
    abs_path: &Path,
    size_bytes: u64,
    sha256: [u8; 32],
) -> Result<u64> {
    let key =
        ObjectKey::try_from(rel_path).map_err(|err| anyhow!("invalid dict object key: {err}"))?;
    let storage = Arc::clone(dist);
    let path = abs_path.to_path_buf();
    let report = run_ops_async(rt, async move {
        storage
            .put_file_immutable(&key, &path, size_bytes, sha256)
            .await
    })?
    .context("failed to replicate active chat-2 dictionary")?;
    Ok(report.replica_mask)
}

#[allow(clippy::too_many_lines)]
pub fn verify_data_dir(data_dir: &Path) -> Result<VerifyReport> {
    let _lock = DataDirLock::acquire(data_dir)?;
    let (codecs, _) = build_codecs(Some(data_dir), 55, None)?;
    let codecs = Arc::new(codecs);
    let manifest_path = data_dir.join("manifest.db");
    if !manifest_path.exists() {
        return Err(anyhow!(
            "manifest database not found at {}",
            manifest_path.display()
        ));
    }
    let manifest = ManifestDb::open(&manifest_path, store::PartitionSpec::default(), 1)
        .with_context(|| format!("failed to open {}", manifest_path.display()))?;
    let mut report = VerifyReport::default();

    for seg in manifest.live_segments()? {
        let abs = data_dir.join(&seg.rel_path);
        if seg.replicas & REPLICA_BIT_LOCAL == 0 && !abs.exists() {
            continue;
        }
        match hash_file_path_streaming(&abs) {
            Ok((size, sha)) => {
                if size != seg.size_bytes {
                    report.errors.push(format!(
                        "segment {} size mismatch: expected {}, got {size}",
                        seg.rel_path, seg.size_bytes
                    ));
                } else if sha != seg.sha256 {
                    report
                        .errors
                        .push(format!("segment {} sha256 mismatch", seg.rel_path));
                } else if let Err(err) =
                    SegmentReader::open_with_size(&abs, seg.size_bytes, Arc::clone(&codecs))
                {
                    report
                        .errors
                        .push(format!("segment {} corrupt index: {err}", seg.rel_path));
                } else {
                    report.segments_verified += 1;
                }
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("segment {} unreadable: {err}", seg.rel_path));
            }
        }
    }

    for pack in manifest.live_packs()? {
        let abs = data_dir.join(&pack.rel_path);
        if pack.replicas & REPLICA_BIT_LOCAL == 0 && !abs.exists() {
            continue;
        }
        match hash_file_path_streaming(&abs) {
            Ok((size, sha)) => {
                if size != pack.size_bytes {
                    report.errors.push(format!(
                        "pack {} size mismatch: expected {}, got {size}",
                        pack.rel_path, pack.size_bytes
                    ));
                } else if sha != pack.sha256 {
                    report
                        .errors
                        .push(format!("pack {} sha256 mismatch", pack.rel_path));
                } else if let Err(err) = read_sealed_pack_footer(&abs) {
                    report
                        .errors
                        .push(format!("pack {} corrupt footer: {err}", pack.rel_path));
                } else {
                    report.packs_verified += 1;
                }
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("pack {} unreadable: {err}", pack.rel_path));
            }
        }
    }

    let index_dir = data_dir.join("files/index");
    if index_dir.exists() {
        for sub in fs::read_dir(&index_dir)? {
            let sub_path = sub?.path();
            if !sub_path.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&sub_path)? {
                let path = entry?.path();
                if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("idx"))
                {
                    match ShardTableReader::open(&path, 0).and_then(|r| r.verify_crc()) {
                        Ok(()) => report.shards_verified += 1,
                        Err(err) => {
                            report
                                .errors
                                .push(format!("shard {} corrupt: {err}", path.display()));
                        }
                    }
                }
            }
        }
    }

    for dict in manifest.live_dicts()? {
        let abs = data_dir.join(&dict.rel_path);
        if dict.replicas & REPLICA_BIT_LOCAL == 0 && !abs.exists() {
            continue;
        }
        match hash_file_path_streaming(&abs) {
            Ok((size, sha)) => {
                if size != dict.size_bytes || sha != dict.sha256 {
                    report
                        .errors
                        .push(format!("dict {} checksum or size mismatch", dict.rel_path));
                } else {
                    report.dicts_verified += 1;
                }
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("dict {} unreadable: {err}", dict.rel_path));
            }
        }
    }

    Ok(report)
}

pub fn export_snapshot(data_dir: &Path, output: &Path) -> Result<ManifestSnapshot> {
    let manifest = ManifestDb::open(
        &data_dir.join("manifest.db"),
        store::PartitionSpec::default(),
        1,
    )
    .context("failed to open manifest database")?;
    let snapshot = manifest.snapshot().context("failed to snapshot manifest")?;
    let json = serde_json::to_vec_pretty(&snapshot).context("failed to serialize snapshot")?;
    write_file_atomic(output, &json)?;
    Ok(snapshot)
}

#[allow(clippy::too_many_lines)]
pub async fn restore_from_snapshot(
    snapshot_path: &Path,
    target_dir: &Path,
    source_backend: Arc<dyn ObjectBackend>,
    force: bool,
) -> Result<RestoreReport> {
    let raw = fs::read(snapshot_path)
        .with_context(|| format!("failed to read snapshot {}", snapshot_path.display()))?;
    let snapshot: ManifestSnapshot =
        serde_json::from_slice(&raw).context("failed to parse manifest snapshot json")?;

    let _lock = DataDirLock::acquire(target_dir)?;
    let manifest_path = target_dir.join("manifest.db");
    if manifest_path.exists() {
        if !force {
            return Err(anyhow!(
                "refusing to restore into existing manifest {} without --force",
                manifest_path.display()
            ));
        }
        let _ = fs::remove_file(&manifest_path);
        let _ = fs::remove_file(target_dir.join("manifest.db-wal"));
        let _ = fs::remove_file(target_dir.join("manifest.db-shm"));
    }

    let manifest = Arc::new(
        ManifestDb::open(&manifest_path, snapshot.partition, snapshot.epoch.max(1))
            .context("failed to initialize restored manifest")?,
    );
    let epoch = manifest.epoch()?;
    let mut report = RestoreReport::default();
    let (codecs, _) = build_codecs(Some(target_dir), 55, None)?;
    let codecs = Arc::new(codecs);

    for dict in &snapshot.dicts {
        let key = ObjectKey::try_from(dict.rel_path.as_str())
            .map_err(|err| anyhow!("invalid dict key: {err}"))?;
        let (bytes, _) = source_backend
            .get_all(&key)
            .await
            .with_context(|| format!("failed to fetch dict {}", dict.rel_path))?;
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if actual != dict.sha256 {
            return Err(anyhow!(
                "dict {} sha256 mismatch during restore",
                dict.rel_path
            ));
        }
        write_file_atomic(&target_dir.join(&dict.rel_path), &bytes)?;
        let mut restored_dict = dict.clone();
        restored_dict.replicas |= REPLICA_BIT_LOCAL;
        manifest.commit_dict(epoch, &restored_dict)?;
        report.dicts_restored += 1;
    }

    let mut seg_refs = Vec::with_capacity(snapshot.segments.len());
    for seg in &snapshot.segments {
        let key = ObjectKey::try_from(seg.rel_path.as_str())
            .map_err(|err| anyhow!("invalid segment key: {err}"))?;
        let (bytes, _) = source_backend
            .get_all(&key)
            .await
            .with_context(|| format!("failed to fetch segment {}", seg.rel_path))?;
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if actual != seg.sha256 {
            return Err(anyhow!(
                "segment {} sha256 mismatch during restore",
                seg.rel_path
            ));
        }
        let abs = target_dir.join(&seg.rel_path);
        write_file_atomic(&abs, &bytes)?;
        let reader = SegmentReader::open_with_size(&abs, seg.size_bytes, Arc::clone(&codecs))
            .with_context(|| format!("failed to validate restored segment {}", seg.rel_path))?;
        let filter_blob = reader.filter().encode();
        let mut restored_seg = seg.clone();
        restored_seg.replicas |= REPLICA_BIT_LOCAL;
        seg_refs.push((restored_seg, filter_blob));
        report.segments_restored += 1;
    }
    if !seg_refs.is_empty() {
        let add_slice: Vec<(&store::SegmentMeta, &[u8])> =
            seg_refs.iter().map(|(m, b)| (m, b.as_slice())).collect();
        manifest.commit_compaction(epoch, &[], &add_slice)?;
    }

    for pack in &snapshot.packs {
        let key = ObjectKey::try_from(pack.rel_path.as_str())
            .map_err(|err| anyhow!("invalid pack key: {err}"))?;
        let (bytes, _) = source_backend
            .get_all(&key)
            .await
            .with_context(|| format!("failed to fetch pack {}", pack.rel_path))?;
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if actual != pack.sha256 {
            return Err(anyhow!(
                "pack {} sha256 mismatch during restore",
                pack.rel_path
            ));
        }
        let abs = target_dir.join(&pack.rel_path);
        write_file_atomic(&abs, &bytes)?;
        let _ = read_sealed_pack_footer(&abs)
            .with_context(|| format!("failed to validate restored pack {}", pack.rel_path))?;
        report.packs_restored += 1;
    }

    let _files = FileStore::open_with_manifest(
        FileStoreConfig::new(target_dir),
        codecs,
        Arc::clone(&manifest),
    )
    .context("failed to rebuild pack shard indices during restore")?;
    Ok(report)
}

pub fn train_dict_hardened(
    input: &Path,
    output: &Path,
    max_phrases: usize,
) -> Result<(DictId, usize, usize)> {
    let mut buffers = Vec::new();
    let mut total_bytes = 0usize;
    collect_samples_bounded(input, 0, &mut buffers, &mut total_bytes)?;
    if buffers.is_empty() {
        return Err(anyhow!("no sample bytes found under {}", input.display()));
    }
    let slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    let config = TrainConfig {
        max_phrases,
        ..TrainConfig::default()
    };
    let bytes = train_chat_dict(&slices, &config).context("failed to train chat-2 dictionary")?;
    let id = DictId::of(&bytes);
    write_file_atomic(output, &bytes)?;
    Ok((id, bytes.len(), buffers.len()))
}

fn collect_samples_bounded(
    path: &Path,
    depth: usize,
    out: &mut Vec<Vec<u8>>,
    total_bytes: &mut usize,
) -> Result<()> {
    if depth > MAX_SAMPLE_DEPTH {
        return Err(anyhow!(
            "sample directory depth exceeded limit ({MAX_SAMPLE_DEPTH}) at {}",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        if out.len() >= MAX_SAMPLE_FILES {
            return Ok(());
        }
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if total_bytes.saturating_add(file_len) > MAX_SAMPLE_BYTES {
            return Ok(());
        }
        let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        if !bytes.is_empty() {
            *total_bytes = total_bytes.saturating_add(bytes.len());
            out.push(bytes);
        }
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in
            fs::read_dir(path).with_context(|| format!("failed to read {}", path.display()))?
        {
            entries.push(entry?.path());
        }
        entries.sort();
        for entry in entries {
            if out.len() >= MAX_SAMPLE_FILES || *total_bytes >= MAX_SAMPLE_BYTES {
                break;
            }
            collect_samples_bounded(&entry, depth + 1, out, total_bytes)?;
        }
    }
    Ok(())
}

pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let pid = std::process::id();
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{stem}.{pid}.{seq}.tmp"));
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to write {}", tmp.display()));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to rename {}", path.display()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn run_ops_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> io::Result<T>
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
                .map_err(|_| io::Error::other("ops async bridge panicked"))
        });
    }
    Ok(handle.block_on(fut))
}
