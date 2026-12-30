use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
#[cfg(feature = "mesh")]
use bus::NodeSecret;
#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
use codec::DictFetcher;
#[cfg(feature = "chat-codecs")]
use codec::{DictId, DictStore, TrainConfig, train_chat_dict};
use kernel::{Codecs, NodeId};
use sha2::{Digest, Sha256};
#[cfg(feature = "mesh")]
use store::{
    CloudflareR2Backend, DiskReadCache, DistributedStorage, LocalFsBackend, LocalObjectHandler,
    ObjectBackend, ObjectKey,
};
#[cfg(feature = "chat-codecs")]
use store::{DictMeta, Store};
#[cfg(feature = "files")]
use store::{FileStore, FileStoreConfig, ShardTableReader, read_sealed_pack_footer};
use store::{
    ManifestDb, ManifestSnapshot, REPLICA_BIT_LOCAL, SegmentReader, hash_file_path_streaming,
};

#[cfg(feature = "mesh")]
use crate::config::NodeConfig;

const SNAPSHOT_DICT_PREFIX: &str = "dicts/";
const SNAPSHOT_BLOCK_PREFIX: &str = "blocks/";
const SNAPSHOT_PACK_PREFIX: &str = "files/packs/";

#[cfg(feature = "mesh")]
pub const ALLOWED_OBJECT_PREFIXES: &[&str] = &[
    SNAPSHOT_BLOCK_PREFIX,
    SNAPSHOT_PACK_PREFIX,
    SNAPSHOT_DICT_PREFIX,
];

const MAX_SNAPSHOT_REL_PATH_BYTES: usize = 512;
#[cfg(feature = "chat-codecs")]
const DEFAULT_DICT_CACHE: usize = 32;
#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
const DICT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "chat-codecs")]
const MAX_SAMPLE_DEPTH: usize = 16;
#[cfg(feature = "chat-codecs")]
const MAX_SAMPLE_FILES: usize = 50_000;
#[cfg(feature = "chat-codecs")]
const MAX_SAMPLE_BYTES: usize = 256 << 20;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct DataDirLock {
    file: File,
    path: PathBuf,
}

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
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
                "data directory {} is locked by a running enola server; omit --data or pass --url http://127.0.0.1:8080",
                data_dir.display()
            )
        })?;
        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.sync_all();
        Ok(Self {
            file,
            path: lock_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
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

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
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

/// Loads or creates a persistent 16-byte local [`NodeId`] in `data_dir/node.id` without
/// generating a mesh keypair, or returns a deterministic local ID for in-memory runs.
pub fn load_or_create_local_node_id(data_dir: Option<&Path>) -> Result<NodeId> {
    let Some(dir) = data_dir else {
        return Ok(NodeId::from_public_key(b"enola-local"));
    };
    fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
    let id_path = dir.join("node.id");
    match fs::read(&id_path) {
        Ok(raw) => return parse_local_node_id(&id_path, raw),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", id_path.display()));
        }
    }

    let bytes = generate_local_node_id_bytes(dir);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&id_path)
    {
        Ok(mut file) => {
            if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                let _ = fs::remove_file(&id_path);
                return Err(err).with_context(|| format!("failed to write {}", id_path.display()));
            }
            sync_parent_dir(&id_path);
            Ok(NodeId::from(bytes))
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let raw = fs::read(&id_path)
                .with_context(|| format!("failed to read {}", id_path.display()))?;
            parse_local_node_id(&id_path, raw)
        }
        Err(err) => Err(err).with_context(|| format!("failed to create {}", id_path.display())),
    }
}

fn parse_local_node_id(id_path: &Path, raw: Vec<u8>) -> Result<NodeId> {
    let bytes: [u8; 16] = raw.try_into().map_err(|_| {
        anyhow!(
            "corrupt local node id {}: expected 16 bytes",
            id_path.display()
        )
    })?;
    Ok(NodeId::from(bytes))
}

fn generate_local_node_id_bytes(dir: &Path) -> [u8; 16] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mut hasher = Sha256::new();
    hasher.update(b"enola-local-node-id-v1");
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(dir.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes
}

#[cfg(feature = "mesh")]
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

#[cfg(feature = "mesh")]
pub fn build_distributed_storage(
    cfg: &NodeConfig,
    data_dir: &Path,
    secret: Option<&Arc<NodeSecret>>,
) -> Result<Option<Arc<DistributedStorage>>> {
    let peers = if cfg.cluster.storage_peers.is_empty() {
        Vec::new()
    } else {
        let sec = secret.ok_or_else(|| {
            anyhow!("node key is required when cluster.storagePeers is configured")
        })?;
        cfg.build_peer_targets(sec)
    };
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

/// Registers available exact codecs for the current build configuration.
pub fn build_codecs(data_dir: Option<&Path>) -> Result<Codecs> {
    #[cfg(feature = "chat-codecs")]
    {
        build_codecs_with_dicts(data_dir, None).map(|(codecs, _)| codecs)
    }
    #[cfg(not(feature = "chat-codecs"))]
    {
        let _ = data_dir;
        let mut codecs = Codecs::default();
        codec::register(&mut codecs).context("failed to register exact codecs")?;
        Ok(codecs)
    }
}

#[cfg(feature = "chat-codecs")]
pub fn build_codecs_with_dicts(
    data_dir: Option<&Path>,
    active_dict: Option<DictId>,
) -> Result<(Codecs, Option<Arc<DictStore>>)> {
    let mut codecs = Codecs::default();
    let dict_store = if let Some(dir) = data_dir {
        let dicts_dir = dir.join("dicts");
        let dicts = Arc::new(
            DictStore::open(&dicts_dir, DEFAULT_DICT_CACHE)
                .with_context(|| format!("failed to open {}", dicts_dir.display()))?,
        );
        codec::register_with_dicts(&mut codecs, Arc::clone(&dicts), active_dict)
            .context("failed to register exact codecs")?;
        Some(dicts)
    } else {
        codec::register(&mut codecs).context("failed to register exact codecs")?;
        None
    };
    Ok((codecs, dict_store))
}

#[cfg(feature = "chat-codecs")]
pub fn register_active_dict(store: &Store, data_dir: &Path, dict_id: DictId) -> Result<()> {
    register_active_dict_inner(
        store,
        data_dir,
        dict_id,
        #[cfg(feature = "mesh")]
        None,
        #[cfg(feature = "mesh")]
        None,
    )
}

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
pub fn register_active_dict_distributed(
    store: &Store,
    data_dir: &Path,
    dict_id: DictId,
    distributed: Option<&Arc<DistributedStorage>>,
    runtime: Option<&tokio::runtime::Handle>,
) -> Result<()> {
    register_active_dict_inner(store, data_dir, dict_id, distributed, runtime)
}

#[cfg(feature = "chat-codecs")]
fn register_active_dict_inner(
    store: &Store,
    data_dir: &Path,
    dict_id: DictId,
    #[cfg(feature = "mesh")] distributed: Option<&Arc<DistributedStorage>>,
    #[cfg(feature = "mesh")] runtime: Option<&tokio::runtime::Handle>,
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

    #[cfg_attr(not(feature = "mesh"), allow(unused_mut))]
    let mut replicas = existing.as_ref().map_or(0, |d| d.replicas) | REPLICA_BIT_LOCAL;
    #[cfg_attr(not(feature = "mesh"), allow(unused_mut))]
    let mut needs_commit = existing.as_ref().is_none_or(|d| {
        d.rel_path != rel_path
            || d.size_bytes != size_bytes
            || d.sha256 != sha256
            || (d.replicas & REPLICA_BIT_LOCAL) == 0
    });

    #[cfg(feature = "mesh")]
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

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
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
    let codecs = Arc::new(build_codecs(Some(data_dir))?);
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
                } else {
                    #[cfg(feature = "files")]
                    if let Err(err) = read_sealed_pack_footer(&abs) {
                        report
                            .errors
                            .push(format!("pack {} corrupt footer: {err}", pack.rel_path));
                        continue;
                    }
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

    #[cfg(feature = "files")]
    {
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

/// Validates a snapshot relative path against traversal, prefix escape, drive prefixes, and control bytes.
pub fn validate_snapshot_rel_path(rel_path: &str, expected_prefix: &str) -> Result<()> {
    if !matches!(
        expected_prefix,
        SNAPSHOT_DICT_PREFIX | SNAPSHOT_BLOCK_PREFIX | SNAPSHOT_PACK_PREFIX
    ) {
        return Err(anyhow!("unsupported snapshot prefix {expected_prefix:?}"));
    }
    if rel_path.is_empty() || rel_path.len() > MAX_SNAPSHOT_REL_PATH_BYTES {
        return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
    }
    if rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains("//")
        || rel_path.contains('\\')
    {
        return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
    }
    if rel_path.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
    }
    let mut segments = rel_path.split('/');
    let Some(first_seg) = segments.next() else {
        return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
    };
    if first_seg.is_empty() || first_seg == "." || first_seg == ".." || first_seg.contains(':') {
        return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
    }
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
        }
    }
    if !rel_path.starts_with(expected_prefix) || rel_path.len() <= expected_prefix.len() {
        return Err(anyhow!(
            "snapshot relative path {rel_path:?} must stay under {expected_prefix:?}"
        ));
    }
    let path = Path::new(rel_path);
    if path.components().next().is_none()
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(anyhow!("invalid snapshot relative path {rel_path:?}"));
    }
    Ok(())
}

fn validate_snapshot_paths(snapshot: &ManifestSnapshot) -> Result<()> {
    for dict in &snapshot.dicts {
        validate_snapshot_rel_path(&dict.rel_path, SNAPSHOT_DICT_PREFIX)?;
    }
    for seg in &snapshot.segments {
        validate_snapshot_rel_path(&seg.rel_path, SNAPSHOT_BLOCK_PREFIX)?;
    }
    for pack in &snapshot.packs {
        validate_snapshot_rel_path(&pack.rel_path, SNAPSHOT_PACK_PREFIX)?;
    }
    Ok(())
}

fn ensure_no_symlink_under(root: &Path, path: &Path) -> Result<()> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| anyhow!("path {} escapes root {}", path.display(), root.display()))?;
    let mut cur = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(seg) = component else {
            return Err(anyhow!(
                "non-normal path component under {}: {}",
                root.display(),
                path.display()
            ));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(anyhow!("refusing to traverse symlink at {}", cur.display()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| format!("failed to inspect {}", cur.display()));
            }
        }
    }
    Ok(())
}

fn create_dir_all_no_symlink(root: &Path, dir: &Path) -> Result<()> {
    let rel = dir.strip_prefix(root).map_err(|_| {
        anyhow!(
            "directory {} escapes root {}",
            dir.display(),
            root.display()
        )
    })?;
    let mut cur = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(seg) = component else {
            return Err(anyhow!(
                "non-normal directory component under {}: {}",
                root.display(),
                dir.display()
            ));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(anyhow!(
                        "refusing to traverse symlink directory {}",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(anyhow!("expected directory at {}", cur.display()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)
                        .with_context(|| format!("failed to inspect {}", cur.display()))?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(anyhow!(
                            "refusing to use non-directory or symlink at {}",
                            cur.display()
                        ));
                    }
                }
                Err(create_err) => {
                    return Err(create_err)
                        .with_context(|| format!("failed to create {}", cur.display()));
                }
            },
            Err(err) => {
                return Err(err).with_context(|| format!("failed to inspect {}", cur.display()));
            }
        }
    }
    Ok(())
}

fn read_regular_file_under(root: &Path, rel_path: &str) -> Result<Vec<u8>> {
    let abs = root.join(rel_path);
    ensure_no_symlink_under(root, &abs)?;
    let meta = fs::symlink_metadata(&abs)
        .with_context(|| format!("failed to inspect {}", abs.display()))?;
    if !meta.file_type().is_file() {
        return Err(anyhow!(
            "refusing to read non-regular file {}",
            abs.display()
        ));
    }
    let mut file = File::open(&abs).with_context(|| format!("failed to open {}", abs.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("failed to stat {}", abs.display()))?
        .file_type()
        .is_file()
    {
        return Err(anyhow!(
            "refusing to read non-regular file {}",
            abs.display()
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", abs.display()))?;
    Ok(bytes)
}

fn write_file_atomic_under(root: &Path, rel_path: &str, bytes: &[u8]) -> Result<PathBuf> {
    let abs = root.join(rel_path);
    if let Some(parent) = abs.parent() {
        create_dir_all_no_symlink(root, parent)?;
    }
    ensure_no_symlink_under(root, &abs)?;
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && meta.file_type().is_dir()
    {
        return Err(anyhow!("refusing to overwrite directory {}", abs.display()));
    }
    write_file_atomic(&abs, bytes)?;
    Ok(abs)
}

fn prepare_restore_target(target_dir: &Path, force: bool) -> Result<PathBuf> {
    let manifest_path = target_dir.join("manifest.db");
    for rel in [
        "manifest.db",
        "manifest.db-wal",
        "manifest.db-shm",
        "dicts",
        "blocks",
        "files",
        "files/packs",
        "files/index",
    ] {
        ensure_no_symlink_under(target_dir, &target_dir.join(rel))?;
    }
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
    Ok(manifest_path)
}

/// Restores a manifest snapshot synchronously from a local backup directory.
#[allow(clippy::too_many_lines)]
pub fn restore_from_dir(
    snapshot_path: &Path,
    target_dir: &Path,
    source_dir: &Path,
    force: bool,
) -> Result<RestoreReport> {
    let raw = fs::read(snapshot_path)
        .with_context(|| format!("failed to read snapshot {}", snapshot_path.display()))?;
    let snapshot: ManifestSnapshot =
        serde_json::from_slice(&raw).context("failed to parse manifest snapshot json")?;
    validate_snapshot_paths(&snapshot)?;

    #[cfg(not(feature = "files"))]
    if !snapshot.packs.is_empty() {
        return Err(anyhow!(
            "snapshot contains {} file pack(s); rebuild enola with --features files to restore packs",
            snapshot.packs.len()
        ));
    }

    let _lock = DataDirLock::acquire(target_dir)?;
    let manifest_path = prepare_restore_target(target_dir, force)?;

    let manifest = Arc::new(
        ManifestDb::open(&manifest_path, snapshot.partition, snapshot.epoch.max(1))
            .context("failed to initialize restored manifest")?,
    );
    let epoch = manifest.epoch()?;
    let mut report = RestoreReport::default();
    let codecs = Arc::new(build_codecs(Some(target_dir))?);

    for dict in &snapshot.dicts {
        let bytes = read_regular_file_under(source_dir, &dict.rel_path)
            .with_context(|| format!("failed to read dict {}", dict.rel_path))?;
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if actual != dict.sha256 {
            return Err(anyhow!(
                "dict {} sha256 mismatch during restore",
                dict.rel_path
            ));
        }
        write_file_atomic_under(target_dir, &dict.rel_path, &bytes)?;
        let mut restored_dict = dict.clone();
        restored_dict.replicas |= REPLICA_BIT_LOCAL;
        manifest.commit_dict(epoch, &restored_dict)?;
        report.dicts_restored += 1;
    }

    let mut seg_refs = Vec::with_capacity(snapshot.segments.len());
    for seg in &snapshot.segments {
        let bytes = read_regular_file_under(source_dir, &seg.rel_path)
            .with_context(|| format!("failed to read segment {}", seg.rel_path))?;
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if actual != seg.sha256 {
            return Err(anyhow!(
                "segment {} sha256 mismatch during restore",
                seg.rel_path
            ));
        }
        let abs = write_file_atomic_under(target_dir, &seg.rel_path, &bytes)?;
        let reader = SegmentReader::open_with_size(&abs, seg.size_bytes, Arc::clone(&codecs))
            .with_context(|| format!("failed to validate restored segment {}", seg.rel_path))?;
        let filter_blob = reader
            .filter()
            .with_context(|| format!("failed to load filter for segment {}", seg.rel_path))?
            .encode();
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

    #[cfg(feature = "files")]
    if !snapshot.packs.is_empty() {
        for pack in &snapshot.packs {
            let bytes = read_regular_file_under(source_dir, &pack.rel_path)
                .with_context(|| format!("failed to read pack {}", pack.rel_path))?;
            let actual: [u8; 32] = Sha256::digest(&bytes).into();
            if actual != pack.sha256 {
                return Err(anyhow!(
                    "pack {} sha256 mismatch during restore",
                    pack.rel_path
                ));
            }
            let abs = write_file_atomic_under(target_dir, &pack.rel_path, &bytes)?;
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
    }

    Ok(report)
}

#[cfg(feature = "mesh")]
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
    validate_snapshot_paths(&snapshot)?;

    let _lock = DataDirLock::acquire(target_dir)?;
    let manifest_path = prepare_restore_target(target_dir, force)?;

    let manifest = Arc::new(
        ManifestDb::open(&manifest_path, snapshot.partition, snapshot.epoch.max(1))
            .context("failed to initialize restored manifest")?,
    );
    let epoch = manifest.epoch()?;
    let mut report = RestoreReport::default();
    let codecs = Arc::new(build_codecs(Some(target_dir))?);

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
        write_file_atomic_under(target_dir, &dict.rel_path, &bytes)?;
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
        let abs = write_file_atomic_under(target_dir, &seg.rel_path, &bytes)?;
        let reader = SegmentReader::open_with_size(&abs, seg.size_bytes, Arc::clone(&codecs))
            .with_context(|| format!("failed to validate restored segment {}", seg.rel_path))?;
        let filter_blob = reader
            .filter()
            .with_context(|| format!("failed to load filter for segment {}", seg.rel_path))?
            .encode();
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
        let abs = write_file_atomic_under(target_dir, &pack.rel_path, &bytes)?;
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

#[cfg(feature = "chat-codecs")]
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

#[cfg(feature = "chat-codecs")]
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
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(anyhow!(
                "refusing to write atomically to symlink {}",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }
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
    sync_parent_dir(path);
    Ok(())
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(feature = "chat-codecs")]
fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
fn run_ops_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> io::Result<T>
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(current) if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| handle.block_on(fut)))
        }
        Ok(current)
            if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
                && current.id() == handle.id() =>
        {
            Err(io::Error::other(
                "sync storage bridge cannot run directly on a current_thread tokio runtime; use spawn_blocking or a multi_thread runtime",
            ))
        }
        Ok(_) => {
            let h = handle.clone();
            std::thread::scope(|scope| {
                scope
                    .spawn(move || h.block_on(fut))
                    .join()
                    .map_err(|_| io::Error::other("ops async bridge panicked"))
            })
        }
        Err(_) => Ok(handle.block_on(fut)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_rel_path_validation_enforces_prefix_and_rejects_traversal() {
        assert!(validate_snapshot_rel_path("blocks/L2/b0a/00000001.eblk", "blocks/").is_ok());
        assert!(validate_snapshot_rel_path("dicts/0123456789abcdef.dict", "dicts/").is_ok());
        assert!(
            validate_snapshot_rel_path("files/packs/p0000000000000001.pack", "files/packs/")
                .is_ok()
        );

        for (bad, prefix) in [
            ("", "blocks/"),
            ("/etc/passwd", "blocks/"),
            ("blocks/", "blocks/"),
            ("dicts/", "dicts/"),
            ("files/packs/", "files/packs/"),
            ("blocks//L0/1.eblk", "blocks/"),
            ("blocks\\L0\\1.eblk", "blocks/"),
            (".", "blocks/"),
            ("..", "blocks/"),
            ("./blocks/1.eblk", "blocks/"),
            ("blocks/./1.eblk", "blocks/"),
            ("blocks/../secret", "blocks/"),
            ("blocks/../../etc/passwd", "blocks/"),
            ("blocks/1.eblk\0extra", "blocks/"),
            ("blocks/\n1.eblk", "blocks/"),
            ("LOCK", "dicts/"),
            ("manifest.db", "dicts/"),
            ("node.id", "dicts/"),
            ("C:/evil", "dicts/"),
            ("C:foo", "dicts/"),
            ("dicts/0123456789abcdef.dict", "blocks/"),
            ("blocks/L0/00000001.eblk", "dicts/"),
            ("files/packs/p1.pack", "blocks/"),
            ("dicts/a.dict", "other/"),
        ] {
            assert!(
                validate_snapshot_rel_path(bad, prefix).is_err(),
                "{bad:?} under {prefix:?}"
            );
        }
        let oversized = format!("blocks/{}", "a".repeat(MAX_SNAPSHOT_REL_PATH_BYTES));
        assert!(validate_snapshot_rel_path(&oversized, "blocks/").is_err());
    }

    #[test]
    fn local_node_id_persists_non_destructively_without_creating_node_key() {
        let ephemeral = load_or_create_local_node_id(None).unwrap();
        assert_eq!(ephemeral, NodeId::from_public_key(b"enola-local"));

        let dir = tempfile::tempdir().unwrap();
        let first = load_or_create_local_node_id(Some(dir.path())).unwrap();
        let second = load_or_create_local_node_id(Some(dir.path())).unwrap();
        assert_eq!(first, second);
        assert!(dir.path().join("node.id").exists());
        assert!(!dir.path().join("node.key").exists());

        let preset = [0x42u8; 16];
        fs::write(dir.path().join("node.id"), preset).unwrap();
        let loaded = load_or_create_local_node_id(Some(dir.path())).unwrap();
        assert_eq!(loaded, NodeId::from(preset));
        assert_eq!(fs::read(dir.path().join("node.id")).unwrap(), preset);

        fs::write(dir.path().join("node.id"), b"short").unwrap();
        assert!(load_or_create_local_node_id(Some(dir.path())).is_err());
        assert_eq!(fs::read(dir.path().join("node.id")).unwrap(), b"short");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_guards_reject_symlink_targets_and_ancestors() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.txt");
        fs::write(&outside_file, b"outside").unwrap();

        std::os::unix::fs::symlink(&outside_file, root.path().join("link.txt")).unwrap();
        assert!(write_file_atomic(&root.path().join("link.txt"), b"overwrite").is_err());
        assert_eq!(fs::read(&outside_file).unwrap(), b"outside");

        std::os::unix::fs::symlink(outside.path(), root.path().join("blocks")).unwrap();
        assert!(
            write_file_atomic_under(root.path(), "blocks/L0/00000001.eblk", b"payload").is_err()
        );
        assert!(!outside.path().join("L0/00000001.eblk").exists());

        assert!(read_regular_file_under(root.path(), "blocks/secret.txt").is_err());
        assert!(read_regular_file_under(root.path(), "link.txt").is_err());
    }
}
