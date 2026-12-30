use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kernel::NodeId;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::index::{hash_bytes_u64, splitmix64};
use crate::manifest::{REPLICA_BIT_LOCAL, REPLICA_BIT_R2};
use crate::object::{LocalFsBackend, ObjectBackend, ObjectBackendError, ObjectKey};

const DEFAULT_HEDGE_DELAY: Duration = Duration::from_millis(50);
const DEFAULT_CACHE_MAX_BYTES: u64 = 512 << 20;
const ASYNC_REPL_RETRIES: u32 = 4;
const ASYNC_REPL_BASE_DELAY: Duration = Duration::from_millis(50);
const ASYNC_REPL_MAX_INFLIGHT: usize = 16;
const CACHE_HEADER_MAGIC: &[u8; 4] = b"ECAC";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DurabilityMode {
    LocalThenAsync,
    SyncRemote { min_replicas: usize },
}

#[derive(Debug, Clone)]
pub struct PlacementPolicy {
    pub vps_replicas: usize,
    pub use_r2: bool,
    pub durability: DurabilityMode,
    pub hedge_delay: Duration,
    pub cache_max_bytes: u64,
}

#[derive(Clone)]
pub struct PeerTarget {
    pub node_id: NodeId,
    pub weight: u32,
    pub zone: String,
    pub backend: Arc<dyn ObjectBackend>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicationReport {
    pub replica_mask: u64,
    pub local_stored: bool,
    pub remote_peers_stored: usize,
    pub r2_stored: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScrubReport {
    pub checked: usize,
    pub healthy: usize,
    pub repaired: usize,
    pub unrecoverable: usize,
}

#[derive(Default)]
struct CacheIndex {
    entries: HashMap<u64, (u64, u64, PathBuf)>,
    order: VecDeque<(u64, u64)>,
    total_bytes: u64,
    clock: u64,
}

pub struct DiskReadCache {
    dir: PathBuf,
    max_bytes: u64,
    index: Mutex<CacheIndex>,
    next_tmp: AtomicU64,
}

pub struct DistributedStorage {
    local: Option<Arc<LocalFsBackend>>,
    peers: Vec<PeerTarget>,
    r2: Option<Arc<dyn ObjectBackend>>,
    cache: Option<Arc<DiskReadCache>>,
    policy: PlacementPolicy,
    repl_tasks: Arc<AsyncMutex<JoinSet<()>>>,
    repl_sem: Arc<Semaphore>,
}

impl Default for PlacementPolicy {
    fn default() -> Self {
        Self {
            vps_replicas: 2,
            use_r2: false,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: DEFAULT_HEDGE_DELAY,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
        }
    }
}

impl DiskReadCache {
    pub fn open(dir: impl Into<PathBuf>, max_bytes: u64) -> Result<Self, ObjectBackendError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        let mut idx = CacheIndex::default();
        if let Ok(subs) = fs::read_dir(&dir) {
            for sub_entry in subs.flatten() {
                let sub_path = sub_entry.path();
                if !sub_path.is_dir() {
                    continue;
                }
                let Ok(files) = fs::read_dir(&sub_path) else {
                    continue;
                };
                for file_entry in files.flatten() {
                    let path = file_entry.path();
                    if path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                    {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if let Some((cache_id, gen_id)) = parse_cache_filename(name)
                        && let Ok(meta) = file_entry.metadata()
                    {
                        let size = meta.len();
                        idx.clock = idx.clock.max(gen_id);
                        if let Some((old_gen, old_size, old_path)) =
                            idx.entries.get(&cache_id).cloned()
                        {
                            if gen_id > old_gen {
                                idx.total_bytes = idx.total_bytes.saturating_sub(old_size);
                                let _ = fs::remove_file(old_path);
                                idx.entries.insert(cache_id, (gen_id, size, path));
                                idx.total_bytes = idx.total_bytes.saturating_add(size);
                                idx.order.push_back((cache_id, gen_id));
                            } else {
                                let _ = fs::remove_file(&path);
                            }
                        } else {
                            idx.entries.insert(cache_id, (gen_id, size, path));
                            idx.total_bytes = idx.total_bytes.saturating_add(size);
                            idx.order.push_back((cache_id, gen_id));
                        }
                    } else if path.is_file() {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
        let mut ordered: Vec<(u64, u64)> = idx.order.into_iter().collect();
        ordered.sort_unstable_by_key(|&(_, gen_id)| gen_id);
        idx.order = ordered.into();
        let cache = Self {
            dir,
            max_bytes,
            index: Mutex::new(idx),
            next_tmp: AtomicU64::new(1),
        };
        cache.evict_over_budget(None);
        Ok(cache)
    }

    pub fn get(&self, key: &ObjectKey, offset: u64, len: u32) -> Option<Vec<u8>> {
        if self.max_bytes == 0 {
            return None;
        }
        let cache_id = range_cache_id(key, offset, len);
        let path = self.index.lock().entries.get(&cache_id)?.2.clone();
        let raw = fs::read(&path).ok()?;
        decode_cache_record(&raw, key.as_str(), offset, len)
    }

    pub fn evict(&self, key: &ObjectKey, offset: u64, len: u32) {
        let cache_id = range_cache_id(key, offset, len);
        let removed = {
            let mut idx = self.index.lock();
            idx.entries.remove(&cache_id).map(|(_, size, path)| {
                idx.total_bytes = idx.total_bytes.saturating_sub(size);
                path
            })
        };
        if let Some(path) = removed {
            let _ = fs::remove_file(path);
        }
    }

    pub fn put(&self, key: &ObjectKey, offset: u64, len: u32, bytes: &[u8]) {
        let payload_size = bytes.len() as u64;
        if self.max_bytes == 0 || payload_size == 0 || payload_size > self.max_bytes {
            return;
        }
        let Some(encoded) = encode_cache_record(key.as_str(), offset, len, bytes) else {
            return;
        };
        let disk_size = encoded.len() as u64;
        if disk_size > self.max_bytes {
            return;
        }
        let cache_id = range_cache_id(key, offset, len);
        let bucket = u8::try_from(cache_id & 0xff).unwrap_or(0);
        let sub = self.dir.join(format!("{bucket:02x}"));
        if fs::create_dir_all(&sub).is_err() {
            return;
        }
        let entry_gen = {
            let mut idx = self.index.lock();
            idx.clock = idx.clock.saturating_add(1);
            idx.clock
        };
        let target = sub.join(format!("{cache_id:016x}.{entry_gen:016x}.bin"));
        let pid = std::process::id();
        let seq = self.next_tmp.fetch_add(1, Ordering::Relaxed);
        let tmp = sub.join(format!(".{cache_id:016x}.{pid}.{seq}.tmp"));
        let written = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .and_then(|mut file| file.write_all(&encoded))
            .and_then(|()| fs::rename(&tmp, &target));
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
            return;
        }
        let replaced_old = {
            let mut idx = self.index.lock();
            let old = idx.entries.insert(cache_id, (entry_gen, disk_size, target));
            if let Some((_, old_size, old_path)) = old {
                idx.total_bytes = idx.total_bytes.saturating_sub(old_size);
                idx.total_bytes = idx.total_bytes.saturating_add(disk_size);
                idx.order.push_back((cache_id, entry_gen));
                Some(old_path)
            } else {
                idx.total_bytes = idx.total_bytes.saturating_add(disk_size);
                idx.order.push_back((cache_id, entry_gen));
                None
            }
        };
        if let Some(old_path) = replaced_old {
            let _ = fs::remove_file(old_path);
        }
        self.evict_over_budget(Some((cache_id, entry_gen)));
    }

    fn evict_over_budget(&self, keep: Option<(u64, u64)>) {
        let mut to_unlink = Vec::new();
        {
            let mut idx = self.index.lock();
            while idx.total_bytes > self.max_bytes {
                let Some((oldest_id, oldest_gen)) = idx.order.pop_front() else {
                    break;
                };
                if keep == Some((oldest_id, oldest_gen)) {
                    idx.order.push_back((oldest_id, oldest_gen));
                    if idx.entries.len() <= 1 {
                        break;
                    }
                    continue;
                }
                let matches_current = idx
                    .entries
                    .get(&oldest_id)
                    .is_some_and(|(cur_gen, _, _)| *cur_gen == oldest_gen);
                if matches_current
                    && let Some((_, ev_size, ev_path)) = idx.entries.remove(&oldest_id)
                {
                    idx.total_bytes = idx.total_bytes.saturating_sub(ev_size);
                    to_unlink.push(ev_path);
                }
            }
        }
        for path in to_unlink {
            let _ = fs::remove_file(path);
        }
    }

    pub fn cached_bytes(&self) -> u64 {
        self.index.lock().total_bytes
    }
}

impl DistributedStorage {
    pub fn new(
        local: Option<Arc<LocalFsBackend>>,
        peers: Vec<PeerTarget>,
        r2: Option<Arc<dyn ObjectBackend>>,
        cache: Option<Arc<DiskReadCache>>,
        policy: PlacementPolicy,
    ) -> Self {
        Self {
            local,
            peers,
            r2,
            cache,
            policy,
            repl_tasks: Arc::new(AsyncMutex::new(JoinSet::new())),
            repl_sem: Arc::new(Semaphore::new(ASYNC_REPL_MAX_INFLIGHT)),
        }
    }

    pub fn select_peers(&self, key: &ObjectKey) -> Vec<usize> {
        select_rendezvous_peers(key, &self.peers, self.policy.vps_replicas)
    }

    pub fn local(&self) -> Option<&Arc<LocalFsBackend>> {
        self.local.as_ref()
    }

    pub fn r2(&self) -> Option<&Arc<dyn ObjectBackend>> {
        self.r2.as_ref()
    }

    pub fn cache(&self) -> Option<&Arc<DiskReadCache>> {
        self.cache.as_ref()
    }

    pub async fn drain_replication(&self) {
        let mut set = self.repl_tasks.lock().await;
        while set.join_next().await.is_some() {}
    }

    async fn spawn_async_replication_bytes(
        &self,
        key: ObjectKey,
        bytes: Arc<[u8]>,
        sha256: [u8; 32],
        targets: Vec<(u64, Arc<dyn ObjectBackend>)>,
    ) {
        let mut set = self.repl_tasks.lock().await;
        while set.try_join_next().is_some() {}
        let sem = Arc::clone(&self.repl_sem);
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            replicate_bytes_with_backoff(key, bytes, sha256, targets).await;
        });
    }

    async fn spawn_async_replication_file(
        &self,
        key: ObjectKey,
        path: PathBuf,
        size: u64,
        sha256: [u8; 32],
        targets: Vec<(u64, Arc<dyn ObjectBackend>)>,
    ) {
        let mut set = self.repl_tasks.lock().await;
        while set.try_join_next().is_some() {}
        let sem = Arc::clone(&self.repl_sem);
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            replicate_file_with_backoff(key, path, size, sha256, targets).await;
        });
    }

    pub async fn put_immutable(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ReplicationReport, ObjectBackendError> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        let mut report = ReplicationReport::default();
        if let Some(local) = &self.local {
            local.put(key, bytes, sha256).await?;
            report.local_stored = true;
            report.replica_mask |= REPLICA_BIT_LOCAL;
        }
        match self.policy.durability {
            DurabilityMode::SyncRemote { min_replicas } => {
                let remote = self.replicate_remote_targets(key, bytes, sha256).await;
                report.replica_mask |= remote.replica_mask;
                report.remote_peers_stored = remote.remote_peers_stored;
                report.r2_stored = remote.r2_stored;
                let remote_total = remote.remote_peers_stored + usize::from(remote.r2_stored);
                if remote_total < min_replicas {
                    return Err(ObjectBackendError::Unavailable(format!(
                        "sync replication reached {remote_total} of {min_replicas} required replicas"
                    )));
                }
                Ok(report)
            }
            DurabilityMode::LocalThenAsync => {
                if !report.local_stored {
                    return self.replicate_now(key, bytes, sha256).await;
                }
                let targets = self.collect_remote_targets(key);
                if !targets.is_empty() {
                    self.spawn_async_replication_bytes(
                        key.clone(),
                        Arc::from(bytes),
                        sha256,
                        targets,
                    )
                    .await;
                }
                Ok(report)
            }
        }
    }

    pub async fn put_file_immutable(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ReplicationReport, ObjectBackendError> {
        let mut report = ReplicationReport::default();
        if let Some(local) = &self.local {
            let local_target = local.root().join(key.as_str());
            if local_target != path {
                local.put_file(key, path, size, sha256).await?;
            }
            report.local_stored = true;
            report.replica_mask |= REPLICA_BIT_LOCAL;
        }
        match self.policy.durability {
            DurabilityMode::SyncRemote { min_replicas } => {
                let remote = self
                    .replicate_remote_file_targets(key, path, size, sha256)
                    .await;
                report.replica_mask |= remote.replica_mask;
                report.remote_peers_stored = remote.remote_peers_stored;
                report.r2_stored = remote.r2_stored;
                let remote_total = remote.remote_peers_stored + usize::from(remote.r2_stored);
                if remote_total < min_replicas {
                    return Err(ObjectBackendError::Unavailable(format!(
                        "sync replication reached {remote_total} of {min_replicas} required replicas"
                    )));
                }
                Ok(report)
            }
            DurabilityMode::LocalThenAsync => {
                if !report.local_stored {
                    return self.replicate_file_now(key, path, size, sha256).await;
                }
                let targets = self.collect_remote_targets(key);
                if !targets.is_empty() {
                    self.spawn_async_replication_file(
                        key.clone(),
                        path.to_path_buf(),
                        size,
                        sha256,
                        targets,
                    )
                    .await;
                }
                Ok(report)
            }
        }
    }

    pub async fn replicate_now(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ReplicationReport, ObjectBackendError> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        let mut report = ReplicationReport::default();
        if let Some(local) = &self.local {
            local.put(key, bytes, sha256).await?;
            report.local_stored = true;
            report.replica_mask |= REPLICA_BIT_LOCAL;
        }
        let remote = self.replicate_remote_targets(key, bytes, sha256).await;
        report.replica_mask |= remote.replica_mask;
        report.remote_peers_stored = remote.remote_peers_stored;
        report.r2_stored = remote.r2_stored;
        Ok(report)
    }

    pub async fn replicate_file_now(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ReplicationReport, ObjectBackendError> {
        let mut report = ReplicationReport::default();
        if let Some(local) = &self.local {
            let local_target = local.root().join(key.as_str());
            if local_target != path {
                local.put_file(key, path, size, sha256).await?;
            }
            report.local_stored = true;
            report.replica_mask |= REPLICA_BIT_LOCAL;
        }
        let remote = self
            .replicate_remote_file_targets(key, path, size, sha256)
            .await;
        report.replica_mask |= remote.replica_mask;
        report.remote_peers_stored = remote.remote_peers_stored;
        report.r2_stored = remote.r2_stored;
        Ok(report)
    }

    pub async fn verify_remote_replica(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        let mut last_err = ObjectBackendError::NotFound(key.to_string());
        let mut checked_peers = HashSet::new();
        let mut checked_r2 = false;

        for idx in self.select_peers(key) {
            checked_peers.insert(idx);
            match self.peers[idx]
                .backend
                .verify_sha256(key, expected_sha256)
                .await
            {
                Ok(_) => return Ok(peer_replica_bit(idx)),
                Err(err) => {
                    last_err = prefer_non_not_found(last_err, err);
                }
            }
        }
        if self.policy.use_r2
            && let Some(r2) = &self.r2
        {
            checked_r2 = true;
            match r2.verify_sha256(key, expected_sha256).await {
                Ok(_) => return Ok(REPLICA_BIT_R2),
                Err(err) => {
                    last_err = prefer_non_not_found(last_err, err);
                }
            }
        }
        for (idx, peer) in self.peers.iter().enumerate() {
            if !checked_peers.insert(idx) {
                continue;
            }
            match peer.backend.verify_sha256(key, expected_sha256).await {
                Ok(_) => return Ok(peer_replica_bit(idx)),
                Err(err) => {
                    last_err = prefer_non_not_found(last_err, err);
                }
            }
        }
        if !checked_r2 && let Some(r2) = &self.r2 {
            match r2.verify_sha256(key, expected_sha256).await {
                Ok(_) => return Ok(REPLICA_BIT_R2),
                Err(err) => {
                    last_err = prefer_non_not_found(last_err, err);
                }
            }
        }
        Err(last_err)
    }

    pub async fn delete_remote(&self, key: &ObjectKey) -> usize {
        let mut deleted = 0usize;
        for backend in self.ordered_remote_candidates(key) {
            if matches!(backend.delete(key).await, Ok(true)) {
                deleted += 1;
            }
        }
        deleted
    }

    pub async fn get_range_verified(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
        expected_crc32c: Option<u32>,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        self.get_range_checked(key, offset, len, move |bytes| {
            verify_optional_crc(bytes, expected_crc32c)
        })
        .await
    }

    /// Reads an object range, validating cached, local, and hedged remote replies with `check`
    /// before accepting or caching bytes in [`DiskReadCache`].
    pub async fn get_range_checked<F>(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
        check: F,
    ) -> Result<Vec<u8>, ObjectBackendError>
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        let check = Arc::new(check);
        if let Some(cache) = &self.cache
            && let Some(hit) = cache.get(key, offset, len)
        {
            if check(&hit) {
                return Ok(hit);
            }
            cache.evict(key, offset, len);
        }

        if let Some(local) = &self.local
            && let Ok(bytes) = local.get_range(key, offset, len).await
        {
            if check(&bytes) {
                return Ok(bytes);
            }
            tracing::warn!(%key, offset, len, "local replica failed validation; failing over");
        }

        let candidates = self.ordered_remote_candidates(key);
        if candidates.is_empty() {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        }

        if let Some(bytes) = self
            .fetch_range_hedged(&candidates, key, offset, len, Arc::clone(&check))
            .await?
        {
            if let Some(cache) = &self.cache {
                cache.put(key, offset, len, &bytes);
            }
            return Ok(bytes);
        }
        Err(ObjectBackendError::NotFound(key.to_string()))
    }

    /// Evicts a cached range entry from [`DiskReadCache`], if configured.
    pub fn invalidate_range_cache(&self, key: &ObjectKey, offset: u64, len: u32) {
        if let Some(cache) = &self.cache {
            cache.evict(key, offset, len);
        }
    }

    pub async fn get_all_verified(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<Vec<u8>, ObjectBackendError> {
        if let Some(local) = &self.local
            && let Ok((bytes, _)) = local.get_all(key).await
        {
            let actual: [u8; 32] = Sha256::digest(&bytes).into();
            if actual == expected_sha256 {
                return Ok(bytes);
            }
            tracing::warn!(%key, "local object failed sha256; failing over");
        }

        let candidates = self.ordered_remote_candidates(key);
        if candidates.is_empty() {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        }
        self.fetch_all_hedged(&candidates, key, expected_sha256)
            .await
    }

    #[allow(clippy::too_many_lines)]
    pub async fn scrub_and_repair(&self, objects: &[(ObjectKey, [u8; 32])]) -> ScrubReport {
        let mut report = ScrubReport::default();
        for (key, expected_sha256) in objects {
            report.checked += 1;
            let targets = self.collect_remote_targets(key);
            let mut missing_or_corrupt: Vec<Arc<dyn ObjectBackend>> = Vec::new();
            let mut healthy_bytes: Option<Vec<u8>> = None;

            if let Some(local) = &self.local {
                match local.get_all(key).await {
                    Ok((bytes, _)) => {
                        let actual: [u8; 32] = Sha256::digest(&bytes).into();
                        if actual == *expected_sha256 {
                            healthy_bytes = Some(bytes);
                        } else {
                            tracing::warn!(
                                %key,
                                backend = local.name(),
                                "scrubber detected local bit-rot; scheduling repair"
                            );
                            missing_or_corrupt.push(Arc::clone(local) as Arc<dyn ObjectBackend>);
                        }
                    }
                    Err(ObjectBackendError::NotFound(_)) => {}
                    Err(_) => {
                        missing_or_corrupt.push(Arc::clone(local) as Arc<dyn ObjectBackend>);
                    }
                }
            }

            let selected = self.select_peers(key);
            let checked_peers: HashSet<usize> = selected.iter().copied().collect();
            let checked_r2 = self.policy.use_r2 && self.r2.is_some();
            for (_, backend) in &targets {
                match backend.get_all(key).await {
                    Ok((bytes, _)) => {
                        let actual: [u8; 32] = Sha256::digest(&bytes).into();
                        if actual == *expected_sha256 {
                            if healthy_bytes.is_none() {
                                healthy_bytes = Some(bytes);
                            }
                        } else {
                            tracing::warn!(
                                %key,
                                backend = backend.name(),
                                "scrubber detected bit-rot; scheduling repair"
                            );
                            missing_or_corrupt.push(Arc::clone(backend));
                        }
                    }
                    Err(_) => {
                        missing_or_corrupt.push(Arc::clone(backend));
                    }
                }
            }

            if healthy_bytes.is_none() {
                for (idx, peer) in self.peers.iter().enumerate() {
                    if checked_peers.contains(&idx) {
                        continue;
                    }
                    if let Ok((bytes, _)) = peer.backend.get_all(key).await {
                        let actual: [u8; 32] = Sha256::digest(&bytes).into();
                        if actual == *expected_sha256 {
                            healthy_bytes = Some(bytes);
                            break;
                        }
                    }
                }
            }
            if healthy_bytes.is_none()
                && !checked_r2
                && let Some(r2) = &self.r2
                && let Ok((bytes, _)) = r2.get_all(key).await
            {
                let actual: [u8; 32] = Sha256::digest(&bytes).into();
                if actual == *expected_sha256 {
                    healthy_bytes = Some(bytes);
                }
            }

            if missing_or_corrupt.is_empty() {
                if healthy_bytes.is_some() {
                    report.healthy += 1;
                } else {
                    report.unrecoverable += 1;
                }
                continue;
            }

            let Some(source_bytes) = healthy_bytes else {
                report.unrecoverable += 1;
                continue;
            };
            let mut all_fixed = true;
            for backend in missing_or_corrupt {
                if backend
                    .put(key, &source_bytes, *expected_sha256)
                    .await
                    .is_err()
                {
                    all_fixed = false;
                }
            }
            if all_fixed {
                report.repaired += 1;
            } else {
                report.unrecoverable += 1;
            }
        }
        report
    }

    fn collect_remote_targets(&self, key: &ObjectKey) -> Vec<(u64, Arc<dyn ObjectBackend>)> {
        let mut out = Vec::new();
        for idx in self.select_peers(key) {
            let bit = peer_replica_bit(idx);
            out.push((bit, Arc::clone(&self.peers[idx].backend)));
        }
        if self.policy.use_r2
            && let Some(r2) = &self.r2
        {
            out.push((REPLICA_BIT_R2, Arc::clone(r2)));
        }
        out
    }

    fn ordered_remote_candidates(&self, key: &ObjectKey) -> Vec<Arc<dyn ObjectBackend>> {
        let mut out = Vec::with_capacity(self.peers.len() + 1);
        let mut seen = HashSet::new();
        for idx in self.select_peers(key) {
            seen.insert(idx);
            out.push(Arc::clone(&self.peers[idx].backend));
        }
        for (idx, peer) in self.peers.iter().enumerate() {
            if seen.insert(idx) {
                out.push(Arc::clone(&peer.backend));
            }
        }
        if let Some(r2) = &self.r2 {
            out.push(Arc::clone(r2));
        }
        out
    }

    async fn replicate_remote_targets(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> ReplicationReport {
        let targets = self.collect_remote_targets(key);
        let mut report = ReplicationReport::default();
        if targets.is_empty() {
            return report;
        }
        let shared: Arc<[u8]> = Arc::from(bytes);
        let mut set = JoinSet::new();
        for (bit, backend) in targets {
            let k = key.clone();
            let data = Arc::clone(&shared);
            set.spawn(async move { (bit, backend.put(&k, &data, sha256).await) });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((bit, Ok(_))) = joined {
                report.replica_mask |= bit;
                if bit == REPLICA_BIT_R2 {
                    report.r2_stored = true;
                } else {
                    report.remote_peers_stored += 1;
                }
            }
        }
        report
    }

    async fn replicate_remote_file_targets(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> ReplicationReport {
        let targets = self.collect_remote_targets(key);
        let mut report = ReplicationReport::default();
        if targets.is_empty() {
            return report;
        }
        let shared_path: Arc<Path> = Arc::from(path);
        let mut set = JoinSet::new();
        for (bit, backend) in targets {
            let k = key.clone();
            let p = Arc::clone(&shared_path);
            set.spawn(async move { (bit, backend.put_file(&k, &p, size, sha256).await) });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((bit, Ok(_))) = joined {
                report.replica_mask |= bit;
                if bit == REPLICA_BIT_R2 {
                    report.r2_stored = true;
                } else {
                    report.remote_peers_stored += 1;
                }
            }
        }
        report
    }

    async fn fetch_range_hedged<F>(
        &self,
        candidates: &[Arc<dyn ObjectBackend>],
        key: &ObjectKey,
        offset: u64,
        len: u32,
        check: Arc<F>,
    ) -> Result<Option<Vec<u8>>, ObjectBackendError>
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        let mut in_flight: JoinSet<Result<Vec<u8>, ObjectBackendError>> = JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<ObjectBackendError> = None;

        let launch_next =
            |set: &mut JoinSet<Result<Vec<u8>, ObjectBackendError>>, idx: &mut usize| -> bool {
                if *idx >= candidates.len() {
                    return false;
                }
                let backend = Arc::clone(&candidates[*idx]);
                *idx += 1;
                let k = key.clone();
                let check_c = Arc::clone(&check);
                set.spawn(async move {
                    check_range_result(backend.get_range(&k, offset, len).await, &*check_c)
                });
                true
            };

        if !launch_next(&mut in_flight, &mut next_idx) {
            return Ok(None);
        }

        loop {
            if next_idx < candidates.len() && !self.policy.hedge_delay.is_zero() {
                tokio::select! {
                    joined = in_flight.join_next() => {
                        match joined {
                            Some(Ok(Ok(bytes))) => {
                                in_flight.abort_all();
                                return Ok(Some(bytes));
                            }
                            Some(Ok(Err(err))) => {
                                last_err = Some(match last_err {
                                    Some(prev) => prefer_non_not_found(prev, err),
                                    None => err,
                                });
                                let _ = launch_next(&mut in_flight, &mut next_idx);
                            }
                            Some(Err(_)) => {
                                let _ = launch_next(&mut in_flight, &mut next_idx);
                            }
                            None => {
                                if !launch_next(&mut in_flight, &mut next_idx) {
                                    break;
                                }
                            }
                        }
                    }
                    () = sleep(self.policy.hedge_delay) => {
                        let _ = launch_next(&mut in_flight, &mut next_idx);
                    }
                }
            } else {
                match in_flight.join_next().await {
                    Some(Ok(Ok(bytes))) => {
                        in_flight.abort_all();
                        return Ok(Some(bytes));
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(match last_err {
                            Some(prev) => prefer_non_not_found(prev, err),
                            None => err,
                        });
                        let _ = launch_next(&mut in_flight, &mut next_idx);
                    }
                    Some(Err(_)) => {
                        let _ = launch_next(&mut in_flight, &mut next_idx);
                    }
                    None => {
                        if !launch_next(&mut in_flight, &mut next_idx) {
                            break;
                        }
                    }
                }
            }
        }

        match last_err {
            Some(ObjectBackendError::NotFound(_)) | None => Ok(None),
            Some(other) => Err(other),
        }
    }

    async fn fetch_all_hedged(
        &self,
        candidates: &[Arc<dyn ObjectBackend>],
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<Vec<u8>, ObjectBackendError> {
        let mut in_flight: JoinSet<Result<Vec<u8>, ObjectBackendError>> = JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<ObjectBackendError> = None;

        let launch_next =
            |set: &mut JoinSet<Result<Vec<u8>, ObjectBackendError>>, idx: &mut usize| -> bool {
                if *idx >= candidates.len() {
                    return false;
                }
                let backend = Arc::clone(&candidates[*idx]);
                *idx += 1;
                let k = key.clone();
                set.spawn(async move {
                    let (bytes, _) = backend.get_all(&k).await?;
                    let actual: [u8; 32] = Sha256::digest(&bytes).into();
                    if actual != expected_sha256 {
                        tracing::warn!(
                            key = %k,
                            backend = backend.name(),
                            "remote object failed sha256; trying next replica"
                        );
                        return Err(ObjectBackendError::ChecksumMismatch);
                    }
                    Ok(bytes)
                });
                true
            };

        if !launch_next(&mut in_flight, &mut next_idx) {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        }

        loop {
            if next_idx < candidates.len() && !self.policy.hedge_delay.is_zero() {
                tokio::select! {
                    joined = in_flight.join_next() => {
                        match joined {
                            Some(Ok(Ok(bytes))) => {
                                in_flight.abort_all();
                                return Ok(bytes);
                            }
                            Some(Ok(Err(err))) => {
                                last_err = Some(match last_err {
                                    Some(prev) => prefer_non_not_found(prev, err),
                                    None => err,
                                });
                                let _ = launch_next(&mut in_flight, &mut next_idx);
                            }
                            Some(Err(_)) => {
                                let _ = launch_next(&mut in_flight, &mut next_idx);
                            }
                            None => {
                                if !launch_next(&mut in_flight, &mut next_idx) {
                                    break;
                                }
                            }
                        }
                    }
                    () = sleep(self.policy.hedge_delay) => {
                        let _ = launch_next(&mut in_flight, &mut next_idx);
                    }
                }
            } else {
                match in_flight.join_next().await {
                    Some(Ok(Ok(bytes))) => {
                        in_flight.abort_all();
                        return Ok(bytes);
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(match last_err {
                            Some(prev) => prefer_non_not_found(prev, err),
                            None => err,
                        });
                        let _ = launch_next(&mut in_flight, &mut next_idx);
                    }
                    Some(Err(_)) => {
                        let _ = launch_next(&mut in_flight, &mut next_idx);
                    }
                    None => {
                        if !launch_next(&mut in_flight, &mut next_idx) {
                            break;
                        }
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ObjectBackendError::NotFound(key.to_string())))
    }
}

pub fn select_rendezvous_peers(key: &ObjectKey, peers: &[PeerTarget], count: usize) -> Vec<usize> {
    if peers.is_empty() || count == 0 {
        return Vec::new();
    }
    let key_hash = hash_bytes_u64(key.as_str().as_bytes());
    let mut scored: Vec<(f64, NodeId, usize)> = peers
        .iter()
        .enumerate()
        .filter(|(_, peer)| peer.weight > 0)
        .map(|(idx, peer)| {
            let score = hrw_score(key_hash, peer.node_id, peer.weight);
            (score, peer.node_id, idx)
        })
        .collect();
    if scored.is_empty() {
        return Vec::new();
    }
    scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let target = count.min(scored.len());
    let mut chosen = Vec::with_capacity(target);
    let mut used_zones: HashSet<&str> = HashSet::with_capacity(target);
    let mut overflow = Vec::new();
    for &(_, _, idx) in &scored {
        let zone = peers[idx].zone.as_str();
        if zone.is_empty() || used_zones.insert(zone) {
            chosen.push(idx);
            if chosen.len() == target {
                return chosen;
            }
        } else {
            overflow.push(idx);
        }
    }
    for idx in overflow {
        chosen.push(idx);
        if chosen.len() == target {
            break;
        }
    }
    chosen
}

fn hrw_score(key_hash: u64, node_id: NodeId, weight: u32) -> f64 {
    let bytes = node_id.as_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let h = splitmix64(key_hash ^ splitmix64(lo) ^ splitmix64(hi));
    let top = u32::try_from(h >> 32).unwrap_or(1).max(1);
    let unit = f64::from(top) / (f64::from(u32::MAX) + 1.0);
    -unit.ln() / f64::from(weight.max(1))
}

const fn peer_replica_bit(idx: usize) -> u64 {
    if idx < 62 { 1u64 << (idx + 1) } else { 0 }
}

fn range_cache_id(key: &ObjectKey, offset: u64, len: u32) -> u64 {
    let kh = hash_bytes_u64(key.as_str().as_bytes());
    splitmix64(kh ^ splitmix64(offset) ^ splitmix64(u64::from(len)))
}

fn parse_cache_filename(name: &str) -> Option<(u64, u64)> {
    let stem = name.strip_suffix(".bin")?;
    let (id_hex, gen_hex) = stem.split_once('.')?;
    let cache_id = u64::from_str_radix(id_hex, 16).ok()?;
    let gen_id = u64::from_str_radix(gen_hex, 16).ok()?;
    Some((cache_id, gen_id))
}

fn encode_cache_record(key: &str, offset: u64, len: u32, payload: &[u8]) -> Option<Vec<u8>> {
    let key_bytes = key.as_bytes();
    let key_len = u16::try_from(key_bytes.len()).ok()?;
    let mut out = Vec::with_capacity(4 + 2 + 8 + 4 + key_bytes.len() + payload.len());
    out.extend_from_slice(CACHE_HEADER_MAGIC);
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(key_bytes);
    out.extend_from_slice(payload);
    Some(out)
}

fn decode_cache_record(raw: &[u8], key: &str, offset: u64, len: u32) -> Option<Vec<u8>> {
    if raw.len() < 18 || &raw[0..4] != CACHE_HEADER_MAGIC {
        return None;
    }
    let key_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
    let stored_offset = u64::from_be_bytes(raw[6..14].try_into().ok()?);
    let stored_len = u32::from_be_bytes([raw[14], raw[15], raw[16], raw[17]]);
    if stored_offset != offset || stored_len != len {
        return None;
    }
    let key_end = 18usize.checked_add(key_len)?;
    if raw.len() < key_end || &raw[18..key_end] != key.as_bytes() {
        return None;
    }
    Some(raw[key_end..].to_vec())
}

fn prefer_non_not_found(prev: ObjectBackendError, next: ObjectBackendError) -> ObjectBackendError {
    match (&prev, &next) {
        (ObjectBackendError::NotFound(_), _) => next,
        (_, ObjectBackendError::NotFound(_)) => prev,
        _ => next,
    }
}

/// Runs an async future from synchronous storage code without deadlocking a `current_thread` runtime.
pub(crate) fn run_sync_bridge<F, T>(handle: &tokio::runtime::Handle, fut: F) -> io::Result<T>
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
                    .map_err(|_| io::Error::other("sync storage bridge panicked"))
            })
        }
        Err(_) => Ok(handle.block_on(fut)),
    }
}

fn verify_optional_crc(bytes: &[u8], expected: Option<u32>) -> bool {
    expected.is_none_or(|crc| crc32c::crc32c(bytes) == crc)
}

fn check_range_result<F>(
    res: Result<Vec<u8>, ObjectBackendError>,
    check: &F,
) -> Result<Vec<u8>, ObjectBackendError>
where
    F: Fn(&[u8]) -> bool,
{
    let bytes = res?;
    if !check(&bytes) {
        return Err(ObjectBackendError::ChecksumMismatch);
    }
    Ok(bytes)
}

async fn replicate_bytes_with_backoff(
    key: ObjectKey,
    bytes: Arc<[u8]>,
    sha256: [u8; 32],
    targets: Vec<(u64, Arc<dyn ObjectBackend>)>,
) {
    let mut set = JoinSet::new();
    for (_, backend) in targets {
        let key = key.clone();
        let bytes = Arc::clone(&bytes);
        set.spawn(async move {
            let mut delay = ASYNC_REPL_BASE_DELAY;
            for attempt in 0..ASYNC_REPL_RETRIES {
                match backend.put(&key, &bytes, sha256).await {
                    Ok(_) => break,
                    Err(error) => {
                        if attempt + 1 == ASYNC_REPL_RETRIES {
                            tracing::warn!(
                                %key,
                                backend = backend.name(),
                                %error,
                                "async replication failed after retries"
                            );
                        } else {
                            sleep(delay).await;
                            delay = delay.saturating_mul(2);
                        }
                    }
                }
            }
        });
    }
    while set.join_next().await.is_some() {}
}

async fn replicate_file_with_backoff(
    key: ObjectKey,
    path: PathBuf,
    size: u64,
    sha256: [u8; 32],
    targets: Vec<(u64, Arc<dyn ObjectBackend>)>,
) {
    let shared_path: Arc<Path> = Arc::from(path.as_path());
    let mut set = JoinSet::new();
    for (_, backend) in targets {
        let key = key.clone();
        let path = Arc::clone(&shared_path);
        set.spawn(async move {
            let mut delay = ASYNC_REPL_BASE_DELAY;
            for attempt in 0..ASYNC_REPL_RETRIES {
                match backend.put_file(&key, &path, size, sha256).await {
                    Ok(_) => break,
                    Err(error) => {
                        if attempt + 1 == ASYNC_REPL_RETRIES {
                            tracing::warn!(
                                %key,
                                backend = backend.name(),
                                %error,
                                "async file replication failed after retries"
                            );
                        } else {
                            sleep(delay).await;
                            delay = delay.saturating_mul(2);
                        }
                    }
                }
            }
        });
    }
    while set.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_peer(label: &str, weight: u32, zone: &str, root: &std::path::Path) -> PeerTarget {
        let backend = Arc::new(LocalFsBackend::new(root.join(label)).unwrap());
        PeerTarget {
            node_id: NodeId::from_public_key(label.as_bytes()),
            weight,
            zone: zone.to_owned(),
            backend,
        }
    }

    #[test]
    fn rendezvous_prefers_distinct_zones_and_minimal_remap() {
        let dir = tempfile::tempdir().unwrap();
        let peers = vec![
            dummy_peer("vps-1", 100, "eu-central", dir.path()),
            dummy_peer("vps-2", 100, "eu-central", dir.path()),
            dummy_peer("vps-3", 100, "us-east", dir.path()),
            dummy_peer("vps-4", 100, "ap-south", dir.path()),
            dummy_peer("vps-draining", 0, "ap-east", dir.path()),
        ];
        for i in 0..100 {
            let key = ObjectKey::try_from(format!("packs/p{i:06}.pack")).unwrap();
            let chosen = select_rendezvous_peers(&key, &peers, 2);
            assert_eq!(chosen.len(), 2);
            assert!(!chosen.contains(&4));
            assert_ne!(peers[chosen[0]].zone, peers[chosen[1]].zone);
        }

        let mut peers_plus = peers[..4].to_vec();
        peers_plus.push(dummy_peer("vps-5", 100, "us-west", dir.path()));
        let mut moved = 0usize;
        for i in 0..500 {
            let key = ObjectKey::try_from(format!("blocks/L2/b00/{i:08x}.eblk")).unwrap();
            let before = select_rendezvous_peers(&key, &peers[..4], 1)[0];
            let after = select_rendezvous_peers(&key, &peers_plus, 1)[0];
            if before != after {
                moved += 1;
            }
        }
        assert!(
            moved > 50 && moved < 160,
            "expected ~20% remap, got {moved}/500"
        );
    }

    #[test]
    fn disk_read_cache_evicts_under_budget_and_recovers_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("cache");
        let cache = DiskReadCache::open(&cache_path, 100).unwrap();
        for i in 0..5u64 {
            let key = ObjectKey::try_from(format!("obj/{i}")).unwrap();
            cache.put(&key, 0, 40, &[u8::try_from(i).unwrap(); 40]);
        }
        assert!(cache.cached_bytes() <= 100);
        let newest = ObjectKey::try_from("obj/4").unwrap();
        assert_eq!(cache.get(&newest, 0, 40).unwrap().len(), 40);
        drop(cache);

        let reopened = DiskReadCache::open(&cache_path, 100).unwrap();
        assert!(reopened.cached_bytes() <= 100);
        assert_eq!(reopened.get(&newest, 0, 40).unwrap().len(), 40);
    }
}
