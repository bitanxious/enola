use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use crate::pack::read_exact_at;

const DEFAULT_HEDGE_DELAY: Duration = Duration::from_millis(50);
const DEFAULT_CACHE_MAX_BYTES: u64 = 512 << 20;
const ASYNC_REPL_RETRIES: u32 = 4;
const ASYNC_REPL_BASE_DELAY: Duration = Duration::from_millis(50);
const ASYNC_REPL_MAX_INFLIGHT: usize = 16;
const CACHE_SLAB_COUNT: usize = 16;
const CACHE_SLAB_MAGIC: &[u8; 4] = b"ECS1";
const CACHE_TOMBSTONE_MAGIC: &[u8; 4] = b"ECST";
const CACHE_RECORD_HEADER_BYTES: usize = 30;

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

#[derive(Clone, Copy)]
struct SlotMeta {
    slab_idx: u8,
    slab_offset: u64,
    record_len: u32,
    entry_gen: u64,
}

struct SlabFile {
    file: File,
    referenced: AtomicBool,
}

struct CacheIndex {
    entries: HashMap<u64, SlotMeta>,
    slab_lens: [u64; CACHE_SLAB_COUNT],
    slab_keys: [Vec<u64>; CACHE_SLAB_COUNT],
    active_slab: usize,
    clock_hand: usize,
    total_bytes: u64,
    next_gen: u64,
}

impl Default for CacheIndex {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            slab_lens: [0; CACHE_SLAB_COUNT],
            slab_keys: std::array::from_fn(|_| Vec::new()),
            active_slab: 0,
            clock_hand: 1 % CACHE_SLAB_COUNT,
            total_bytes: 0,
            next_gen: 0,
        }
    }
}

pub struct DiskReadCache {
    max_bytes: u64,
    slab_cap: u64,
    slabs: Box<[SlabFile; CACHE_SLAB_COUNT]>,
    index: Mutex<CacheIndex>,
    write_lock: Mutex<()>,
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
        clean_legacy_cache_entries(&dir);

        let mut slab_vec = Vec::with_capacity(CACHE_SLAB_COUNT);
        for idx in 0..CACHE_SLAB_COUNT {
            let path = dir.join(format!("slab_{idx:02x}.dat"));
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)?;
            slab_vec.push(SlabFile {
                file,
                referenced: AtomicBool::new(false),
            });
        }
        let slabs: Box<[SlabFile; CACHE_SLAB_COUNT]> = slab_vec
            .into_boxed_slice()
            .try_into()
            .map_err(|_| io::Error::other("slab array initialization failed"))?;

        let mut idx = CacheIndex::default();
        if max_bytes == 0 {
            for slab in slabs.iter() {
                let _ = slab.file.set_len(0);
            }
            return Ok(Self {
                max_bytes,
                slab_cap: 0,
                slabs,
                index: Mutex::new(idx),
                write_lock: Mutex::new(()),
            });
        }

        let mut slab_max_gen = [0u64; CACHE_SLAB_COUNT];
        let mut tombstoned_gen: HashMap<u64, u64> = HashMap::new();
        for (slab_idx, slab) in slabs.iter().enumerate() {
            slab_max_gen[slab_idx] = scan_slab_file(
                slab_idx,
                &slab.file,
                max_bytes,
                &mut idx,
                &mut tombstoned_gen,
            )?;
        }
        if !tombstoned_gen.is_empty() {
            idx.entries.retain(|cache_id, slot| {
                tombstoned_gen
                    .get(cache_id)
                    .is_none_or(|&t_gen| slot.entry_gen > t_gen)
            });
        }

        if let Some((newest_slab, _)) = slab_max_gen
            .iter()
            .enumerate()
            .filter(|&(s, _)| idx.slab_lens[s] > 0)
            .max_by_key(|&(_, g)| *g)
        {
            idx.active_slab = newest_slab;
            idx.clock_hand = (newest_slab + 1) % CACHE_SLAB_COUNT;
        }

        while idx.total_bytes > max_bytes {
            let victim = slab_max_gen
                .iter()
                .enumerate()
                .filter(|&(s, _)| idx.slab_lens[s] > 0 && s != idx.active_slab)
                .min_by_key(|&(_, g)| *g)
                .map(|(s, _)| s)
                .or_else(|| (idx.slab_lens[idx.active_slab] > 0).then_some(idx.active_slab));
            let Some(victim_idx) = victim else {
                break;
            };
            reclaim_slab_index(&mut idx, victim_idx);
            let _ = slabs[victim_idx].file.set_len(0);
        }

        let slab_cap = (max_bytes / (CACHE_SLAB_COUNT as u64)).max(1);
        Ok(Self {
            max_bytes,
            slab_cap,
            slabs,
            index: Mutex::new(idx),
            write_lock: Mutex::new(()),
        })
    }

    pub fn get(&self, key: &ObjectKey, offset: u64, len: u32) -> Option<Vec<u8>> {
        if self.max_bytes == 0 {
            return None;
        }
        let cache_id = range_cache_id(key, offset, len);
        let slot = {
            let idx = self.index.lock();
            let slot = *idx.entries.get(&cache_id)?;
            self.slabs[usize::from(slot.slab_idx)]
                .referenced
                .store(true, Ordering::Relaxed);
            slot
        };
        let slab_idx = usize::from(slot.slab_idx);
        let mut raw = vec![0u8; slot.record_len as usize];
        read_exact_at(&self.slabs[slab_idx].file, slot.slab_offset, &mut raw).ok()?;
        decode_slab_record(&raw, slot.entry_gen, key.as_str(), offset, len)
    }

    pub fn evict(&self, key: &ObjectKey, offset: u64, len: u32) {
        let cache_id = range_cache_id(key, offset, len);
        let _write_guard = self.write_lock.lock();
        let removed = self.index.lock().entries.remove(&cache_id);
        if let Some(slot) = removed {
            let _ = write_all_at(
                &self.slabs[usize::from(slot.slab_idx)].file,
                slot.slab_offset,
                CACHE_TOMBSTONE_MAGIC,
            );
        }
    }

    pub fn put(&self, key: &ObjectKey, offset: u64, len: u32, bytes: &[u8]) {
        if self.max_bytes == 0 || bytes.is_empty() || bytes.len() != len as usize {
            return;
        }
        let key_bytes = key.as_str().as_bytes();
        let Ok(key_len_u16) = u16::try_from(key_bytes.len()) else {
            return;
        };
        let Some(record_len_usize) = CACHE_RECORD_HEADER_BYTES
            .checked_add(key_bytes.len())
            .and_then(|n| n.checked_add(bytes.len()))
        else {
            return;
        };
        let Ok(record_len_u32) = u32::try_from(record_len_usize) else {
            return;
        };
        let disk_size = u64::from(record_len_u32);
        if disk_size > self.max_bytes {
            return;
        }

        let cache_id = range_cache_id(key, offset, len);
        let _write_guard = self.write_lock.lock();

        let (target_slab, write_offset, entry_gen, to_truncate) = {
            let mut idx = self.index.lock();
            let mut to_truncate = Vec::new();
            let cur = idx.active_slab;
            let cur_len = idx.slab_lens[cur];
            let fits_cur = cur_len == 0 || cur_len.saturating_add(disk_size) <= self.slab_cap;
            if !fits_cur {
                let next = self.clock_select_next_slab(&mut idx, &mut to_truncate);
                idx.active_slab = next;
            }
            while idx.total_bytes.saturating_add(disk_size) > self.max_bytes {
                if let Some(victim) = self.clock_reclaim_non_active(&mut idx) {
                    to_truncate.push(victim);
                } else {
                    let active = idx.active_slab;
                    if idx.slab_lens[active] > 0 {
                        reclaim_slab_index(&mut idx, active);
                        to_truncate.push(active);
                    } else {
                        break;
                    }
                }
            }
            idx.next_gen = idx.next_gen.saturating_add(1);
            let gen_id = idx.next_gen;
            let target = idx.active_slab;
            let off = idx.slab_lens[target];
            (target, off, gen_id, to_truncate)
        };

        for slab_idx in to_truncate {
            let _ = self.slabs[slab_idx].file.set_len(0);
        }

        let encoded = encode_slab_record(entry_gen, key_bytes, key_len_u16, offset, len, bytes);
        if write_all_at(&self.slabs[target_slab].file, write_offset, &encoded).is_err() {
            let _ = self.slabs[target_slab].file.set_len(write_offset);
            return;
        }

        let mut idx = self.index.lock();
        idx.slab_lens[target_slab] = write_offset.saturating_add(disk_size);
        idx.total_bytes = idx.total_bytes.saturating_add(disk_size);
        idx.slab_keys[target_slab].push(cache_id);
        let replaced = idx.entries.insert(
            cache_id,
            SlotMeta {
                slab_idx: u8::try_from(target_slab).unwrap_or(0),
                slab_offset: write_offset,
                record_len: record_len_u32,
                entry_gen,
            },
        );
        drop(idx);
        if let Some(old_slot) = replaced {
            let _ = write_all_at(
                &self.slabs[usize::from(old_slot.slab_idx)].file,
                old_slot.slab_offset,
                CACHE_TOMBSTONE_MAGIC,
            );
        }
    }

    fn clock_select_next_slab(&self, idx: &mut CacheIndex, to_truncate: &mut Vec<usize>) -> usize {
        let cur = idx.active_slab;
        for _ in 0..(CACHE_SLAB_COUNT * 2) {
            let cand = idx.clock_hand;
            idx.clock_hand = (cand + 1) % CACHE_SLAB_COUNT;
            if cand == cur {
                continue;
            }
            if idx.slab_lens[cand] == 0 {
                self.slabs[cand].referenced.store(false, Ordering::Relaxed);
                return cand;
            }
            if self.slabs[cand].referenced.swap(false, Ordering::AcqRel) {
                continue;
            }
            reclaim_slab_index(idx, cand);
            to_truncate.push(cand);
            return cand;
        }
        let fallback = (cur + 1) % CACHE_SLAB_COUNT;
        if idx.slab_lens[fallback] > 0 {
            reclaim_slab_index(idx, fallback);
            to_truncate.push(fallback);
        }
        self.slabs[fallback]
            .referenced
            .store(false, Ordering::Relaxed);
        fallback
    }

    fn clock_reclaim_non_active(&self, idx: &mut CacheIndex) -> Option<usize> {
        let active = idx.active_slab;
        for _ in 0..(CACHE_SLAB_COUNT * 2) {
            let cand = idx.clock_hand;
            idx.clock_hand = (cand + 1) % CACHE_SLAB_COUNT;
            if cand == active || idx.slab_lens[cand] == 0 {
                continue;
            }
            if self.slabs[cand].referenced.swap(false, Ordering::AcqRel) {
                continue;
            }
            reclaim_slab_index(idx, cand);
            return Some(cand);
        }
        None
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

    pub async fn delete_remote(&self, key: &ObjectKey) -> Result<usize, ObjectBackendError> {
        let mut deleted = 0usize;
        let mut first_err: Option<ObjectBackendError> = None;
        for backend in self.ordered_remote_candidates(key) {
            match backend.delete(key).await {
                Ok(true) => deleted += 1,
                Ok(false) | Err(ObjectBackendError::NotFound(_)) => {}
                Err(err) => {
                    tracing::warn!(%key, %err, "remote object delete failed");
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(deleted)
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

    /// Fetches `key` from the primary configured backend (R2, then peers, then local),
    /// returning `Ok(None)` when `etag` matches (`HTTP 304 Not Modified`).
    pub async fn get_all_if_none_match(
        &self,
        key: &ObjectKey,
        etag: Option<&str>,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, ObjectBackendError> {
        let mut backends: Vec<Arc<dyn ObjectBackend>> = Vec::new();
        if let Some(r2) = &self.r2 {
            backends.push(Arc::clone(r2));
        }
        for backend in self.ordered_remote_candidates(key) {
            if !backends.iter().any(|b| Arc::ptr_eq(b, &backend)) {
                backends.push(backend);
            }
        }
        if let Some(local) = &self.local {
            backends.push(Arc::clone(local) as Arc<dyn ObjectBackend>);
        }
        if backends.is_empty() {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        }
        let mut last_err = ObjectBackendError::NotFound(key.to_string());
        for backend in backends {
            let res = match etag {
                Some(tag) => backend.get_if_none_match(key, tag).await,
                None => backend.get_all(key).await.map(Some),
            };
            match res {
                Ok(opt) => return Ok(opt),
                Err(err) => last_err = prefer_non_not_found(last_err, err),
            }
        }
        Err(last_err)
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

fn clean_legacy_cache_entries(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.is_dir() && name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            let _ = fs::remove_dir_all(&path);
        } else if path.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn reclaim_slab_index(idx: &mut CacheIndex, slab_idx: usize) {
    idx.total_bytes = idx.total_bytes.saturating_sub(idx.slab_lens[slab_idx]);
    idx.slab_lens[slab_idx] = 0;
    for key in std::mem::take(&mut idx.slab_keys[slab_idx]) {
        if idx
            .entries
            .get(&key)
            .is_some_and(|meta| usize::from(meta.slab_idx) == slab_idx)
        {
            idx.entries.remove(&key);
        }
    }
}

struct ParsedRecordHeader {
    is_tombstone: bool,
    entry_gen: u64,
    offset: u64,
    payload_len: u32,
    key_len: usize,
    stored_crc: u32,
    body_len: usize,
    record_len_u32: u32,
    next_pos: u64,
}

fn parse_slab_record_header(
    hdr: &[u8; CACHE_RECORD_HEADER_BYTES],
    pos: u64,
    file_len: u64,
    max_bytes: u64,
) -> Option<ParsedRecordHeader> {
    let magic = &hdr[0..4];
    let is_live = magic == CACHE_SLAB_MAGIC;
    let is_tombstone = magic == CACHE_TOMBSTONE_MAGIC;
    if !is_live && !is_tombstone {
        return None;
    }
    let entry_gen = u64::from_be_bytes(hdr[4..12].try_into().ok()?);
    let offset = u64::from_be_bytes(hdr[12..20].try_into().ok()?);
    let payload_len = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let key_len = usize::from(u16::from_be_bytes([hdr[24], hdr[25]]));
    let stored_crc = u32::from_be_bytes([hdr[26], hdr[27], hdr[28], hdr[29]]);

    let body_len = key_len.checked_add(payload_len as usize)?;
    let record_len = CACHE_RECORD_HEADER_BYTES.checked_add(body_len)?;
    let record_len_u32 = u32::try_from(record_len).ok()?;
    let record_len_u64 = u64::from(record_len_u32);
    let next_pos = pos.checked_add(record_len_u64)?;
    if next_pos > file_len || record_len_u64 > max_bytes {
        return None;
    }
    Some(ParsedRecordHeader {
        is_tombstone,
        entry_gen,
        offset,
        payload_len,
        key_len,
        stored_crc,
        body_len,
        record_len_u32,
        next_pos,
    })
}

fn scan_slab_file(
    slab_idx: usize,
    file: &File,
    max_bytes: u64,
    idx: &mut CacheIndex,
    tombstoned_gen: &mut HashMap<u64, u64>,
) -> Result<u64, ObjectBackendError> {
    let file_len = file.metadata()?.len();
    let mut pos = 0u64;
    let mut max_gen = 0u64;
    let mut need_truncate = false;
    let mut hdr = [0u8; CACHE_RECORD_HEADER_BYTES];
    let mut body = Vec::new();

    while pos < file_len {
        if file_len - pos < CACHE_RECORD_HEADER_BYTES as u64
            || read_exact_at(file, pos, &mut hdr).is_err()
        {
            need_truncate = true;
            break;
        }
        let Some(rec) = parse_slab_record_header(&hdr, pos, file_len, max_bytes) else {
            need_truncate = true;
            break;
        };
        body.resize(rec.body_len, 0);
        if read_exact_at(file, pos + CACHE_RECORD_HEADER_BYTES as u64, &mut body).is_err() {
            need_truncate = true;
            break;
        }
        if rec.is_tombstone {
            hdr[0..4].copy_from_slice(CACHE_SLAB_MAGIC);
        }
        let crc = crc32c::crc32c_append(crc32c::crc32c(&hdr[..26]), &body);
        if crc != rec.stored_crc {
            need_truncate = true;
            break;
        }
        let Ok(key_str) = std::str::from_utf8(&body[..rec.key_len]) else {
            need_truncate = true;
            break;
        };
        let Ok(obj_key) = ObjectKey::try_from(key_str) else {
            need_truncate = true;
            break;
        };

        let cache_id = range_cache_id(&obj_key, rec.offset, rec.payload_len);
        idx.next_gen = idx.next_gen.max(rec.entry_gen);
        max_gen = max_gen.max(rec.entry_gen);
        if rec.is_tombstone {
            tombstoned_gen
                .entry(cache_id)
                .and_modify(|g| *g = (*g).max(rec.entry_gen))
                .or_insert(rec.entry_gen);
            pos = rec.next_pos;
            continue;
        }
        let slot = SlotMeta {
            slab_idx: u8::try_from(slab_idx).unwrap_or(0),
            slab_offset: pos,
            record_len: rec.record_len_u32,
            entry_gen: rec.entry_gen,
        };
        let replace = idx
            .entries
            .get(&cache_id)
            .is_none_or(|prev| rec.entry_gen > prev.entry_gen);
        if replace {
            idx.entries.insert(cache_id, slot);
        }
        idx.slab_keys[slab_idx].push(cache_id);
        pos = rec.next_pos;
    }

    if need_truncate {
        let _ = file.set_len(pos);
    }
    idx.slab_lens[slab_idx] = pos;
    idx.total_bytes = idx.total_bytes.saturating_add(pos);
    Ok(max_gen)
}

fn encode_slab_record(
    entry_gen: u64,
    key_bytes: &[u8],
    key_len: u16,
    offset: u64,
    len: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CACHE_RECORD_HEADER_BYTES + key_bytes.len() + payload.len());
    out.extend_from_slice(CACHE_SLAB_MAGIC);
    out.extend_from_slice(&entry_gen.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(key_bytes);
    out.extend_from_slice(payload);
    let crc = crc32c::crc32c_append(
        crc32c::crc32c(&out[..26]),
        &out[CACHE_RECORD_HEADER_BYTES..],
    );
    out[26..30].copy_from_slice(&crc.to_be_bytes());
    out
}

fn decode_slab_record(
    raw: &[u8],
    expected_gen: u64,
    key: &str,
    offset: u64,
    len: u32,
) -> Option<Vec<u8>> {
    if raw.len() < CACHE_RECORD_HEADER_BYTES || &raw[0..4] != CACHE_SLAB_MAGIC {
        return None;
    }
    let entry_gen = u64::from_be_bytes(raw[4..12].try_into().ok()?);
    let stored_offset = u64::from_be_bytes(raw[12..20].try_into().ok()?);
    let stored_len = u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]);
    let key_len = usize::from(u16::from_be_bytes([raw[24], raw[25]]));
    let stored_crc = u32::from_be_bytes([raw[26], raw[27], raw[28], raw[29]]);
    if entry_gen != expected_gen || stored_offset != offset || stored_len != len {
        return None;
    }
    let key_end = CACHE_RECORD_HEADER_BYTES.checked_add(key_len)?;
    let expected_end = key_end.checked_add(len as usize)?;
    if raw.len() != expected_end || &raw[CACHE_RECORD_HEADER_BYTES..key_end] != key.as_bytes() {
        return None;
    }
    let crc = crc32c::crc32c_append(
        crc32c::crc32c(&raw[..26]),
        &raw[CACHE_RECORD_HEADER_BYTES..],
    );
    if crc != stored_crc {
        return None;
    }
    Some(raw[key_end..].to_vec())
}

#[cfg(unix)]
fn write_all_at(file: &File, offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut pos = offset;
    while !buf.is_empty() {
        let n = file.write_at(buf, pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to cache slab",
            ));
        }
        pos += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_all_at(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.write_all(buf)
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

    #[test]
    fn disk_read_cache_clock_retains_hot_slab_truncates_partial_tail_and_cleans_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("cache");
        fs::create_dir_all(cache_path.join("0a")).unwrap();
        fs::write(cache_path.join("0a/deadbeef.bin"), b"legacy").unwrap();
        fs::write(cache_path.join("stale.tmp"), b"orphan").unwrap();

        // Budget 16 * 128 = 2048 B => slab_cap = 128 B.
        // Each record: 30 B header + 6 B key ("k/0000") + 64 B payload = 100 B (1 record per slab).
        let cache = DiskReadCache::open(&cache_path, 2_048).unwrap();
        assert!(!cache_path.join("0a").exists());
        assert!(!cache_path.join("stale.tmp").exists());

        // Fill all 16 slabs with distinct entries.
        for i in 0..16u32 {
            let key = ObjectKey::try_from(format!("k/{i:04}")).unwrap();
            cache.put(&key, 0, 64, &[u8::try_from(i).unwrap(); 64]);
        }
        assert_eq!(cache.cached_bytes(), 16 * 100);

        // Touch slab 0's entry (`k/0000`) to set its CLOCK referenced bit.
        let hot_key = ObjectKey::try_from("k/0000").unwrap();
        assert_eq!(cache.get(&hot_key, 0, 64).unwrap(), vec![0u8; 64]);

        // Insert 2 more entries: CLOCK must give slab 0 a second chance and evict cold slabs 1 & 2.
        for i in 16..18u32 {
            let key = ObjectKey::try_from(format!("k/{i:04}")).unwrap();
            cache.put(&key, 0, 64, &[u8::try_from(i).unwrap(); 64]);
        }
        assert!(cache.cached_bytes() <= 2_048);
        assert_eq!(
            cache.get(&hot_key, 0, 64).unwrap(),
            vec![0u8; 64],
            "hot slab 0 should survive CLOCK sweep"
        );
        let cold_key = ObjectKey::try_from("k/0001").unwrap();
        assert_eq!(
            cache.get(&cold_key, 0, 64),
            None,
            "cold slab 1 should have been evicted first"
        );

        // Explicit evict tombstones on disk and persists across reopen.
        let evicted_key = ObjectKey::try_from("k/0005").unwrap();
        assert!(cache.get(&evicted_key, 0, 64).is_some());
        cache.evict(&evicted_key, 0, 64);
        assert_eq!(cache.get(&evicted_key, 0, 64), None);

        let newest_key = ObjectKey::try_from("k/0017").unwrap();
        let before_bytes = cache.cached_bytes();
        drop(cache);

        // Append torn partial tail bytes to slab_00.dat and corrupt bytes to slab_03.dat.
        let slab0 = cache_path.join("slab_00.dat");
        let mut s0_raw = fs::read(&slab0).unwrap();
        let s0_valid_len = s0_raw.len();
        s0_raw.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33]);
        fs::write(&slab0, &s0_raw).unwrap();

        let reopened = DiskReadCache::open(&cache_path, 2_048).unwrap();
        assert_eq!(fs::metadata(&slab0).unwrap().len(), s0_valid_len as u64);
        assert_eq!(reopened.cached_bytes(), before_bytes);
        assert_eq!(reopened.get(&hot_key, 0, 64).unwrap(), vec![0u8; 64]);
        assert_eq!(reopened.get(&newest_key, 0, 64).unwrap(), vec![17u8; 64]);
        assert_eq!(reopened.get(&evicted_key, 0, 64), None);
    }

    #[test]
    fn disk_read_cache_evict_does_not_resurrect_overwritten_entry_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("cache");
        let cache = DiskReadCache::open(&cache_path, 64 << 10).unwrap();
        let key = ObjectKey::try_from("seg/overwrite").unwrap();

        cache.put(&key, 0, 32, &[0x11u8; 32]);
        cache.put(&key, 0, 32, &[0x22u8; 32]);
        assert_eq!(cache.get(&key, 0, 32).unwrap(), vec![0x22u8; 32]);

        cache.evict(&key, 0, 32);
        assert_eq!(cache.get(&key, 0, 32), None);
        drop(cache);

        // Even if the older generation had survived untombstoned on disk (e.g., crash before
        // tombstoning the replaced slot), the newer generation's tombstone must suppress it.
        let slab0 = cache_path.join("slab_00.dat");
        let mut raw = fs::read(&slab0).unwrap();
        assert_eq!(&raw[0..4], CACHE_TOMBSTONE_MAGIC);
        raw[0..4].copy_from_slice(CACHE_SLAB_MAGIC);
        fs::write(&slab0, &raw).unwrap();

        let reopened = DiskReadCache::open(&cache_path, 64 << 10).unwrap();
        assert_eq!(reopened.get(&key, 0, 32), None);

        // Re-inserting after evict creates a higher generation that survives reopen.
        reopened.put(&key, 0, 32, &[0x33u8; 32]);
        drop(reopened);
        let reopened2 = DiskReadCache::open(&cache_path, 64 << 10).unwrap();
        assert_eq!(reopened2.get(&key, 0, 32).unwrap(), vec![0x33u8; 32]);
    }
}
