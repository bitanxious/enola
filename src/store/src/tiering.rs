use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::engine::{Store, StoreError};
use crate::files::FileStore;
use crate::manifest::{
    ManifestDb, ManifestError, PackMeta, REPLICA_BIT_LOCAL, SegmentId, SegmentLevel, SegmentMeta,
};
use crate::object::{ObjectBackendError, ObjectKey};
use crate::pack::PackError;
use crate::placement::{DistributedStorage, run_sync_bridge};

const MS_PER_DAY: i64 = 86_400_000;
const TIER_OFFLOAD_CONCURRENCY: usize = 4;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TieringError {
    #[error("tiering policy is disabled")]
    Disabled,
    #[error("tiering requires a manifest database")]
    MissingManifest,
    #[error("cold offload requires distributed storage")]
    MissingDistributedStorage,
    #[error("remote verification failed for {key}")]
    RemoteVerificationFailed { key: String },
    #[error("pack error during tiering")]
    Pack(#[from] PackError),
    #[error("manifest error during tiering")]
    Manifest(#[from] ManifestError),
    #[error("store error during tiering")]
    Store(#[from] StoreError),
    #[error("object storage error during tiering")]
    Object(#[from] ObjectBackendError),
    #[error("io error during tiering")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColdOffloadPolicy {
    pub after_days: u64,
    pub local_budget_bytes: Option<u64>,
    pub min_segment_level: SegmentLevel,
    pub require_remote_verified: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TieringPolicy {
    pub enabled: bool,
    pub cold_offload: Option<ColdOffloadPolicy>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TierReport {
    pub dry_run: bool,
    pub packs_offloaded: usize,
    pub segments_offloaded: usize,
    pub bytes_freed_local: u64,
}

pub struct TierEngine {
    store: Option<Arc<Store>>,
    files: Option<FileStore>,
    manifest: Arc<ManifestDb>,
    distributed: Option<(Arc<DistributedStorage>, tokio::runtime::Handle)>,
    run_lock: Mutex<()>,
}

enum OffloadCandidate {
    Pack(PackMeta),
    Segment(SegmentMeta),
}

struct OffloadJob {
    idx: usize,
    rel_path: String,
    abs_path: PathBuf,
    size_bytes: u64,
    sha256: [u8; 32],
    replicas: u64,
}

impl OffloadCandidate {
    const fn age_key(&self) -> (i64, u64) {
        match self {
            Self::Pack(p) => (p.created_at_ms, p.pack_id.0),
            Self::Segment(s) => (s.latest_ingested_at.as_millis(), s.seg_id.0),
        }
    }

    const fn size_bytes(&self) -> u64 {
        match self {
            Self::Pack(p) => p.size_bytes,
            Self::Segment(s) => s.size_bytes,
        }
    }
}

impl Default for ColdOffloadPolicy {
    fn default() -> Self {
        Self {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }
    }
}

impl TierEngine {
    pub fn new(
        store: Option<Arc<Store>>,
        files: Option<FileStore>,
        manifest: Arc<ManifestDb>,
    ) -> Self {
        let distributed = files
            .as_ref()
            .and_then(FileStore::distributed_storage)
            .map(|(s, rt)| (Arc::clone(s), rt.clone()))
            .or_else(|| store.as_ref().and_then(|s| s.distributed_storage()));
        Self {
            store,
            files,
            manifest,
            distributed,
            run_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn with_distributed(
        mut self,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        self.distributed = Some((storage, runtime));
        self
    }

    pub fn run_now(
        &self,
        policy: &TieringPolicy,
        dry_run: bool,
    ) -> Result<TierReport, TieringError> {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let now_ms = i64::try_from(millis).unwrap_or(i64::MAX);
        self.run(policy, now_ms, dry_run)
    }

    pub fn run(
        &self,
        policy: &TieringPolicy,
        now_ms: i64,
        dry_run: bool,
    ) -> Result<TierReport, TieringError> {
        if !policy.enabled {
            return Err(TieringError::Disabled);
        }
        let _guard = self.run_lock.lock();
        let mut report = TierReport {
            dry_run,
            ..TierReport::default()
        };
        if let Some(offload) = &policy.cold_offload {
            self.run_cold_offload(offload, now_ms, dry_run, &mut report)?;
        }
        Ok(report)
    }

    #[allow(clippy::too_many_lines)]
    fn run_cold_offload(
        &self,
        rule: &ColdOffloadPolicy,
        now_ms: i64,
        dry_run: bool,
        report: &mut TierReport,
    ) -> Result<(), TieringError> {
        let Some((storage, runtime)) = &self.distributed else {
            return Err(TieringError::MissingDistributedStorage);
        };
        let cutoff_ms = now_ms.saturating_sub(
            i64::try_from(rule.after_days)
                .unwrap_or(i64::MAX / MS_PER_DAY)
                .saturating_mul(MS_PER_DAY),
        );

        let mut local_total = 0u64;
        let packs = self.manifest.live_packs()?;
        let segments = self.manifest.live_segments()?;
        let mut candidates = Vec::new();
        for pack in packs {
            if pack.replicas & REPLICA_BIT_LOCAL != 0 {
                local_total = local_total.saturating_add(pack.size_bytes);
                if self.files.is_some() {
                    candidates.push(OffloadCandidate::Pack(pack));
                }
            }
        }
        for seg in segments {
            if seg.replicas & REPLICA_BIT_LOCAL != 0 {
                local_total = local_total.saturating_add(seg.size_bytes);
                if self.store.is_some() && seg.level >= rule.min_segment_level {
                    candidates.push(OffloadCandidate::Segment(seg));
                }
            }
        }
        candidates.sort_by_key(OffloadCandidate::age_key);

        let writer_epoch = self
            .store
            .as_ref()
            .map_or_else(|| self.manifest.epoch(), |s| Ok(s.writer_epoch()))?;

        let mut selected = Vec::new();
        for candidate in candidates {
            let over_budget = rule
                .local_budget_bytes
                .is_some_and(|budget| local_total > budget);
            let old_enough = candidate.age_key().0 <= cutoff_ms;
            if !old_enough && !over_budget {
                continue;
            }
            let size_bytes = candidate.size_bytes();
            local_total = local_total.saturating_sub(size_bytes);
            if dry_run {
                match candidate {
                    OffloadCandidate::Pack(_) => report.packs_offloaded += 1,
                    OffloadCandidate::Segment(_) => report.segments_offloaded += 1,
                }
                report.bytes_freed_local = report.bytes_freed_local.saturating_add(size_bytes);
            } else {
                selected.push(candidate);
            }
        }
        if dry_run || selected.is_empty() {
            return Ok(());
        }

        let jobs: Vec<OffloadJob> = selected
            .iter()
            .enumerate()
            .filter_map(|(idx, candidate)| match candidate {
                OffloadCandidate::Pack(pack) => self.files.as_ref().map(|files| OffloadJob {
                    idx,
                    rel_path: pack.rel_path.clone(),
                    abs_path: files.data_dir().join(&pack.rel_path),
                    size_bytes: pack.size_bytes,
                    sha256: pack.sha256,
                    replicas: pack.replicas,
                }),
                OffloadCandidate::Segment(seg) => self
                    .store
                    .as_ref()
                    .and_then(|store| store.data_dir())
                    .map(|data_dir| OffloadJob {
                        idx,
                        rel_path: seg.rel_path.clone(),
                        abs_path: data_dir.join(&seg.rel_path),
                        size_bytes: seg.size_bytes,
                        sha256: seg.sha256,
                        replicas: seg.replicas,
                    }),
            })
            .collect();

        let storage_arc = Arc::clone(storage);
        let require_verified = rule.require_remote_verified;
        let mut verified_masks = run_sync_bridge(runtime, async move {
            verify_offload_jobs(&storage_arc, jobs, require_verified).await
        })??;
        verified_masks.sort_unstable_by_key(|(idx, _)| *idx);

        let mut evict_segments: Vec<(SegmentId, String)> = Vec::new();
        for (idx, remote_mask) in verified_masks {
            match &selected[idx] {
                OffloadCandidate::Pack(pack) => {
                    let Some(files) = &self.files else {
                        continue;
                    };
                    if let Err(err) = self.manifest.update_pack_replicas_fenced(
                        writer_epoch,
                        pack.pack_id,
                        remote_mask & !REPLICA_BIT_LOCAL,
                    ) {
                        if let Some(store) = &self.store
                            && !evict_segments.is_empty()
                        {
                            let _ = store.evict_local_segments(&evict_segments);
                        }
                        return Err(TieringError::Manifest(err));
                    }
                    let _ = files.evict_local_pack(pack.pack_id);
                    report.packs_offloaded += 1;
                    report.bytes_freed_local =
                        report.bytes_freed_local.saturating_add(pack.size_bytes);
                }
                OffloadCandidate::Segment(seg) => {
                    if self.store.is_none() {
                        continue;
                    }
                    if let Err(err) = self.manifest.update_segment_replicas_fenced(
                        writer_epoch,
                        seg.seg_id,
                        remote_mask & !REPLICA_BIT_LOCAL,
                    ) {
                        if let Some(store) = &self.store
                            && !evict_segments.is_empty()
                        {
                            let _ = store.evict_local_segments(&evict_segments);
                        }
                        return Err(TieringError::Manifest(err));
                    }
                    evict_segments.push((seg.seg_id, seg.rel_path.clone()));
                    report.segments_offloaded += 1;
                    report.bytes_freed_local =
                        report.bytes_freed_local.saturating_add(seg.size_bytes);
                }
            }
        }
        if let Some(store) = &self.store
            && !evict_segments.is_empty()
        {
            let _ = store.evict_local_segments(&evict_segments);
        }

        Ok(())
    }
}

async fn verify_offload_jobs(
    storage: &Arc<DistributedStorage>,
    jobs: Vec<OffloadJob>,
    require_remote_verified: bool,
) -> Result<Vec<(usize, u64)>, TieringError> {
    let mut set: JoinSet<(usize, Result<u64, TieringError>)> = JoinSet::new();
    let mut verified = Vec::with_capacity(jobs.len());
    let mut pending = jobs.into_iter();

    let spawn_job = |set: &mut JoinSet<(usize, Result<u64, TieringError>)>, job: OffloadJob| {
        let st = Arc::clone(storage);
        set.spawn(async move {
            let res = ensure_remote_verified_async(
                &st,
                &job.rel_path,
                &job.abs_path,
                job.size_bytes,
                job.sha256,
                job.replicas,
                require_remote_verified,
            )
            .await;
            (job.idx, res)
        });
    };

    for job in pending.by_ref().take(TIER_OFFLOAD_CONCURRENCY) {
        spawn_job(&mut set, job);
    }

    while let Some(joined) = set.join_next().await {
        let (idx, res) = match joined {
            Ok(pair) => pair,
            Err(err) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(TieringError::Io(io::Error::other(err.to_string())));
            }
        };
        match res {
            Ok(mask) => verified.push((idx, mask)),
            Err(
                TieringError::Io(ref err) | TieringError::Object(ObjectBackendError::Io(ref err)),
            ) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(err);
            }
        }
        if let Some(job) = pending.next() {
            spawn_job(&mut set, job);
        }
    }
    Ok(verified)
}

async fn ensure_remote_verified_async(
    storage: &DistributedStorage,
    rel_path: &str,
    abs_path: &Path,
    size_bytes: u64,
    expected_sha256: [u8; 32],
    current_replicas: u64,
    require_remote_verified: bool,
) -> Result<u64, TieringError> {
    let key =
        ObjectKey::try_from(rel_path).map_err(|_| TieringError::RemoteVerificationFailed {
            key: rel_path.to_owned(),
        })?;
    let mut mask = current_replicas;
    if (mask & !REPLICA_BIT_LOCAL) == 0 {
        let check_path = abs_path.to_path_buf();
        tokio::task::spawn_blocking(move || std::fs::metadata(&check_path))
            .await
            .map_err(|err| TieringError::Io(io::Error::other(err.to_string())))??;
        let rep = storage
            .replicate_file_now(&key, abs_path, size_bytes, expected_sha256)
            .await?;
        mask |= rep.replica_mask;
        if (mask & !REPLICA_BIT_LOCAL) == 0 {
            let recheck_path = abs_path.to_path_buf();
            let recheck = tokio::task::spawn_blocking(move || std::fs::metadata(&recheck_path))
                .await
                .map_err(|err| TieringError::Io(io::Error::other(err.to_string())))?;
            if matches!(recheck, Err(ref err) if err.kind() == io::ErrorKind::NotFound) {
                return Err(TieringError::Io(io::Error::from(io::ErrorKind::NotFound)));
            }
            return Err(TieringError::RemoteVerificationFailed {
                key: rel_path.to_owned(),
            });
        }
    }
    if require_remote_verified {
        let verified_mask = storage
            .verify_remote_replica(&key, expected_sha256)
            .await
            .map_err(|_| TieringError::RemoteVerificationFailed {
                key: rel_path.to_owned(),
            })?;
        if (verified_mask & !REPLICA_BIT_LOCAL) == 0 {
            return Err(TieringError::RemoteVerificationFailed {
                key: rel_path.to_owned(),
            });
        }
        mask |= verified_mask;
    }
    Ok(mask)
}
