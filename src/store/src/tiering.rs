use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kernel::CodecId;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::engine::{Store, StoreError};
use crate::files::FileStore;
use crate::manifest::{ManifestDb, ManifestError, PackMeta, SegmentLevel, SegmentMeta};
use crate::object::{ObjectBackendError, ObjectKey};
use crate::pack::{FLAG_CHUNK_MEMBER, FLAG_CHUNKED, FLAG_CLOSE_COPY, PackError};
use crate::placement::{DistributedStorage, REPLICA_BIT_LOCAL};

const MS_PER_DAY: i64 = 86_400_000;
const PHOTO_1_ID: CodecId = CodecId(3);
const PHOTO_2_ID: CodecId = CodecId(6);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TieringError {
    #[error("tiering policy is disabled")]
    Disabled,
    #[error("lossy media re-encoding requires confirm_irreversible = true")]
    IrreversibleNotConfirmed,
    #[error("close codec {0} is not registered")]
    UnknownCloseCodec(String),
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
pub struct MediaReencodePolicy {
    pub after_days: u64,
    pub target_codec: String,
    pub confirm_irreversible: bool,
    pub min_savings_bytes: u64,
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
    pub media_reencode: Option<MediaReencodePolicy>,
    pub cold_offload: Option<ColdOffloadPolicy>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TierReport {
    pub dry_run: bool,
    pub packs_scanned: usize,
    pub blobs_reencoded: usize,
    pub blobs_kept_original: usize,
    pub packs_replaced: usize,
    pub bytes_before_reencode: u64,
    pub bytes_after_reencode: u64,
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

impl Default for MediaReencodePolicy {
    fn default() -> Self {
        Self {
            after_days: 90,
            target_codec: "still-1".to_owned(),
            confirm_irreversible: false,
            min_savings_bytes: 1_024,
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
        if let Some(reencode) = &policy.media_reencode {
            self.run_media_reencode(reencode, now_ms, dry_run, &mut report)?;
        }
        if let Some(offload) = &policy.cold_offload {
            self.run_cold_offload(offload, now_ms, dry_run, &mut report)?;
        }
        Ok(report)
    }

    fn run_media_reencode(
        &self,
        rule: &MediaReencodePolicy,
        now_ms: i64,
        dry_run: bool,
        report: &mut TierReport,
    ) -> Result<(), TieringError> {
        if !dry_run && !rule.confirm_irreversible {
            return Err(TieringError::IrreversibleNotConfirmed);
        }
        let Some(files) = &self.files else {
            return Ok(());
        };
        let close = files
            .codecs()
            .close_named(&rule.target_codec)
            .ok_or_else(|| TieringError::UnknownCloseCodec(rule.target_codec.clone()))?;
        let cutoff_ms = now_ms.saturating_sub(
            i64::try_from(rule.after_days)
                .unwrap_or(i64::MAX / MS_PER_DAY)
                .saturating_mul(MS_PER_DAY),
        );
        let live_packs = self.manifest.live_packs()?;
        for pack in live_packs {
            if pack.created_at_ms > cutoff_ms {
                continue;
            }
            report.packs_scanned += 1;
            let entries = files.read_pack_entries(pack.pack_id, Some(pack.sha256))?;
            let mut replacement_records = Vec::with_capacity(entries.len());
            let mut pack_reencoded = 0usize;
            let mut pack_before = 0u64;
            let mut pack_after = 0u64;

            for loc in &entries {
                let is_current = files
                    .lookup_location(&loc.hash)?
                    .is_some_and(|cur| cur.pack_id == loc.pack_id);
                if !is_current {
                    continue;
                }
                let is_exact_photo = (loc.codec == PHOTO_1_ID || loc.codec == PHOTO_2_ID)
                    && (loc.flags & (FLAG_CLOSE_COPY | FLAG_CHUNKED | FLAG_CHUNK_MEMBER)) == 0;
                if is_exact_photo
                    && let Ok(raw_jpeg) = files.read_decoded_entry(loc)
                    && let Ok(shrunk) = close.shrink(&raw_jpeg)
                {
                    let old_len = u64::from(loc.packed_size);
                    let new_len = shrunk.len() as u64;
                    if new_len.saturating_add(rule.min_savings_bytes) <= old_len {
                        pack_reencoded += 1;
                        pack_before = pack_before.saturating_add(old_len);
                        pack_after = pack_after.saturating_add(new_len);
                        if !dry_run {
                            replacement_records.push((
                                loc.hash,
                                loc.raw_size,
                                close.id(),
                                loc.flags | FLAG_CLOSE_COPY,
                                shrunk,
                            ));
                        }
                        continue;
                    }
                }
                report.blobs_kept_original += 1;
                if !dry_run {
                    let raw_packed = files.read_raw_entry(loc)?;
                    replacement_records.push((
                        loc.hash,
                        loc.raw_size,
                        loc.codec,
                        loc.flags,
                        raw_packed,
                    ));
                }
            }

            if pack_reencoded > 0 {
                report.blobs_reencoded += pack_reencoded;
                report.packs_replaced += 1;
                report.bytes_before_reencode =
                    report.bytes_before_reencode.saturating_add(pack_before);
                report.bytes_after_reencode =
                    report.bytes_after_reencode.saturating_add(pack_after);
                if !dry_run {
                    files.write_replacement_pack(&replacement_records)?;
                    files.retire_pack(pack.pack_id)?;
                    if let Some((storage, runtime)) = &self.distributed
                        && (pack.replicas & !REPLICA_BIT_LOCAL) != 0
                        && let Ok(key) = ObjectKey::try_from(pack.rel_path.as_str())
                    {
                        let st = Arc::clone(storage);
                        let _ =
                            run_tier_async(runtime, async move { st.delete_remote(&key).await });
                    }
                }
            }
        }
        Ok(())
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

        for candidate in candidates {
            let over_budget = rule
                .local_budget_bytes
                .is_some_and(|budget| local_total > budget);
            let old_enough = candidate.age_key().0 <= cutoff_ms;
            if !old_enough && !over_budget {
                continue;
            }
            let size_bytes = candidate.size_bytes();
            match candidate {
                OffloadCandidate::Pack(pack) => {
                    let Some(files) = &self.files else {
                        continue;
                    };
                    if !dry_run {
                        let abs = files.data_dir().join(&pack.rel_path);
                        let remote_mask = match ensure_remote_verified(
                            storage,
                            runtime,
                            &pack.rel_path,
                            &abs,
                            pack.size_bytes,
                            pack.sha256,
                            pack.replicas,
                            rule.require_remote_verified,
                        ) {
                            Ok(mask) => mask,
                            Err(TieringError::Io(ref err))
                                if err.kind() == io::ErrorKind::NotFound =>
                            {
                                continue;
                            }
                            Err(err) => return Err(err),
                        };
                        self.manifest.update_pack_replicas_fenced(
                            writer_epoch,
                            pack.pack_id,
                            remote_mask & !REPLICA_BIT_LOCAL,
                        )?;
                        let _ = files.evict_local_pack(pack.pack_id);
                    }
                    local_total = local_total.saturating_sub(size_bytes);
                    report.packs_offloaded += 1;
                    report.bytes_freed_local = report.bytes_freed_local.saturating_add(size_bytes);
                }
                OffloadCandidate::Segment(seg) => {
                    let Some(store) = &self.store else {
                        continue;
                    };
                    if !dry_run {
                        let abs = store.data_dir().join(&seg.rel_path);
                        let remote_mask = match ensure_remote_verified(
                            storage,
                            runtime,
                            &seg.rel_path,
                            &abs,
                            seg.size_bytes,
                            seg.sha256,
                            seg.replicas,
                            rule.require_remote_verified,
                        ) {
                            Ok(mask) => mask,
                            Err(TieringError::Io(ref err))
                                if err.kind() == io::ErrorKind::NotFound =>
                            {
                                continue;
                            }
                            Err(err) => return Err(err),
                        };
                        self.manifest.update_segment_replicas_fenced(
                            writer_epoch,
                            seg.seg_id,
                            remote_mask & !REPLICA_BIT_LOCAL,
                        )?;
                        let _ = store.evict_local_segment(seg.seg_id, &seg.rel_path);
                    }
                    local_total = local_total.saturating_sub(size_bytes);
                    report.segments_offloaded += 1;
                    report.bytes_freed_local = report.bytes_freed_local.saturating_add(size_bytes);
                }
            }
        }

        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn ensure_remote_verified(
    storage: &Arc<DistributedStorage>,
    runtime: &tokio::runtime::Handle,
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
        let st = Arc::clone(storage);
        let key_clone = key.clone();
        let owned_path = abs_path.to_path_buf();
        let rep = run_tier_async(runtime, async move {
            st.replicate_file_now(&key_clone, &owned_path, size_bytes, expected_sha256)
                .await
        })??;
        mask |= rep.replica_mask;
        if (mask & !REPLICA_BIT_LOCAL) == 0 {
            return Err(TieringError::RemoteVerificationFailed {
                key: rel_path.to_owned(),
            });
        }
    }
    if require_remote_verified {
        let st = Arc::clone(storage);
        let key_clone = key;
        let verified_mask = run_tier_async(runtime, async move {
            st.verify_remote_replica(&key_clone, expected_sha256).await
        })?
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

fn run_tier_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> Result<T, TieringError>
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
                .map_err(|_| TieringError::Io(io::Error::other("tiering async bridge panicked")))
        });
    }
    Ok(handle.block_on(fut))
}
