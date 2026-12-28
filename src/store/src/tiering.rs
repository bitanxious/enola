use std::fs;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kernel::CodecId;
use serde::{Deserialize, Serialize};

use crate::engine::{Store, StoreError};
use crate::files::FileStore;
use crate::manifest::{ManifestDb, ManifestError, SegmentLevel};
use crate::object::{ObjectBackendError, ObjectKey};
use crate::pack::{FLAG_CHUNKED, FLAG_CLOSE_COPY, PackError};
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
                    && (loc.flags & (FLAG_CLOSE_COPY | FLAG_CHUNKED)) == 0;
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
                    let _ = files.write_replacement_pack(&replacement_records)?;
                    let _ = files.retire_pack(pack.pack_id)?;
                }
            }
        }
        Ok(())
    }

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
        for pack in &packs {
            if pack.replicas & REPLICA_BIT_LOCAL != 0 {
                local_total = local_total.saturating_add(pack.size_bytes);
            }
        }
        for seg in &segments {
            if seg.replicas & REPLICA_BIT_LOCAL != 0 {
                local_total = local_total.saturating_add(seg.size_bytes);
            }
        }

        if let Some(files) = &self.files {
            let mut local_packs: Vec<_> = packs
                .into_iter()
                .filter(|p| p.replicas & REPLICA_BIT_LOCAL != 0)
                .collect();
            local_packs.sort_by_key(|p| (p.created_at_ms, p.pack_id.0));
            for pack in local_packs {
                let over_budget = rule
                    .local_budget_bytes
                    .is_some_and(|budget| local_total > budget);
                let old_enough = pack.created_at_ms <= cutoff_ms;
                if !old_enough && !over_budget {
                    continue;
                }
                if !dry_run {
                    let abs = files.data_dir().join(&pack.rel_path);
                    let remote_mask = ensure_remote_verified(
                        storage,
                        runtime,
                        &pack.rel_path,
                        &abs,
                        pack.sha256,
                        pack.replicas,
                        rule.require_remote_verified,
                    )?;
                    self.manifest
                        .update_pack_replicas(pack.pack_id, remote_mask & !REPLICA_BIT_LOCAL)?;
                    let _ = files.evict_local_pack(pack.pack_id);
                }
                local_total = local_total.saturating_sub(pack.size_bytes);
                report.packs_offloaded += 1;
                report.bytes_freed_local = report.bytes_freed_local.saturating_add(pack.size_bytes);
            }
        }

        if let Some(store) = &self.store {
            let mut local_segs: Vec<_> = segments
                .into_iter()
                .filter(|s| {
                    s.replicas & REPLICA_BIT_LOCAL != 0 && s.level >= rule.min_segment_level
                })
                .collect();
            local_segs.sort_by_key(|s| (s.latest_ingested_at.as_millis(), s.seg_id.0));
            for seg in local_segs {
                let over_budget = rule
                    .local_budget_bytes
                    .is_some_and(|budget| local_total > budget);
                let old_enough = seg.latest_ingested_at.as_millis() <= cutoff_ms;
                if !old_enough && !over_budget {
                    continue;
                }
                if !dry_run {
                    let abs = store.data_dir().join(&seg.rel_path);
                    let remote_mask = ensure_remote_verified(
                        storage,
                        runtime,
                        &seg.rel_path,
                        &abs,
                        seg.sha256,
                        seg.replicas,
                        rule.require_remote_verified,
                    )?;
                    self.manifest
                        .update_segment_replicas(seg.seg_id, remote_mask & !REPLICA_BIT_LOCAL)?;
                    let _ = store.evict_local_segment(seg.seg_id, &seg.rel_path);
                }
                local_total = local_total.saturating_sub(seg.size_bytes);
                report.segments_offloaded += 1;
                report.bytes_freed_local = report.bytes_freed_local.saturating_add(seg.size_bytes);
            }
        }

        Ok(())
    }
}

fn ensure_remote_verified(
    storage: &Arc<DistributedStorage>,
    runtime: &tokio::runtime::Handle,
    rel_path: &str,
    abs_path: &std::path::Path,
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
        let bytes = fs::read(abs_path)?;
        let st = Arc::clone(storage);
        let key_clone = key.clone();
        let rep = run_tier_async(runtime, async move {
            st.put_immutable(&key_clone, &bytes, expected_sha256).await
        })?;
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
        let verified = run_tier_async(runtime, async move {
            st.get_all_verified(&key_clone, expected_sha256).await
        });
        if verified.is_err() {
            return Err(TieringError::RemoteVerificationFailed {
                key: rel_path.to_owned(),
            });
        }
    }
    Ok(mask)
}

fn run_tier_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        handle.block_on(fut)
    }
}
