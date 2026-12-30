//! O(1) epoch-partitioned segment retention, subscriber watermark holds, and orphan pack GC.

use std::num::NonZeroU64;

use kernel::{Event, Sequence};
use serde::{Deserialize, Serialize};

use crate::engine::{Store, StoreError, StoreInner};
#[cfg(feature = "files")]
use crate::files::FileStore;
use crate::manifest::{REPLICA_BIT_LOCAL, SegmentId, SegmentMeta};
use crate::segment::BlockMeta;

/// Default orphan pack grace window (`24 hours`).
pub const DEFAULT_ORPHAN_PACK_GRACE_MS: i64 = 86_400_000;
/// Default remote object deletion grace window (`10 minutes`).
pub const DEFAULT_REMOTE_DELETE_GRACE_MS: i64 = 600_000;
/// Minimum retention epoch width (`1 day`).
pub const MIN_RETENTION_EPOCH_MS: i64 = 86_400_000;
/// Maximum retention epoch width (`30 days`).
pub const MAX_RETENTION_EPOCH_MS: i64 = 30 * 86_400_000;

/// Timestamp dimension governing retention expiry and epoch partitioning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RetentionTimeBasis {
    /// Expire and partition using wall-clock ingestion timestamps (`ingested_at`).
    #[default]
    IngestedAt,
    /// Expire and partition using logical event timestamps (`at`).
    EventAt,
}

/// Configuration policy for O(1) epoch-partitioned retention and orphan pack garbage collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RetentionPolicy {
    /// Retention time-to-live in milliseconds (`None` disables automatic expiration).
    pub ttl_ms: Option<i64>,
    /// Timestamp dimension used for epoch assignment and expiry cutoffs.
    pub time_basis: RetentionTimeBasis,
    /// Minimum age before an unreferenced sealed pack may be reclaimed (`24h` default).
    pub orphan_pack_grace_ms: i64,
    /// When `true`, hold segment expiration behind the minimum durable subscriber watermark.
    pub respect_subscriber_watermarks: bool,
    /// Delay before retired remote objects become eligible for remote deletion (`10m` default).
    pub remote_delete_grace_ms: i64,
}

/// Outcome summary of a single retention and orphan pack GC sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionReport {
    /// Number of expired segments retired from the manifest and live catalog.
    pub dropped_segments: usize,
    /// New monotonic retention floor sequence if it advanced during this sweep.
    pub advanced_floor_seq: Option<Sequence>,
    /// Number of unreferenced orphan packs retired during this sweep.
    pub retired_packs: usize,
    /// Number of remote object keys queued into `remote_delete_queue`.
    pub queued_remote_deletes: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            ttl_ms: None,
            time_basis: RetentionTimeBasis::IngestedAt,
            orphan_pack_grace_ms: DEFAULT_ORPHAN_PACK_GRACE_MS,
            respect_subscriber_watermarks: true,
            remote_delete_grace_ms: DEFAULT_REMOTE_DELETE_GRACE_MS,
        }
    }
}

impl RetentionPolicy {
    /// Computes the compaction and pack rotation epoch width (`clamp(ttl / 8, 1d, 30d)`).
    pub fn epoch_ms(&self) -> Option<i64> {
        let ttl = self.ttl_ms?;
        if ttl <= 0 {
            return None;
        }
        Some((ttl / 8).clamp(MIN_RETENTION_EPOCH_MS, MAX_RETENTION_EPOCH_MS))
    }
}

impl RetentionTimeBasis {
    #[inline]
    pub(crate) const fn segment_latest_ms(self, meta: &SegmentMeta) -> i64 {
        match self {
            Self::IngestedAt => meta.latest_ingested_at.as_millis(),
            Self::EventAt => meta.latest_at.as_millis(),
        }
    }

    #[inline]
    pub(crate) const fn block_time_bounds(self, block: &BlockMeta) -> (i64, i64) {
        match self {
            Self::IngestedAt => (
                block.earliest_ingested_at.as_millis(),
                block.latest_ingested_at.as_millis(),
            ),
            Self::EventAt => (block.earliest_at.as_millis(), block.latest_at.as_millis()),
        }
    }

    #[inline]
    pub(crate) const fn event_time_ms(self, event: &Event) -> i64 {
        match self {
            Self::IngestedAt => event.ingested_at.as_millis(),
            Self::EventAt => event.at.as_millis(),
        }
    }
}

/// Computes the monotonic retention floor sequence across the contiguous dropped prefix.
fn compute_next_floor(
    old_floor: u64,
    expired: &[SegmentMeta],
    surviving: &[SegmentMeta],
    hot_min_seq: Option<Sequence>,
) -> u64 {
    if expired.is_empty() {
        return old_floor;
    }
    let lowest_live_seq = surviving
        .iter()
        .map(|seg| seg.min_seq.get())
        .chain(hot_min_seq.map(Sequence::get))
        .min();

    let candidate = match lowest_live_seq {
        Some(live_min) => {
            let cap = live_min.saturating_sub(1);
            expired
                .iter()
                .filter(|seg| seg.min_seq.get() <= cap)
                .map(|seg| seg.max_seq.get().min(cap))
                .max()
                .unwrap_or(0)
        }
        None => expired
            .iter()
            .map(|seg| seg.max_seq.get())
            .max()
            .unwrap_or(0),
    };
    old_floor.max(candidate)
}

impl Store {
    /// Executes one O(1) epoch retention sweep against this store without file-pack GC.
    pub fn run_retention(&self, now_ms: i64) -> Result<RetentionReport, StoreError> {
        self.inner.run_retention_segments(now_ms)
    }

    /// Executes one O(1) epoch retention sweep and O(1) orphan pack GC against `files`.
    #[cfg(feature = "files")]
    pub fn run_retention_with_files(
        &self,
        now_ms: i64,
        files: &FileStore,
    ) -> Result<RetentionReport, StoreError> {
        let mut report = self.inner.run_retention_segments(now_ms)?;
        let (retired_packs, queued_pack_deletes) = self.inner.run_orphan_pack_gc(now_ms, files)?;
        report.retired_packs = retired_packs;
        report.queued_remote_deletes = report
            .queued_remote_deletes
            .saturating_add(queued_pack_deletes);
        Ok(report)
    }
}

impl StoreInner {
    pub(crate) fn run_retention_segments(
        &self,
        now_ms: i64,
    ) -> Result<RetentionReport, StoreError> {
        let local = self.require_local()?;
        let policy = &local.config.retention;
        let Some(ttl_ms) = policy.ttl_ms.filter(|&v| v > 0) else {
            return Ok(RetentionReport::default());
        };
        let _compact_guard = local.compact_mu.lock();

        let cutoff_ms = now_ms.saturating_sub(ttl_ms);
        let min_sub_pos = if policy.respect_subscriber_watermarks {
            local.state.min_subscriber_position()?
        } else {
            None
        };

        let eligible_after_ms = now_ms.saturating_add(policy.remote_delete_grace_ms.max(0));
        let epoch = self.writer_epoch();

        let (dropped_segments, old_floor, new_floor, queued_remote_deletes) = self
            .run_retention_under_catalog_lock(local, |hot_min_seq| {
                let live_segments = local.manifest.live_segments_unordered()?;

                let mut expired = Vec::new();
                let mut surviving = Vec::new();
                for seg in live_segments {
                    let is_old = policy.time_basis.segment_latest_ms(&seg) <= cutoff_ms;
                    let within_watermark = min_sub_pos.is_none_or(|wm| seg.max_seq <= wm);
                    if is_old && within_watermark {
                        expired.push(seg);
                    } else {
                        surviving.push(seg);
                    }
                }

                if expired.is_empty() {
                    return Ok((Vec::new(), 0, 0, 0));
                }

                let old_floor = local.manifest.retention_floor_seq()?;
                let new_floor = compute_next_floor(old_floor, &expired, &surviving, hot_min_seq);
                let expired_ids: Vec<SegmentId> = expired.iter().map(|seg| seg.seg_id).collect();
                let remote_keys: Vec<String> = expired
                    .iter()
                    .filter(|seg| (seg.replicas & !REPLICA_BIT_LOCAL) != 0)
                    .map(|seg| seg.rel_path.clone())
                    .collect();

                let outcome = local.manifest.commit_retention_drop(
                    epoch,
                    &expired_ids,
                    new_floor,
                    &remote_keys,
                    eligible_after_ms,
                )?;
                Ok((expired, old_floor, new_floor, outcome.queued_remote_deletes))
            })?;

        if dropped_segments == 0 {
            return Ok(RetentionReport::default());
        }

        let advanced_floor_seq = if new_floor > old_floor {
            NonZeroU64::new(new_floor).map(Sequence::new)
        } else {
            None
        };

        Ok(RetentionReport {
            dropped_segments,
            advanced_floor_seq,
            retired_packs: 0,
            queued_remote_deletes,
        })
    }

    #[cfg(feature = "files")]
    pub(crate) fn run_orphan_pack_gc(
        &self,
        now_ms: i64,
        files: &FileStore,
    ) -> Result<(usize, usize), StoreError> {
        let local = self.require_local()?;
        let policy = &local.config.retention;
        if policy.ttl_ms.is_none_or(|v| v <= 0) {
            return Ok((0, 0));
        }
        let _compact_guard = local.compact_mu.lock();

        let grace_cutoff_ms = now_ms.saturating_sub(policy.orphan_pack_grace_ms.max(0));
        let active_pack_id = files.active_pack_id();
        let candidates = local.manifest.find_orphan_packs(grace_cutoff_ms)?;
        let dead_packs: Vec<_> = candidates
            .into_iter()
            .filter(|pack| Some(pack.pack_id) != active_pack_id)
            .collect();
        if dead_packs.is_empty() {
            return Ok((0, 0));
        }

        let pack_ids: Vec<_> = dead_packs.iter().map(|pack| pack.pack_id).collect();
        let remote_keys: Vec<String> = dead_packs
            .iter()
            .filter(|pack| (pack.replicas & !REPLICA_BIT_LOCAL) != 0)
            .map(|pack| pack.rel_path.clone())
            .collect();
        let eligible_after_ms = now_ms.saturating_add(policy.remote_delete_grace_ms.max(0));
        let epoch = self.writer_epoch();

        let outcome = local.manifest.commit_pack_retirements(
            epoch,
            &pack_ids,
            &remote_keys,
            eligible_after_ms,
        )?;
        for pack in &dead_packs {
            let _ = files.evict_retired_pack(pack.pack_id);
        }
        Ok((outcome.retired_packs, outcome.queued_remote_deletes))
    }
}
