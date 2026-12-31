//! LSM-style background compaction orchestration (L0 → L1 → L2 → L3) and worker budgeting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

use kernel::FileHash;
use parking_lot::Mutex;

use crate::index::stream_bucket_parts;
use crate::manifest::{CompactionAddEntry, PackId, SegmentId, SegmentLevel, SegmentMeta};
use crate::pool::segment_pool;
use crate::retention::RetentionTimeBasis;
use crate::segment::{
    BlockReadHint, CompactInput, LazyBlock, OwnedWriteOptions, PassthroughMode, SegmentFilter,
    SegmentReader, SegmentSummary, SharedCompactionDict, StagedSegment,
    compact_segments_streaming_staged, compact_segments_streaming_staged_with_dict,
    train_shared_compaction_dict,
};
use crate::wal::sync_dir;

use super::query::fold_duplicates;
use super::{LocalWriteHandle, StoreError, StoreInner, segment_rel_path};

const MAX_L2_BUCKETS_PER_STEP: usize = 64;
const MAX_L2_INPUTS_PER_L3: usize = 64;
const MIN_L2_TO_L3_STEP_BYTES: u64 = 256 << 20;
const URGENT_L2_BUCKET_SEGMENTS: usize = 32;
const L3_TIER_COMPACTION_TRIGGER: usize = 4;
const L3_TIER_BOUNDS: [u64; 3] = [4 << 20, 16 << 20, 64 << 20];
pub(super) const COMPACTION_MEM_BUDGET_BYTES: u64 = 2 << 30;
pub(super) const BACKGROUND_COMPACTION_MEM_BUDGET_BYTES: u64 = COMPACTION_MEM_BUDGET_BYTES / 4;
pub(super) const BACKGROUND_COMPACTION_MAX_WORKERS: usize = 6;
const BACKGROUND_COMPACTION_MAX_OUTER_WORKERS: usize = 2;
#[cfg(target_os = "linux")]
pub(super) const MAX_COMPACTION_OPEN_FDS: usize = 64;
#[cfg(not(target_os = "linux"))]
pub(super) const MAX_COMPACTION_OPEN_FDS: usize = 48;
const MIN_ESTIMATED_JOB_WORKING_SET_BYTES: u64 = 32 << 20;
const BACKGROUND_LARGE_JOB_THRESHOLD_BYTES: u64 = MIN_ESTIMATED_JOB_WORKING_SET_BYTES;
const PUBLISH_PIPELINE_CAPACITY: usize = 2;
pub(super) const MAX_FANOUT_INPUT_SEGMENTS: usize = 96;
const MAX_DIRECT_L3_WINDOW_BYTES: u64 = 2 << 30;

type BucketEpochKey = (u8, Option<i64>);

struct CompactionCreated {
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
    abs_path: PathBuf,
    referenced_file_hashes: Vec<FileHash>,
    inherit_from: Vec<SegmentId>,
}

enum BucketJobInputs {
    Opened(Arc<[CompactInput]>),
    Lazy(Vec<(SegmentMeta, PassthroughMode)>),
}

struct BucketJob {
    bucket: u8,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
    inputs: BucketJobInputs,
    inherit_from: Vec<SegmentId>,
}

struct StagedBucketOutput {
    bucket: u8,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
    inherit_from: Vec<SegmentId>,
    staged: StagedSegment,
}

struct PublishOutcome {
    created: Vec<CompactionCreated>,
    first_err: Option<StoreError>,
}

#[derive(Clone, Copy)]
struct CompactionBudget {
    workers: usize,
    mem_budget_bytes: u64,
    max_outer_workers_for_large_jobs: usize,
}

impl CompactionBudget {
    fn split_workers(
        self,
        jobs: usize,
        estimated_job_bytes: u64,
        max_inputs_per_job: usize,
    ) -> (usize, usize) {
        let (mut outer, mut inner) = split_compaction_worker_budget(
            self.workers,
            jobs,
            estimated_job_bytes,
            max_inputs_per_job,
            self.mem_budget_bytes,
        );
        if estimated_job_bytes >= BACKGROUND_LARGE_JOB_THRESHOLD_BYTES
            && outer > self.max_outer_workers_for_large_jobs
        {
            outer = self.max_outer_workers_for_large_jobs.max(1);
            inner = (self.workers.max(1) / outer).max(1);
        }
        (outer, inner)
    }
}

struct BucketRunCtx<'a> {
    store: &'a Arc<StoreInner>,
    level: SegmentLevel,
    epoch: u64,
    opts: &'a Arc<OwnedWriteOptions>,
    shared_dict: Option<&'a Arc<SharedCompactionDict>>,
    outer_workers: usize,
    inner_workers: usize,
}

impl StoreInner {
    /// Executes a single compaction step across L0, L1, L2, and L3, returning `true` if work was done.
    pub(super) fn compact_step(self: &Arc<Self>) -> Result<bool, StoreError> {
        self.compact_step_with_budget(|local| CompactionBudget {
            workers: resolve_compaction_workers(local.config.compaction_workers),
            mem_budget_bytes: COMPACTION_MEM_BUDGET_BYTES,
            max_outer_workers_for_large_jobs: usize::MAX,
        })
    }

    /// Executes a single throttled background compaction step so WAL sealing and readers keep
    /// priority on the shared worker pool and memory budget.
    pub(super) fn compact_step_background(self: &Arc<Self>) -> Result<bool, StoreError> {
        self.compact_step_with_budget(|local| CompactionBudget {
            workers: background_compaction_workers(local.config.compaction_workers),
            mem_budget_bytes: BACKGROUND_COMPACTION_MEM_BUDGET_BYTES,
            max_outer_workers_for_large_jobs: BACKGROUND_COMPACTION_MAX_OUTER_WORKERS,
        })
    }

    fn compact_step_with_budget(
        self: &Arc<Self>,
        resolve_budget: impl FnOnce(&LocalWriteHandle) -> CompactionBudget,
    ) -> Result<bool, StoreError> {
        let local = self.require_local()?;
        let _compact_guard = local.compact_mu.lock();
        let budget = resolve_budget(local);
        let outcome = self.run_compaction_once(local, budget);
        match &outcome {
            Ok(false) => {
                self.health_errors.lock().last_merge = None;
                let _ = local.manifest.flush_pending_purges();
                local.manifest.incremental_vacuum_and_checkpoint();
            }
            Ok(true) => self.health_errors.lock().last_merge = None,
            Err(error) => self.health_errors.lock().last_merge = Some(error.to_string()),
        }
        outcome
    }

    /// Seals all pending WAL data and runs compaction steps until quiescent.
    pub(super) fn compact_all(self: &Arc<Self>) -> Result<(), StoreError> {
        let _ = self.seal_wal()?;
        while self.compact_step()? {}
        Ok(())
    }

    fn run_compaction_once(
        self: &Arc<Self>,
        local: &LocalWriteHandle,
        budget: CompactionBudget,
    ) -> Result<bool, StoreError> {
        let epoch_cfg = local
            .config
            .retention
            .epoch_ms()
            .map(|em| (local.config.retention.time_basis, em));
        let mut l0: Vec<SegmentMeta> = Vec::new();
        let mut l1: Vec<SegmentMeta> = Vec::new();
        let mut l2_by_group: BTreeMap<BucketEpochKey, Vec<SegmentMeta>> = BTreeMap::new();
        let mut l3_by_group: BTreeMap<BucketEpochKey, Vec<SegmentMeta>> = BTreeMap::new();
        self.collect_compaction_levels(
            epoch_cfg,
            &mut l0,
            &mut l1,
            &mut l2_by_group,
            &mut l3_by_group,
        );

        let l0_trigger = local.config.l0_compaction_trigger.max(1);
        let l1_trigger = local.config.l1_compaction_trigger.max(1);
        let l2_trigger = local.config.l2_bucket_compaction_trigger.max(1);
        let l3_cap = local.config.l3_target_bytes;
        let l0_direct_l2_threshold = l0_trigger.saturating_mul(l1_trigger).max(8);
        let l0_direct_l3_threshold = l0_trigger
            .saturating_mul(l1_trigger)
            .saturating_mul(l2_trigger)
            .max(32);

        if l0.len() >= l0_direct_l3_threshold
            && !has_urgent_l2_backlog(&l2_by_group, l2_trigger, l3_cap)
        {
            let window = select_direct_l3_window(&mut l0, &mut l1, l0_direct_l3_threshold);
            self.compact_fanout_to_buckets(local, &window, SegmentLevel::L3, budget)?;
            return Ok(true);
        }

        let l2_groups = select_l2_to_l3_groups(l2_by_group, &l3_by_group, l2_trigger, l3_cap);
        if !l2_groups.is_empty() {
            self.compact_l2_buckets_to_l3(local, l2_groups, budget)?;
            return Ok(true);
        }

        let l3_groups = select_l3_tier_groups(l3_by_group, l3_cap);
        if !l3_groups.is_empty() {
            self.compact_l2_buckets_to_l3(local, l3_groups, budget)?;
            return Ok(true);
        }

        if l1.len() >= l1_trigger {
            l1.sort_by_key(|seg| seg.seg_id);
            l1.truncate(l1_trigger.min(MAX_FANOUT_INPUT_SEGMENTS));
            self.compact_fanout_to_buckets(local, &l1, SegmentLevel::L2, budget)?;
            return Ok(true);
        }

        if l0.len() >= l0_direct_l3_threshold {
            let window = select_direct_l3_window(&mut l0, &mut l1, l0_direct_l3_threshold);
            self.compact_fanout_to_buckets(local, &window, SegmentLevel::L3, budget)?;
            return Ok(true);
        }

        if l0.len() >= l0_direct_l2_threshold {
            l0.sort_by_key(|seg| seg.seg_id);
            let batch_len = l0.len().min(
                l0_trigger
                    .saturating_mul(2)
                    .saturating_mul(l1_trigger)
                    .clamp(8, MAX_FANOUT_INPUT_SEGMENTS),
            );
            l0.truncate(batch_len);
            self.compact_fanout_to_buckets(local, &l0, SegmentLevel::L2, budget)?;
            return Ok(true);
        }

        if l0.len() >= l0_trigger {
            l0.sort_by_key(|seg| seg.seg_id);
            l0.truncate(l0_trigger.saturating_mul(2));
            self.compact_into_single(local, &l0, SegmentLevel::L1, None, budget)?;
            return Ok(true);
        }

        Ok(false)
    }

    fn collect_compaction_levels(
        &self,
        epoch_cfg: Option<(RetentionTimeBasis, i64)>,
        l0: &mut Vec<SegmentMeta>,
        l1: &mut Vec<SegmentMeta>,
        l2_by_group: &mut BTreeMap<BucketEpochKey, Vec<SegmentMeta>>,
        l3_by_group: &mut BTreeMap<BucketEpochKey, Vec<SegmentMeta>>,
    ) {
        let catalog = self.read.catalog.load();
        catalog.for_each_segment(|entry| {
            let seg = &entry.meta;
            match (seg.level, seg.bucket) {
                (SegmentLevel::L0, _) => l0.push(seg.clone()),
                (SegmentLevel::L1, _) => l1.push(seg.clone()),
                (SegmentLevel::L2, Some(bucket)) => {
                    let epoch =
                        epoch_cfg.map(|(basis, em)| basis.segment_latest_ms(seg).div_euclid(em));
                    l2_by_group
                        .entry((bucket, epoch))
                        .or_default()
                        .push(seg.clone());
                }
                (SegmentLevel::L3, Some(bucket)) => {
                    let epoch =
                        epoch_cfg.map(|(basis, em)| basis.segment_latest_ms(seg).div_euclid(em));
                    l3_by_group
                        .entry((bucket, epoch))
                        .or_default()
                        .push(seg.clone());
                }
                _ => {}
            }
            true
        });
    }

    fn compact_into_single(
        &self,
        local: &LocalWriteHandle,
        inputs: &[SegmentMeta],
        target_level: SegmentLevel,
        target_bucket: Option<u8>,
        budget: CompactionBudget,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut compact_inputs = Vec::with_capacity(inputs.len());
        for seg in inputs {
            compact_inputs.push(CompactInput {
                reader: self.open_segment_for_compaction(seg)?,
                stream_indices: None,
                passthrough: PassthroughMode::Full,
                time_epoch_filter: None,
            });
        }
        let seg_id = local.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(target_level, target_bucket, seg_id);
        let abs_path = local.config.data_dir.join(&rel_path);
        match target_level {
            SegmentLevel::L2 => {
                let _ = ensure_l2_dir(local)?;
            }
            SegmentLevel::L3 => {
                if let Some(bucket) = target_bucket
                    && ensure_bucket_dir(local, SegmentLevel::L3, bucket)?
                {
                    sync_dir(&local.config.data_dir.join("blocks/L3"))?;
                }
            }
            _ => {}
        }
        let opts = self.owned_write_options_for(local, target_level, true, true);
        let workers = budget.workers;
        let staged_opt = {
            let compact_inputs: Arc<[CompactInput]> = Arc::from(compact_inputs);
            compact_segments_streaming_staged(
                &abs_path,
                &compact_inputs,
                &opts,
                workers,
                fold_duplicates,
            )?
        };
        let summary_opt = staged_opt.map(StagedSegment::publish).transpose()?;
        let retire_ids: Vec<SegmentId> = inputs.iter().map(|seg| seg.seg_id).collect();
        let explicit_packs = match &summary_opt {
            Some(summary) => {
                match Self::resolve_pack_refs(local, &summary.referenced_file_hashes) {
                    Ok(packs) => packs,
                    Err(error) => {
                        let _ = fs::remove_file(&abs_path);
                        return Err(error);
                    }
                }
            }
            None => Vec::new(),
        };
        let epoch = self.writer_epoch();
        let prev = {
            let catalog_guard = local.catalog_mu.lock();
            if let Some(summary) = summary_opt {
                let meta = meta_from_summary(
                    seg_id,
                    target_level,
                    target_bucket,
                    rel_path,
                    epoch,
                    &summary,
                );
                let add = [CompactionAddEntry {
                    meta: &meta,
                    filter_blob: summary.filter_blob.as_slice(),
                    explicit_pack_ids: explicit_packs.as_slice(),
                    inherit_from: retire_ids.as_slice(),
                }];
                if let Err(error) =
                    local
                        .manifest
                        .commit_compaction_with_refs(epoch, &retire_ids, &add)
                {
                    drop(catalog_guard);
                    let _ = fs::remove_file(&abs_path);
                    return Err(StoreError::Manifest(error));
                }
                let swapped = self.apply_catalog_delta_locked(
                    local,
                    inputs,
                    vec![(meta, Some(summary.filter))],
                );
                drop(catalog_guard);
                swapped
            } else {
                local
                    .manifest
                    .commit_compaction_with_refs(epoch, &retire_ids, &[])?;
                let swapped = self.apply_catalog_delta_locked(local, inputs, Vec::new());
                drop(catalog_guard);
                swapped
            }
        };
        self.evict_segment_caches(inputs);
        self.retire_catalog_entries(local, inputs, prev);
        Ok(())
    }

    fn compact_l2_buckets_to_l3(
        self: &Arc<Self>,
        local: &LocalWriteHandle,
        groups: Vec<(u8, Vec<SegmentMeta>)>,
        budget: CompactionBudget,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let upgrade_fast_l2 = matches!(local.config.text_codec.as_str(), "chat-1" | "chat-2");
        let mut jobs = Vec::with_capacity(groups.len());
        let mut retired = Vec::new();
        let mut created_l3_dir = false;
        let mut max_job_bytes = 0u64;
        let mut max_inputs_per_job = 0usize;

        for (bucket, metas) in groups {
            if ensure_bucket_dir(local, SegmentLevel::L3, bucket)? {
                created_l3_dir = true;
            }
            let job_bytes = sum_segment_bytes(&metas);
            max_job_bytes = max_job_bytes.max(job_bytes);
            max_inputs_per_job = max_inputs_per_job.max(metas.len());

            let mut lazy_specs = Vec::with_capacity(metas.len());
            let mut source_ids = Vec::with_capacity(metas.len());
            for seg in &metas {
                let passthrough = if seg.level == SegmentLevel::L3 || !upgrade_fast_l2 {
                    PassthroughMode::Full
                } else {
                    PassthroughMode::TextUpgrade
                };
                source_ids.push(seg.seg_id);
                lazy_specs.push((seg.clone(), passthrough));
            }
            retired.extend(metas);
            let seg_id = local.manifest.alloc_segment_id();
            let rel_path = segment_rel_path(SegmentLevel::L3, Some(bucket), seg_id);
            let abs_path = local.config.data_dir.join(&rel_path);
            jobs.push(BucketJob {
                bucket,
                seg_id,
                rel_path,
                abs_path,
                inputs: BucketJobInputs::Lazy(lazy_specs),
                inherit_from: source_ids,
            });
        }
        if created_l3_dir {
            sync_dir(&local.config.data_dir.join("blocks/L3"))?;
        }

        let opts = self.owned_write_options_for(local, SegmentLevel::L3, true, true);
        let epoch = self.writer_epoch();
        let (outer_workers, inner_workers) =
            budget.split_workers(jobs.len(), max_job_bytes, max_inputs_per_job);
        let ctx = BucketRunCtx {
            store: self,
            level: SegmentLevel::L3,
            epoch,
            opts: &opts,
            shared_dict: None,
            outer_workers,
            inner_workers,
        };
        let created = run_bucket_compactions(&ctx, jobs)?;
        self.commit_compaction_batch(local, &retired, created)
    }

    fn compact_fanout_to_buckets(
        self: &Arc<Self>,
        local: &LocalWriteHandle,
        inputs: &[SegmentMeta],
        target_level: SegmentLevel,
        budget: CompactionBudget,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut readers = Vec::with_capacity(inputs.len());
        let total_input_bytes = sum_segment_bytes(inputs);
        for seg in inputs {
            readers.push(self.open_segment_for_compaction(seg)?);
        }

        let l2_dir = match target_level {
            SegmentLevel::L2 => Some(ensure_l2_dir(local)?),
            _ => None,
        };
        let jobs = if let Some(epoch_ms) = local.config.retention.epoch_ms() {
            build_fanout_epoch_jobs(
                local,
                &readers,
                target_level,
                local.config.retention.time_basis,
                epoch_ms,
            )?
        } else {
            build_fanout_bucket_jobs(local, &readers, target_level)
        };

        if target_level == SegmentLevel::L3 {
            let mut created_l3_dir = false;
            for job in &jobs {
                if ensure_bucket_dir(local, SegmentLevel::L3, job.bucket)? {
                    created_l3_dir = true;
                }
            }
            if created_l3_dir {
                sync_dir(&local.config.data_dir.join("blocks/L3"))?;
            }
        }

        let sync_parent_dir = target_level == SegmentLevel::L3;
        let opts = self.owned_write_options_for(local, target_level, true, sync_parent_dir);
        let shared_dict = if !jobs.is_empty() && opts.zstd_level >= 3 {
            train_shared_compaction_dict(&readers, &opts)
        } else {
            None
        };
        let epoch = self.writer_epoch();
        let estimated_job_bytes = total_input_bytes / (jobs.len().max(1) as u64);
        let (mut outer_workers, mut inner_workers) =
            budget.split_workers(jobs.len(), estimated_job_bytes, 0);
        let max_outer_for_shared_fds = MAX_COMPACTION_OPEN_FDS
            .saturating_sub(readers.len().saturating_add(PUBLISH_PIPELINE_CAPACITY))
            .max(1);
        if outer_workers > max_outer_for_shared_fds {
            outer_workers = max_outer_for_shared_fds;
            inner_workers = (budget.workers.max(1) / outer_workers).max(1);
        }
        drop(readers);

        let ctx = BucketRunCtx {
            store: self,
            level: target_level,
            epoch,
            opts: &opts,
            shared_dict: shared_dict.as_ref(),
            outer_workers,
            inner_workers,
        };
        let created = run_bucket_compactions(&ctx, jobs)?;
        if let Some(l2_dir) = l2_dir
            && !created.is_empty()
            && let Err(error) = sync_dir(&l2_dir)
        {
            for item in created {
                let _ = fs::remove_file(item.abs_path);
            }
            return Err(StoreError::Io(error));
        }
        self.commit_compaction_batch(local, inputs, created)
    }

    fn commit_compaction_batch(
        &self,
        local: &LocalWriteHandle,
        retired: &[SegmentMeta],
        created: Vec<CompactionCreated>,
    ) -> Result<(), StoreError> {
        let mut explicit_packs: Vec<Vec<PackId>> = Vec::with_capacity(created.len());
        for item in &created {
            match Self::resolve_pack_refs(local, &item.referenced_file_hashes) {
                Ok(packs) => explicit_packs.push(packs),
                Err(error) => {
                    for item in created {
                        let _ = fs::remove_file(item.abs_path);
                    }
                    return Err(error);
                }
            }
        }
        let epoch = self.writer_epoch();
        let retire_ids: Vec<SegmentId> = retired.iter().map(|seg| seg.seg_id).collect();
        let prev = {
            let catalog_guard = local.catalog_mu.lock();
            let add_entries: Vec<CompactionAddEntry<'_>> = created
                .iter()
                .zip(explicit_packs.iter())
                .map(|(item, packs)| CompactionAddEntry {
                    meta: &item.meta,
                    filter_blob: item.filter_blob.as_slice(),
                    explicit_pack_ids: packs.as_slice(),
                    inherit_from: item.inherit_from.as_slice(),
                })
                .collect();
            if let Err(error) =
                local
                    .manifest
                    .commit_compaction_with_refs(epoch, &retire_ids, &add_entries)
            {
                drop(catalog_guard);
                for item in created {
                    let _ = fs::remove_file(item.abs_path);
                }
                return Err(StoreError::Manifest(error));
            }
            let added: Vec<(SegmentMeta, Option<SegmentFilter>)> = created
                .into_iter()
                .map(|item| (item.meta, Some(item.filter)))
                .collect();
            let swapped = self.apply_catalog_delta_locked(local, retired, added);
            drop(catalog_guard);
            swapped
        };
        self.evict_segment_caches(retired);
        self.retire_catalog_entries(local, retired, prev);
        Ok(())
    }
}

fn sum_segment_bytes(segs: &[SegmentMeta]) -> u64 {
    segs.iter()
        .fold(0u64, |acc, seg| acc.saturating_add(seg.size_bytes))
}

fn has_urgent_l2_backlog(
    l2_by_group: &BTreeMap<BucketEpochKey, Vec<SegmentMeta>>,
    l2_trigger: usize,
    l3_cap: u64,
) -> bool {
    let half_l3_cap = l3_cap / 2;
    l2_by_group.values().any(|group| {
        if group.len() < l2_trigger {
            return false;
        }
        group.len() >= URGENT_L2_BUCKET_SEGMENTS
            || (half_l3_cap > 0 && sum_segment_bytes(group) >= half_l3_cap)
    })
}

fn select_direct_l3_window(
    l0: &mut [SegmentMeta],
    l1: &mut [SegmentMeta],
    l0_direct_l3_threshold: usize,
) -> Vec<SegmentMeta> {
    l0.sort_by_key(|seg| seg.seg_id);
    let Some(oldest_l0_min_seq) = l0.first().map(|seg| seg.min_seq) else {
        return Vec::new();
    };
    l1.sort_by_key(|seg| seg.seg_id);
    let min_segments = l0_direct_l3_threshold.min(MAX_FANOUT_INPUT_SEGMENTS);
    let mut window = Vec::with_capacity(MAX_FANOUT_INPUT_SEGMENTS);
    let mut window_bytes = 0u64;

    for seg in l1
        .iter()
        .filter(|seg| seg.max_seq < oldest_l0_min_seq)
        .chain(l0.iter())
    {
        if window.len() >= MAX_FANOUT_INPUT_SEGMENTS {
            break;
        }
        if window.len() >= min_segments
            && window_bytes.saturating_add(seg.size_bytes) > MAX_DIRECT_L3_WINDOW_BYTES
        {
            break;
        }
        window_bytes = window_bytes.saturating_add(seg.size_bytes);
        window.push(seg.clone());
    }
    window
}

pub(super) fn select_l2_to_l3_groups(
    l2_by_group: BTreeMap<BucketEpochKey, Vec<SegmentMeta>>,
    l3_by_group: &BTreeMap<BucketEpochKey, Vec<SegmentMeta>>,
    l2_trigger: usize,
    l3_cap: u64,
) -> Vec<(u8, Vec<SegmentMeta>)> {
    let mut ready_groups: Vec<(BucketEpochKey, Vec<SegmentMeta>)> = l2_by_group
        .into_iter()
        .filter(|(_, group)| group.len() >= l2_trigger)
        .collect();
    if ready_groups.is_empty() {
        return Vec::new();
    }
    ready_groups.sort_by(|a, b| {
        b.1.len()
            .cmp(&a.1.len())
            .then_with(|| sum_segment_bytes(&b.1).cmp(&sum_segment_bytes(&a.1)))
            .then_with(|| a.0.cmp(&b.0))
    });
    ready_groups.truncate(MAX_L2_BUCKETS_PER_STEP);

    let l2_count_cap = MAX_L2_INPUTS_PER_L3.max(l2_trigger);
    let step_byte_cap = l3_cap.saturating_mul(4).max(MIN_L2_TO_L3_STEP_BYTES);
    let mut step_bytes = 0u64;
    let mut groups = Vec::with_capacity(ready_groups.len());

    for (key, mut l2_group) in ready_groups {
        l2_group.sort_by_key(|seg| seg.seg_id);
        let mut batch = Vec::with_capacity(l2_group.len().min(l2_count_cap));
        let mut l2_batch_bytes = 0u64;
        for seg in l2_group {
            if batch.len() >= l2_count_cap {
                break;
            }
            if batch.len() >= l2_trigger && l2_batch_bytes.saturating_add(seg.size_bytes) > l3_cap {
                break;
            }
            l2_batch_bytes = l2_batch_bytes.saturating_add(seg.size_bytes);
            batch.push(seg);
        }

        let l3_fold_limit = l2_batch_bytes;
        let small_l3_fold_limit = l2_batch_bytes.saturating_mul(2);
        let mut folded_l3_bytes = 0u64;
        if let Some(existing_l3) = l3_by_group.get(&key) {
            let mut eligible: Vec<SegmentMeta> = existing_l3
                .iter()
                .filter(|seg| {
                    let limit = if l3_size_tier(seg.size_bytes) == 0 {
                        small_l3_fold_limit
                    } else {
                        l3_fold_limit
                    };
                    seg.size_bytes < l3_cap && seg.size_bytes <= limit
                })
                .cloned()
                .collect();
            eligible.sort_by_key(|seg| (seg.size_bytes, seg.seg_id));
            for seg in eligible {
                if batch.len() >= l2_count_cap {
                    break;
                }
                let limit = if l3_size_tier(seg.size_bytes) == 0 {
                    small_l3_fold_limit
                } else {
                    l3_fold_limit
                };
                let next_folded = folded_l3_bytes.saturating_add(seg.size_bytes);
                if next_folded > limit || l2_batch_bytes.saturating_add(next_folded) > l3_cap {
                    break;
                }
                folded_l3_bytes = next_folded;
                batch.push(seg);
            }
        }

        let group_bytes = l2_batch_bytes.saturating_add(folded_l3_bytes);
        if !groups.is_empty() && step_bytes.saturating_add(group_bytes) > step_byte_cap {
            break;
        }
        step_bytes = step_bytes.saturating_add(group_bytes);
        groups.push((key.0, batch));
    }
    groups
}

fn select_l3_tier_groups(
    l3_by_group: BTreeMap<BucketEpochKey, Vec<SegmentMeta>>,
    l3_cap: u64,
) -> Vec<(u8, Vec<SegmentMeta>)> {
    let mut l3_merge_groups = Vec::new();
    for ((bucket, _epoch), l3_segs) in l3_by_group {
        if l3_merge_groups.len() >= MAX_L2_BUCKETS_PER_STEP {
            break;
        }
        let mut tiers: [Vec<SegmentMeta>; 4] = std::array::from_fn(|_| Vec::new());
        for seg in l3_segs {
            if seg.size_bytes < l3_cap {
                tiers[l3_size_tier(seg.size_bytes)].push(seg);
            }
        }
        for mut tier_segs in tiers {
            if l3_merge_groups.len() >= MAX_L2_BUCKETS_PER_STEP {
                break;
            }
            if tier_segs.len() >= L3_TIER_COMPACTION_TRIGGER {
                tier_segs.sort_by_key(|seg| seg.seg_id);
                tier_segs.truncate(L3_TIER_COMPACTION_TRIGGER);
                l3_merge_groups.push((bucket, tier_segs));
            }
        }
    }
    l3_merge_groups
}

fn build_fanout_bucket_jobs(
    local: &LocalWriteHandle,
    readers: &[Arc<SegmentReader>],
    target_level: SegmentLevel,
) -> Vec<BucketJob> {
    let mut reader_bucket_streams: Vec<[Vec<u32>; 256]> = Vec::with_capacity(readers.len());
    for reader in readers {
        let mut per_bucket: [Vec<u32>; 256] = std::array::from_fn(|_| Vec::new());
        for (s_idx, (src, stream)) in reader.stream_table().iter_parts().enumerate() {
            let b = stream_bucket_parts(src.as_ref(), stream);
            per_bucket[usize::from(b)].push(u32::try_from(s_idx).unwrap_or(u32::MAX));
        }
        reader_bucket_streams.push(per_bucket);
    }

    let mut jobs = Vec::new();
    for b_idx in 0..256usize {
        let mut compact_inputs = Vec::new();
        for (r_idx, per_bucket) in reader_bucket_streams.iter_mut().enumerate() {
            if per_bucket[b_idx].is_empty() {
                continue;
            }
            let indices = std::mem::take(&mut per_bucket[b_idx]);
            compact_inputs.push(CompactInput {
                reader: Arc::clone(&readers[r_idx]),
                stream_indices: Some(Arc::from(indices)),
                passthrough: PassthroughMode::Disabled,
                time_epoch_filter: None,
            });
        }
        if compact_inputs.is_empty() {
            continue;
        }
        let bucket = u8::try_from(b_idx).unwrap_or(0);
        let seg_id = local.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(target_level, Some(bucket), seg_id);
        let abs_path = local.config.data_dir.join(&rel_path);
        jobs.push(BucketJob {
            bucket,
            seg_id,
            rel_path,
            abs_path,
            inputs: BucketJobInputs::Opened(Arc::from(compact_inputs)),
            inherit_from: Vec::new(),
        });
    }
    jobs
}

fn build_fanout_epoch_jobs(
    local: &LocalWriteHandle,
    readers: &[Arc<SegmentReader>],
    target_level: SegmentLevel,
    basis: RetentionTimeBasis,
    epoch_ms: i64,
) -> Result<Vec<BucketJob>, StoreError> {
    let mut group_streams: BTreeMap<(u8, i64), Vec<BTreeSet<u32>>> = BTreeMap::new();
    let num_readers = readers.len();

    for (r_idx, reader) in readers.iter().enumerate() {
        let stream_buckets: Vec<u8> = reader
            .stream_table()
            .iter_parts()
            .map(|(src, stream)| stream_bucket_parts(src.as_ref(), stream))
            .collect();
        reader.for_each_block_meta(|meta| {
            let Some(&bucket) = stream_buckets.get(meta.stream_idx as usize) else {
                return Ok::<bool, StoreError>(true);
            };
            let (b_lo, b_hi) = basis.block_time_bounds(meta);
            let e_lo = b_lo.div_euclid(epoch_ms);
            let e_hi = b_hi.div_euclid(epoch_ms);
            if e_lo == e_hi {
                group_streams
                    .entry((bucket, e_lo))
                    .or_insert_with(|| vec![BTreeSet::new(); num_readers])[r_idx]
                    .insert(meta.stream_idx);
            } else {
                let mut lazy =
                    LazyBlock::open_with_hint(reader, meta, BlockReadHint::MetadataPrefix)?;
                let times = match basis {
                    RetentionTimeBasis::EventAt => lazy.decode_times_only()?,
                    RetentionTimeBasis::IngestedAt => lazy.decode_ingested_times_only()?,
                };
                let mut block_epochs = BTreeSet::new();
                for ts in times {
                    block_epochs.insert(ts.div_euclid(epoch_ms));
                }
                for ep in block_epochs {
                    group_streams
                        .entry((bucket, ep))
                        .or_insert_with(|| vec![BTreeSet::new(); num_readers])[r_idx]
                        .insert(meta.stream_idx);
                }
            }
            Ok(true)
        })?;
    }

    let mut jobs = Vec::with_capacity(group_streams.len());
    for ((bucket, ep), per_reader) in group_streams {
        let mut compact_inputs = Vec::new();
        for (r_idx, streams) in per_reader.into_iter().enumerate() {
            if streams.is_empty() {
                continue;
            }
            let indices: Vec<u32> = streams.into_iter().collect();
            compact_inputs.push(CompactInput {
                reader: Arc::clone(&readers[r_idx]),
                stream_indices: Some(Arc::from(indices)),
                passthrough: PassthroughMode::Disabled,
                time_epoch_filter: Some((basis, ep, epoch_ms)),
            });
        }
        if compact_inputs.is_empty() {
            continue;
        }
        let seg_id = local.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(target_level, Some(bucket), seg_id);
        let abs_path = local.config.data_dir.join(&rel_path);
        jobs.push(BucketJob {
            bucket,
            seg_id,
            rel_path,
            abs_path,
            inputs: BucketJobInputs::Opened(Arc::from(compact_inputs)),
            inherit_from: Vec::new(),
        });
    }
    Ok(jobs)
}

fn ensure_l2_dir(local: &LocalWriteHandle) -> Result<PathBuf, StoreError> {
    let l2_dir = local.config.data_dir.join("blocks/L2");
    if !local.write.l2_dir_ready.load(Ordering::Acquire) {
        fs::create_dir_all(&l2_dir)?;
        sync_dir(&l2_dir)?;
        if let Some(blocks_dir) = l2_dir.parent() {
            sync_dir(blocks_dir)?;
        }
        local.write.l2_dir_ready.store(true, Ordering::Release);
    }
    Ok(l2_dir)
}

fn ensure_bucket_dir(
    local: &LocalWriteHandle,
    level: SegmentLevel,
    bucket: u8,
) -> Result<bool, StoreError> {
    if level != SegmentLevel::L3 {
        return Ok(false);
    }
    let flag = &local.write.l3_dirs_ready[usize::from(bucket)];
    if flag.load(Ordering::Acquire) {
        return Ok(false);
    }
    let l3_root = local.config.data_dir.join("blocks/L3");
    if !local.write.l3_root_ready.load(Ordering::Acquire) {
        fs::create_dir_all(&l3_root)?;
        if let Some(blocks_dir) = l3_root.parent() {
            sync_dir(blocks_dir)?;
        }
        local.write.l3_root_ready.store(true, Ordering::Release);
    }
    let dir = l3_root.join(format!("b{bucket:02x}"));
    fs::create_dir_all(&dir)?;
    sync_dir(&dir)?;
    flag.store(true, Ordering::Release);
    Ok(true)
}

pub(super) const fn l3_size_tier(size_bytes: u64) -> usize {
    if size_bytes < L3_TIER_BOUNDS[0] {
        0
    } else if size_bytes < L3_TIER_BOUNDS[1] {
        1
    } else if size_bytes < L3_TIER_BOUNDS[2] {
        2
    } else {
        3
    }
}

pub(super) fn resolve_compaction_workers(configured: usize) -> usize {
    if configured > 0 {
        let workers = configured.clamp(1, 128);
        return crate::pool::configured_max_threads().map_or(workers, |cap| workers.min(cap));
    }
    crate::pool::max_threads()
}

pub(super) fn background_compaction_workers(configured: usize) -> usize {
    (resolve_compaction_workers(configured) / 2).clamp(2, BACKGROUND_COMPACTION_MAX_WORKERS)
}

pub(super) fn split_worker_budget(budget: usize, jobs: usize) -> (usize, usize) {
    let budget = budget.max(1);
    let outer = budget.min(jobs.max(1));
    let inner = if jobs >= budget {
        1
    } else {
        (budget / outer).max(1)
    };
    (outer, inner)
}

pub(super) fn split_compaction_worker_budget(
    budget: usize,
    jobs: usize,
    estimated_job_bytes: u64,
    max_inputs_per_job: usize,
    mem_budget_bytes: u64,
) -> (usize, usize) {
    let budget = budget.max(1);
    let jobs = jobs.max(1);
    let per_job_mem = estimated_job_bytes
        .saturating_mul(2)
        .max(MIN_ESTIMATED_JOB_WORKING_SET_BYTES);
    let max_outer_by_mem =
        usize::try_from((mem_budget_bytes / per_job_mem).clamp(1, budget as u64)).unwrap_or(budget);
    let fd_budget = MAX_COMPACTION_OPEN_FDS.saturating_sub(PUBLISH_PIPELINE_CAPACITY);
    let max_outer_by_fd = if max_inputs_per_job == 0 {
        budget
    } else {
        (fd_budget / max_inputs_per_job.saturating_add(1)).max(1)
    };
    let outer = budget
        .min(jobs)
        .min(max_outer_by_mem)
        .min(max_outer_by_fd)
        .max(1);
    let inner = (budget / outer).max(1);
    (outer, inner)
}

fn stage_bucket_job(
    store: &StoreInner,
    job: BucketJob,
    opts: &Arc<OwnedWriteOptions>,
    shared_dict: Option<&Arc<SharedCompactionDict>>,
    inner_workers: usize,
) -> Result<Option<StagedBucketOutput>, StoreError> {
    let BucketJob {
        bucket,
        seg_id,
        rel_path,
        abs_path,
        inputs,
        inherit_from,
    } = job;
    let compact_inputs: Arc<[CompactInput]> = match inputs {
        BucketJobInputs::Opened(opened) => opened,
        BucketJobInputs::Lazy(specs) => {
            let mut opened = Vec::with_capacity(specs.len());
            for (seg, passthrough) in specs {
                opened.push(CompactInput {
                    reader: store.open_segment_for_compaction(&seg)?,
                    stream_indices: None,
                    passthrough,
                    time_epoch_filter: None,
                });
            }
            Arc::from(opened)
        }
    };
    let staged_opt = compact_segments_streaming_staged_with_dict(
        &abs_path,
        &compact_inputs,
        opts,
        inner_workers,
        shared_dict,
        fold_duplicates,
    )?;
    Ok(staged_opt.map(|staged| StagedBucketOutput {
        bucket,
        seg_id,
        rel_path,
        abs_path,
        inherit_from,
        staged,
    }))
}

fn publish_bucket_output(
    output: StagedBucketOutput,
    level: SegmentLevel,
    epoch: u64,
) -> Result<CompactionCreated, StoreError> {
    let summary = output.staged.publish()?;
    let meta = meta_from_summary(
        output.seg_id,
        level,
        Some(output.bucket),
        output.rel_path,
        epoch,
        &summary,
    );
    Ok(CompactionCreated {
        meta,
        filter: summary.filter,
        filter_blob: summary.filter_blob,
        abs_path: output.abs_path,
        referenced_file_hashes: summary.referenced_file_hashes,
        inherit_from: output.inherit_from,
    })
}

fn publish_channel_worker(
    rx: mpsc::Receiver<StagedBucketOutput>,
    cancel: &AtomicBool,
    level: SegmentLevel,
    epoch: u64,
) -> PublishOutcome {
    let mut created = Vec::new();
    let mut first_err: Option<StoreError> = None;
    for output in rx {
        if cancel.load(Ordering::Acquire) {
            continue;
        }
        match publish_bucket_output(output, level, epoch) {
            Ok(item) => created.push(item),
            Err(err) => {
                cancel.store(true, Ordering::Release);
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    PublishOutcome { created, first_err }
}

fn stage_jobs_into_channel(
    ctx: &BucketRunCtx<'_>,
    jobs: Vec<BucketJob>,
    tx: mpsc::SyncSender<StagedBucketOutput>,
    cancel: &Arc<AtomicBool>,
) -> Result<Option<StoreError>, ()> {
    if ctx.outer_workers <= 1 {
        let mut first_err = None;
        for job in jobs {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            match stage_bucket_job(ctx.store, job, ctx.opts, ctx.shared_dict, ctx.inner_workers) {
                Ok(Some(staged)) => {
                    if tx.send(staged).is_err() {
                        cancel.store(true, Ordering::Release);
                        break;
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    cancel.store(true, Ordering::Release);
                    first_err = Some(err);
                    break;
                }
            }
        }
        drop(tx);
        return Ok(first_err);
    }

    let job_count = jobs.len();
    let slots: Arc<Vec<Mutex<Option<BucketJob>>>> =
        Arc::new(jobs.into_iter().map(|job| Mutex::new(Some(job))).collect());
    let slots_ref = Arc::clone(&slots);
    let store_ref = Arc::clone(ctx.store);
    let opts_ref = Arc::clone(ctx.opts);
    let shared_dict_ref = ctx.shared_dict.cloned();
    let cancel_ref = Arc::clone(cancel);
    let inner_workers = ctx.inner_workers;
    let tx_work = tx.clone();
    drop(tx);

    let collected = segment_pool().run_collect(job_count, ctx.outer_workers, move |idx| {
        let Some(job) = slots_ref[idx].lock().take() else {
            return Ok(());
        };
        if cancel_ref.load(Ordering::Acquire) {
            return Ok(());
        }
        match stage_bucket_job(
            &store_ref,
            job,
            &opts_ref,
            shared_dict_ref.as_ref(),
            inner_workers,
        ) {
            Ok(Some(staged)) => {
                if cancel_ref.load(Ordering::Acquire) {
                    return Ok(());
                }
                if tx_work.send(staged).is_err() {
                    cancel_ref.store(true, Ordering::Release);
                }
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) => {
                cancel_ref.store(true, Ordering::Release);
                Err(err)
            }
        }
    });

    if let Ok(results) = collected {
        Ok(results.into_iter().find_map(Result::err))
    } else {
        cancel.store(true, Ordering::Release);
        Err(())
    }
}

fn run_bucket_compactions(
    ctx: &BucketRunCtx<'_>,
    mut jobs: Vec<BucketJob>,
) -> Result<Vec<CompactionCreated>, StoreError> {
    if jobs.is_empty() {
        return Ok(Vec::new());
    }
    if jobs.len() == 1 {
        let Some(job) = jobs.pop() else {
            return Ok(Vec::new());
        };
        let Some(staged) =
            stage_bucket_job(ctx.store, job, ctx.opts, ctx.shared_dict, ctx.inner_workers)?
        else {
            return Ok(Vec::new());
        };
        let abs_path = staged.abs_path.clone();
        return match publish_bucket_output(staged, ctx.level, ctx.epoch) {
            Ok(item) => Ok(vec![item]),
            Err(err) => {
                let _ = fs::remove_file(abs_path);
                Err(err)
            }
        };
    }

    let abs_paths: Vec<PathBuf> = jobs.iter().map(|job| job.abs_path.clone()).collect();
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel::<StagedBucketOutput>(PUBLISH_PIPELINE_CAPACITY);

    let mut stage_err: Option<StoreError> = None;
    let mut stage_panicked = false;
    let mut pub_result: Result<PublishOutcome, ()> = Err(());

    std::thread::scope(|scope| {
        let cancel_pub = Arc::clone(&cancel);
        let level = ctx.level;
        let epoch = ctx.epoch;
        let pub_handle = scope.spawn(move || publish_channel_worker(rx, &cancel_pub, level, epoch));

        match stage_jobs_into_channel(ctx, jobs, tx, &cancel) {
            Ok(err) => stage_err = err,
            Err(()) => stage_panicked = true,
        }

        pub_result = pub_handle.join().map_err(|_| ());
    });

    match pub_result {
        Ok(outcome) if !stage_panicked && stage_err.is_none() && outcome.first_err.is_none() => {
            Ok(outcome.created)
        }
        Ok(outcome) => {
            for item in outcome.created {
                let _ = fs::remove_file(item.abs_path);
            }
            for path in abs_paths {
                let _ = fs::remove_file(path);
            }
            if let Some(err) = stage_err.or(outcome.first_err) {
                Err(err)
            } else {
                Err(StoreError::Io(io::Error::other(
                    "compaction worker panicked",
                )))
            }
        }
        Err(()) => {
            for path in abs_paths {
                let _ = fs::remove_file(path);
            }
            Err(StoreError::Io(io::Error::other(
                "compaction publish worker panicked",
            )))
        }
    }
}

pub(super) fn meta_from_summary(
    seg_id: SegmentId,
    level: SegmentLevel,
    bucket: Option<u8>,
    rel_path: String,
    epoch: u64,
    summary: &SegmentSummary,
) -> SegmentMeta {
    SegmentMeta {
        seg_id,
        level,
        bucket,
        rel_path,
        epoch,
        size_bytes: summary.size_bytes,
        sha256: summary.sha256,
        event_count: summary.event_count,
        min_seq: summary.min_seq,
        max_seq: summary.max_seq,
        earliest_at: summary.earliest_at,
        latest_at: summary.latest_at,
        earliest_ingested_at: summary.earliest_ingested_at,
        latest_ingested_at: summary.latest_ingested_at,
        replicas: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_budget_caps_outer_workers_on_large_jobs_and_reallocates_to_inner() {
        let bg = CompactionBudget {
            workers: BACKGROUND_COMPACTION_MAX_WORKERS,
            mem_budget_bytes: BACKGROUND_COMPACTION_MEM_BUDGET_BYTES,
            max_outer_workers_for_large_jobs: BACKGROUND_COMPACTION_MAX_OUTER_WORKERS,
        };
        // Small jobs below threshold can still use all 6 background workers across outer buckets.
        assert_eq!(bg.split_workers(8, 4 << 20, 2), (6, 1));
        // Significant jobs cap outer concurrency at 2 and route the remaining workers to inner.
        assert_eq!(bg.split_workers(8, 64 << 20, 2), (2, 3));
        assert_eq!(bg.split_workers(8, 128 << 20, 2), (2, 3));
        assert_eq!(bg.split_workers(8, 256 << 20, 2), (1, 6));

        // Foreground budget remains unconstrained by the background outer cap.
        let fg = CompactionBudget {
            workers: 16,
            mem_budget_bytes: COMPACTION_MEM_BUDGET_BYTES,
            max_outer_workers_for_large_jobs: usize::MAX,
        };
        assert_eq!(fg.split_workers(16, 64 << 20, 1), (16, 1));
    }
}
