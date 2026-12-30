//! LSM-style background compaction orchestration (L0 → L1 → L2 → L3) and worker budgeting.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::index::stream_bucket_parts;
use crate::manifest::{SegmentId, SegmentLevel, SegmentMeta};
use crate::pool::segment_pool;
use crate::segment::{
    CompactInput, OwnedWriteOptions, PassthroughMode, SegmentFilter, SegmentSummary,
    compact_segments_streaming,
};
use crate::wal::sync_dir;

use super::query::fold_duplicates;
use super::{StoreError, StoreInner, segment_rel_path};

const MAX_L2_BUCKETS_PER_STEP: usize = 64;
const L3_TIER_COMPACTION_TRIGGER: usize = 4;
const L3_TIER_BOUNDS: [u64; 3] = [4 << 20, 16 << 20, 64 << 20];

struct CompactionCreated {
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
    abs_path: PathBuf,
}

struct BucketJob {
    bucket: u8,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
    inputs: Arc<[CompactInput]>,
}

impl StoreInner {
    /// Executes a single L0→L1, L1→L2, L2→L3, or L3→L3 compaction step, returning `true` if work was done.
    pub(super) fn compact_step(&self) -> Result<bool, StoreError> {
        let _compact_guard = self.compact_mu.lock();
        let outcome = self.run_compaction_once();
        match &outcome {
            Ok(false) => {
                self.health_errors.lock().last_merge = None;
                let _ = self.manifest.flush_pending_purges();
            }
            Ok(true) => self.health_errors.lock().last_merge = None,
            Err(error) => self.health_errors.lock().last_merge = Some(error.to_string()),
        }
        outcome
    }

    /// Seals all pending WAL data and runs compaction steps until quiescent.
    pub(super) fn compact_all(&self) -> Result<(), StoreError> {
        let _ = self.seal_wal()?;
        while self.compact_step()? {}
        Ok(())
    }

    fn run_compaction_once(&self) -> Result<bool, StoreError> {
        let mut l0: Vec<SegmentMeta> = Vec::new();
        let mut l1: Vec<SegmentMeta> = Vec::new();
        let mut l2_by_bucket: BTreeMap<u8, Vec<SegmentMeta>> = BTreeMap::new();
        let mut l3_by_bucket: BTreeMap<u8, Vec<SegmentMeta>> = BTreeMap::new();
        {
            let catalog = self.read.catalog.load();
            catalog.for_each_segment(|entry| {
                let seg = &entry.meta;
                match (seg.level, seg.bucket) {
                    (SegmentLevel::L0, _) => l0.push(seg.clone()),
                    (SegmentLevel::L1, _) => l1.push(seg.clone()),
                    (SegmentLevel::L2, Some(bucket)) => {
                        l2_by_bucket.entry(bucket).or_default().push(seg.clone());
                    }
                    (SegmentLevel::L3, Some(bucket)) => {
                        l3_by_bucket.entry(bucket).or_default().push(seg.clone());
                    }
                    _ => {}
                }
                true
            });
        }

        let l0_trigger = self.config.l0_compaction_trigger.max(1);
        let l1_trigger = self.config.l1_compaction_trigger.max(1);
        let l2_trigger = self.config.l2_bucket_compaction_trigger.max(1);
        let l3_cap = self.config.l3_target_bytes;
        let mut ready_buckets: Vec<(u8, Vec<SegmentMeta>)> = l2_by_bucket
            .into_iter()
            .filter(|(_, group)| group.len() >= l2_trigger)
            .collect();
        if !ready_buckets.is_empty() {
            ready_buckets.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
            ready_buckets.truncate(MAX_L2_BUCKETS_PER_STEP);
            let l2_batch_cap = l2_trigger.saturating_mul(2);
            let mut groups = Vec::with_capacity(ready_buckets.len());
            for (bucket, mut l2_group) in ready_buckets {
                l2_group.sort_by_key(|seg| seg.seg_id);
                l2_group.truncate(l2_batch_cap);
                let l2_batch_bytes: u64 = l2_group
                    .iter()
                    .fold(0u64, |acc, seg| acc.saturating_add(seg.size_bytes));
                let l3_fold_limit = l2_batch_bytes.saturating_mul(2);
                if let Some(existing_l3) = l3_by_bucket.get(&bucket) {
                    let mut eligible: Vec<SegmentMeta> = existing_l3
                        .iter()
                        .filter(|seg| seg.size_bytes < l3_cap && seg.size_bytes <= l3_fold_limit)
                        .cloned()
                        .collect();
                    eligible.sort_by_key(|seg| seg.seg_id);
                    l2_group.extend(eligible);
                }
                groups.push((bucket, l2_group));
            }
            self.compact_l2_buckets_to_l3(groups)?;
            return Ok(true);
        }

        let mut l3_merge_groups: Vec<(u8, Vec<SegmentMeta>)> = Vec::new();
        for (bucket, l3_segs) in l3_by_bucket {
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
        if !l3_merge_groups.is_empty() {
            self.compact_l2_buckets_to_l3(l3_merge_groups)?;
            return Ok(true);
        }

        if l1.len() >= l1_trigger {
            l1.sort_by_key(|seg| seg.seg_id);
            l1.truncate(l1_trigger);
            self.compact_l1_to_l2_buckets(&l1)?;
            return Ok(true);
        }

        if l0.len() >= l0_trigger {
            l0.sort_by_key(|seg| seg.seg_id);
            l0.truncate(l0_trigger.saturating_mul(2));
            self.compact_into_single(&l0, SegmentLevel::L1, None)?;
            return Ok(true);
        }

        Ok(false)
    }

    fn compact_into_single(
        &self,
        inputs: &[SegmentMeta],
        target_level: SegmentLevel,
        target_bucket: Option<u8>,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut compact_inputs = Vec::with_capacity(inputs.len());
        for seg in inputs {
            compact_inputs.push(CompactInput {
                reader: self.open_segment_for_compaction(seg)?,
                stream_indices: None,
                passthrough: PassthroughMode::Full,
            });
        }
        let seg_id = self.manifest.alloc_segment_id();
        let rel_path = segment_rel_path(target_level, target_bucket, seg_id);
        let abs_path = self.config.data_dir.join(&rel_path);
        if let Some(bucket) = target_bucket {
            self.ensure_bucket_dir(target_level, bucket)?;
        }
        let opts = self.owned_write_options_for(target_level, true, true);
        let workers = resolve_compaction_workers(self.config.compaction_workers);
        let summary_opt = compact_segments_streaming(
            &abs_path,
            &Arc::from(compact_inputs),
            &opts,
            workers,
            fold_duplicates,
        )?;
        let retire_ids: Vec<SegmentId> = inputs.iter().map(|seg| seg.seg_id).collect();
        let epoch = self.writer_epoch();
        let prev = {
            let catalog_guard = self.catalog_mu.lock();
            if let Some(summary) = summary_opt {
                let meta = meta_from_summary(
                    seg_id,
                    target_level,
                    target_bucket,
                    rel_path,
                    epoch,
                    &summary,
                );
                if let Err(error) = self.manifest.commit_compaction(
                    epoch,
                    &retire_ids,
                    &[(&meta, summary.filter_blob.as_slice())],
                ) {
                    drop(catalog_guard);
                    let _ = fs::remove_file(&abs_path);
                    return Err(StoreError::Manifest(error));
                }
                let swapped =
                    self.apply_catalog_delta_locked(inputs, vec![(meta, Some(summary.filter))]);
                drop(catalog_guard);
                swapped
            } else {
                self.manifest.commit_compaction(epoch, &retire_ids, &[])?;
                let swapped = self.apply_catalog_delta_locked(inputs, Vec::new());
                drop(catalog_guard);
                swapped
            }
        };
        self.retire_catalog_entries(inputs, prev);
        self.evict_segment_caches(inputs);
        Ok(())
    }

    fn compact_l2_buckets_to_l3(
        &self,
        groups: Vec<(u8, Vec<SegmentMeta>)>,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let upgrade_fast_l2 = matches!(self.config.text_codec.as_str(), "chat-1" | "chat-2");
        let mut jobs = Vec::with_capacity(groups.len());
        let mut retired = Vec::new();
        for (bucket, metas) in groups {
            self.ensure_bucket_dir(SegmentLevel::L3, bucket)?;
            let mut compact_inputs = Vec::with_capacity(metas.len());
            for seg in &metas {
                let passthrough = if seg.level == SegmentLevel::L3 || !upgrade_fast_l2 {
                    PassthroughMode::Full
                } else {
                    PassthroughMode::TextUpgrade
                };
                compact_inputs.push(CompactInput {
                    reader: self.open_segment_for_compaction(seg)?,
                    stream_indices: None,
                    passthrough,
                });
            }
            retired.extend(metas);
            let seg_id = self.manifest.alloc_segment_id();
            let rel_path = segment_rel_path(SegmentLevel::L3, Some(bucket), seg_id);
            let abs_path = self.config.data_dir.join(&rel_path);
            jobs.push(BucketJob {
                bucket,
                seg_id,
                rel_path,
                abs_path,
                inputs: Arc::from(compact_inputs),
            });
        }

        let opts = self.owned_write_options_for(SegmentLevel::L3, true, true);
        let epoch = self.writer_epoch();
        let budget = resolve_compaction_workers(self.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, jobs.len());
        let created = run_bucket_compactions(
            jobs,
            SegmentLevel::L3,
            epoch,
            &opts,
            outer_workers,
            inner_workers,
        )?;
        self.commit_compaction_batch(&retired, created)
    }

    fn compact_l1_to_l2_buckets(&self, inputs: &[SegmentMeta]) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut readers = Vec::with_capacity(inputs.len());
        let mut reader_bucket_streams: Vec<[Vec<u32>; 256]> = Vec::with_capacity(inputs.len());
        for seg in inputs {
            let reader = self.open_segment_for_compaction(seg)?;
            let mut per_bucket: [Vec<u32>; 256] = std::array::from_fn(|_| Vec::new());
            for (s_idx, sid) in reader.streams().iter().enumerate() {
                let b = stream_bucket_parts(sid.source.as_ref(), sid.stream.as_ref());
                per_bucket[usize::from(b)].push(u32::try_from(s_idx).unwrap_or(u32::MAX));
            }
            readers.push(reader);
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
                });
            }
            if compact_inputs.is_empty() {
                continue;
            }
            let bucket = u8::try_from(b_idx).unwrap_or(0);
            self.ensure_bucket_dir(SegmentLevel::L2, bucket)?;
            let seg_id = self.manifest.alloc_segment_id();
            let rel_path = segment_rel_path(SegmentLevel::L2, Some(bucket), seg_id);
            let abs_path = self.config.data_dir.join(&rel_path);
            jobs.push(BucketJob {
                bucket,
                seg_id,
                rel_path,
                abs_path,
                inputs: Arc::from(compact_inputs),
            });
        }

        let opts = self.owned_write_options_for(SegmentLevel::L2, true, true);
        let epoch = self.writer_epoch();
        let budget = resolve_compaction_workers(self.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, jobs.len());
        let created = run_bucket_compactions(
            jobs,
            SegmentLevel::L2,
            epoch,
            &opts,
            outer_workers,
            inner_workers,
        )?;
        self.commit_compaction_batch(inputs, created)
    }

    fn commit_compaction_batch(
        &self,
        retired: &[SegmentMeta],
        created: Vec<CompactionCreated>,
    ) -> Result<(), StoreError> {
        let epoch = self.writer_epoch();
        let retire_ids: Vec<SegmentId> = retired.iter().map(|seg| seg.seg_id).collect();
        let prev = {
            let catalog_guard = self.catalog_mu.lock();
            let add_refs: Vec<(&SegmentMeta, &[u8])> = created
                .iter()
                .map(|item| (&item.meta, item.filter_blob.as_slice()))
                .collect();
            if let Err(error) = self
                .manifest
                .commit_compaction(epoch, &retire_ids, &add_refs)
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
            let swapped = self.apply_catalog_delta_locked(retired, added);
            drop(catalog_guard);
            swapped
        };
        self.retire_catalog_entries(retired, prev);
        self.evict_segment_caches(retired);
        Ok(())
    }

    fn ensure_bucket_dir(&self, level: SegmentLevel, bucket: u8) -> Result<(), StoreError> {
        let flags = match level {
            SegmentLevel::L2 => &self.write.l2_dirs_ready,
            SegmentLevel::L3 => &self.write.l3_dirs_ready,
            _ => return Ok(()),
        };
        if !flags[usize::from(bucket)].load(Ordering::Acquire) {
            let prefix = if level == SegmentLevel::L2 {
                "L2"
            } else {
                "L3"
            };
            let level_dir = self.config.data_dir.join(format!("blocks/{prefix}"));
            let dir = level_dir.join(format!("b{bucket:02x}"));
            fs::create_dir_all(&dir)?;
            sync_dir(&dir)?;
            sync_dir(&level_dir)?;
            flags[usize::from(bucket)].store(true, Ordering::Release);
        }
        Ok(())
    }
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

fn run_bucket_compactions(
    jobs: Vec<BucketJob>,
    level: SegmentLevel,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    outer_workers: usize,
    inner_workers: usize,
) -> Result<Vec<CompactionCreated>, StoreError> {
    let run_one = move |job: &BucketJob,
                        opts_ref: &Arc<OwnedWriteOptions>|
          -> Result<Option<CompactionCreated>, StoreError> {
        let summary_opt = compact_segments_streaming(
            &job.abs_path,
            &job.inputs,
            opts_ref,
            inner_workers,
            fold_duplicates,
        )?;
        Ok(summary_opt.map(|summary| {
            let meta = meta_from_summary(
                job.seg_id,
                level,
                Some(job.bucket),
                job.rel_path.clone(),
                epoch,
                &summary,
            );
            CompactionCreated {
                meta,
                filter: summary.filter,
                filter_blob: summary.filter_blob,
                abs_path: job.abs_path.clone(),
            }
        }))
    };

    let outcomes: Vec<Result<Option<CompactionCreated>, StoreError>> =
        if outer_workers <= 1 || jobs.len() <= 1 {
            jobs.iter().map(|job| run_one(job, opts)).collect()
        } else {
            let job_count = jobs.len();
            let jobs_arc: Arc<[BucketJob]> = Arc::from(jobs);
            let jobs_ref = Arc::clone(&jobs_arc);
            let opts_ref = Arc::clone(opts);
            if let Ok(results) = segment_pool().run_collect(job_count, outer_workers, move |idx| {
                run_one(&jobs_ref[idx], &opts_ref)
            }) {
                results
            } else {
                for job in jobs_arc.iter() {
                    let _ = fs::remove_file(&job.abs_path);
                }
                return Err(StoreError::Io(io::Error::other(
                    "compaction worker panicked",
                )));
            }
        };

    let mut created = Vec::with_capacity(outcomes.len());
    let mut first_err: Option<StoreError> = None;
    for res in outcomes {
        match res {
            Ok(Some(item)) => created.push(item),
            Ok(None) => {}
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if let Some(error) = first_err {
        for item in created {
            let _ = fs::remove_file(item.abs_path);
        }
        return Err(error);
    }
    Ok(created)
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
