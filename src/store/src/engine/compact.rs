//! LSM-style background compaction orchestration (L0 → L1 → L2 → L3) and worker budgeting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kernel::FileHash;

use crate::index::stream_bucket_parts;
use crate::manifest::{CompactionAddEntry, PackId, SegmentId, SegmentLevel, SegmentMeta};
use crate::pool::segment_pool;
use crate::retention::RetentionTimeBasis;
use crate::segment::{
    BlockReadHint, CompactInput, LazyBlock, OwnedWriteOptions, PassthroughMode, SegmentFilter,
    SegmentReader, SegmentSummary, compact_segments_streaming,
};
use crate::wal::sync_dir;

use super::query::fold_duplicates;
use super::{LocalWriteHandle, StoreError, StoreInner, segment_rel_path};

const MAX_L2_BUCKETS_PER_STEP: usize = 64;
const L3_TIER_COMPACTION_TRIGGER: usize = 4;
const L3_TIER_BOUNDS: [u64; 3] = [4 << 20, 16 << 20, 64 << 20];

type BucketEpochKey = (u8, Option<i64>);

struct CompactionCreated {
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
    abs_path: PathBuf,
    referenced_file_hashes: Vec<FileHash>,
    inherit_from: Vec<SegmentId>,
}

struct BucketJob {
    bucket: u8,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
    inputs: Arc<[CompactInput]>,
    inherit_from: Vec<SegmentId>,
}

impl StoreInner {
    /// Executes a single L0→L1, L1→L2, L2→L3, or L3→L3 compaction step, returning `true` if work was done.
    pub(super) fn compact_step(&self) -> Result<bool, StoreError> {
        let local = self.require_local()?;
        let _compact_guard = local.compact_mu.lock();
        let outcome = self.run_compaction_once(local);
        match &outcome {
            Ok(false) => {
                self.health_errors.lock().last_merge = None;
                let _ = local.manifest.flush_pending_purges();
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

    fn run_compaction_once(&self, local: &LocalWriteHandle) -> Result<bool, StoreError> {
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

        let l2_trigger = local.config.l2_bucket_compaction_trigger.max(1);
        let l3_cap = local.config.l3_target_bytes;
        let l2_groups = select_l2_to_l3_groups(l2_by_group, &l3_by_group, l2_trigger, l3_cap);
        if !l2_groups.is_empty() {
            self.compact_l2_buckets_to_l3(local, l2_groups)?;
            return Ok(true);
        }

        let l3_groups = select_l3_tier_groups(l3_by_group, l3_cap);
        if !l3_groups.is_empty() {
            self.compact_l2_buckets_to_l3(local, l3_groups)?;
            return Ok(true);
        }

        let l1_trigger = local.config.l1_compaction_trigger.max(1);
        if l1.len() >= l1_trigger {
            l1.sort_by_key(|seg| seg.seg_id);
            l1.truncate(l1_trigger);
            self.compact_l1_to_l2_buckets(local, &l1)?;
            return Ok(true);
        }

        let l0_trigger = local.config.l0_compaction_trigger.max(1);
        if l0.len() >= l0_trigger {
            l0.sort_by_key(|seg| seg.seg_id);
            l0.truncate(l0_trigger.saturating_mul(2));
            self.compact_into_single(local, &l0, SegmentLevel::L1, None)?;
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
        let workers = resolve_compaction_workers(local.config.compaction_workers);
        let summary_opt = compact_segments_streaming(
            &abs_path,
            &Arc::from(compact_inputs),
            &opts,
            workers,
            fold_duplicates,
        )?;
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
        Self::retire_catalog_entries(local, inputs, prev);
        self.evict_segment_caches(inputs);
        Ok(())
    }

    fn compact_l2_buckets_to_l3(
        &self,
        local: &LocalWriteHandle,
        groups: Vec<(u8, Vec<SegmentMeta>)>,
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let upgrade_fast_l2 = matches!(local.config.text_codec.as_str(), "chat-1" | "chat-2");
        let mut jobs = Vec::with_capacity(groups.len());
        let mut retired = Vec::new();
        let mut created_l3_dir = false;
        for (bucket, metas) in groups {
            if ensure_bucket_dir(local, SegmentLevel::L3, bucket)? {
                created_l3_dir = true;
            }
            let mut compact_inputs = Vec::with_capacity(metas.len());
            let mut source_ids = Vec::with_capacity(metas.len());
            for seg in &metas {
                let passthrough = if seg.level == SegmentLevel::L3 || !upgrade_fast_l2 {
                    PassthroughMode::Full
                } else {
                    PassthroughMode::TextUpgrade
                };
                source_ids.push(seg.seg_id);
                compact_inputs.push(CompactInput {
                    reader: self.open_segment_for_compaction(seg)?,
                    stream_indices: None,
                    passthrough,
                    time_epoch_filter: None,
                });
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
                inputs: Arc::from(compact_inputs),
                inherit_from: source_ids,
            });
        }
        if created_l3_dir {
            sync_dir(&local.config.data_dir.join("blocks/L3"))?;
        }

        let opts = self.owned_write_options_for(local, SegmentLevel::L3, true, true);
        let epoch = self.writer_epoch();
        let budget = resolve_compaction_workers(local.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, jobs.len());
        let created = run_bucket_compactions(
            jobs,
            SegmentLevel::L3,
            epoch,
            &opts,
            outer_workers,
            inner_workers,
        )?;
        self.commit_compaction_batch(local, &retired, created)
    }

    fn compact_l1_to_l2_buckets(
        &self,
        local: &LocalWriteHandle,
        inputs: &[SegmentMeta],
    ) -> Result<(), StoreError> {
        let _guard = self.read.catalog.load();
        let mut readers = Vec::with_capacity(inputs.len());
        for seg in inputs {
            readers.push(self.open_segment_for_compaction(seg)?);
        }

        let l2_dir = ensure_l2_dir(local)?;
        let jobs = if let Some(epoch_ms) = local.config.retention.epoch_ms() {
            build_l1_to_l2_epoch_jobs(local, &readers, local.config.retention.time_basis, epoch_ms)?
        } else {
            build_l1_to_l2_bucket_jobs(local, &readers)
        };

        let opts = self.owned_write_options_for(local, SegmentLevel::L2, true, false);
        let epoch = self.writer_epoch();
        let budget = resolve_compaction_workers(local.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, jobs.len());
        let created = run_bucket_compactions(
            jobs,
            SegmentLevel::L2,
            epoch,
            &opts,
            outer_workers,
            inner_workers,
        )?;
        if !created.is_empty()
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
        Self::retire_catalog_entries(local, retired, prev);
        self.evict_segment_caches(retired);
        Ok(())
    }
}

fn select_l2_to_l3_groups(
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
    ready_groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    ready_groups.truncate(MAX_L2_BUCKETS_PER_STEP);
    let l2_batch_cap = l2_trigger.saturating_mul(2);
    let mut groups = Vec::with_capacity(ready_groups.len());
    for (key, mut l2_group) in ready_groups {
        l2_group.sort_by_key(|seg| seg.seg_id);
        l2_group.truncate(l2_batch_cap);
        let l2_batch_bytes: u64 = l2_group
            .iter()
            .fold(0u64, |acc, seg| acc.saturating_add(seg.size_bytes));
        let l3_fold_limit = l2_batch_bytes.saturating_mul(2);
        if let Some(existing_l3) = l3_by_group.get(&key) {
            let mut eligible: Vec<SegmentMeta> = existing_l3
                .iter()
                .filter(|seg| seg.size_bytes < l3_cap && seg.size_bytes <= l3_fold_limit)
                .cloned()
                .collect();
            eligible.sort_by_key(|seg| seg.seg_id);
            l2_group.extend(eligible);
        }
        groups.push((key.0, l2_group));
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

fn build_l1_to_l2_bucket_jobs(
    local: &LocalWriteHandle,
    readers: &[Arc<SegmentReader>],
) -> Vec<BucketJob> {
    let mut reader_bucket_streams: Vec<[Vec<u32>; 256]> = Vec::with_capacity(readers.len());
    for reader in readers {
        let mut per_bucket: [Vec<u32>; 256] = std::array::from_fn(|_| Vec::new());
        for (s_idx, sid) in reader.streams().iter().enumerate() {
            let b = stream_bucket_parts(sid.source.as_ref(), sid.stream.as_ref());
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
        let rel_path = segment_rel_path(SegmentLevel::L2, Some(bucket), seg_id);
        let abs_path = local.config.data_dir.join(&rel_path);
        jobs.push(BucketJob {
            bucket,
            seg_id,
            rel_path,
            abs_path,
            inputs: Arc::from(compact_inputs),
            inherit_from: Vec::new(),
        });
    }
    jobs
}

fn build_l1_to_l2_epoch_jobs(
    local: &LocalWriteHandle,
    readers: &[Arc<SegmentReader>],
    basis: RetentionTimeBasis,
    epoch_ms: i64,
) -> Result<Vec<BucketJob>, StoreError> {
    let mut group_streams: BTreeMap<(u8, i64), Vec<BTreeSet<u32>>> = BTreeMap::new();
    let num_readers = readers.len();

    for (r_idx, reader) in readers.iter().enumerate() {
        let stream_buckets: Vec<u8> = reader
            .streams()
            .iter()
            .map(|sid| stream_bucket_parts(sid.source.as_ref(), sid.stream.as_ref()))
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
        let rel_path = segment_rel_path(SegmentLevel::L2, Some(bucket), seg_id);
        let abs_path = local.config.data_dir.join(&rel_path);
        jobs.push(BucketJob {
            bucket,
            seg_id,
            rel_path,
            abs_path,
            inputs: Arc::from(compact_inputs),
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
    let dir = local
        .config
        .data_dir
        .join(format!("blocks/L3/b{bucket:02x}"));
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
                referenced_file_hashes: summary.referenced_file_hashes,
                inherit_from: job.inherit_from.clone(),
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
