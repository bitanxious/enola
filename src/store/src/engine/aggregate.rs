//! Columnar pushdown analytics engine producing mergeable [`PartialAggregate`] states
//! and finalized [`AggregateResult`] values with exact hot/segment deduplication.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel::{
    AggregateQuery, AggregateResult, AggregateSpec, Extracted, FilterExpr, FilterQuery, GroupField,
    GroupKey, PartialAggregate, Sequence, StorageError, StoredEventRef, StreamId, Timestamp,
    stream_bucket, time_bucket_start,
};

use crate::index::{FastBuildHasher, unhash_i64_u64};
use crate::manifest::SegmentId;
use crate::pool::segment_pool;
use crate::postings::{PostingGranularity, count_delta_u32, count_delta_u32_in_range};
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, LazyBlock, LazyScratch, PostingSectionKind,
    SegmentReader,
};

use super::catalog::SegmentEntry;
use super::filter::BudgetTracker;
use super::query::ActiveQueryGuard;
use super::write::HotState;
use super::{SegmentWalkErr, StoreInner, hash_seg_u32, to_storage_err};

struct AggregateCtx<'a> {
    spec: AggregateSpec,
    stream_scope: Option<&'a StreamId>,
    as_of: Option<Timestamp>,
    tracker: BudgetTracker,
    lazy_scratch: LazyScratch,
    extracted: Extracted,
    payload_buf: Vec<u8>,
    acc: PartialAggregate,
}

impl StoreInner {
    #[allow(clippy::too_many_lines)]
    pub(super) fn aggregate_partial(
        self: &Arc<Self>,
        query: &AggregateQuery,
    ) -> Result<PartialAggregate, StorageError> {
        query.validate()?;
        let _active_guard = ActiveQueryGuard::enter(&self.read.active_queries);
        let acc = PartialAggregate::identity(query.spec)?;

        // Bi-temporal FINAL always folds live deduplicated rows.
        if query.view.final_view {
            return self.aggregate_via_filter(query, acc);
        }

        // Fast columnar pushdowns apply to unfiltered queries and allowed single-stream queries.
        let stream_scope = match &query.filter {
            None if query.allowed_sources.is_none() => None,
            Some(FilterExpr::Stream { stream }) => {
                if !query.allows_source(&stream.source) {
                    return Ok(acc);
                }
                Some(stream.clone())
            }
            _ => return self.aggregate_via_filter(query, acc),
        };

        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let mut ctx = AggregateCtx {
            spec: query.spec,
            stream_scope: stream_scope.as_ref(),
            as_of: query.view.as_of_ingested,
            tracker: BudgetTracker::new(query.budget),
            lazy_scratch: LazyScratch::new(),
            extracted: Extracted::default(),
            payload_buf: Vec::new(),
            acc,
        };

        let mut hot_seqs: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        self.fold_hot_aggregate(&hot, &mut ctx, &mut hot_seqs)?;

        let mut segments: Vec<Arc<SegmentEntry>> = Vec::new();
        if let Some(ref sid) = stream_scope {
            catalog.for_each_bucket_segment(stream_bucket(sid), |entry| {
                if entry.may_contain_source(&sid.source) && entry.may_contain_stream(&sid.stream) {
                    segments.push(Arc::clone(entry));
                }
                true
            });
        } else {
            catalog.for_each_segment(|entry| {
                segments.push(Arc::clone(entry));
                true
            });
        }

        let hot_min_seq = hot.min_seq;
        let is_zero_io_count =
            matches!(ctx.spec, AggregateSpec::Count) && ctx.stream_scope.is_none();
        let workers = self.query_worker_budget(16);
        let can_parallel = !is_zero_io_count && workers > 1 && segments.len() >= 4;

        if can_parallel {
            let mut pushdown_segs: Vec<Arc<SegmentEntry>> = Vec::with_capacity(segments.len());
            for entry in segments {
                ctx.tracker.check_deadline()?;
                if let Some(as_of) = ctx.as_of
                    && entry.meta.earliest_ingested_at > as_of
                {
                    continue;
                }
                let has_overlap = hot_min_seq
                    .is_some_and(|hmin| entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
                let straddles_as_of = ctx
                    .as_of
                    .is_some_and(|as_of| entry.meta.latest_ingested_at > as_of);
                if !has_overlap && !straddles_as_of {
                    pushdown_segs.push(entry);
                } else {
                    self.fold_segment_boundary(
                        &entry,
                        has_overlap.then_some(&hot_seqs),
                        hot_min_seq,
                        &mut ctx,
                    )?;
                }
            }
            if !pushdown_segs.is_empty() {
                let n_chunks = workers.min(pushdown_segs.len());
                let segs_arc: Arc<[Arc<SegmentEntry>]> = Arc::from(pushdown_segs);
                let chunk_size = segs_arc.len().div_ceil(n_chunks);
                let store = Arc::clone(self);
                let spec = query.spec;
                let scope_arc = stream_scope.clone().map(Arc::new);
                let as_of = query.view.as_of_ingested;
                let budget = query.budget;
                let parent_deadline = ctx.tracker.deadline();
                let shared_scanned = Arc::new(AtomicU64::new(ctx.tracker.scanned_rows()));
                let worker_scanned = Arc::clone(&shared_scanned);
                let aborted = Arc::new(AtomicBool::new(false));
                let worker_aborted = Arc::clone(&aborted);
                let mut parts = segment_pool()
                    .run_collect(
                        n_chunks,
                        n_chunks,
                        move |chunk_idx| -> Result<PartialAggregate, StorageError> {
                            let start = chunk_idx * chunk_size;
                            if start >= segs_arc.len() || worker_aborted.load(Ordering::Relaxed) {
                                return PartialAggregate::identity(spec).map_err(Into::into);
                            }
                            let end = (start + chunk_size).min(segs_arc.len());
                            let mut local_ctx = AggregateCtx {
                                spec,
                                stream_scope: scope_arc.as_deref(),
                                as_of,
                                tracker: BudgetTracker::with_shared_counter(
                                    budget,
                                    parent_deadline,
                                    Arc::clone(&worker_scanned),
                                    Arc::clone(&worker_aborted),
                                ),
                                lazy_scratch: LazyScratch::new(),
                                extracted: Extracted::default(),
                                payload_buf: Vec::new(),
                                acc: PartialAggregate::identity(spec)?,
                            };
                            for entry in &segs_arc[start..end] {
                                if local_ctx.tracker.is_aborted() {
                                    break;
                                }
                                if let Err(err) = local_ctx.tracker.check_deadline() {
                                    worker_aborted.store(true, Ordering::Relaxed);
                                    return Err(err.into());
                                }
                                if let Err(err) = store.fold_segment_pushdown(entry, &mut local_ctx)
                                {
                                    worker_aborted.store(true, Ordering::Relaxed);
                                    return Err(err);
                                }
                            }
                            Ok(local_ctx.acc)
                        },
                    )
                    .map_err(|err| to_storage_err("parallel aggregate", err))?;
                ctx.tracker.sync_from_shared(&shared_scanned);
                if let Some(err_idx) = parts.iter().position(Result::is_err)
                    && let Err(err) = parts.swap_remove(err_idx)
                {
                    return Err(err);
                }
                for part_res in parts {
                    ctx.acc.merge(part_res?)?;
                }
            }
            return Ok(ctx.acc);
        }

        for entry in &segments {
            ctx.tracker.check_deadline()?;
            if let Some(as_of) = ctx.as_of
                && entry.meta.earliest_ingested_at > as_of
            {
                continue;
            }
            let has_overlap =
                hot_min_seq.is_some_and(|hmin| entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
            let straddles_as_of = ctx
                .as_of
                .is_some_and(|as_of| entry.meta.latest_ingested_at > as_of);

            if !has_overlap && !straddles_as_of {
                self.fold_segment_pushdown(entry, &mut ctx)?;
            } else {
                self.fold_segment_boundary(
                    entry,
                    has_overlap.then_some(&hot_seqs),
                    hot_min_seq,
                    &mut ctx,
                )?;
            }
        }
        Ok(ctx.acc)
    }

    pub(super) fn aggregate(
        self: &Arc<Self>,
        query: &AggregateQuery,
    ) -> Result<AggregateResult, StorageError> {
        Ok(self.aggregate_partial(query)?.finalize())
    }

    fn aggregate_via_filter(
        &self,
        query: &AggregateQuery,
        mut acc: PartialAggregate,
    ) -> Result<PartialAggregate, StorageError> {
        let fq = FilterQuery {
            filter: query.filter.clone(),
            view: query.view,
            limit: 0,
            budget: query.budget,
            allowed_sources: query.allowed_sources.clone(),
        };
        let mut extracted = Extracted::default();
        self.visit_filter(&fq, &mut |ev_ref| {
            self.fold_event_ref(&mut acc, query.spec, ev_ref, &mut extracted);
            true
        })?;
        Ok(acc)
    }

    fn fold_hot_aggregate(
        &self,
        hot: &HotState,
        ctx: &mut AggregateCtx<'_>,
        hot_seqs: &mut HashSet<Sequence, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        for page in &hot.pages {
            if let Some(t_sys) = ctx.as_of
                && page.min_ingested > t_sys
            {
                continue;
            }
            if let Some(sid) = ctx.stream_scope
                && !page.may_match_stream(sid)
            {
                continue;
            }
            self.fold_hot_slice(page.first_seq, page.events(), ctx, hot_seqs)?;
        }
        for chunk in &hot.tail.chunks {
            self.fold_hot_slice(chunk.first_seq, chunk.events(), ctx, hot_seqs)?;
        }
        Ok(())
    }

    fn fold_hot_slice(
        &self,
        first_seq: Sequence,
        events: &[kernel::Event],
        ctx: &mut AggregateCtx<'_>,
        hot_seqs: &mut HashSet<Sequence, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        for (idx, ev) in events.iter().enumerate() {
            ctx.tracker.charge_hot_row()?;
            let seq = first_seq.plus(idx as u64);
            hot_seqs.insert(seq);
            if let Some(t_sys) = ctx.as_of
                && ev.ingested_at > t_sys
            {
                continue;
            }
            if let Some(sid) = ctx.stream_scope
                && !sid.holds(ev)
            {
                continue;
            }
            let ev_ref = StoredEventRef::from_parts(seq, ev);
            self.fold_event_ref(&mut ctx.acc, ctx.spec, ev_ref, &mut ctx.extracted);
        }
        Ok(())
    }

    fn fold_segment_pushdown(
        &self,
        entry: &SegmentEntry,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        // Zero-I/O COUNT(*) directly from LiveCatalog SegmentMeta.
        if matches!(ctx.spec, AggregateSpec::Count) && ctx.stream_scope.is_none() {
            ctx.acc.add_count(entry.meta.event_count);
            return Ok(());
        }

        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open aggregate segment", err))?;

        // O(1) segment-summary pushdown for unfiltered Kind aggregations.
        if ctx.stream_scope.is_none()
            && is_kind_spec(ctx.spec)
            && let Some(counts) = reader.kind_counts()
        {
            for (kid, &count) in counts.iter().enumerate() {
                if count > 0
                    && let Some(kind) = reader.kinds().get(kid)
                {
                    ctx.acc.add_group(GroupKey::Kind(kind.clone()), count);
                }
            }
            return Ok(());
        }

        // O(1) segment-summary pushdown for unfiltered hourly-aligned TimeHistogram aggregations.
        if ctx.stream_scope.is_none()
            && let AggregateSpec::TimeHistogram { bucket_ms } = ctx.spec
            && bucket_ms >= 3_600_000
            && bucket_ms % 3_600_000 == 0
            && let Some(hours) = reader.hour_counts()
        {
            for &(hour_ms, count) in hours {
                if count > 0 {
                    let bucket = time_bucket_start(Timestamp::from_millis(hour_ms), bucket_ms);
                    ctx.acc.add_time_bucket(bucket, count);
                }
            }
            return Ok(());
        }

        // Compact per-stream accumulation avoids cloning StreamId on every block and skips
        // stream-table allocation entirely for single-stream queries.
        if is_stream_spec(ctx.spec) {
            return fold_segment_stream_pushdown(&reader, ctx);
        }

        if is_sender_spec(ctx.spec) {
            if self.try_fold_sender_postings(entry.meta.seg_id, &reader, ctx)? {
                return Ok(());
            }
            return self.fold_segment_rows_fallback(entry.meta.seg_id, &reader, None, ctx);
        }

        let kinds_mask_valid = reader.kinds().len() <= 64;
        let seg_id = entry.meta.seg_id;
        let mut kind_counts: HashMap<u16, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);

        for_each_scoped_block(&reader, ctx.stream_scope, |meta| {
            if ctx.tracker.is_aborted() {
                return Ok(false);
            }
            self.fold_block_pushdown(
                seg_id,
                &reader,
                meta,
                kinds_mask_valid,
                &mut kind_counts,
                ctx,
            )?;
            Ok(true)
        })?;

        flush_kind_counts(&reader, kind_counts, &mut ctx.acc);
        Ok(())
    }

    fn fold_block_pushdown(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        kinds_mask_valid: bool,
        kind_counts: &mut HashMap<u16, u64, FastBuildHasher>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), SegmentWalkErr> {
        ctx.tracker
            .check_deadline()
            .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        let count = u64::from(meta.event_count);
        match ctx.spec {
            AggregateSpec::Count => ctx.acc.add_count(count),
            AggregateSpec::GroupBy {
                field: GroupField::Stream,
            }
            | AggregateSpec::TopK {
                field: GroupField::Stream,
                ..
            }
            | AggregateSpec::CountDistinct {
                field: kernel::DistinctField::Stream,
            } => {
                if let Some(sid) = reader.stream_at(meta.stream_idx) {
                    ctx.acc.add_group(GroupKey::Stream(sid.clone()), count);
                }
            }
            AggregateSpec::GroupBy {
                field: GroupField::Source,
            }
            | AggregateSpec::TopK {
                field: GroupField::Source,
                ..
            }
            | AggregateSpec::CountDistinct {
                field: kernel::DistinctField::Source,
            } => {
                if let Some(sid) = reader.stream_at(meta.stream_idx) {
                    ctx.acc
                        .add_group(GroupKey::Source(sid.source.clone()), count);
                }
            }
            AggregateSpec::GroupBy {
                field: GroupField::Kind,
            }
            | AggregateSpec::TopK {
                field: GroupField::Kind,
                ..
            }
            | AggregateSpec::CountDistinct {
                field: kernel::DistinctField::Kind,
            } => {
                self.fold_block_kind_pushdown(
                    seg_id,
                    reader,
                    meta,
                    kinds_mask_valid,
                    kind_counts,
                    ctx,
                )?;
            }
            AggregateSpec::TimeHistogram { bucket_ms } => {
                self.fold_block_time_pushdown(seg_id, reader, meta, bucket_ms, ctx)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn fold_block_kind_pushdown(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        kinds_mask_valid: bool,
        kind_counts: &mut HashMap<u16, u64, FastBuildHasher>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), SegmentWalkErr> {
        let count = u64::from(meta.event_count);
        if kinds_mask_valid && meta.kind_mask.is_power_of_two() {
            let kid = u16::try_from(meta.kind_mask.trailing_zeros()).unwrap_or(0);
            *kind_counts.entry(kid).or_insert(0) += count;
            return Ok(());
        }
        ctx.tracker
            .charge_block(count)
            .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(cached) = self.read.blocks.get(key, hash)
            && let Some(block) = cached.as_block()
        {
            for row in 0..block.len() {
                if let Some((kind, _)) = block.kind_at(row) {
                    ctx.acc.add_group(GroupKey::Kind(kind.clone()), 1);
                }
            }
        } else {
            let mut lazy = LazyBlock::open_with_scratch(
                reader,
                meta,
                BlockReadHint::MetadataPrefix,
                &mut ctx.lazy_scratch,
            )?;
            lazy.decode_kind_counts(kind_counts)?;
        }
        Ok(())
    }

    fn fold_block_time_pushdown(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        bucket_ms: i64,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), SegmentWalkErr> {
        let count = u64::from(meta.event_count);
        let b_lo = time_bucket_start(meta.earliest_at, bucket_ms);
        let b_hi = time_bucket_start(meta.latest_at, bucket_ms);
        if b_lo == b_hi {
            ctx.acc.add_time_bucket(b_lo, count);
            return Ok(());
        }
        ctx.tracker
            .charge_block(count)
            .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(cached) = self.read.blocks.get(key, hash)
            && let Some(block) = cached.as_block()
        {
            for &ts_ms in block.times() {
                ctx.acc.add_time(Timestamp::from_millis(ts_ms), 1);
            }
        } else {
            let mut lazy = LazyBlock::open_with_scratch(
                reader,
                meta,
                BlockReadHint::MetadataPrefix,
                &mut ctx.lazy_scratch,
            )?;
            for ts_ms in lazy.decode_times_only()? {
                ctx.acc.add_time(Timestamp::from_millis(ts_ms), 1);
            }
        }
        Ok(())
    }

    fn try_fold_sender_postings(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<bool, StorageError> {
        if (reader.trailer_flags() & (1 << 1)) == 0 {
            return Ok(false);
        }
        let doc_range = match ctx.stream_scope {
            None => None,
            Some(sid) => {
                let Some((lo_bid, hi_bid)) = reader
                    .stream_block_id_range(sid)
                    .map_err(|err| to_storage_err("locate sender stream blocks", err))?
                else {
                    return Ok(true);
                };
                let row_bits = reader.row_bits();
                let low_mask = (1u32 << row_bits) - 1;
                let max_bid = u32::MAX >> row_bits;
                let lo_doc = lo_bid.min(max_bid) << row_bits;
                let hi_doc = if hi_bid >= max_bid {
                    u32::MAX
                } else {
                    (hi_bid << row_bits) | low_mask
                };
                Some((lo_doc, hi_doc))
            }
        };

        let Some(dir) = reader
            .posting_dir(PostingSectionKind::Senders)
            .map_err(|err| to_storage_err("read sender posting dir", err))?
        else {
            return Ok(true);
        };

        let mut seg_counts: Vec<(i64, u64)> = Vec::new();
        for page_idx in 0..dir.pages.len() {
            if ctx.tracker.is_aborted() {
                return Ok(true);
            }
            ctx.tracker.check_deadline()?;
            let Some(page) = self
                .load_posting_page(seg_id, reader, PostingSectionKind::Senders, page_idx)
                .map_err(|err| to_storage_err("load sender posting page", err))?
            else {
                continue;
            };
            for idx in 0..page.len() {
                let Some(entry) = page.entry(idx) else {
                    continue;
                };
                if entry.granularity != PostingGranularity::Row {
                    return Ok(false);
                }
                let count = match doc_range {
                    None => count_delta_u32(entry.bytes),
                    Some((lo, hi)) => count_delta_u32_in_range(entry.bytes, lo, hi),
                };
                if count > 0 {
                    seg_counts.push((unhash_i64_u64(entry.key), count));
                }
            }
        }
        for (sender, count) in seg_counts {
            ctx.acc.add_group(GroupKey::Sender(sender), count);
        }
        Ok(true)
    }

    fn fold_segment_boundary(
        &self,
        entry: &SegmentEntry,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        hot_min_seq: Option<Sequence>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open boundary aggregate segment", err))?;

        if is_sender_spec(ctx.spec) {
            return self.fold_segment_rows_fallback(entry.meta.seg_id, &reader, hot_seqs, ctx);
        }

        let kinds_mask_valid = reader.kinds().len() <= 64;
        let seg_id = entry.meta.seg_id;
        let as_of = ctx.as_of;
        let mut kind_counts: HashMap<u16, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);

        for_each_scoped_block(&reader, ctx.stream_scope, |meta| {
            if let Some(t_sys) = as_of
                && meta.earliest_ingested_at > t_sys
            {
                return Ok(true);
            }
            let block_overlap =
                hot_seqs.is_some() && hot_min_seq.is_some_and(|hmin| meta.max_seq >= hmin);
            let block_straddle = as_of.is_some_and(|t_sys| meta.latest_ingested_at > t_sys);
            if !block_overlap && !block_straddle {
                self.fold_block_pushdown(
                    seg_id,
                    &reader,
                    meta,
                    kinds_mask_valid,
                    &mut kind_counts,
                    ctx,
                )?;
            } else {
                self.fold_single_block_rows(seg_id, &reader, meta, hot_seqs, ctx)?;
            }
            Ok(true)
        })?;

        flush_kind_counts(&reader, kind_counts, &mut ctx.acc);
        Ok(())
    }

    fn fold_segment_rows_fallback(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        let as_of = ctx.as_of;
        for_each_scoped_block(reader, ctx.stream_scope, |meta| {
            if ctx.tracker.is_aborted() {
                return Ok(false);
            }
            if let Some(t_sys) = as_of
                && meta.earliest_ingested_at > t_sys
            {
                return Ok(true);
            }
            self.fold_single_block_rows(seg_id, reader, meta, hot_seqs, ctx)?;
            Ok(true)
        })
    }

    fn fold_single_block_rows(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), SegmentWalkErr> {
        ctx.tracker
            .charge_block(u64::from(meta.event_count))
            .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(cached) = self.read.blocks.get(key, hash)
            && let Some(block) = cached.as_block()
        {
            self.fold_cached_block_rows(block, hot_seqs, ctx);
            return Ok(());
        }
        let block = LazyBlock::open_with_scratch(
            reader,
            meta,
            BlockReadHint::FullOrText,
            &mut ctx.lazy_scratch,
        )?
        .into_cached_block()?;
        self.fold_cached_block_rows(&block, hot_seqs, ctx);
        Ok(())
    }

    fn fold_cached_block_rows(
        &self,
        block: &CachedBlock,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        ctx: &mut AggregateCtx<'_>,
    ) {
        let as_of_ms = ctx.as_of.map(Timestamp::as_millis);
        for row in 0..block.len() {
            if let Some(seen) = hot_seqs
                && block.sequence_at(row).is_some_and(|s| seen.contains(&s))
            {
                continue;
            }
            if let Some(limit_ms) = as_of_ms
                && block
                    .ingested_times()
                    .get(row)
                    .is_none_or(|&t| t > limit_ms)
            {
                continue;
            }
            if let Some(ev_ref) = block.row_ref(row, &mut ctx.payload_buf) {
                self.fold_event_ref(&mut ctx.acc, ctx.spec, ev_ref, &mut ctx.extracted);
            }
        }
    }

    fn fold_event_ref(
        &self,
        acc: &mut PartialAggregate,
        spec: AggregateSpec,
        ev: StoredEventRef<'_>,
        extracted: &mut Extracted,
    ) {
        match spec {
            AggregateSpec::Count => acc.add_count(1),
            AggregateSpec::TimeHistogram { .. } => acc.add_time(ev.at, 1),
            AggregateSpec::GroupBy { field } | AggregateSpec::TopK { field, .. } => {
                if let Some(key) = self.extract_group_key(field, ev, extracted) {
                    acc.add_group(key, 1);
                }
            }
            AggregateSpec::CountDistinct { field } => {
                if let Some(key) = self.extract_group_key(GroupField::from(field), ev, extracted) {
                    acc.add_group(key, 1);
                }
            }
            _ => {}
        }
    }

    fn extract_group_key(
        &self,
        field: GroupField,
        ev: StoredEventRef<'_>,
        extracted: &mut Extracted,
    ) -> Option<GroupKey> {
        match field {
            GroupField::Stream => Some(GroupKey::Stream(StreamId {
                source: ev.source.clone(),
                stream: ev.stream.clone(),
            })),
            GroupField::Source => Some(GroupKey::Source(ev.source.clone())),
            GroupField::Kind => Some(GroupKey::Kind(ev.kind.clone())),
            GroupField::Sender => {
                extracted.clear();
                for shape in self.shapes.iter() {
                    if shape.kind().matches(ev.kind, ev.version) {
                        shape.extract(ev.payload, extracted);
                        return extracted.sender.map(GroupKey::Sender);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

fn fold_segment_stream_pushdown(
    reader: &SegmentReader,
    ctx: &mut AggregateCtx<'_>,
) -> Result<(), StorageError> {
    if let Some(sid) = ctx.stream_scope {
        let mut total = 0u64;
        for_each_scoped_block(reader, Some(sid), |meta| {
            if ctx.tracker.is_aborted() {
                return Ok(false);
            }
            ctx.tracker
                .check_deadline()
                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            total = total.saturating_add(u64::from(meta.event_count));
            Ok(true)
        })?;
        if total > 0 {
            ctx.acc.add_group(GroupKey::Stream(sid.clone()), total);
        }
        return Ok(());
    }

    let num_streams = reader.streams().len();
    let mut stream_counts = vec![0u64; num_streams];
    for_each_scoped_block(reader, None, |meta| {
        if ctx.tracker.is_aborted() {
            return Ok(false);
        }
        ctx.tracker
            .check_deadline()
            .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        if let Some(slot) = stream_counts.get_mut(meta.stream_idx as usize) {
            *slot = slot.saturating_add(u64::from(meta.event_count));
        }
        Ok(true)
    })?;
    for (idx, count) in stream_counts.into_iter().enumerate() {
        if count > 0
            && let Some(sid) = reader.stream_at(u32::try_from(idx).unwrap_or(u32::MAX))
        {
            ctx.acc.add_group(GroupKey::Stream(sid.clone()), count);
        }
    }
    Ok(())
}

fn for_each_scoped_block(
    reader: &SegmentReader,
    stream_scope: Option<&StreamId>,
    mut f: impl FnMut(&BlockMeta) -> Result<bool, SegmentWalkErr>,
) -> Result<(), StorageError> {
    let res = match stream_scope {
        Some(sid) => reader.for_each_stream_block(sid, &mut f),
        None => reader.for_each_all_blocks(&mut f),
    };
    res.map_err(|err| err.into_storage("scan aggregate segment"))
}

const fn is_sender_spec(spec: AggregateSpec) -> bool {
    matches!(
        spec,
        AggregateSpec::GroupBy {
            field: GroupField::Sender
        } | AggregateSpec::TopK {
            field: GroupField::Sender,
            ..
        } | AggregateSpec::CountDistinct {
            field: kernel::DistinctField::Sender
        }
    )
}

const fn is_kind_spec(spec: AggregateSpec) -> bool {
    matches!(
        spec,
        AggregateSpec::GroupBy {
            field: GroupField::Kind
        } | AggregateSpec::TopK {
            field: GroupField::Kind,
            ..
        } | AggregateSpec::CountDistinct {
            field: kernel::DistinctField::Kind
        }
    )
}

const fn is_stream_spec(spec: AggregateSpec) -> bool {
    matches!(
        spec,
        AggregateSpec::GroupBy {
            field: GroupField::Stream
        } | AggregateSpec::TopK {
            field: GroupField::Stream,
            ..
        } | AggregateSpec::CountDistinct {
            field: kernel::DistinctField::Stream
        }
    )
}

fn flush_kind_counts(
    reader: &SegmentReader,
    kind_counts: HashMap<u16, u64, FastBuildHasher>,
    acc: &mut PartialAggregate,
) {
    for (kid, count) in kind_counts {
        if let Some(kind) = reader.kinds().get(usize::from(kid)) {
            acc.add_group(GroupKey::Kind(kind.clone()), count);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    use kernel::{
        AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, Codecs, DistinctField,
        Event, Extracted, FilterError, FilterExpr, GroupField, GroupKey, InstanceName, Kind,
        KindVersion, Payload, QueryBudget, Shape, StorageError, Stream, StreamId, Timestamp,
    };

    use crate::engine::filter::BudgetTracker;
    use crate::engine::{Store, StoreConfig, hash_seg_id};

    struct SenderTestShape(&'static str);

    impl Shape for SenderTestShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new(self.0, 1)
        }

        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            if let Ok(text) = std::str::from_utf8(payload)
                && let Some(rest) = text.strip_prefix("s=")
                && let Some(sep) = rest.find('|')
                && let Ok(sender) = rest[..sep].parse::<i64>()
            {
                out.sender = Some(sender);
            }
        }
    }

    fn make_event(source: &str, stream: &str, kind: &str, at_ms: i64, payload: &str) -> Event {
        Event {
            source: InstanceName::try_from(source).unwrap(),
            kind: Kind::try_from(kind).unwrap(),
            version: 1,
            stream: Stream::try_from(stream).unwrap(),
            key: None,
            at: Timestamp::from_millis(at_ms),
            ingested_at: Timestamp::from_millis(at_ms),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(payload.as_bytes().to_vec()),
        }
    }

    fn open_test_store(dir: &std::path::Path, kinds: &[&'static str]) -> Store {
        let codecs = Arc::new(Codecs::default());
        let shapes: Vec<Arc<dyn Shape>> = kinds
            .iter()
            .map(|&kind| Arc::new(SenderTestShape(kind)) as Arc<dyn Shape>)
            .collect();
        let mut cfg = StoreConfig::new(dir);
        cfg.l0_compaction_trigger = 64;
        Store::open(cfg, codecs, shapes).unwrap()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parallel_aggregate_runs_with_scan_budget_and_matches_exact_counts() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "pr", "release"];
        let store = open_test_store(dir.path(), &kinds);

        let base_hour_ms = 1_736_899_200_000i64;
        let mut expected_kinds: BTreeMap<String, u64> = BTreeMap::new();
        let mut expected_hours: BTreeMap<i64, u64> = BTreeMap::new();
        let mut expected_streams: BTreeMap<String, u64> = BTreeMap::new();
        let mut expected_senders: BTreeMap<i64, u64> = BTreeMap::new();

        for seg_idx in 0..8i64 {
            let mut batch = Vec::with_capacity(48);
            for row in 0..48i64 {
                let global = seg_idx * 48 + row;
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let hour_offset = global % 6;
                let at_ms = base_hour_ms + hour_offset * 3_600_000 + row * 1_000;
                let stream = format!("repo-{}", global % 12);
                let sender = 500 + (global % 9);
                batch.push(make_event(
                    "gh",
                    &stream,
                    kind,
                    at_ms,
                    &format!("s={sender}|body-{global}"),
                ));
                *expected_kinds.entry(kind.to_owned()).or_insert(0) += 1;
                *expected_hours
                    .entry(base_hour_ms + hour_offset * 3_600_000)
                    .or_insert(0) += 1;
                *expected_streams.entry(stream).or_insert(0) += 1;
                *expected_senders.entry(sender).or_insert(0) += 1;
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        assert_eq!(
            store.manifest().unwrap().live_segments().unwrap().len(),
            8,
            "expected 8 sealed segments to engage parallel segment aggregation"
        );

        let budget = QueryBudget {
            max_scan_rows: 100_000,
            timeout_ms: 5_000,
        };
        let run_agg = |spec: AggregateSpec| {
            store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec,
                    budget,
                    allowed_sources: None,
                })
                .unwrap()
        };

        let AggregateResult::GroupBy { groups, .. } = run_agg(AggregateSpec::GroupBy {
            field: GroupField::Kind,
        }) else {
            panic!("expected GroupBy Kind result");
        };
        let got_kinds: BTreeMap<String, u64> = groups
            .into_iter()
            .map(|group| match group.key {
                GroupKey::Kind(kind) => (kind.to_string(), group.count),
                other => panic!("unexpected group key: {other:?}"),
            })
            .collect();
        assert_eq!(got_kinds, expected_kinds);

        let AggregateResult::TimeHistogram { buckets, .. } =
            run_agg(AggregateSpec::TimeHistogram {
                bucket_ms: 3_600_000,
            })
        else {
            panic!("expected TimeHistogram result");
        };
        let got_hours: BTreeMap<i64, u64> = buckets
            .into_iter()
            .map(|bucket| (bucket.bucket_start.as_millis(), bucket.count))
            .collect();
        assert_eq!(got_hours, expected_hours);

        let AggregateResult::TopK { items, .. } = run_agg(AggregateSpec::TopK {
            field: GroupField::Stream,
            k: 20,
        }) else {
            panic!("expected TopK Stream result");
        };
        let got_streams: BTreeMap<String, u64> = items
            .into_iter()
            .map(|item| match item.key {
                GroupKey::Stream(stream) => (stream.stream.to_string(), item.count),
                other => panic!("unexpected stream key: {other:?}"),
            })
            .collect();
        assert_eq!(got_streams, expected_streams);

        let AggregateResult::TopK { items, .. } = run_agg(AggregateSpec::TopK {
            field: GroupField::Sender,
            k: 20,
        }) else {
            panic!("expected TopK Sender result");
        };
        let got_senders: BTreeMap<i64, u64> = items
            .into_iter()
            .map(|item| match item.key {
                GroupKey::Sender(sender) => (sender, item.count),
                other => panic!("unexpected sender key: {other:?}"),
            })
            .collect();
        assert_eq!(got_senders, expected_senders);
    }

    #[test]
    fn parallel_aggregate_enforces_shared_max_scan_rows_budget() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "pr"];
        let store = open_test_store(dir.path(), &kinds);

        let base_ms = 1_736_899_200_000i64;
        for seg_idx in 0..8i64 {
            let mut batch = Vec::with_capacity(50);
            for row in 0..50i64 {
                let global = seg_idx * 50 + row;
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let at_ms = base_ms + global * 2_000;
                batch.push(make_event(
                    "gh",
                    "repo-shared",
                    kind,
                    at_ms,
                    &format!("s=1|ev-{global}"),
                ));
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        assert_eq!(
            store.manifest().unwrap().live_segments().unwrap().len(),
            8,
            "expected 8 sealed segments to engage parallel segment aggregation"
        );

        let assert_budget_exceeded = |query: &AggregateQuery, limit: u64| {
            let err = store
                .aggregate(query)
                .expect_err("query exceeding shared scan budget must fail");
            assert!(
                matches!(
                    err,
                    StorageError::Filter(FilterError::BudgetExceeded {
                        scanned_rows,
                        max_scan_rows,
                    }) if max_scan_rows == limit && scanned_rows > limit
                ),
                "expected BudgetExceeded for limit={limit}, got {err:?}"
            );
        };

        // Sub-hour TimeHistogram forces per-block timestamp decoding and block budget charging.
        for limit in [20u64, 200u64] {
            let query = AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
                budget: QueryBudget {
                    max_scan_rows: limit,
                    timeout_ms: 5_000,
                },
                allowed_sources: None,
            };
            assert_budget_exceeded(&query, limit);
        }

        // Single-stream multi-kind GroupBy bypasses segment kind summaries and charges blocks.
        let scoped_stream = StreamId {
            source: InstanceName::try_from("gh").unwrap(),
            stream: Stream::try_from("repo-shared").unwrap(),
        };
        for limit in [20u64, 200u64] {
            let query = AggregateQuery {
                filter: Some(FilterExpr::Stream {
                    stream: scoped_stream.clone(),
                }),
                view: BiTemporalView::default(),
                spec: AggregateSpec::GroupBy {
                    field: GroupField::Kind,
                },
                budget: QueryBudget {
                    max_scan_rows: limit,
                    timeout_ms: 5_000,
                },
                allowed_sources: None,
            };
            assert_budget_exceeded(&query, limit);
        }

        // Exact budget equal to the 400 scanned rows succeeds across all 8 segments.
        let ok_res = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
                budget: QueryBudget {
                    max_scan_rows: 400,
                    timeout_ms: 5_000,
                },
                allowed_sources: None,
            })
            .unwrap();
        let AggregateResult::TimeHistogram { buckets, .. } = ok_res else {
            panic!("expected TimeHistogram result");
        };
        let total_rows: u64 = buckets.iter().map(|bucket| bucket.count).sum();
        assert_eq!(total_rows, 400);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn single_stream_scoped_stream_aggregations_return_exact_counts() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(dir.path(), &["push"]);

        let base_ms = 1_736_899_200_000i64;
        let target_name = "repo-07";
        let target_stream = StreamId {
            source: InstanceName::try_from("gh").unwrap(),
            stream: Stream::try_from(target_name).unwrap(),
        };
        let mut expected_target_rows = 0u64;

        for seg_idx in 0..8i64 {
            let mut batch = Vec::with_capacity(64);
            for stream_idx in 0..32i64 {
                let stream = format!("repo-{stream_idx:02}");
                let copies = if stream == target_name { 3 } else { 1 };
                for copy in 0..copies {
                    let at_ms = base_ms + (seg_idx * 100 + stream_idx * 3 + copy) * 1_000;
                    batch.push(make_event("gh", &stream, "push", at_ms, "s=1|body"));
                    if stream == target_name {
                        expected_target_rows += 1;
                    }
                }
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        // Append hot events after sealed segments so parallel pushdown and hot fold both run.
        store
            .append(&[
                make_event("gh", target_name, "push", base_ms + 900_000, "s=1|hot-hit"),
                make_event("gh", "repo-00", "push", base_ms + 901_000, "s=1|hot-other"),
            ])
            .unwrap();
        expected_target_rows += 1;

        let run_scoped = |stream: &StreamId, spec: AggregateSpec| {
            store
                .aggregate(&AggregateQuery {
                    filter: Some(FilterExpr::Stream {
                        stream: stream.clone(),
                    }),
                    view: BiTemporalView::default(),
                    spec,
                    budget: QueryBudget {
                        max_scan_rows: 100_000,
                        timeout_ms: 5_000,
                    },
                    allowed_sources: None,
                })
                .unwrap()
        };

        let AggregateResult::GroupBy { groups, .. } = run_scoped(
            &target_stream,
            AggregateSpec::GroupBy {
                field: GroupField::Stream,
            },
        ) else {
            panic!("expected GroupBy Stream result");
        };
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].key, GroupKey::Stream(target_stream.clone()));
        assert_eq!(groups[0].count, expected_target_rows);

        let AggregateResult::TopK { items, .. } = run_scoped(
            &target_stream,
            AggregateSpec::TopK {
                field: GroupField::Stream,
                k: 5,
            },
        ) else {
            panic!("expected TopK Stream result");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].key, GroupKey::Stream(target_stream.clone()));
        assert_eq!(items[0].count, expected_target_rows);

        let AggregateResult::CountDistinct { count, .. } = run_scoped(
            &target_stream,
            AggregateSpec::CountDistinct {
                field: DistinctField::Stream,
            },
        ) else {
            panic!("expected CountDistinct Stream result");
        };
        assert_eq!(count, 1);

        let absent_stream = StreamId {
            source: InstanceName::try_from("gh").unwrap(),
            stream: Stream::try_from("repo-missing").unwrap(),
        };
        let AggregateResult::GroupBy { groups, .. } = run_scoped(
            &absent_stream,
            AggregateSpec::GroupBy {
                field: GroupField::Stream,
            },
        ) else {
            panic!("expected empty GroupBy Stream result");
        };
        assert!(groups.is_empty());
        let AggregateResult::CountDistinct { count, .. } = run_scoped(
            &absent_stream,
            AggregateSpec::CountDistinct {
                field: DistinctField::Stream,
            },
        ) else {
            panic!("expected empty CountDistinct Stream result");
        };
        assert_eq!(count, 0);
    }

    #[test]
    fn shared_budget_tracker_inherits_parent_deadline_and_signals_abort() {
        let parent = BudgetTracker::new(QueryBudget {
            max_scan_rows: 100,
            timeout_ms: 2,
        });
        assert!(parent.deadline().is_some());
        thread::sleep(Duration::from_millis(10));

        // Even with a large timeout_ms in the worker budget, inheriting the expired parent
        // deadline must time out immediately and notify siblings via the shared abort flag.
        let shared_scanned = Arc::new(AtomicU64::new(0));
        let aborted = Arc::new(AtomicBool::new(false));
        let worker_a = BudgetTracker::with_shared_counter(
            QueryBudget {
                max_scan_rows: 0,
                timeout_ms: 60_000,
            },
            parent.deadline(),
            Arc::clone(&shared_scanned),
            Arc::clone(&aborted),
        );
        let worker_b = BudgetTracker::with_shared_counter(
            QueryBudget {
                max_scan_rows: 0,
                timeout_ms: 60_000,
            },
            parent.deadline(),
            shared_scanned,
            Arc::clone(&aborted),
        );
        assert!(!worker_b.is_aborted());
        assert_eq!(
            worker_a.check_deadline(),
            Err(FilterError::TimedOut { timeout_ms: 60_000 })
        );
        assert!(worker_a.is_aborted());
        assert!(worker_b.is_aborted());

        // Exceeding the shared row scan budget must also flip the shared abort flag.
        let live_parent = BudgetTracker::new(QueryBudget {
            max_scan_rows: 50,
            timeout_ms: 60_000,
        });
        let scan_counter = Arc::new(AtomicU64::new(0));
        let scan_aborted = Arc::new(AtomicBool::new(false));
        let mut scan_a = BudgetTracker::with_shared_counter(
            QueryBudget {
                max_scan_rows: 50,
                timeout_ms: 60_000,
            },
            live_parent.deadline(),
            Arc::clone(&scan_counter),
            Arc::clone(&scan_aborted),
        );
        let scan_b = BudgetTracker::with_shared_counter(
            QueryBudget {
                max_scan_rows: 50,
                timeout_ms: 60_000,
            },
            live_parent.deadline(),
            scan_counter,
            scan_aborted,
        );
        scan_a.charge_block(30).unwrap();
        assert!(!scan_b.is_aborted());
        assert_eq!(
            scan_a.charge_block(25),
            Err(FilterError::BudgetExceeded {
                scanned_rows: 55,
                max_scan_rows: 50,
            })
        );
        assert!(scan_a.is_aborted());
        assert!(scan_b.is_aborted());
    }

    struct BarrierSenderShape {
        gate: Arc<AtomicBool>,
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
        delay: Duration,
    }

    impl Shape for BarrierSenderShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new("push", 1)
        }

        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            if self.gate.swap(false, Ordering::AcqRel) {
                self.entered.wait();
                if !self.delay.is_zero() {
                    thread::sleep(self.delay);
                }
                self.release.wait();
            }
            SenderTestShape("push").extract(payload, out);
        }
    }

    #[test]
    fn parallel_aggregate_aborts_siblings_on_budget_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 128;
        cfg.reader_cache_entries = 128;
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(SenderTestShape("push"))];
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap();

        let base_ms = 1_736_899_200_000i64;
        let mut seg_ids = Vec::with_capacity(48);
        for seg_idx in 0..48i64 {
            let mut batch = Vec::with_capacity(40);
            for row in 0..40i64 {
                let global = seg_idx * 40 + row;
                let at_ms = base_ms + global * 2_000;
                batch.push(make_event(
                    "gh",
                    "repo-budget",
                    "push",
                    at_ms,
                    &format!("s=7|ev-{global}"),
                ));
            }
            store.append(&batch).unwrap();
            seg_ids.extend(store.seal_wal().unwrap());
        }
        assert_eq!(seg_ids.len(), 48);

        store.inner.read.readers.remove_where(|_| true);
        let budget_err = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
                budget: QueryBudget {
                    max_scan_rows: 40,
                    timeout_ms: 5_000,
                },
                allowed_sources: None,
            })
            .expect_err("aggregate exceeding scan budget must fail");
        assert!(matches!(
            budget_err,
            StorageError::Filter(FilterError::BudgetExceeded {
                max_scan_rows: 40,
                ..
            })
        ));
        let opened = seg_ids
            .iter()
            .filter(|seg_id| {
                store
                    .inner
                    .read
                    .readers
                    .get(**seg_id, hash_seg_id(**seg_id))
                    .is_some()
            })
            .count();
        assert!(
            opened < seg_ids.len(),
            "expected sibling abort to skip unopened segments, opened {opened} of {}",
            seg_ids.len()
        );
        assert_eq!(
            store.inner.read.active_queries.load(Ordering::Relaxed),
            0,
            "active query guard must release after budget error"
        );
    }

    #[test]
    fn aggregate_tracks_active_query_guard_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let shape = Arc::new(BarrierSenderShape {
            gate: Arc::clone(&gate),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            delay: Duration::ZERO,
        });
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 64;
        let store = Store::open(cfg, Arc::new(Codecs::default()), vec![shape]).unwrap();

        let base_ms = 1_736_899_200_000i64;
        for seg_idx in 0..8i64 {
            let batch = vec![make_event(
                "gh",
                "repo-guard",
                "push",
                base_ms + seg_idx * 10_000,
                "s=7|sealed",
            )];
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store
            .append(&[make_event(
                "gh",
                "repo-guard",
                "push",
                base_ms + 999_000,
                "s=7|hot",
            )])
            .unwrap();

        gate.store(true, Ordering::Release);
        let observed_active = thread::scope(|scope| {
            let handle = scope.spawn(|| {
                store.aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::GroupBy {
                        field: GroupField::Sender,
                    },
                    budget: QueryBudget {
                        max_scan_rows: 100_000,
                        timeout_ms: 5_000,
                    },
                    allowed_sources: None,
                })
            });
            entered.wait();
            let active = store.inner.read.active_queries.load(Ordering::Relaxed);
            release.wait();
            let res = handle.join().unwrap().unwrap();
            let AggregateResult::GroupBy { groups, .. } = res else {
                panic!("expected GroupBy Sender result");
            };
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].count, 9);
            active
        });
        assert_eq!(observed_active, 1);
        assert_eq!(store.inner.read.active_queries.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn parallel_aggregate_enforces_parent_deadline_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let shape = Arc::new(BarrierSenderShape {
            gate: Arc::clone(&gate),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            delay: Duration::from_millis(30),
        });
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 64;
        let store = Store::open(cfg, Arc::new(Codecs::default()), vec![shape]).unwrap();

        let base_ms = 1_736_899_200_000i64;
        for seg_idx in 0..8i64 {
            let batch = vec![make_event(
                "gh",
                "repo-timeout",
                "push",
                base_ms + seg_idx * 10_000,
                "s=9|sealed",
            )];
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store
            .append(&[make_event(
                "gh",
                "repo-timeout",
                "push",
                base_ms + 999_000,
                "s=9|hot",
            )])
            .unwrap();

        gate.store(true, Ordering::Release);
        let timeout_res = thread::scope(|scope| {
            let handle = scope.spawn(|| {
                store.aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::GroupBy {
                        field: GroupField::Sender,
                    },
                    budget: QueryBudget {
                        max_scan_rows: 100_000,
                        timeout_ms: 10,
                    },
                    allowed_sources: None,
                })
            });
            entered.wait();
            release.wait();
            handle.join().unwrap()
        });
        assert!(matches!(
            timeout_res,
            Err(StorageError::Filter(FilterError::TimedOut {
                timeout_ms: 10
            }))
        ));
        assert_eq!(store.inner.read.active_queries.load(Ordering::Relaxed), 0);
    }
}
