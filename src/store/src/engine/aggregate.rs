//! Columnar pushdown analytics engine producing mergeable [`PartialAggregate`] states
//! and finalized [`AggregateResult`] values with exact hot/segment deduplication.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kernel::{
    AggregateQuery, AggregateResult, AggregateSpec, Extracted, FilterExpr, FilterQuery, GroupField,
    GroupKey, PartialAggregate, Sequence, StorageError, StoredEventRef, StreamId, Timestamp,
    stream_bucket, time_bucket_start,
};

use crate::index::{FastBuildHasher, unhash_i64_u64};
use crate::manifest::SegmentId;
use crate::postings::{PostingGranularity, count_delta_u32, count_delta_u32_in_range};
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, LazyBlock, LazyScratch, PostingSectionKind,
    SegmentReader,
};

use super::catalog::SegmentEntry;
use super::filter::BudgetTracker;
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
    pub(super) fn aggregate_partial(
        &self,
        query: &AggregateQuery,
    ) -> Result<PartialAggregate, StorageError> {
        query.validate()?;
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
        &self,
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
            self.fold_block_pushdown(
                seg_id,
                &reader,
                meta,
                kinds_mask_valid,
                &mut kind_counts,
                ctx,
            )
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
                return Ok(());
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
                )
            } else {
                self.fold_single_block_rows(seg_id, &reader, meta, hot_seqs, ctx)
            }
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
            if let Some(t_sys) = as_of
                && meta.earliest_ingested_at > t_sys
            {
                return Ok(());
            }
            self.fold_single_block_rows(seg_id, reader, meta, hot_seqs, ctx)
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

fn for_each_scoped_block(
    reader: &SegmentReader,
    stream_scope: Option<&StreamId>,
    mut f: impl FnMut(&BlockMeta) -> Result<(), SegmentWalkErr>,
) -> Result<(), StorageError> {
    let mut visit = |meta: &BlockMeta| -> Result<bool, SegmentWalkErr> {
        f(meta)?;
        Ok(true)
    };
    let res = match stream_scope {
        Some(sid) => reader.for_each_stream_block(sid, &mut visit),
        None => reader.for_each_all_blocks(&mut visit),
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
