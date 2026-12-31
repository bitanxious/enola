//! Columnar pushdown analytics engine producing mergeable [`PartialAggregate`] states
//! and finalized [`AggregateResult`] values with exact hot/segment deduplication.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel::{
    AggregateQuery, AggregateResult, AggregateSpec, Extracted, FilterExpr, FilterQuery, GroupField,
    GroupKey, InstanceName, PartialAggregate, Sequence, SpaceSaving, StorageError, StoredEventRef,
    StreamId, Timestamp, TopKItem, stream_bucket, time_bucket_start,
};

use crate::index::{
    FastBuildHasher, decode_sender_posting_key, hash_i64_u64, ordered_i64_to_u64,
    sender_posting_key,
};
use crate::manifest::SegmentId;
use crate::pool::segment_pool;
use crate::postings::{
    ColdPostingLookup, DecodedPostingPage, PostingDir, PostingGranularity, count_delta_u32_fast,
    count_delta_u32_in_ranges,
};
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, LabelFilter, LazyBlock, LazyScratch, PostingSectionKind,
    SegmentFilter, SegmentReader, TermFilter2048,
};

use super::catalog::SegmentEntry;
use super::filter::BudgetTracker;
use super::query::ActiveQueryGuard;
use super::write::{HotPage, HotState};
use super::{SegmentWalkErr, StoreInner, hash_seg_kind_page, hash_seg_u32, to_storage_err};

const BLOCK_PAGE_DEADLINE_MASK: u32 = 127;
const PARALLEL_SINGLE_SEGMENT_MIN_BLOCKS: u32 = 4_096;
const PARALLEL_SINGLE_SEGMENT_PAGE_BLOCKS: usize = 128;
const SENDER_TOPK_FAGIN_MAX_K: usize = 128;
const TOPK_WORKER_CAP: usize = 16;

struct ExactTopKResult<K> {
    items: Vec<(K, u64)>,
    total_distinct: usize,
}

#[derive(PartialEq, Eq)]
struct TopKMinHeapItem<K> {
    count: u64,
    key: K,
}

impl<K: Ord> Ord for TopKMinHeapItem<K> {
    #[inline]
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Max-heap keeps the worst retained entry (smallest count, largest key) at peek().
        other
            .count
            .cmp(&self.count)
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl<K: Ord> PartialOrd for TopKMinHeapItem<K> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// Non-empty, sorted, deduplicated set of allowed event sources.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceSet {
    sources: Box<[InstanceName]>,
}

impl SourceSet {
    fn from_slice(raw: &[InstanceName]) -> Option<Self> {
        if raw.is_empty() {
            return None;
        }
        let mut sources: Vec<InstanceName> = raw.to_vec();
        sources.sort_unstable();
        sources.dedup();
        Some(Self {
            sources: sources.into_boxed_slice(),
        })
    }

    fn single(source: InstanceName) -> Self {
        Self {
            sources: Box::from([source]),
        }
    }

    #[inline]
    fn contains(&self, source: &InstanceName) -> bool {
        match self.sources.as_ref() {
            [only] => only == source,
            many => many.binary_search(source).is_ok(),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[InstanceName] {
        &self.sources
    }

    #[inline]
    fn may_match_hot_page(&self, page: &HotPage) -> bool {
        self.sources.iter().any(|src| page.may_match_source(src))
    }
}

#[derive(Clone)]
enum PushdownScope {
    Unfiltered,
    Sources(Arc<SourceSet>),
    Stream(Arc<StreamId>),
    Empty,
}

impl PushdownScope {
    #[inline]
    const fn sources(&self) -> Option<&Arc<SourceSet>> {
        match self {
            Self::Sources(sources) => Some(sources),
            Self::Unfiltered | Self::Stream(_) | Self::Empty => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExactSourceCoverage {
    Disjoint,
    FullyCovered,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterSourceCoverage {
    Disjoint,
    FullyCovered,
    Mixed,
    NeedsReader,
}

#[derive(Clone)]
struct ScopedSegment {
    entry: Arc<SegmentEntry>,
    coverage: FilterSourceCoverage,
}

enum BlockScope<'a> {
    All,
    Stream(&'a StreamId),
    StreamRanges(Vec<(u32, u32)>),
}

struct BucketStreamJob {
    segs: Vec<ScopedSegment>,
    overlap: Vec<StreamId>,
}

struct BucketStreamOutput {
    overlap_counts: Vec<(StreamId, u64)>,
    winners: Vec<(StreamId, u64)>,
    distinct_non_overlap: usize,
}

enum SenderRangeWorkerOutcome {
    Exact {
        winners: Vec<(i64, u64)>,
        distinct: usize,
    },
    NonRowFallback,
}

struct AggregateCtx<'a> {
    spec: AggregateSpec,
    scope: &'a PushdownScope,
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

        // Fast columnar pushdowns apply to unfiltered, source-scoped, and single-stream queries.
        let Some(scope) = resolve_pushdown_scope(query) else {
            return self.aggregate_via_filter(query, acc);
        };
        if matches!(scope, PushdownScope::Empty) {
            return Ok(acc);
        }

        // Unfiltered and source-scoped TopK(Stream) and TopK(Sender) run exact seeded reduction so
        // distributed Space-Saving merges start from exact top-cap heavy hitters (error_bound = 0).
        if !matches!(scope, PushdownScope::Stream(_)) {
            let source_scope = scope.sources();
            match query.spec {
                AggregateSpec::TopK {
                    field: GroupField::Stream,
                    k,
                } => {
                    let exact =
                        self.exact_topk_streams(query, source_scope, SpaceSaving::cap_for_k(k))?;
                    let items = exact
                        .items
                        .into_iter()
                        .map(|(sid, count)| (GroupKey::Stream(sid), count))
                        .collect();
                    return PartialAggregate::from_exact_topk(
                        GroupField::Stream,
                        k,
                        items,
                        exact.total_distinct,
                    )
                    .map_err(Into::into);
                }
                AggregateSpec::TopK {
                    field: GroupField::Sender,
                    k,
                } => {
                    let exact =
                        self.exact_topk_senders(query, source_scope, k, SpaceSaving::cap_for_k(k))?;
                    let items = exact
                        .items
                        .into_iter()
                        .map(|(sender, count)| (GroupKey::Sender(sender), count))
                        .collect();
                    return PartialAggregate::from_exact_topk(
                        GroupField::Sender,
                        k,
                        items,
                        exact.total_distinct,
                    )
                    .map_err(Into::into);
                }
                _ => {}
            }
        }

        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let mut ctx = AggregateCtx {
            spec: query.spec,
            scope: &scope,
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

        let mut segments: Vec<ScopedSegment> = Vec::new();
        match &scope {
            PushdownScope::Stream(sid) => {
                catalog.for_each_bucket_segment(stream_bucket(sid), |entry| {
                    if entry.may_contain_source(&sid.source)
                        && entry.may_contain_stream(&sid.stream)
                    {
                        segments.push(ScopedSegment {
                            entry: Arc::clone(entry),
                            coverage: FilterSourceCoverage::NeedsReader,
                        });
                    }
                    true
                });
            }
            PushdownScope::Unfiltered => {
                catalog.for_each_segment(|entry| {
                    segments.push(ScopedSegment {
                        entry: Arc::clone(entry),
                        coverage: FilterSourceCoverage::FullyCovered,
                    });
                    true
                });
            }
            PushdownScope::Sources(sources) => {
                catalog
                    .ensure_all_cold_hydrated(self.manifest_opt())
                    .map_err(|err| to_storage_err("hydrate segment filters", err))?;
                catalog.for_each_segment(|entry| {
                    let coverage = classify_entry_sources(entry, sources);
                    if coverage != FilterSourceCoverage::Disjoint {
                        segments.push(ScopedSegment {
                            entry: Arc::clone(entry),
                            coverage,
                        });
                    }
                    true
                });
            }
            PushdownScope::Empty => return Ok(ctx.acc),
        }

        let hot_min_seq = hot.min_seq;
        let is_zero_io_meta = match &scope {
            PushdownScope::Unfiltered => {
                matches!(ctx.spec, AggregateSpec::Count)
                    || (is_source_spec(ctx.spec)
                        && segments
                            .iter()
                            .all(|seg| single_exact_entry_source(&seg.entry).is_some()))
            }
            PushdownScope::Sources(_) => {
                (matches!(ctx.spec, AggregateSpec::Count)
                    && segments
                        .iter()
                        .all(|seg| seg.coverage == FilterSourceCoverage::FullyCovered))
                    || (is_source_spec(ctx.spec)
                        && segments.iter().all(|seg| {
                            seg.coverage == FilterSourceCoverage::FullyCovered
                                && single_exact_entry_source(&seg.entry).is_some()
                        }))
            }
            PushdownScope::Stream(_) | PushdownScope::Empty => false,
        };
        let workers = self.query_worker_budget(16);
        let can_parallel = !is_zero_io_meta && workers > 1 && segments.len() >= 4;

        if can_parallel {
            let mut pushdown_segs: Vec<ScopedSegment> = Vec::with_capacity(segments.len());
            for seg in segments {
                ctx.tracker.check_deadline()?;
                if let Some(as_of) = ctx.as_of
                    && seg.entry.meta.earliest_ingested_at > as_of
                {
                    continue;
                }
                let has_overlap = hot_min_seq
                    .is_some_and(|hmin| seg.entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
                let straddles_as_of = ctx
                    .as_of
                    .is_some_and(|as_of| seg.entry.meta.latest_ingested_at > as_of);
                if !has_overlap && !straddles_as_of {
                    pushdown_segs.push(seg);
                } else {
                    self.fold_segment_boundary(
                        &seg.entry,
                        seg.coverage,
                        has_overlap.then_some(&hot_seqs),
                        hot_min_seq,
                        &mut ctx,
                    )?;
                }
            }
            if !pushdown_segs.is_empty() {
                let n_chunks = workers.min(pushdown_segs.len());
                let segs_arc: Arc<[ScopedSegment]> = Arc::from(pushdown_segs);
                let chunk_size = segs_arc.len().div_ceil(n_chunks);
                let store = Arc::clone(self);
                let spec = query.spec;
                let worker_scope = scope.clone();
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
                                scope: &worker_scope,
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
                            for seg in &segs_arc[start..end] {
                                if local_ctx.tracker.is_aborted() {
                                    break;
                                }
                                if let Err(err) = local_ctx.tracker.check_deadline() {
                                    worker_aborted.store(true, Ordering::Relaxed);
                                    return Err(err.into());
                                }
                                if let Err(err) = store.fold_segment_pushdown(
                                    &seg.entry,
                                    seg.coverage,
                                    &mut local_ctx,
                                ) {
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

        for seg in &segments {
            ctx.tracker.check_deadline()?;
            if let Some(as_of) = ctx.as_of
                && seg.entry.meta.earliest_ingested_at > as_of
            {
                continue;
            }
            let has_overlap = hot_min_seq
                .is_some_and(|hmin| seg.entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
            let straddles_as_of = ctx
                .as_of
                .is_some_and(|as_of| seg.entry.meta.latest_ingested_at > as_of);

            if !has_overlap && !straddles_as_of {
                self.fold_segment_pushdown(&seg.entry, seg.coverage, &mut ctx)?;
            } else {
                self.fold_segment_boundary(
                    &seg.entry,
                    seg.coverage,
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
        query.validate()?;
        if !query.view.final_view
            && let Some(scope) = resolve_pushdown_scope(query)
        {
            match scope {
                PushdownScope::Empty => {
                    return Ok(PartialAggregate::identity(query.spec)?.finalize());
                }
                PushdownScope::Unfiltered | PushdownScope::Sources(_) => {
                    let source_scope = scope.sources();
                    match query.spec {
                        AggregateSpec::TopK {
                            field: GroupField::Stream,
                            k,
                        } => {
                            let _active_guard = ActiveQueryGuard::enter(&self.read.active_queries);
                            let exact = self.exact_topk_streams(query, source_scope, k)?;
                            let items = exact
                                .items
                                .into_iter()
                                .take(k)
                                .map(|(sid, count)| TopKItem {
                                    key: GroupKey::Stream(sid),
                                    count,
                                    error_bound: 0,
                                })
                                .collect();
                            return Ok(AggregateResult::TopK {
                                items,
                                approximate: false,
                            });
                        }
                        AggregateSpec::TopK {
                            field: GroupField::Sender,
                            k,
                        } => {
                            let _active_guard = ActiveQueryGuard::enter(&self.read.active_queries);
                            let exact = self.exact_topk_senders(query, source_scope, k, k)?;
                            let items = exact
                                .items
                                .into_iter()
                                .take(k)
                                .map(|(sender, count)| TopKItem {
                                    key: GroupKey::Sender(sender),
                                    count,
                                    error_bound: 0,
                                })
                                .collect();
                            return Ok(AggregateResult::TopK {
                                items,
                                approximate: false,
                            });
                        }
                        _ => {}
                    }
                }
                PushdownScope::Stream(_) => {}
            }
        }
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
            match ctx.scope {
                PushdownScope::Unfiltered => {}
                PushdownScope::Sources(sources) => {
                    if !sources.may_match_hot_page(page) {
                        continue;
                    }
                }
                PushdownScope::Stream(sid) => {
                    if !page.may_match_stream(sid) {
                        continue;
                    }
                }
                PushdownScope::Empty => return Ok(()),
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
            match ctx.scope {
                PushdownScope::Unfiltered => {}
                PushdownScope::Sources(sources) => {
                    if !sources.contains(&ev.source) {
                        continue;
                    }
                }
                PushdownScope::Stream(sid) => {
                    if !sid.holds(ev) {
                        continue;
                    }
                }
                PushdownScope::Empty => continue,
            }
            let ev_ref = StoredEventRef::from_parts(seq, ev);
            self.fold_event_ref(&mut ctx.acc, ctx.spec, ev_ref, &mut ctx.extracted);
        }
        Ok(())
    }

    fn fold_segment_pushdown(
        &self,
        entry: &SegmentEntry,
        coverage: FilterSourceCoverage,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        match ctx.scope {
            PushdownScope::Empty => Ok(()),
            PushdownScope::Unfiltered => self.fold_segment_covered_pushdown(entry, None, ctx),
            PushdownScope::Stream(sid) => self.fold_segment_stream_scoped_pushdown(entry, sid, ctx),
            PushdownScope::Sources(sources) => match coverage {
                FilterSourceCoverage::Disjoint => Ok(()),
                FilterSourceCoverage::FullyCovered => {
                    self.fold_segment_covered_pushdown(entry, None, ctx)
                }
                FilterSourceCoverage::Mixed => {
                    let reader = self
                        .open_segment(&entry.meta)
                        .map_err(|err| to_storage_err("open aggregate segment", err))?;
                    self.fold_segment_mixed_pushdown(entry, &reader, sources, ctx)
                }
                FilterSourceCoverage::NeedsReader => {
                    let reader = self
                        .open_segment(&entry.meta)
                        .map_err(|err| to_storage_err("open aggregate segment", err))?;
                    match classify_exact_sources(reader.sources(), sources) {
                        ExactSourceCoverage::Disjoint => Ok(()),
                        ExactSourceCoverage::FullyCovered => {
                            self.fold_segment_covered_pushdown(entry, Some(reader), ctx)
                        }
                        ExactSourceCoverage::Mixed => {
                            self.fold_segment_mixed_pushdown(entry, &reader, sources, ctx)
                        }
                    }
                }
            },
        }
    }

    fn fold_segment_covered_pushdown(
        &self,
        entry: &SegmentEntry,
        opened_reader: Option<Arc<SegmentReader>>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        // Zero-I/O COUNT(*) directly from LiveCatalog SegmentMeta.
        if matches!(ctx.spec, AggregateSpec::Count) {
            ctx.acc.add_count(entry.meta.event_count);
            return Ok(());
        }

        // Zero-I/O Source aggregation when the segment filter proves a single source.
        if is_source_spec(ctx.spec)
            && opened_reader.is_none()
            && let Some(only_src) = single_exact_entry_source(entry)
        {
            ctx.acc
                .add_group(GroupKey::Source(only_src.clone()), entry.meta.event_count);
            return Ok(());
        }

        let reader = match opened_reader {
            Some(r) => r,
            None => self
                .open_segment(&entry.meta)
                .map_err(|err| to_storage_err("open aggregate segment", err))?,
        };

        if is_source_spec(ctx.spec)
            && let [only_src] = reader.sources()
        {
            ctx.acc
                .add_group(GroupKey::Source(only_src.clone()), entry.meta.event_count);
            return Ok(());
        }

        // O(1) segment-summary pushdown for covered Kind aggregations.
        if is_kind_spec(ctx.spec)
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

        // O(1) segment-summary pushdown for covered hourly-aligned TimeHistogram aggregations.
        if let AggregateSpec::TimeHistogram { bucket_ms } = ctx.spec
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

        if is_stream_spec(ctx.spec) {
            return fold_segment_stream_pushdown(&reader, None, ctx);
        }

        if is_sender_spec(ctx.spec) {
            if self.try_fold_sender_postings(entry.meta.seg_id, &reader, None, ctx)? {
                return Ok(());
            }
            return self.fold_segment_rows_fallback(
                entry.meta.seg_id,
                &reader,
                &BlockScope::All,
                None,
                ctx,
            );
        }

        let kinds_mask_valid = reader.kinds().len() <= 64;
        let seg_id = entry.meta.seg_id;
        let mut kind_counts: HashMap<u16, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);

        for_each_block_in_scope(&reader, &BlockScope::All, |meta| {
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

    fn fold_segment_stream_scoped_pushdown(
        &self,
        entry: &SegmentEntry,
        sid: &StreamId,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open aggregate segment", err))?;

        if is_stream_spec(ctx.spec) {
            return fold_segment_stream_pushdown(&reader, Some(sid), ctx);
        }

        if is_sender_spec(ctx.spec) {
            if (reader.trailer_flags() & (1 << 1)) != 0 {
                let Some((lo_bid, hi_bid)) = reader
                    .stream_block_id_range(sid)
                    .map_err(|err| to_storage_err("locate sender stream blocks", err))?
                else {
                    return Ok(());
                };
                if let Some(doc_range) = block_id_range_to_doc_range(&reader, lo_bid, hi_bid)
                    && self.try_fold_sender_postings(
                        entry.meta.seg_id,
                        &reader,
                        Some(&[doc_range]),
                        ctx,
                    )?
                {
                    return Ok(());
                }
            }
            return self.fold_segment_rows_fallback(
                entry.meta.seg_id,
                &reader,
                &BlockScope::Stream(sid),
                None,
                ctx,
            );
        }

        let kinds_mask_valid = reader.kinds().len() <= 64;
        let seg_id = entry.meta.seg_id;
        let mut kind_counts: HashMap<u16, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);

        for_each_block_in_scope(&reader, &BlockScope::Stream(sid), |meta| {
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

    fn fold_segment_mixed_pushdown(
        &self,
        entry: &SegmentEntry,
        reader: &SegmentReader,
        sources: &SourceSet,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        let stream_ranges = allowed_stream_idx_ranges(reader, sources);
        if stream_ranges.is_empty() {
            return Ok(());
        }

        if is_stream_spec(ctx.spec) {
            return fold_segment_stream_ranges_pushdown(reader, &stream_ranges, ctx);
        }

        if is_sender_spec(ctx.spec) {
            if (reader.trailer_flags() & (1 << 1)) != 0
                && let Some(doc_ranges) = stream_ranges_to_doc_ranges(reader, &stream_ranges)?
            {
                if doc_ranges.is_empty() {
                    return Ok(());
                }
                if self.try_fold_sender_postings(
                    entry.meta.seg_id,
                    reader,
                    Some(&doc_ranges),
                    ctx,
                )? {
                    return Ok(());
                }
            }
            return self.fold_segment_rows_fallback(
                entry.meta.seg_id,
                reader,
                &BlockScope::StreamRanges(stream_ranges),
                None,
                ctx,
            );
        }

        let kinds_mask_valid = reader.kinds().len() <= 64;
        let seg_id = entry.meta.seg_id;
        let mut kind_counts: HashMap<u16, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let block_scope = BlockScope::StreamRanges(stream_ranges);

        for_each_block_in_scope(reader, &block_scope, |meta| {
            if ctx.tracker.is_aborted() {
                return Ok(false);
            }
            self.fold_block_pushdown(
                seg_id,
                reader,
                meta,
                kinds_mask_valid,
                &mut kind_counts,
                ctx,
            )?;
            Ok(true)
        })?;

        flush_kind_counts(reader, kind_counts, &mut ctx.acc);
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
                    ctx.acc.add_group(GroupKey::Stream(sid), count);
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
                if let Some((src, _)) = reader.stream_parts(meta.stream_idx) {
                    ctx.acc.add_group(GroupKey::Source(src.clone()), count);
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
            for ts_ms in block.times().as_iter() {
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
        doc_ranges: Option<&[(u32, u32)]>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<bool, StorageError> {
        let mut seg_counts: Vec<(i64, u64)> = Vec::new();
        if !self.try_collect_sender_posting_counts(
            seg_id,
            reader,
            doc_ranges,
            &ctx.tracker,
            &mut seg_counts,
        )? {
            return Ok(false);
        }
        for (sender, count) in seg_counts {
            ctx.acc.add_group(GroupKey::Sender(sender), count);
        }
        Ok(true)
    }

    fn try_collect_sender_posting_counts(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        doc_ranges: Option<&[(u32, u32)]>,
        tracker: &BudgetTracker,
        seg_counts: &mut Vec<(i64, u64)>,
    ) -> Result<bool, StorageError> {
        if (reader.trailer_flags() & (1 << 1)) == 0 {
            return Ok(false);
        }
        if matches!(doc_ranges, Some([])) {
            return Ok(true);
        }
        let Some(dir) = reader
            .posting_dir(PostingSectionKind::Senders)
            .map_err(|err| to_storage_err("read sender posting dir", err))?
        else {
            return Ok(true);
        };

        let canonical_keys = reader.has_canonical_posting_keys();
        for (page_idx, &page_ref) in dir.pages.iter().enumerate() {
            if tracker.is_aborted() {
                return Ok(true);
            }
            tracker.check_deadline()?;
            let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
            let cache_key = (seg_id, PostingSectionKind::Senders as u8, p_u32);
            let cache_hash = hash_seg_kind_page(seg_id, PostingSectionKind::Senders as u8, p_u32);
            let ok = if let Some(hit) = self.read.posting_pages.get_borrowed(cache_key, cache_hash)
                && let Some(page) = hit.get()
            {
                collect_sender_page_counts(page, doc_ranges, canonical_keys, seg_counts)
            } else {
                let page = reader
                    .read_posting_page(PostingSectionKind::Senders, page_ref)
                    .map_err(|err| to_storage_err("read sender posting page", err))?;
                collect_sender_page_counts(&page, doc_ranges, canonical_keys, seg_counts)
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn fold_segment_boundary(
        &self,
        entry: &SegmentEntry,
        coverage: FilterSourceCoverage,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        hot_min_seq: Option<Sequence>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open boundary aggregate segment", err))?;

        let Some(block_scope) = resolve_reader_block_scope(&reader, ctx.scope, coverage) else {
            return Ok(());
        };

        if is_sender_spec(ctx.spec) {
            return self.fold_segment_rows_fallback(
                entry.meta.seg_id,
                &reader,
                &block_scope,
                hot_seqs,
                ctx,
            );
        }

        let kinds_mask_valid = reader.kinds().len() <= 64;
        let seg_id = entry.meta.seg_id;
        let as_of = ctx.as_of;
        let mut kind_counts: HashMap<u16, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);

        for_each_block_in_scope(&reader, &block_scope, |meta| {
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
        block_scope: &BlockScope<'_>,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        ctx: &mut AggregateCtx<'_>,
    ) -> Result<(), StorageError> {
        let as_of = ctx.as_of;
        for_each_block_in_scope(reader, block_scope, |meta| {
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
                && block.ingested_times().get(row).is_none_or(|t| t > limit_ms)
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

    fn extract_sender(&self, ev: StoredEventRef<'_>, extracted: &mut Extracted) -> Option<i64> {
        extracted.clear();
        for shape in self.shapes.iter() {
            if shape.kind().matches(ev.kind, ev.version) {
                shape.extract(ev.payload, extracted);
                return extracted.sender;
            }
        }
        None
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
            GroupField::Sender => self.extract_sender(ev, extracted).map(GroupKey::Sender),
            _ => None,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn exact_topk_streams(
        self: &Arc<Self>,
        query: &AggregateQuery,
        source_scope: Option<&Arc<SourceSet>>,
        target_m: usize,
    ) -> Result<ExactTopKResult<StreamId>, StorageError> {
        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let as_of = query.view.as_of_ingested;
        let mut tracker = BudgetTracker::new(query.budget);

        let mut hot_seqs: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut unbucketed_counts: HashMap<StreamId, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        fold_hot_stream_counts(
            &hot,
            source_scope.map(Arc::as_ref),
            as_of,
            &mut tracker,
            &mut hot_seqs,
            &mut unbucketed_counts,
        )?;
        tracker.check_deadline()?;

        if source_scope.is_some() {
            catalog
                .ensure_all_cold_hydrated(self.manifest_opt())
                .map_err(|err| to_storage_err("hydrate segment filters", err))?;
        }

        let hot_min_seq = hot.min_seq;
        let mut boundary_segs: Vec<ScopedSegment> = Vec::new();
        let mut unbucketed_pushdown: Vec<ScopedSegment> = Vec::new();
        let mut buckets: Box<[Vec<ScopedSegment>; 256]> =
            Box::new(std::array::from_fn(|_| Vec::new()));

        catalog.for_each_segment(|entry| {
            if let Some(t_sys) = as_of
                && entry.meta.earliest_ingested_at > t_sys
            {
                return true;
            }
            let coverage = match source_scope {
                None => FilterSourceCoverage::FullyCovered,
                Some(sources) => classify_entry_sources(entry, sources),
            };
            if coverage == FilterSourceCoverage::Disjoint {
                return true;
            }
            let seg = ScopedSegment {
                entry: Arc::clone(entry),
                coverage,
            };
            let has_overlap =
                hot_min_seq.is_some_and(|hmin| entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
            let straddles_as_of = as_of.is_some_and(|t_sys| entry.meta.latest_ingested_at > t_sys);
            if has_overlap || straddles_as_of {
                boundary_segs.push(seg);
            } else if let Some(bucket) = entry.meta.bucket {
                buckets[usize::from(bucket)].push(seg);
            } else {
                unbucketed_pushdown.push(seg);
            }
            true
        });

        let mut lazy_scratch = LazyScratch::new();
        let mut payload_buf = Vec::new();
        for seg in &boundary_segs {
            tracker.check_deadline()?;
            let has_overlap = hot_min_seq
                .is_some_and(|hmin| seg.entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
            self.fold_boundary_stream_segment(
                &seg.entry,
                source_scope.map(Arc::as_ref),
                seg.coverage,
                has_overlap.then_some(&hot_seqs),
                hot_min_seq,
                as_of,
                &mut tracker,
                &mut lazy_scratch,
                &mut payload_buf,
                &mut unbucketed_counts,
            )?;
        }

        let mut non_empty_buckets: Vec<(u8, Vec<ScopedSegment>)> = Vec::new();
        for (bucket_idx, segs) in buckets.iter_mut().enumerate() {
            if !segs.is_empty()
                && let Ok(bucket) = u8::try_from(bucket_idx)
            {
                non_empty_buckets.push((bucket, std::mem::take(segs)));
            }
        }

        let workers = self.query_worker_budget(TOPK_WORKER_CAP);

        if non_empty_buckets.is_empty() {
            if unbucketed_pushdown.is_empty() {
                return Ok(exact_topk_from_map(unbucketed_counts, target_m));
            }
            if let Some(exact) = self.try_fagin_ta_stream_segments(
                &unbucketed_pushdown,
                source_scope.map(Arc::as_ref),
                &unbucketed_counts,
                target_m,
                &tracker,
            )? {
                return Ok(exact);
            }
            self.fold_stream_segments_into_map(
                &unbucketed_pushdown,
                source_scope,
                workers,
                query.budget,
                &mut tracker,
                &mut unbucketed_counts,
            )?;
            return Ok(exact_topk_from_map(unbucketed_counts, target_m));
        }

        if !unbucketed_pushdown.is_empty() {
            self.fold_stream_segments_into_map(
                &unbucketed_pushdown,
                source_scope,
                workers,
                query.budget,
                &mut tracker,
                &mut unbucketed_counts,
            )?;
        }

        let mut overlap_by_bucket: Box<[Vec<StreamId>; 256]> =
            Box::new(std::array::from_fn(|_| Vec::new()));
        for sid in unbucketed_counts.keys() {
            overlap_by_bucket[usize::from(stream_bucket(sid))].push(sid.clone());
        }

        let bucket_jobs: Vec<BucketStreamJob> = non_empty_buckets
            .into_iter()
            .map(|(bucket, segs)| BucketStreamJob {
                segs,
                overlap: std::mem::take(&mut overlap_by_bucket[usize::from(bucket)]),
            })
            .collect();

        let outputs = if bucket_jobs.len() >= 2 && workers > 1 {
            let jobs_arc: Arc<[BucketStreamJob]> = Arc::from(bucket_jobs);
            let store = Arc::clone(self);
            let worker_sources = source_scope.cloned();
            let budget = query.budget;
            let parent_deadline = tracker.deadline();
            let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
            let worker_scanned = Arc::clone(&shared_scanned);
            let aborted = Arc::new(AtomicBool::new(false));
            let worker_aborted = Arc::clone(&aborted);
            let mut results = segment_pool()
                .run_collect(
                    jobs_arc.len(),
                    workers,
                    move |job_idx| -> Result<BucketStreamOutput, StorageError> {
                        if worker_aborted.load(Ordering::Relaxed) {
                            return Ok(BucketStreamOutput {
                                overlap_counts: Vec::new(),
                                winners: Vec::new(),
                                distinct_non_overlap: 0,
                            });
                        }
                        let local_tracker = BudgetTracker::with_shared_counter(
                            budget,
                            parent_deadline,
                            Arc::clone(&worker_scanned),
                            Arc::clone(&worker_aborted),
                        );
                        let job = &jobs_arc[job_idx];
                        match store.eval_stream_bucket(
                            &job.segs,
                            worker_sources.as_ref(),
                            &job.overlap,
                            target_m,
                            1,
                            budget,
                            &local_tracker,
                        ) {
                            Ok(out) => Ok(out),
                            Err(err) => {
                                worker_aborted.store(true, Ordering::Relaxed);
                                Err(err)
                            }
                        }
                    },
                )
                .map_err(|err| to_storage_err("parallel bucket stream topk", err))?;
            tracker.sync_from_shared(&shared_scanned);
            if let Some(err_idx) = results.iter().position(Result::is_err)
                && let Err(err) = results.swap_remove(err_idx)
            {
                return Err(err);
            }
            let mut out = Vec::with_capacity(results.len());
            for res in results {
                out.push(res?);
            }
            out
        } else {
            let mut out = Vec::with_capacity(bucket_jobs.len());
            for job in &bucket_jobs {
                tracker.check_deadline()?;
                out.push(self.eval_stream_bucket(
                    &job.segs,
                    source_scope,
                    &job.overlap,
                    target_m,
                    workers,
                    query.budget,
                    &tracker,
                )?);
            }
            out
        };

        let mut total_distinct = unbucketed_counts.len();
        let mut global_heap: BinaryHeap<TopKMinHeapItem<StreamId>> =
            BinaryHeap::with_capacity(target_m);
        for bucket_out in outputs {
            for (sid, add) in bucket_out.overlap_counts {
                if let Some(slot) = unbucketed_counts.get_mut(&sid) {
                    *slot = slot.saturating_add(add);
                }
            }
            total_distinct = total_distinct.saturating_add(bucket_out.distinct_non_overlap);
            for (sid, count) in bucket_out.winners {
                push_topk_heap(&mut global_heap, target_m, sid, count);
            }
        }
        for (sid, count) in unbucketed_counts {
            push_topk_heap(&mut global_heap, target_m, sid, count);
        }
        Ok(ExactTopKResult {
            items: finish_topk_heap(global_heap),
            total_distinct,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_boundary_stream_segment(
        &self,
        entry: &SegmentEntry,
        source_scope: Option<&SourceSet>,
        coverage: FilterSourceCoverage,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        hot_min_seq: Option<Sequence>,
        as_of: Option<Timestamp>,
        tracker: &mut BudgetTracker,
        lazy_scratch: &mut LazyScratch,
        payload_buf: &mut Vec<u8>,
        counts: &mut HashMap<StreamId, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open boundary stream aggregate segment", err))?;
        let block_scope = match resolve_reader_source_coverage(&reader, source_scope, coverage) {
            ExactSourceCoverage::Disjoint => return Ok(()),
            ExactSourceCoverage::FullyCovered => BlockScope::All,
            ExactSourceCoverage::Mixed => {
                let Some(sources) = source_scope else {
                    return Ok(());
                };
                let ranges = allowed_stream_idx_ranges(&reader, sources);
                if ranges.is_empty() {
                    return Ok(());
                }
                BlockScope::StreamRanges(ranges)
            }
        };
        let seg_id = entry.meta.seg_id;
        let as_of_ms = as_of.map(Timestamp::as_millis);
        let mut stream_idx_counts = vec![0u64; reader.stream_count()];
        let mut blocks_seen = 0u32;

        for_each_block_in_scope(&reader, &block_scope, |meta| {
            if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
                if tracker.is_aborted() {
                    return Ok(false);
                }
                tracker
                    .check_deadline()
                    .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            }
            blocks_seen = blocks_seen.wrapping_add(1);
            if let Some(t_sys) = as_of
                && meta.earliest_ingested_at > t_sys
            {
                return Ok(true);
            }
            let block_overlap =
                hot_seqs.is_some() && hot_min_seq.is_some_and(|hmin| meta.max_seq >= hmin);
            let block_straddle = as_of.is_some_and(|t_sys| meta.latest_ingested_at > t_sys);
            if !block_overlap && !block_straddle {
                if let Some(slot) = stream_idx_counts.get_mut(meta.stream_idx as usize) {
                    *slot = slot.saturating_add(u64::from(meta.event_count));
                }
                return Ok(true);
            }
            tracker
                .charge_block(u64::from(meta.event_count))
                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            let key = (seg_id, meta.block_id);
            let hash = hash_seg_u32(seg_id, meta.block_id);
            if let Some(cached) = self.read.blocks.get(key, hash)
                && let Some(block) = cached.as_block()
            {
                fold_cached_block_stream_counts(block, hot_seqs, as_of_ms, payload_buf, counts);
                return Ok(true);
            }
            let block = LazyBlock::open_with_scratch(
                &reader,
                meta,
                BlockReadHint::FullOrText,
                lazy_scratch,
            )?
            .into_cached_block()?;
            fold_cached_block_stream_counts(&block, hot_seqs, as_of_ms, payload_buf, counts);
            Ok(true)
        })?;

        for (idx, count) in stream_idx_counts.into_iter().enumerate() {
            if count > 0
                && let Some(sid) = reader.stream_at(u32::try_from(idx).unwrap_or(u32::MAX))
            {
                counts
                    .entry(sid)
                    .and_modify(|cur| *cur = cur.saturating_add(count))
                    .or_insert(count);
            }
        }
        Ok(())
    }

    fn fold_stream_segments_into_map(
        self: &Arc<Self>,
        segs: &[ScopedSegment],
        source_scope: Option<&Arc<SourceSet>>,
        workers: usize,
        budget: kernel::QueryBudget,
        tracker: &mut BudgetTracker,
        out: &mut HashMap<StreamId, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        if segs.is_empty() {
            return Ok(());
        }
        if segs.len() == 1 || workers <= 1 {
            let inner_workers = if segs.len() == 1 { workers } else { 1 };
            for seg in segs {
                tracker.check_deadline()?;
                let reader = self
                    .open_segment(&seg.entry.meta)
                    .map_err(|err| to_storage_err("open stream aggregate segment", err))?;
                fold_scoped_stream_reader_into_map(
                    &reader,
                    source_scope.map(Arc::as_ref),
                    seg.coverage,
                    inner_workers,
                    budget,
                    tracker,
                    out,
                )?;
            }
            return Ok(());
        }
        let n_chunks = workers.min(segs.len());
        let segs_arc: Arc<[ScopedSegment]> = Arc::from(segs);
        let chunk_size = segs_arc.len().div_ceil(n_chunks);
        let store = Arc::clone(self);
        let worker_sources = source_scope.cloned();
        let parent_deadline = tracker.deadline();
        let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
        let worker_scanned = Arc::clone(&shared_scanned);
        let aborted = Arc::new(AtomicBool::new(false));
        let worker_aborted = Arc::clone(&aborted);

        let mut parts = segment_pool()
            .run_collect(
                n_chunks,
                n_chunks,
                move |chunk_idx| -> Result<HashMap<StreamId, u64, FastBuildHasher>, StorageError> {
                    let start = chunk_idx * chunk_size;
                    if start >= segs_arc.len() || worker_aborted.load(Ordering::Relaxed) {
                        return Ok(HashMap::with_hasher(FastBuildHasher));
                    }
                    let end = (start + chunk_size).min(segs_arc.len());
                    let local_tracker = BudgetTracker::with_shared_counter(
                        budget,
                        parent_deadline,
                        Arc::clone(&worker_scanned),
                        Arc::clone(&worker_aborted),
                    );
                    let mut local: HashMap<StreamId, u64, FastBuildHasher> =
                        HashMap::with_hasher(FastBuildHasher);
                    for seg in &segs_arc[start..end] {
                        if local_tracker.is_aborted() {
                            break;
                        }
                        if let Err(err) = local_tracker.check_deadline() {
                            worker_aborted.store(true, Ordering::Relaxed);
                            return Err(err.into());
                        }
                        let reader = match store.open_segment(&seg.entry.meta) {
                            Ok(r) => r,
                            Err(err) => {
                                worker_aborted.store(true, Ordering::Relaxed);
                                return Err(to_storage_err("open stream aggregate segment", err));
                            }
                        };
                        if let Err(err) = fold_scoped_stream_reader_into_map(
                            &reader,
                            worker_sources.as_deref(),
                            seg.coverage,
                            1,
                            budget,
                            &local_tracker,
                            &mut local,
                        ) {
                            worker_aborted.store(true, Ordering::Relaxed);
                            return Err(err);
                        }
                    }
                    Ok(local)
                },
            )
            .map_err(|err| to_storage_err("parallel stream fold", err))?;

        tracker.sync_from_shared(&shared_scanned);
        if let Some(err_idx) = parts.iter().position(Result::is_err)
            && let Err(err) = parts.swap_remove(err_idx)
        {
            return Err(err);
        }
        for part in parts {
            for (sid, count) in part? {
                out.entry(sid)
                    .and_modify(|cur| *cur = cur.saturating_add(count))
                    .or_insert(count);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn try_fagin_ta_stream_segments(
        &self,
        segs: &[ScopedSegment],
        source_scope: Option<&SourceSet>,
        base_counts: &HashMap<StreamId, u64, FastBuildHasher>,
        target_m: usize,
        tracker: &BudgetTracker,
    ) -> Result<Option<ExactTopKResult<StreamId>>, StorageError> {
        let mut readers: Vec<Arc<SegmentReader>> = Vec::with_capacity(segs.len());
        for seg in segs {
            if seg.coverage == FilterSourceCoverage::Mixed {
                return Ok(None);
            }
            tracker.check_deadline()?;
            let reader = self
                .open_segment(&seg.entry.meta)
                .map_err(|err| to_storage_err("open stream summary segment", err))?;
            match resolve_reader_source_coverage(&reader, source_scope, seg.coverage) {
                ExactSourceCoverage::Disjoint => continue,
                ExactSourceCoverage::Mixed => return Ok(None),
                ExactSourceCoverage::FullyCovered => {}
            }
            if reader.top_streams().is_none() {
                return Ok(None);
            }
            readers.push(reader);
        }
        if readers.is_empty() {
            return Ok(Some(exact_topk_from_map(base_counts.clone(), target_m)));
        }

        let mut t_unseen = 0u128;
        let mut cand: HashMap<StreamId, (u64, u128), FastBuildHasher> =
            HashMap::with_capacity_and_hasher(base_counts.len(), FastBuildHasher);
        for (sid, &count) in base_counts {
            if count > 0 {
                cand.insert(sid.clone(), (count, 0));
            }
        }

        let mut top_idx_sets: Vec<Vec<u32>> = Vec::with_capacity(readers.len());
        let mut tail_maxes: Vec<u64> = Vec::with_capacity(readers.len());
        for reader in &readers {
            let Some((top, tail_max)) = reader.top_streams() else {
                return Ok(None);
            };
            t_unseen = t_unseen.saturating_add(u128::from(tail_max));
            tail_maxes.push(tail_max);
            let mut idxs: Vec<u32> = top.iter().map(|&(s_idx, _)| s_idx).collect();
            idxs.sort_unstable();
            top_idx_sets.push(idxs);
            for &(s_idx, count) in top {
                if count > 0
                    && let Some(sid) = reader.stream_at(s_idx)
                {
                    cand.entry(sid)
                        .and_modify(|(lb, cov)| {
                            *lb = lb.saturating_add(count);
                            *cov = cov.saturating_add(u128::from(tail_max));
                        })
                        .or_insert((count, u128::from(tail_max)));
                }
            }
        }

        let tau_m = nth_largest_u64(cand.values().map(|&(lb, _)| lb), target_m);
        if t_unseen > 0 && u128::from(tau_m) <= t_unseen {
            return Ok(None);
        }

        let mut promising: Vec<(StreamId, u64)> = if t_unseen == 0 {
            cand.iter()
                .map(|(sid, &(lb, _))| (sid.clone(), lb))
                .collect()
        } else {
            cand.iter()
                .filter_map(|(sid, &(lb, covered))| {
                    let ub = u128::from(lb).saturating_add(t_unseen.saturating_sub(covered));
                    (ub >= u128::from(tau_m)).then(|| (sid.clone(), lb))
                })
                .collect()
        };

        if t_unseen > 0 {
            for (seg_idx, reader) in readers.iter().enumerate() {
                if tail_maxes[seg_idx] == 0 {
                    continue;
                }
                let top_idxs = &top_idx_sets[seg_idx];
                for (sid, total) in &mut promising {
                    if tracker.is_aborted() {
                        return Ok(None);
                    }
                    tracker.check_deadline()?;
                    let Some(s_idx) = reader.stream_index(sid) else {
                        continue;
                    };
                    if top_idxs.binary_search(&s_idx).is_ok() {
                        continue;
                    }
                    let add = sum_stream_idx_blocks(reader, s_idx, tracker)?;
                    *total = total.saturating_add(add);
                }
            }
        }

        promising.sort_unstable_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
        promising.truncate(target_m);
        let total_distinct = if t_unseen == 0 {
            cand.len()
        } else {
            cand.len().saturating_add(1).max(target_m.saturating_add(1))
        };
        Ok(Some(ExactTopKResult {
            items: promising,
            total_distinct,
        }))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn eval_stream_bucket(
        self: &Arc<Self>,
        segs: &[ScopedSegment],
        source_scope: Option<&Arc<SourceSet>>,
        overlap: &[StreamId],
        target_m: usize,
        inner_workers: usize,
        budget: kernel::QueryBudget,
        tracker: &BudgetTracker,
    ) -> Result<BucketStreamOutput, StorageError> {
        if segs.len() == 1 {
            tracker.check_deadline()?;
            let seg = &segs[0];
            let reader = self
                .open_segment(&seg.entry.meta)
                .map_err(|err| to_storage_err("open bucket stream segment", err))?;
            let exact_cov = resolve_reader_source_coverage(
                &reader,
                source_scope.map(Arc::as_ref),
                seg.coverage,
            );
            let mut counts = match exact_cov {
                ExactSourceCoverage::Disjoint => {
                    return Ok(BucketStreamOutput {
                        overlap_counts: Vec::new(),
                        winners: Vec::new(),
                        distinct_non_overlap: 0,
                    });
                }
                ExactSourceCoverage::FullyCovered => {
                    if let Some(fast) =
                        try_single_segment_bucket_top_streams(&reader, overlap, target_m, tracker)?
                    {
                        return Ok(fast);
                    }
                    tally_segment_stream_counts(&reader, inner_workers, budget, tracker)?
                }
                ExactSourceCoverage::Mixed => {
                    let Some(sources) = source_scope else {
                        return Ok(BucketStreamOutput {
                            overlap_counts: Vec::new(),
                            winners: Vec::new(),
                            distinct_non_overlap: 0,
                        });
                    };
                    let ranges = allowed_stream_idx_ranges(&reader, sources);
                    if ranges.is_empty() {
                        return Ok(BucketStreamOutput {
                            overlap_counts: Vec::new(),
                            winners: Vec::new(),
                            distinct_non_overlap: 0,
                        });
                    }
                    tally_segment_stream_counts_in_ranges(&reader, &ranges, tracker)?
                }
            };

            let mut overlap_counts: Vec<(StreamId, u64)> = Vec::new();
            for sid in overlap {
                if let Some(s_idx) = reader.stream_index(sid)
                    && let Some(slot) = counts.get_mut(s_idx as usize)
                {
                    let count = std::mem::take(slot);
                    if count > 0 {
                        overlap_counts.push((sid.clone(), count));
                    }
                }
            }
            let mut heap: BinaryHeap<TopKMinHeapItem<u32>> = BinaryHeap::with_capacity(target_m);
            let mut distinct_non_overlap = 0usize;
            for (idx, &count) in counts.iter().enumerate() {
                if count == 0 {
                    continue;
                }
                distinct_non_overlap += 1;
                if target_m == 0 {
                    continue;
                }
                let Ok(s_idx) = u32::try_from(idx) else {
                    continue;
                };
                if heap.len() < target_m {
                    heap.push(TopKMinHeapItem { count, key: s_idx });
                } else if let Some(worst) = heap.peek()
                    && count > worst.count
                {
                    let _ = heap.pop();
                    heap.push(TopKMinHeapItem { count, key: s_idx });
                }
            }
            let winners: Vec<(StreamId, u64)> = finish_topk_heap(heap)
                .into_iter()
                .filter_map(|(s_idx, count)| reader.stream_at(s_idx).map(|sid| (sid, count)))
                .collect();
            return Ok(BucketStreamOutput {
                overlap_counts,
                winners,
                distinct_non_overlap,
            });
        }

        let mut opened: Vec<(Arc<SegmentReader>, ExactSourceCoverage)> =
            Vec::with_capacity(segs.len());
        let mut all_covered_and_have_top = true;
        for seg in segs {
            tracker.check_deadline()?;
            let reader = self
                .open_segment(&seg.entry.meta)
                .map_err(|err| to_storage_err("open bucket stream segment", err))?;
            let exact_cov = resolve_reader_source_coverage(
                &reader,
                source_scope.map(Arc::as_ref),
                seg.coverage,
            );
            if exact_cov == ExactSourceCoverage::Disjoint {
                continue;
            }
            if exact_cov != ExactSourceCoverage::FullyCovered || reader.top_streams().is_none() {
                all_covered_and_have_top = false;
            }
            opened.push((reader, exact_cov));
        }

        if opened.is_empty() {
            return Ok(BucketStreamOutput {
                overlap_counts: Vec::new(),
                winners: Vec::new(),
                distinct_non_overlap: 0,
            });
        }

        if all_covered_and_have_top {
            let covered_readers: Vec<Arc<SegmentReader>> = opened
                .iter()
                .map(|(reader, _)| Arc::clone(reader))
                .collect();
            if let Some(fast) =
                try_multi_segment_bucket_fagin_ta(&covered_readers, overlap, target_m, tracker)?
            {
                return Ok(fast);
            }
        }
        if tracker.is_aborted() {
            return Ok(BucketStreamOutput {
                overlap_counts: Vec::new(),
                winners: Vec::new(),
                distinct_non_overlap: 0,
            });
        }

        let mut bucket_map: HashMap<StreamId, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        if inner_workers > 1 && opened.len() >= 2 {
            let mut local_tracker = BudgetTracker::new(budget);
            if let Some(deadline) = tracker.deadline() {
                let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
                let aborted = Arc::new(AtomicBool::new(tracker.is_aborted()));
                local_tracker = BudgetTracker::with_shared_counter(
                    budget,
                    Some(deadline),
                    shared_scanned,
                    aborted,
                );
            }
            self.fold_stream_segments_into_map(
                segs,
                source_scope,
                inner_workers,
                budget,
                &mut local_tracker,
                &mut bucket_map,
            )?;
        } else {
            for (reader, exact_cov) in &opened {
                tracker.check_deadline()?;
                match exact_cov {
                    ExactSourceCoverage::Disjoint => {}
                    ExactSourceCoverage::FullyCovered => {
                        fold_single_stream_reader_into_map(
                            reader,
                            1,
                            budget,
                            tracker,
                            &mut bucket_map,
                        )?;
                    }
                    ExactSourceCoverage::Mixed => {
                        if let Some(sources) = source_scope {
                            fold_mixed_stream_reader_into_map(
                                reader,
                                sources,
                                tracker,
                                &mut bucket_map,
                            )?;
                        }
                    }
                }
            }
        }

        let mut overlap_counts = Vec::new();
        for sid in overlap {
            if let Some(count) = bucket_map.remove(sid)
                && count > 0
            {
                overlap_counts.push((sid.clone(), count));
            }
        }
        let distinct_non_overlap = bucket_map.len();
        let mut heap: BinaryHeap<TopKMinHeapItem<StreamId>> = BinaryHeap::with_capacity(target_m);
        for (sid, count) in bucket_map {
            push_topk_heap(&mut heap, target_m, sid, count);
        }
        Ok(BucketStreamOutput {
            overlap_counts,
            winners: finish_topk_heap(heap),
            distinct_non_overlap,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn exact_topk_senders(
        self: &Arc<Self>,
        query: &AggregateQuery,
        source_scope: Option<&Arc<SourceSet>>,
        k: usize,
        target_m: usize,
    ) -> Result<ExactTopKResult<i64>, StorageError> {
        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let as_of = query.view.as_of_ingested;
        let mut tracker = BudgetTracker::new(query.budget);

        let mut hot_seqs: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut base_counts: HashMap<i64, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut extracted = Extracted::default();
        self.fold_hot_sender_counts(
            &hot,
            source_scope.map(Arc::as_ref),
            as_of,
            &mut tracker,
            &mut hot_seqs,
            &mut extracted,
            &mut base_counts,
        )?;
        tracker.check_deadline()?;

        if source_scope.is_some() {
            catalog
                .ensure_all_cold_hydrated(self.manifest_opt())
                .map_err(|err| to_storage_err("hydrate segment filters", err))?;
        }

        let hot_min_seq = hot.min_seq;
        let mut boundary_segs: Vec<ScopedSegment> = Vec::new();
        let mut pushdown_segs: Vec<ScopedSegment> = Vec::new();
        let mut mixed_pushdown_segs: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.for_each_segment(|entry| {
            if let Some(t_sys) = as_of
                && entry.meta.earliest_ingested_at > t_sys
            {
                return true;
            }
            let coverage = match source_scope {
                None => FilterSourceCoverage::FullyCovered,
                Some(sources) => classify_entry_sources(entry, sources),
            };
            if coverage == FilterSourceCoverage::Disjoint {
                return true;
            }
            let has_overlap =
                hot_min_seq.is_some_and(|hmin| entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
            let straddles_as_of = as_of.is_some_and(|t_sys| entry.meta.latest_ingested_at > t_sys);
            if has_overlap || straddles_as_of {
                boundary_segs.push(ScopedSegment {
                    entry: Arc::clone(entry),
                    coverage,
                });
            } else if coverage == FilterSourceCoverage::Mixed {
                mixed_pushdown_segs.push(Arc::clone(entry));
            } else {
                pushdown_segs.push(ScopedSegment {
                    entry: Arc::clone(entry),
                    coverage,
                });
            }
            true
        });

        let mut lazy_scratch = LazyScratch::new();
        let mut payload_buf = Vec::new();
        for seg in &boundary_segs {
            tracker.check_deadline()?;
            let has_overlap = hot_min_seq
                .is_some_and(|hmin| seg.entry.meta.max_seq >= hmin && !hot_seqs.is_empty());
            let reader = self
                .open_segment(&seg.entry.meta)
                .map_err(|err| to_storage_err("open boundary sender aggregate segment", err))?;
            let block_scope = match resolve_reader_source_coverage(
                &reader,
                source_scope.map(Arc::as_ref),
                seg.coverage,
            ) {
                ExactSourceCoverage::Disjoint => continue,
                ExactSourceCoverage::FullyCovered => BlockScope::All,
                ExactSourceCoverage::Mixed => {
                    let Some(sources) = source_scope else {
                        continue;
                    };
                    let ranges = allowed_stream_idx_ranges(&reader, sources);
                    if ranges.is_empty() {
                        continue;
                    }
                    BlockScope::StreamRanges(ranges)
                }
            };
            self.fold_segment_rows_sender_counts(
                seg.entry.meta.seg_id,
                &reader,
                &block_scope,
                has_overlap.then_some(&hot_seqs),
                as_of,
                &mut tracker,
                &mut lazy_scratch,
                &mut extracted,
                &mut payload_buf,
                &mut base_counts,
            )?;
        }

        let mut opened: Vec<(Arc<SegmentEntry>, Arc<SegmentReader>)> =
            Vec::with_capacity(pushdown_segs.len());
        let mut mixed_opened: Vec<(Arc<SegmentEntry>, Arc<SegmentReader>)> =
            Vec::with_capacity(mixed_pushdown_segs.len());
        let mut all_have_top_senders = true;
        let mut all_have_sender_postings = true;
        for seg in pushdown_segs {
            tracker.check_deadline()?;
            let reader = self
                .open_segment(&seg.entry.meta)
                .map_err(|err| to_storage_err("open sender aggregate segment", err))?;
            match resolve_reader_source_coverage(
                &reader,
                source_scope.map(Arc::as_ref),
                seg.coverage,
            ) {
                ExactSourceCoverage::Disjoint => continue,
                ExactSourceCoverage::Mixed => {
                    mixed_opened.push((seg.entry, reader));
                    continue;
                }
                ExactSourceCoverage::FullyCovered => {}
            }
            if reader.top_senders().is_none() {
                all_have_top_senders = false;
            }
            if (reader.trailer_flags() & (1 << 1)) == 0 {
                all_have_sender_postings = false;
            }
            opened.push((seg.entry, reader));
        }

        for entry in mixed_pushdown_segs {
            tracker.check_deadline()?;
            let reader = self
                .open_segment(&entry.meta)
                .map_err(|err| to_storage_err("open mixed sender aggregate segment", err))?;
            mixed_opened.push((entry, reader));
        }

        let workers = self.query_worker_budget(TOPK_WORKER_CAP);

        if !mixed_opened.is_empty()
            && let Some(sources) = source_scope
        {
            self.fold_mixed_senders_into_map(
                &mixed_opened,
                sources,
                workers,
                query.budget,
                &mut tracker,
                &mut base_counts,
            )?;
        }

        if opened.is_empty() {
            return Ok(exact_topk_from_map(base_counts, target_m));
        }

        if all_have_top_senders
            && let Some(exact) = self.try_fagin_ta_senders(
                &opened,
                &base_counts,
                k,
                target_m,
                workers,
                query.budget,
                &tracker,
            )?
        {
            return Ok(exact);
        }

        if all_have_sender_postings {
            let mut active: Vec<(SegmentId, Arc<SegmentReader>)> = Vec::with_capacity(opened.len());
            let mut first_canonical: Option<bool> = None;
            let mut uniform_encoding = true;
            for (entry, reader) in &opened {
                tracker.check_deadline()?;
                let Some(dir) = reader
                    .posting_dir(PostingSectionKind::Senders)
                    .map_err(|err| to_storage_err("read sender posting dir", err))?
                else {
                    continue;
                };
                if dir.pages.is_empty() {
                    continue;
                }
                let canonical = reader.has_canonical_posting_keys();
                match first_canonical {
                    None => first_canonical = Some(canonical),
                    Some(expected) if expected != canonical => {
                        uniform_encoding = false;
                    }
                    Some(_) => {}
                }
                active.push((entry.meta.seg_id, Arc::clone(reader)));
            }
            if active.is_empty() {
                return Ok(exact_topk_from_map(base_counts, target_m));
            }
            if uniform_encoding
                && let Some(canonical) = first_canonical
                && let Some(exact) = self.try_quantile_parallel_senders(
                    &active,
                    canonical,
                    &base_counts,
                    target_m,
                    workers,
                    query.budget,
                    &tracker,
                )?
            {
                return Ok(exact);
            }
        }

        self.fold_senders_segment_parallel(
            &opened,
            base_counts,
            target_m,
            workers,
            query.budget,
            &mut tracker,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn try_fagin_ta_senders(
        self: &Arc<Self>,
        opened: &[(Arc<SegmentEntry>, Arc<SegmentReader>)],
        base_counts: &HashMap<i64, u64, FastBuildHasher>,
        k: usize,
        target_m: usize,
        workers: usize,
        budget: kernel::QueryBudget,
        tracker: &BudgetTracker,
    ) -> Result<Option<ExactTopKResult<i64>>, StorageError> {
        let mut t_unseen = 0u128;
        let mut cand: HashMap<i64, (u64, u128), FastBuildHasher> =
            HashMap::with_capacity_and_hasher(base_counts.len(), FastBuildHasher);
        for (&sender, &count) in base_counts {
            if count > 0 {
                cand.insert(sender, (count, 0));
            }
        }

        let mut tail_segs: Vec<(Arc<SegmentEntry>, Arc<SegmentReader>)> = Vec::new();
        for (entry, reader) in opened {
            let Some((top, tail_max)) = reader.top_senders() else {
                return Ok(None);
            };
            t_unseen = t_unseen.saturating_add(u128::from(tail_max));
            if tail_max > 0 {
                if (reader.trailer_flags() & (1 << 1)) == 0 {
                    return Ok(None);
                }
                tail_segs.push((Arc::clone(entry), Arc::clone(reader)));
            }
            for &(sender, count) in top {
                if count > 0 {
                    cand.entry(sender)
                        .and_modify(|(lb, cov)| {
                            *lb = lb.saturating_add(count);
                            *cov = cov.saturating_add(u128::from(tail_max));
                        })
                        .or_insert((count, u128::from(tail_max)));
                }
            }
        }

        if t_unseen == 0 {
            let mut items: Vec<(i64, u64)> = cand
                .iter()
                .map(|(&sender, &(lb, _))| (sender, lb))
                .collect();
            items.sort_unstable_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
            items.truncate(target_m);
            return Ok(Some(ExactTopKResult {
                items,
                total_distinct: cand.len(),
            }));
        }

        if k > SENDER_TOPK_FAGIN_MAX_K {
            return Ok(None);
        }

        let tau_m = nth_largest_u64(cand.values().map(|&(lb, _)| lb), target_m);
        if u128::from(tau_m) <= t_unseen {
            return Ok(None);
        }

        let mut promising: Vec<(i64, u64)> = cand
            .iter()
            .filter_map(|(&sender, &(lb, covered))| {
                let ub = u128::from(lb).saturating_add(t_unseen.saturating_sub(covered));
                (ub >= u128::from(tau_m)).then_some((sender, lb))
            })
            .collect();
        let promising_senders: Arc<[i64]> = Arc::from(
            promising
                .iter()
                .map(|&(sender, _)| sender)
                .collect::<Vec<_>>(),
        );

        if tail_segs.len() >= 2 && workers > 1 {
            let n_chunks = workers.min(tail_segs.len());
            let tail_arc: Arc<[(Arc<SegmentEntry>, Arc<SegmentReader>)]> = Arc::from(tail_segs);
            let chunk_size = tail_arc.len().div_ceil(n_chunks);
            let store = Arc::clone(self);
            let parent_deadline = tracker.deadline();
            let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
            let worker_scanned = Arc::clone(&shared_scanned);
            let aborted = Arc::new(AtomicBool::new(false));
            let worker_aborted = Arc::clone(&aborted);
            let senders_ref = Arc::clone(&promising_senders);

            let mut results = segment_pool()
                .run_collect(
                    n_chunks,
                    n_chunks,
                    move |chunk_idx| -> Result<Option<Vec<u64>>, StorageError> {
                        let start = chunk_idx * chunk_size;
                        let mut deltas = vec![0u64; senders_ref.len()];
                        if start >= tail_arc.len() || worker_aborted.load(Ordering::Relaxed) {
                            return Ok(Some(deltas));
                        }
                        let end = (start + chunk_size).min(tail_arc.len());
                        let local_tracker = BudgetTracker::with_shared_counter(
                            budget,
                            parent_deadline,
                            Arc::clone(&worker_scanned),
                            Arc::clone(&worker_aborted),
                        );
                        for (entry, reader) in &tail_arc[start..end] {
                            match store.resolve_sender_tail_segment(
                                entry,
                                reader,
                                &senders_ref,
                                &local_tracker,
                                &mut deltas,
                            ) {
                                Ok(true) => {}
                                Ok(false) => return Ok(None),
                                Err(err) => {
                                    worker_aborted.store(true, Ordering::Relaxed);
                                    return Err(err);
                                }
                            }
                        }
                        Ok(Some(deltas))
                    },
                )
                .map_err(|err| to_storage_err("parallel sender topk resolution", err))?;

            if let Some(err_idx) = results.iter().position(Result::is_err)
                && let Err(err) = results.swap_remove(err_idx)
            {
                return Err(err);
            }
            for res in results {
                let Some(deltas) = res? else {
                    return Ok(None);
                };
                for (slot, delta) in promising.iter_mut().zip(deltas) {
                    slot.1 = slot.1.saturating_add(delta);
                }
            }
        } else {
            let mut deltas = vec![0u64; promising_senders.len()];
            for (entry, reader) in &tail_segs {
                if !self.resolve_sender_tail_segment(
                    entry,
                    reader,
                    &promising_senders,
                    tracker,
                    &mut deltas,
                )? {
                    return Ok(None);
                }
            }
            for (slot, delta) in promising.iter_mut().zip(deltas) {
                slot.1 = slot.1.saturating_add(delta);
            }
        }

        promising.sort_unstable_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
        promising.truncate(target_m);
        Ok(Some(ExactTopKResult {
            items: promising,
            total_distinct: cand.len().saturating_add(1).max(target_m.saturating_add(1)),
        }))
    }

    fn resolve_sender_tail_segment(
        &self,
        entry: &SegmentEntry,
        reader: &SegmentReader,
        promising_senders: &[i64],
        tracker: &BudgetTracker,
        deltas_out: &mut [u64],
    ) -> Result<bool, StorageError> {
        let Some((top, tail_max)) = reader.top_senders() else {
            return Ok(false);
        };
        if tail_max == 0 {
            return Ok(true);
        }
        if (reader.trailer_flags() & (1 << 1)) == 0 {
            return Ok(false);
        }
        let mut top_ids: Vec<i64> = top.iter().map(|&(sender, _)| sender).collect();
        top_ids.sort_unstable();

        let entry_filter = entry.filter.get().and_then(Option::as_ref);
        let reader_filter = if entry_filter.is_some() {
            None
        } else {
            reader.filter().ok()
        };
        let seg_filter = entry_filter.or(reader_filter);

        let canonical = reader.has_canonical_posting_keys();
        let seg_id = entry.meta.seg_id;
        let mut loaded_dir: Option<Option<&PostingDir>> = None;

        for (pos, &sender) in promising_senders.iter().enumerate() {
            if tracker.is_aborted() {
                return Ok(true);
            }
            tracker.check_deadline()?;
            if top_ids.binary_search(&sender).is_ok() {
                continue;
            }
            let sh = hash_i64_u64(sender);
            if let Some(filter) = seg_filter
                && !filter_may_contain_sender(filter, sh)
            {
                continue;
            }
            let dir_opt = if let Some(dir) = loaded_dir {
                dir
            } else {
                let dir = reader
                    .posting_dir(PostingSectionKind::Senders)
                    .map_err(|err| to_storage_err("read sender posting dir", err))?;
                loaded_dir = Some(dir);
                dir
            };
            let Some(dir) = dir_opt else {
                continue;
            };
            let posting_key = sender_posting_key(sh, canonical);
            let Some(count) =
                self.lookup_sender_count_uncached(seg_id, reader, dir, posting_key)?
            else {
                return Ok(false);
            };
            deltas_out[pos] = deltas_out[pos].saturating_add(count);
        }
        Ok(true)
    }

    fn lookup_sender_count_uncached(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        dir: &PostingDir,
        posting_key: u64,
    ) -> Result<Option<u64>, StorageError> {
        let Some(page_idx) = dir.find_page(posting_key) else {
            return Ok(Some(0));
        };
        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
        let cache_key = (seg_id, PostingSectionKind::Senders as u8, p_u32);
        let cache_hash = hash_seg_kind_page(seg_id, PostingSectionKind::Senders as u8, p_u32);
        if let Some(hit) = self.read.posting_pages.get_borrowed(cache_key, cache_hash)
            && let Some(page) = hit.get()
        {
            let Some(entry_ref) = page.lookup_entry(posting_key) else {
                return Ok(Some(0));
            };
            if entry_ref.granularity != PostingGranularity::Row {
                return Ok(None);
            }
            return Ok(Some(count_delta_u32_fast(page.slice(entry_ref))));
        }
        let Some(&page_ref) = dir.pages.get(page_idx) else {
            return Ok(Some(0));
        };
        match reader
            .lookup_posting_entry_cold(PostingSectionKind::Senders, page_ref, posting_key)
            .map_err(|err| to_storage_err("cold sender posting lookup", err))?
        {
            ColdPostingLookup::Absent => Ok(Some(0)),
            ColdPostingLookup::Universal => Ok(None),
            ColdPostingLookup::Hit { granularity, bytes } => {
                if granularity != PostingGranularity::Row {
                    return Ok(None);
                }
                Ok(Some(count_delta_u32_fast(&bytes)))
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn try_quantile_parallel_senders(
        self: &Arc<Self>,
        active: &[(SegmentId, Arc<SegmentReader>)],
        canonical: bool,
        base_counts: &HashMap<i64, u64, FastBuildHasher>,
        target_m: usize,
        workers: usize,
        budget: kernel::QueryBudget,
        tracker: &BudgetTracker,
    ) -> Result<Option<ExactTopKResult<i64>>, StorageError> {
        let mut total_pages = 0usize;
        let mut sample_keys: Vec<u64> = Vec::new();
        for (_, reader) in active {
            if let Some(dir) = reader
                .posting_dir(PostingSectionKind::Senders)
                .map_err(|err| to_storage_err("read sender posting dir", err))?
            {
                total_pages = total_pages.saturating_add(dir.pages.len());
                sample_keys.extend_from_slice(&dir.first_keys);
            }
        }
        sample_keys.sort_unstable();
        sample_keys.dedup();

        let ranges = build_quantile_key_ranges(&sample_keys, total_pages, workers);

        let mut base_vec: Vec<(u64, u64)> = base_counts
            .iter()
            .filter(|&(_, &count)| count > 0)
            .map(|(&sender, &count)| {
                let raw = if canonical {
                    ordered_i64_to_u64(sender)
                } else {
                    hash_i64_u64(sender)
                };
                (raw, count)
            })
            .collect();
        base_vec.sort_unstable_by_key(|&(raw, _)| raw);

        let outcomes = if ranges.len() >= 2 && workers > 1 {
            let active_arc: Arc<[(SegmentId, Arc<SegmentReader>)]> = Arc::from(active);
            let base_arc: Arc<[(u64, u64)]> = Arc::from(base_vec);
            let ranges_arc: Arc<[(u64, u64)]> = Arc::from(ranges);
            let store = Arc::clone(self);
            let parent_deadline = tracker.deadline();
            let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
            let worker_scanned = Arc::clone(&shared_scanned);
            let aborted = Arc::new(AtomicBool::new(false));
            let worker_aborted = Arc::clone(&aborted);

            let mut results = segment_pool()
                .run_collect(
                    ranges_arc.len(),
                    workers,
                    move |range_idx| -> Result<SenderRangeWorkerOutcome, StorageError> {
                        if worker_aborted.load(Ordering::Relaxed) {
                            return Ok(SenderRangeWorkerOutcome::Exact {
                                winners: Vec::new(),
                                distinct: 0,
                            });
                        }
                        let local_tracker = BudgetTracker::with_shared_counter(
                            budget,
                            parent_deadline,
                            Arc::clone(&worker_scanned),
                            Arc::clone(&worker_aborted),
                        );
                        let (lo_key, hi_key) = ranges_arc[range_idx];
                        match store.scan_sender_key_range(
                            &active_arc,
                            &base_arc,
                            lo_key,
                            hi_key,
                            canonical,
                            target_m,
                            &local_tracker,
                        ) {
                            Ok(out) => Ok(out),
                            Err(err) => {
                                worker_aborted.store(true, Ordering::Relaxed);
                                Err(err)
                            }
                        }
                    },
                )
                .map_err(|err| to_storage_err("parallel quantile sender topk", err))?;

            if let Some(err_idx) = results.iter().position(Result::is_err)
                && let Err(err) = results.swap_remove(err_idx)
            {
                return Err(err);
            }
            let mut out = Vec::with_capacity(results.len());
            for res in results {
                out.push(res?);
            }
            out
        } else {
            let (lo_key, hi_key) = ranges.first().copied().unwrap_or((0, u64::MAX));
            vec![self.scan_sender_key_range(
                active, &base_vec, lo_key, hi_key, canonical, target_m, tracker,
            )?]
        };

        let mut total_distinct = 0usize;
        let mut global_heap: BinaryHeap<TopKMinHeapItem<i64>> = BinaryHeap::with_capacity(target_m);
        for outcome in outcomes {
            match outcome {
                SenderRangeWorkerOutcome::NonRowFallback => return Ok(None),
                SenderRangeWorkerOutcome::Exact { winners, distinct } => {
                    total_distinct = total_distinct.saturating_add(distinct);
                    for (sender, count) in winners {
                        push_topk_heap(&mut global_heap, target_m, sender, count);
                    }
                }
            }
        }
        Ok(Some(ExactTopKResult {
            items: finish_topk_heap(global_heap),
            total_distinct,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_sender_key_range(
        &self,
        active: &[(SegmentId, Arc<SegmentReader>)],
        base_sorted: &[(u64, u64)],
        lo_key: u64,
        hi_key: u64,
        canonical: bool,
        target_m: usize,
        tracker: &BudgetTracker,
    ) -> Result<SenderRangeWorkerOutcome, StorageError> {
        let mut counts: HashMap<u64, u64, FastBuildHasher> = HashMap::with_hasher(FastBuildHasher);

        for (seg_id, reader) in active {
            if tracker.is_aborted() {
                return Ok(SenderRangeWorkerOutcome::Exact {
                    winners: Vec::new(),
                    distinct: 0,
                });
            }
            tracker.check_deadline()?;
            let Some(dir) = reader
                .posting_dir(PostingSectionKind::Senders)
                .map_err(|err| to_storage_err("read sender posting dir", err))?
            else {
                continue;
            };
            if dir.first_keys.is_empty() {
                continue;
            }
            let start_page = dir
                .first_keys
                .partition_point(|&fk| fk <= lo_key)
                .saturating_sub(1);
            let end_page = dir.first_keys.partition_point(|&fk| fk <= hi_key);
            if start_page >= end_page {
                continue;
            }

            for page_idx in start_page..end_page {
                if tracker.is_aborted() {
                    return Ok(SenderRangeWorkerOutcome::Exact {
                        winners: Vec::new(),
                        distinct: 0,
                    });
                }
                tracker.check_deadline()?;
                let page_ref = dir.pages[page_idx];
                let need_seek = page_idx == start_page && dir.first_keys[page_idx] < lo_key;
                let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
                let cache_key = (*seg_id, PostingSectionKind::Senders as u8, p_u32);
                let cache_hash =
                    hash_seg_kind_page(*seg_id, PostingSectionKind::Senders as u8, p_u32);
                let ok = if let Some(hit) =
                    self.read.posting_pages.get_borrowed(cache_key, cache_hash)
                    && let Some(page) = hit.get()
                {
                    accumulate_sender_page_range(page, lo_key, hi_key, need_seek, &mut counts)
                } else {
                    let page = reader
                        .read_posting_page(PostingSectionKind::Senders, page_ref)
                        .map_err(|err| to_storage_err("read sender posting page", err))?;
                    accumulate_sender_page_range(&page, lo_key, hi_key, need_seek, &mut counts)
                };
                if !ok {
                    return Ok(SenderRangeWorkerOutcome::NonRowFallback);
                }
            }
        }

        let base_start = base_sorted.partition_point(|&(raw, _)| raw < lo_key);
        for &(raw, count) in &base_sorted[base_start..] {
            if raw > hi_key {
                break;
            }
            counts
                .entry(raw)
                .and_modify(|cur| *cur = cur.saturating_add(count))
                .or_insert(count);
        }

        let distinct = counts.len();
        let mut heap: BinaryHeap<TopKMinHeapItem<i64>> = BinaryHeap::with_capacity(target_m);
        for (raw_key, count) in counts {
            if count == 0 || target_m == 0 {
                continue;
            }
            if heap.len() < target_m {
                heap.push(TopKMinHeapItem {
                    count,
                    key: decode_sender_posting_key(raw_key, canonical),
                });
            } else if let Some(worst) = heap.peek()
                && count >= worst.count
            {
                let sender = decode_sender_posting_key(raw_key, canonical);
                if count > worst.count || sender < worst.key {
                    let _ = heap.pop();
                    heap.push(TopKMinHeapItem { count, key: sender });
                }
            }
        }

        Ok(SenderRangeWorkerOutcome::Exact {
            winners: finish_topk_heap(heap),
            distinct,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn fold_senders_segment_parallel(
        self: &Arc<Self>,
        opened: &[(Arc<SegmentEntry>, Arc<SegmentReader>)],
        mut base_counts: HashMap<i64, u64, FastBuildHasher>,
        target_m: usize,
        workers: usize,
        budget: kernel::QueryBudget,
        tracker: &mut BudgetTracker,
    ) -> Result<ExactTopKResult<i64>, StorageError> {
        if opened.len() >= 2 && workers > 1 {
            let n_chunks = workers.min(opened.len());
            let segs_arc: Arc<[(Arc<SegmentEntry>, Arc<SegmentReader>)]> = Arc::from(opened);
            let chunk_size = segs_arc.len().div_ceil(n_chunks);
            let store = Arc::clone(self);
            let parent_deadline = tracker.deadline();
            let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
            let worker_scanned = Arc::clone(&shared_scanned);
            let aborted = Arc::new(AtomicBool::new(false));
            let worker_aborted = Arc::clone(&aborted);

            let mut parts = segment_pool()
                .run_collect(
                    n_chunks,
                    n_chunks,
                    move |chunk_idx| -> Result<HashMap<i64, u64, FastBuildHasher>, StorageError> {
                        let start = chunk_idx * chunk_size;
                        if start >= segs_arc.len() || worker_aborted.load(Ordering::Relaxed) {
                            return Ok(HashMap::with_hasher(FastBuildHasher));
                        }
                        let end = (start + chunk_size).min(segs_arc.len());
                        let mut local_tracker = BudgetTracker::with_shared_counter(
                            budget,
                            parent_deadline,
                            Arc::clone(&worker_scanned),
                            Arc::clone(&worker_aborted),
                        );
                        let mut lazy_scratch = LazyScratch::new();
                        let mut extracted = Extracted::default();
                        let mut payload_buf = Vec::new();
                        let mut local: HashMap<i64, u64, FastBuildHasher> =
                            HashMap::with_hasher(FastBuildHasher);
                        for (entry, reader) in &segs_arc[start..end] {
                            if local_tracker.is_aborted() {
                                break;
                            }
                            if let Err(err) = local_tracker.check_deadline() {
                                worker_aborted.store(true, Ordering::Relaxed);
                                return Err(err.into());
                            }
                            if let Err(err) = store.fold_pushdown_segment_sender_counts(
                                entry.meta.seg_id,
                                reader,
                                &mut local_tracker,
                                &mut lazy_scratch,
                                &mut extracted,
                                &mut payload_buf,
                                &mut local,
                            ) {
                                worker_aborted.store(true, Ordering::Relaxed);
                                return Err(err);
                            }
                        }
                        Ok(local)
                    },
                )
                .map_err(|err| to_storage_err("parallel sender fallback topk", err))?;

            tracker.sync_from_shared(&shared_scanned);
            if let Some(err_idx) = parts.iter().position(Result::is_err)
                && let Err(err) = parts.swap_remove(err_idx)
            {
                return Err(err);
            }
            for part in parts {
                for (sender, count) in part? {
                    base_counts
                        .entry(sender)
                        .and_modify(|cur| *cur = cur.saturating_add(count))
                        .or_insert(count);
                }
            }
        } else {
            let mut lazy_scratch = LazyScratch::new();
            let mut extracted = Extracted::default();
            let mut payload_buf = Vec::new();
            for (entry, reader) in opened {
                tracker.check_deadline()?;
                self.fold_pushdown_segment_sender_counts(
                    entry.meta.seg_id,
                    reader,
                    tracker,
                    &mut lazy_scratch,
                    &mut extracted,
                    &mut payload_buf,
                    &mut base_counts,
                )?;
            }
        }
        Ok(exact_topk_from_map(base_counts, target_m))
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_mixed_senders_into_map(
        self: &Arc<Self>,
        mixed_opened: &[(Arc<SegmentEntry>, Arc<SegmentReader>)],
        sources: &Arc<SourceSet>,
        workers: usize,
        budget: kernel::QueryBudget,
        tracker: &mut BudgetTracker,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        if mixed_opened.len() >= 2 && workers > 1 {
            let n_chunks = workers.min(mixed_opened.len());
            let segs_arc: Arc<[(Arc<SegmentEntry>, Arc<SegmentReader>)]> = Arc::from(mixed_opened);
            let chunk_size = segs_arc.len().div_ceil(n_chunks);
            let store = Arc::clone(self);
            let worker_sources = Arc::clone(sources);
            let parent_deadline = tracker.deadline();
            let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
            let worker_scanned = Arc::clone(&shared_scanned);
            let aborted = Arc::new(AtomicBool::new(false));
            let worker_aborted = Arc::clone(&aborted);

            let mut parts = segment_pool()
                .run_collect(
                    n_chunks,
                    n_chunks,
                    move |chunk_idx| -> Result<HashMap<i64, u64, FastBuildHasher>, StorageError> {
                        let start = chunk_idx * chunk_size;
                        if start >= segs_arc.len() || worker_aborted.load(Ordering::Relaxed) {
                            return Ok(HashMap::with_hasher(FastBuildHasher));
                        }
                        let end = (start + chunk_size).min(segs_arc.len());
                        let mut local_tracker = BudgetTracker::with_shared_counter(
                            budget,
                            parent_deadline,
                            Arc::clone(&worker_scanned),
                            Arc::clone(&worker_aborted),
                        );
                        let mut lazy_scratch = LazyScratch::new();
                        let mut extracted = Extracted::default();
                        let mut payload_buf = Vec::new();
                        let mut local: HashMap<i64, u64, FastBuildHasher> =
                            HashMap::with_hasher(FastBuildHasher);
                        for (entry, reader) in &segs_arc[start..end] {
                            if local_tracker.is_aborted() {
                                break;
                            }
                            if let Err(err) = local_tracker.check_deadline() {
                                worker_aborted.store(true, Ordering::Relaxed);
                                return Err(err.into());
                            }
                            if let Err(err) = store.fold_mixed_segment_sender_counts(
                                entry.meta.seg_id,
                                reader,
                                &worker_sources,
                                &mut local_tracker,
                                &mut lazy_scratch,
                                &mut extracted,
                                &mut payload_buf,
                                &mut local,
                            ) {
                                worker_aborted.store(true, Ordering::Relaxed);
                                return Err(err);
                            }
                        }
                        Ok(local)
                    },
                )
                .map_err(|err| to_storage_err("parallel mixed sender topk", err))?;

            tracker.sync_from_shared(&shared_scanned);
            if let Some(err_idx) = parts.iter().position(Result::is_err)
                && let Err(err) = parts.swap_remove(err_idx)
            {
                return Err(err);
            }
            for part in parts {
                for (sender, count) in part? {
                    out.entry(sender)
                        .and_modify(|cur| *cur = cur.saturating_add(count))
                        .or_insert(count);
                }
            }
            return Ok(());
        }

        let mut lazy_scratch = LazyScratch::new();
        let mut extracted = Extracted::default();
        let mut payload_buf = Vec::new();
        for (entry, reader) in mixed_opened {
            tracker.check_deadline()?;
            self.fold_mixed_segment_sender_counts(
                entry.meta.seg_id,
                reader,
                sources,
                tracker,
                &mut lazy_scratch,
                &mut extracted,
                &mut payload_buf,
                out,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_mixed_segment_sender_counts(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        sources: &SourceSet,
        tracker: &mut BudgetTracker,
        lazy_scratch: &mut LazyScratch,
        extracted: &mut Extracted,
        payload_buf: &mut Vec<u8>,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        let stream_ranges = allowed_stream_idx_ranges(reader, sources);
        if stream_ranges.is_empty() {
            return Ok(());
        }
        if (reader.trailer_flags() & (1 << 1)) != 0
            && let Some(doc_ranges) = stream_ranges_to_doc_ranges(reader, &stream_ranges)?
        {
            if doc_ranges.is_empty() {
                return Ok(());
            }
            let mut seg_counts: Vec<(i64, u64)> = Vec::new();
            if self.try_collect_sender_posting_counts(
                seg_id,
                reader,
                Some(&doc_ranges),
                tracker,
                &mut seg_counts,
            )? {
                for (sender, count) in seg_counts {
                    out.entry(sender)
                        .and_modify(|cur| *cur = cur.saturating_add(count))
                        .or_insert(count);
                }
                return Ok(());
            }
        }
        self.fold_segment_rows_sender_counts(
            seg_id,
            reader,
            &BlockScope::StreamRanges(stream_ranges),
            None,
            None,
            tracker,
            lazy_scratch,
            extracted,
            payload_buf,
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_pushdown_segment_sender_counts(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        tracker: &mut BudgetTracker,
        lazy_scratch: &mut LazyScratch,
        extracted: &mut Extracted,
        payload_buf: &mut Vec<u8>,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        let mut seg_counts: Vec<(i64, u64)> = Vec::new();
        if self.try_collect_sender_posting_counts(seg_id, reader, None, tracker, &mut seg_counts)? {
            for (sender, count) in seg_counts {
                out.entry(sender)
                    .and_modify(|cur| *cur = cur.saturating_add(count))
                    .or_insert(count);
            }
            return Ok(());
        }
        self.fold_segment_rows_sender_counts(
            seg_id,
            reader,
            &BlockScope::All,
            None,
            None,
            tracker,
            lazy_scratch,
            extracted,
            payload_buf,
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_hot_sender_counts(
        &self,
        hot: &HotState,
        source_scope: Option<&SourceSet>,
        as_of: Option<Timestamp>,
        tracker: &mut BudgetTracker,
        hot_seqs: &mut HashSet<Sequence, FastBuildHasher>,
        extracted: &mut Extracted,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        for page in &hot.pages {
            if let Some(t_sys) = as_of
                && page.min_ingested > t_sys
            {
                continue;
            }
            if let Some(sources) = source_scope
                && !sources.may_match_hot_page(page)
            {
                continue;
            }
            self.fold_hot_sender_slice(
                page.first_seq,
                page.events(),
                source_scope,
                as_of,
                tracker,
                hot_seqs,
                extracted,
                out,
            )?;
        }
        for chunk in &hot.tail.chunks {
            self.fold_hot_sender_slice(
                chunk.first_seq,
                chunk.events(),
                source_scope,
                as_of,
                tracker,
                hot_seqs,
                extracted,
                out,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_hot_sender_slice(
        &self,
        first_seq: Sequence,
        events: &[kernel::Event],
        source_scope: Option<&SourceSet>,
        as_of: Option<Timestamp>,
        tracker: &mut BudgetTracker,
        hot_seqs: &mut HashSet<Sequence, FastBuildHasher>,
        extracted: &mut Extracted,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        for (idx, ev) in events.iter().enumerate() {
            tracker.charge_hot_row()?;
            let seq = first_seq.plus(idx as u64);
            hot_seqs.insert(seq);
            if let Some(t_sys) = as_of
                && ev.ingested_at > t_sys
            {
                continue;
            }
            if let Some(sources) = source_scope
                && !sources.contains(&ev.source)
            {
                continue;
            }
            let ev_ref = StoredEventRef::from_parts(seq, ev);
            if let Some(sender) = self.extract_sender(ev_ref, extracted) {
                out.entry(sender)
                    .and_modify(|cur| *cur = cur.saturating_add(1))
                    .or_insert(1);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_segment_rows_sender_counts(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        block_scope: &BlockScope<'_>,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        as_of: Option<Timestamp>,
        tracker: &mut BudgetTracker,
        lazy_scratch: &mut LazyScratch,
        extracted: &mut Extracted,
        payload_buf: &mut Vec<u8>,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) -> Result<(), StorageError> {
        let as_of_ms = as_of.map(Timestamp::as_millis);
        for_each_block_in_scope(reader, block_scope, |meta| {
            if tracker.is_aborted() {
                return Ok(false);
            }
            if let Some(t_sys) = as_of
                && meta.earliest_ingested_at > t_sys
            {
                return Ok(true);
            }
            tracker
                .charge_block(u64::from(meta.event_count))
                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            let key = (seg_id, meta.block_id);
            let hash = hash_seg_u32(seg_id, meta.block_id);
            if let Some(cached) = self.read.blocks.get(key, hash)
                && let Some(block) = cached.as_block()
            {
                self.fold_cached_block_sender_counts(
                    block,
                    hot_seqs,
                    as_of_ms,
                    extracted,
                    payload_buf,
                    out,
                );
                return Ok(true);
            }
            let block = LazyBlock::open_with_scratch(
                reader,
                meta,
                BlockReadHint::FullOrText,
                lazy_scratch,
            )?
            .into_cached_block()?;
            self.fold_cached_block_sender_counts(
                &block,
                hot_seqs,
                as_of_ms,
                extracted,
                payload_buf,
                out,
            );
            Ok(true)
        })
    }

    fn fold_cached_block_sender_counts(
        &self,
        block: &CachedBlock,
        hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
        as_of_ms: Option<i64>,
        extracted: &mut Extracted,
        payload_buf: &mut Vec<u8>,
        out: &mut HashMap<i64, u64, FastBuildHasher>,
    ) {
        for row in 0..block.len() {
            if let Some(seen) = hot_seqs
                && block.sequence_at(row).is_some_and(|s| seen.contains(&s))
            {
                continue;
            }
            if let Some(limit_ms) = as_of_ms
                && block.ingested_times().get(row).is_none_or(|t| t > limit_ms)
            {
                continue;
            }
            if let Some(ev_ref) = block.row_ref(row, payload_buf)
                && let Some(sender) = self.extract_sender(ev_ref, extracted)
            {
                out.entry(sender)
                    .and_modify(|cur| *cur = cur.saturating_add(1))
                    .or_insert(1);
            }
        }
    }
}

#[inline]
fn push_topk_heap<K: Ord>(
    heap: &mut BinaryHeap<TopKMinHeapItem<K>>,
    limit: usize,
    key: K,
    count: u64,
) {
    if count == 0 || limit == 0 {
        return;
    }
    if heap.len() < limit {
        heap.push(TopKMinHeapItem { count, key });
        return;
    }
    if let Some(worst) = heap.peek()
        && (count > worst.count || (count == worst.count && key < worst.key))
    {
        let _ = heap.pop();
        heap.push(TopKMinHeapItem { count, key });
    }
}

fn finish_topk_heap<K: Ord>(heap: BinaryHeap<TopKMinHeapItem<K>>) -> Vec<(K, u64)> {
    let mut out: Vec<(K, u64)> = heap
        .into_iter()
        .map(|item| (item.key, item.count))
        .collect();
    out.sort_unstable_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
    out
}

fn exact_topk_from_map<K: Ord>(
    map: HashMap<K, u64, FastBuildHasher>,
    target_m: usize,
) -> ExactTopKResult<K> {
    let mut total_distinct = 0usize;
    let mut heap: BinaryHeap<TopKMinHeapItem<K>> = BinaryHeap::with_capacity(target_m);
    for (key, count) in map {
        if count > 0 {
            total_distinct += 1;
            push_topk_heap(&mut heap, target_m, key, count);
        }
    }
    ExactTopKResult {
        items: finish_topk_heap(heap),
        total_distinct,
    }
}

fn nth_largest_u64(values: impl Iterator<Item = u64>, target_m: usize) -> u64 {
    if target_m == 0 {
        return 0;
    }
    let mut list: Vec<u64> = values.collect();
    if list.len() < target_m {
        return 0;
    }
    let nth = target_m - 1;
    list.select_nth_unstable_by(nth, |a, b| b.cmp(a));
    list[nth]
}

#[inline]
fn filter_may_contain_sender(filter: &SegmentFilter, sender_hash: u64) -> bool {
    if !filter.has_senders {
        return true;
    }
    match &filter.senders {
        TermFilter2048::Bloom(bloom) => bloom.might_contain_u64(sender_hash),
        TermFilter2048::Fuse(fuse) => fuse.might_contain(sender_hash),
        TermFilter2048::None => true,
    }
}

fn build_quantile_key_ranges(
    sample_keys: &[u64],
    total_pages: usize,
    workers: usize,
) -> Vec<(u64, u64)> {
    if sample_keys.len() <= 1 || workers <= 1 || total_pages < 2 {
        return vec![(0, u64::MAX)];
    }
    let part_count = workers.min(sample_keys.len());
    let mut splitters: Vec<u64> = Vec::with_capacity(part_count.saturating_sub(1));
    for idx in 1..part_count {
        let sample_idx = (idx * sample_keys.len()) / part_count;
        let key = sample_keys[sample_idx];
        if key > 0 && splitters.last() != Some(&key) {
            splitters.push(key);
        }
    }
    if splitters.is_empty() {
        return vec![(0, u64::MAX)];
    }
    let mut ranges = Vec::with_capacity(splitters.len() + 1);
    let mut lo = 0u64;
    for split in splitters {
        ranges.push((lo, split - 1));
        lo = split;
    }
    ranges.push((lo, u64::MAX));
    ranges
}

fn resolve_pushdown_scope(query: &AggregateQuery) -> Option<PushdownScope> {
    match &query.filter {
        None => match &query.allowed_sources {
            None => Some(PushdownScope::Unfiltered),
            Some(allowed) => Some(match SourceSet::from_slice(allowed) {
                Some(sources) => PushdownScope::Sources(Arc::new(sources)),
                None => PushdownScope::Empty,
            }),
        },
        Some(FilterExpr::Source { source }) => {
            if query.allows_source(source) {
                Some(PushdownScope::Sources(Arc::new(SourceSet::single(
                    source.clone(),
                ))))
            } else {
                Some(PushdownScope::Empty)
            }
        }
        Some(FilterExpr::Stream { stream }) => {
            if query.allows_source(&stream.source) {
                Some(PushdownScope::Stream(Arc::new(stream.clone())))
            } else {
                Some(PushdownScope::Empty)
            }
        }
        Some(_) => None,
    }
}

fn classify_exact_sources(
    seg_sources: &[InstanceName],
    allowed: &SourceSet,
) -> ExactSourceCoverage {
    let mut any_allowed = false;
    let mut any_disallowed = false;
    for src in seg_sources {
        if allowed.contains(src) {
            any_allowed = true;
        } else {
            any_disallowed = true;
        }
        if any_allowed && any_disallowed {
            return ExactSourceCoverage::Mixed;
        }
    }
    if any_allowed {
        ExactSourceCoverage::FullyCovered
    } else {
        ExactSourceCoverage::Disjoint
    }
}

fn classify_entry_sources(entry: &SegmentEntry, allowed: &SourceSet) -> FilterSourceCoverage {
    if entry.meta.event_count == 0 {
        return FilterSourceCoverage::Disjoint;
    }
    let Some(filter) = entry.filter.get().and_then(Option::as_ref) else {
        return FilterSourceCoverage::NeedsReader;
    };
    match &filter.sources {
        LabelFilter::Exact(items) => {
            if items.is_empty() {
                FilterSourceCoverage::NeedsReader
            } else {
                match classify_exact_sources(items, allowed) {
                    ExactSourceCoverage::Disjoint => FilterSourceCoverage::Disjoint,
                    ExactSourceCoverage::FullyCovered => FilterSourceCoverage::FullyCovered,
                    ExactSourceCoverage::Mixed => FilterSourceCoverage::Mixed,
                }
            }
        }
        LabelFilter::Bloom(bloom) => {
            if allowed
                .as_slice()
                .iter()
                .any(|src| bloom.might_contain_bytes(src.as_ref().as_bytes()))
            {
                FilterSourceCoverage::NeedsReader
            } else {
                FilterSourceCoverage::Disjoint
            }
        }
        LabelFilter::Unknown => FilterSourceCoverage::NeedsReader,
    }
}

fn single_exact_entry_source(entry: &SegmentEntry) -> Option<&InstanceName> {
    let filter = entry.filter.get()?.as_ref()?;
    match &filter.sources {
        LabelFilter::Exact(items) if items.len() == 1 => Some(&items[0]),
        _ => None,
    }
}

fn resolve_reader_source_coverage(
    reader: &SegmentReader,
    source_scope: Option<&SourceSet>,
    coverage: FilterSourceCoverage,
) -> ExactSourceCoverage {
    let Some(sources) = source_scope else {
        return ExactSourceCoverage::FullyCovered;
    };
    match coverage {
        FilterSourceCoverage::Disjoint => ExactSourceCoverage::Disjoint,
        FilterSourceCoverage::FullyCovered => ExactSourceCoverage::FullyCovered,
        FilterSourceCoverage::Mixed => ExactSourceCoverage::Mixed,
        FilterSourceCoverage::NeedsReader => classify_exact_sources(reader.sources(), sources),
    }
}

fn resolve_reader_block_scope<'a>(
    reader: &SegmentReader,
    scope: &'a PushdownScope,
    coverage: FilterSourceCoverage,
) -> Option<BlockScope<'a>> {
    match scope {
        PushdownScope::Empty => None,
        PushdownScope::Unfiltered => Some(BlockScope::All),
        PushdownScope::Stream(sid) => Some(BlockScope::Stream(sid)),
        PushdownScope::Sources(sources) => {
            match resolve_reader_source_coverage(reader, Some(sources), coverage) {
                ExactSourceCoverage::Disjoint => None,
                ExactSourceCoverage::FullyCovered => Some(BlockScope::All),
                ExactSourceCoverage::Mixed => {
                    let ranges = allowed_stream_idx_ranges(reader, sources);
                    (!ranges.is_empty()).then_some(BlockScope::StreamRanges(ranges))
                }
            }
        }
    }
}

fn allowed_stream_idx_ranges(reader: &SegmentReader, allowed: &SourceSet) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut push_range = |lo: u32, hi: u32| {
        if let Some(last) = ranges.last_mut()
            && last.1 < u32::MAX
            && last.1 + 1 == lo
        {
            last.1 = hi;
        } else {
            ranges.push((lo, hi));
        }
    };
    if allowed.as_slice().len() <= reader.sources().len() {
        for src in allowed.as_slice() {
            if let Some((lo, hi)) = reader.source_stream_idx_range(src) {
                push_range(lo, hi);
            }
        }
    } else {
        for src in reader.sources() {
            if allowed.contains(src)
                && let Some((lo, hi)) = reader.source_stream_idx_range(src)
            {
                push_range(lo, hi);
            }
        }
    }
    ranges
}

#[inline]
fn block_id_range_to_doc_range(
    reader: &SegmentReader,
    lo_bid: u32,
    hi_bid: u32,
) -> Option<(u32, u32)> {
    let row_bits = reader.row_bits();
    let low_mask = (1u32 << row_bits) - 1;
    let max_bid = u32::MAX >> row_bits;
    if lo_bid > hi_bid || hi_bid > max_bid {
        return None;
    }
    let lo_doc = lo_bid << row_bits;
    let hi_doc = (hi_bid << row_bits) | low_mask;
    Some((lo_doc, hi_doc))
}

fn stream_ranges_to_doc_ranges(
    reader: &SegmentReader,
    stream_ranges: &[(u32, u32)],
) -> Result<Option<Vec<(u32, u32)>>, StorageError> {
    let mut doc_ranges: Vec<(u32, u32)> = Vec::with_capacity(stream_ranges.len());
    for &(lo_idx, hi_idx) in stream_ranges {
        let Some((lo_bid, hi_bid)) = reader
            .stream_idx_range_block_id_range(lo_idx, hi_idx)
            .map_err(|err| to_storage_err("locate sender source blocks", err))?
        else {
            continue;
        };
        let Some((lo_doc, hi_doc)) = block_id_range_to_doc_range(reader, lo_bid, hi_bid) else {
            return Ok(None);
        };
        if let Some(last) = doc_ranges.last_mut()
            && last.1 < u32::MAX
            && last.1 + 1 == lo_doc
        {
            last.1 = hi_doc;
        } else {
            doc_ranges.push((lo_doc, hi_doc));
        }
    }
    Ok(Some(doc_ranges))
}

fn collect_sender_page_counts(
    page: &DecodedPostingPage,
    doc_ranges: Option<&[(u32, u32)]>,
    canonical_keys: bool,
    out: &mut Vec<(i64, u64)>,
) -> bool {
    for idx in 0..page.len() {
        let Some(entry) = page.entry(idx) else {
            continue;
        };
        if entry.granularity != PostingGranularity::Row {
            return false;
        }
        let count = match doc_ranges {
            None => count_delta_u32_fast(entry.bytes),
            Some(ranges) => count_delta_u32_in_ranges(entry.bytes, ranges),
        };
        if count > 0 {
            out.push((decode_sender_posting_key(entry.key, canonical_keys), count));
        }
    }
    true
}

fn accumulate_sender_page_range(
    page: &DecodedPostingPage,
    lo_key: u64,
    hi_key: u64,
    need_seek: bool,
    counts: &mut HashMap<u64, u64, FastBuildHasher>,
) -> bool {
    let start_idx = if need_seek {
        page.first_idx_ge(lo_key)
    } else {
        0
    };
    for idx in start_idx..page.len() {
        let Some(entry) = page.entry(idx) else {
            continue;
        };
        if entry.key > hi_key {
            break;
        }
        if entry.granularity != PostingGranularity::Row {
            return false;
        }
        let count = count_delta_u32_fast(entry.bytes);
        if count > 0 {
            counts
                .entry(entry.key)
                .and_modify(|cur| *cur = cur.saturating_add(count))
                .or_insert(count);
        }
    }
    true
}

fn fold_hot_stream_counts(
    hot: &HotState,
    source_scope: Option<&SourceSet>,
    as_of: Option<Timestamp>,
    tracker: &mut BudgetTracker,
    hot_seqs: &mut HashSet<Sequence, FastBuildHasher>,
    out: &mut HashMap<StreamId, u64, FastBuildHasher>,
) -> Result<(), StorageError> {
    for page in &hot.pages {
        if let Some(t_sys) = as_of
            && page.min_ingested > t_sys
        {
            continue;
        }
        if let Some(sources) = source_scope
            && !sources.may_match_hot_page(page)
        {
            continue;
        }
        fold_hot_stream_slice(
            page.first_seq,
            page.events(),
            source_scope,
            as_of,
            tracker,
            hot_seqs,
            out,
        )?;
    }
    for chunk in &hot.tail.chunks {
        fold_hot_stream_slice(
            chunk.first_seq,
            chunk.events(),
            source_scope,
            as_of,
            tracker,
            hot_seqs,
            out,
        )?;
    }
    Ok(())
}

fn fold_hot_stream_slice(
    first_seq: Sequence,
    events: &[kernel::Event],
    source_scope: Option<&SourceSet>,
    as_of: Option<Timestamp>,
    tracker: &mut BudgetTracker,
    hot_seqs: &mut HashSet<Sequence, FastBuildHasher>,
    out: &mut HashMap<StreamId, u64, FastBuildHasher>,
) -> Result<(), StorageError> {
    for (idx, ev) in events.iter().enumerate() {
        tracker.charge_hot_row()?;
        let seq = first_seq.plus(idx as u64);
        hot_seqs.insert(seq);
        if let Some(t_sys) = as_of
            && ev.ingested_at > t_sys
        {
            continue;
        }
        if let Some(sources) = source_scope
            && !sources.contains(&ev.source)
        {
            continue;
        }
        let sid = StreamId {
            source: ev.source.clone(),
            stream: ev.stream.clone(),
        };
        out.entry(sid)
            .and_modify(|cur| *cur = cur.saturating_add(1))
            .or_insert(1);
    }
    Ok(())
}

fn fold_cached_block_stream_counts(
    block: &CachedBlock,
    hot_seqs: Option<&HashSet<Sequence, FastBuildHasher>>,
    as_of_ms: Option<i64>,
    payload_buf: &mut Vec<u8>,
    out: &mut HashMap<StreamId, u64, FastBuildHasher>,
) {
    for row in 0..block.len() {
        if let Some(seen) = hot_seqs
            && block.sequence_at(row).is_some_and(|s| seen.contains(&s))
        {
            continue;
        }
        if let Some(limit_ms) = as_of_ms
            && block.ingested_times().get(row).is_none_or(|t| t > limit_ms)
        {
            continue;
        }
        if let Some(ev_ref) = block.row_ref(row, payload_buf) {
            let sid = StreamId {
                source: ev_ref.source.clone(),
                stream: ev_ref.stream.clone(),
            };
            out.entry(sid)
                .and_modify(|cur| *cur = cur.saturating_add(1))
                .or_insert(1);
        }
    }
}

fn sum_stream_idx_blocks(
    reader: &SegmentReader,
    stream_idx: u32,
    tracker: &BudgetTracker,
) -> Result<u64, StorageError> {
    let mut total = 0u64;
    let mut blocks_seen = 0u32;
    reader
        .for_each_stream_idx_block(stream_idx, |meta| {
            if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
                if tracker.is_aborted() {
                    return Ok(false);
                }
                tracker
                    .check_deadline()
                    .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            }
            blocks_seen = blocks_seen.wrapping_add(1);
            total = total.saturating_add(u64::from(meta.event_count));
            Ok(true)
        })
        .map_err(|err: SegmentWalkErr| err.into_storage("sum stream blocks"))?;
    Ok(total)
}

fn tally_segment_stream_counts(
    reader: &Arc<SegmentReader>,
    workers: usize,
    budget: kernel::QueryBudget,
    tracker: &BudgetTracker,
) -> Result<Vec<u64>, StorageError> {
    let total_blocks = reader.block_count();
    if workers > 1 && total_blocks >= PARALLEL_SINGLE_SEGMENT_MIN_BLOCKS {
        return tally_segment_stream_counts_parallel(
            reader,
            total_blocks,
            workers,
            budget,
            tracker,
        );
    }

    let mut counts = vec![0u64; reader.stream_count()];
    let mut blocks_seen = 0u32;
    reader
        .for_each_all_blocks(|meta| {
            if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
                if tracker.is_aborted() {
                    return Ok(false);
                }
                tracker
                    .check_deadline()
                    .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            }
            blocks_seen = blocks_seen.wrapping_add(1);
            if let Some(slot) = counts.get_mut(meta.stream_idx as usize) {
                *slot = slot.saturating_add(u64::from(meta.event_count));
            }
            Ok(true)
        })
        .map_err(|err: SegmentWalkErr| err.into_storage("tally segment stream counts"))?;
    Ok(counts)
}

fn tally_segment_stream_counts_parallel(
    reader: &Arc<SegmentReader>,
    total_blocks: u32,
    workers: usize,
    budget: kernel::QueryBudget,
    tracker: &BudgetTracker,
) -> Result<Vec<u64>, StorageError> {
    let mut counts = vec![0u64; reader.stream_count()];
    let total_pages = (total_blocks as usize).div_ceil(PARALLEL_SINGLE_SEGMENT_PAGE_BLOCKS);
    let n_workers = workers.min(total_pages);
    let pages_per_worker = total_pages.div_ceil(n_workers);
    let reader_arc = Arc::clone(reader);
    let parent_deadline = tracker.deadline();
    let shared_scanned = Arc::new(AtomicU64::new(tracker.scanned_rows()));
    let worker_scanned = Arc::clone(&shared_scanned);
    let aborted = Arc::new(AtomicBool::new(false));
    let worker_aborted = Arc::clone(&aborted);

    let mut parts = segment_pool()
        .run_collect(
            n_workers,
            n_workers,
            move |worker_idx| -> Result<Vec<(u32, u64)>, StorageError> {
                let start_page = worker_idx * pages_per_worker;
                if start_page >= total_pages || worker_aborted.load(Ordering::Relaxed) {
                    return Ok(Vec::new());
                }
                let end_page = (start_page + pages_per_worker).min(total_pages);
                let start_bid =
                    u32::try_from(start_page.saturating_mul(PARALLEL_SINGLE_SEGMENT_PAGE_BLOCKS))
                        .unwrap_or(total_blocks);
                let end_bid = u32::try_from(
                    end_page
                        .saturating_mul(PARALLEL_SINGLE_SEGMENT_PAGE_BLOCKS)
                        .min(total_blocks as usize),
                )
                .unwrap_or(total_blocks);
                if start_bid >= end_bid {
                    return Ok(Vec::new());
                }
                let local_tracker = BudgetTracker::with_shared_counter(
                    budget,
                    parent_deadline,
                    Arc::clone(&worker_scanned),
                    Arc::clone(&worker_aborted),
                );
                let wanted: Vec<u32> = (start_bid..end_bid).collect();
                let mut runs: Vec<(u32, u64)> = Vec::new();
                let mut cur: Option<(u32, u64)> = None;
                let mut blocks_seen = 0u32;
                let walk_res = reader_arc
                    .for_each_block_by_ids(&wanted, |meta| {
                        if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
                            if local_tracker.is_aborted() {
                                return Ok(false);
                            }
                            local_tracker
                                .check_deadline()
                                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
                        }
                        blocks_seen = blocks_seen.wrapping_add(1);
                        let evs = u64::from(meta.event_count);
                        match cur {
                            Some((sid, ref mut cnt)) if sid == meta.stream_idx => {
                                *cnt = cnt.saturating_add(evs);
                            }
                            Some((sid, cnt)) => {
                                runs.push((sid, cnt));
                                cur = Some((meta.stream_idx, evs));
                            }
                            None => {
                                cur = Some((meta.stream_idx, evs));
                            }
                        }
                        Ok(true)
                    })
                    .map_err(|err: SegmentWalkErr| err.into_storage("scan segment stream blocks"));
                if let Err(err) = walk_res {
                    worker_aborted.store(true, Ordering::Relaxed);
                    return Err(err);
                }
                if let Some((sid, cnt)) = cur {
                    runs.push((sid, cnt));
                }
                Ok(runs)
            },
        )
        .map_err(|err| to_storage_err("parallel single-segment stream tally", err))?;

    if let Some(err_idx) = parts.iter().position(Result::is_err)
        && let Err(err) = parts.swap_remove(err_idx)
    {
        return Err(err);
    }
    for part in parts {
        for (s_idx, cnt) in part? {
            if let Some(slot) = counts.get_mut(s_idx as usize) {
                *slot = slot.saturating_add(cnt);
            }
        }
    }
    Ok(counts)
}

fn tally_segment_stream_counts_in_ranges(
    reader: &SegmentReader,
    ranges: &[(u32, u32)],
    tracker: &BudgetTracker,
) -> Result<Vec<u64>, StorageError> {
    let mut counts = vec![0u64; reader.stream_count()];
    let mut blocks_seen = 0u32;
    let block_scope = BlockScope::StreamRanges(ranges.to_vec());
    for_each_block_in_scope(reader, &block_scope, |meta| {
        if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
            if tracker.is_aborted() {
                return Ok(false);
            }
            tracker
                .check_deadline()
                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        }
        blocks_seen = blocks_seen.wrapping_add(1);
        if let Some(slot) = counts.get_mut(meta.stream_idx as usize) {
            *slot = slot.saturating_add(u64::from(meta.event_count));
        }
        Ok(true)
    })?;
    Ok(counts)
}

fn fold_scoped_stream_reader_into_map(
    reader: &Arc<SegmentReader>,
    source_scope: Option<&SourceSet>,
    coverage: FilterSourceCoverage,
    workers: usize,
    budget: kernel::QueryBudget,
    tracker: &BudgetTracker,
    out: &mut HashMap<StreamId, u64, FastBuildHasher>,
) -> Result<(), StorageError> {
    match resolve_reader_source_coverage(reader, source_scope, coverage) {
        ExactSourceCoverage::Disjoint => Ok(()),
        ExactSourceCoverage::FullyCovered => {
            fold_single_stream_reader_into_map(reader, workers, budget, tracker, out)
        }
        ExactSourceCoverage::Mixed => match source_scope {
            Some(sources) => fold_mixed_stream_reader_into_map(reader, sources, tracker, out),
            None => Ok(()),
        },
    }
}

fn fold_mixed_stream_reader_into_map(
    reader: &SegmentReader,
    sources: &SourceSet,
    tracker: &BudgetTracker,
    out: &mut HashMap<StreamId, u64, FastBuildHasher>,
) -> Result<(), StorageError> {
    let ranges = allowed_stream_idx_ranges(reader, sources);
    if ranges.is_empty() {
        return Ok(());
    }
    let mut blocks_seen = 0u32;
    for &(lo, hi) in &ranges {
        if tracker.is_aborted() {
            return Ok(());
        }
        let span = usize::try_from(hi.saturating_sub(lo).saturating_add(1)).unwrap_or(0);
        if span == 0 {
            continue;
        }
        let mut counts = vec![0u64; span];
        reader
            .for_each_stream_idx_range_block(lo, hi, |meta| {
                if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
                    if tracker.is_aborted() {
                        return Ok(false);
                    }
                    tracker
                        .check_deadline()
                        .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
                }
                blocks_seen = blocks_seen.wrapping_add(1);
                if let Some(off) = meta.stream_idx.checked_sub(lo)
                    && let Some(slot) = counts.get_mut(off as usize)
                {
                    *slot = slot.saturating_add(u64::from(meta.event_count));
                }
                Ok(true)
            })
            .map_err(|err: SegmentWalkErr| err.into_storage("scan source stream blocks"))?;
        for (off, count) in counts.into_iter().enumerate() {
            if count > 0
                && let Ok(off_u32) = u32::try_from(off)
                && let Some(s_idx) = lo.checked_add(off_u32)
                && let Some(sid) = reader.stream_at(s_idx)
            {
                out.entry(sid)
                    .and_modify(|cur| *cur = cur.saturating_add(count))
                    .or_insert(count);
            }
        }
    }
    Ok(())
}

fn fold_single_stream_reader_into_map(
    reader: &Arc<SegmentReader>,
    workers: usize,
    budget: kernel::QueryBudget,
    tracker: &BudgetTracker,
    out: &mut HashMap<StreamId, u64, FastBuildHasher>,
) -> Result<(), StorageError> {
    if let Some((top, 0)) = reader.top_streams() {
        for &(s_idx, count) in top {
            if count > 0
                && let Some(sid) = reader.stream_at(s_idx)
            {
                out.entry(sid)
                    .and_modify(|cur| *cur = cur.saturating_add(count))
                    .or_insert(count);
            }
        }
        return Ok(());
    }
    let counts = tally_segment_stream_counts(reader, workers, budget, tracker)?;
    for (idx, count) in counts.into_iter().enumerate() {
        if count > 0
            && let Some(sid) = reader.stream_at(u32::try_from(idx).unwrap_or(u32::MAX))
        {
            out.entry(sid)
                .and_modify(|cur| *cur = cur.saturating_add(count))
                .or_insert(count);
        }
    }
    Ok(())
}

fn try_single_segment_bucket_top_streams(
    reader: &SegmentReader,
    overlap: &[StreamId],
    target_m: usize,
    tracker: &BudgetTracker,
) -> Result<Option<BucketStreamOutput>, StorageError> {
    let Some((top, tail_max)) = reader.top_streams() else {
        return Ok(None);
    };
    let mut overlap_in_seg: Vec<(usize, u32)> = Vec::new();
    for (u_pos, sid) in overlap.iter().enumerate() {
        if let Some(s_idx) = reader.stream_index(sid) {
            overlap_in_seg.push((u_pos, s_idx));
        }
    }
    overlap_in_seg.sort_unstable_by_key(|&(_, s_idx)| s_idx);

    let mut overlap_in_top = 0usize;
    if !overlap_in_seg.is_empty() {
        for &(s_idx, _) in top {
            if overlap_in_seg
                .binary_search_by_key(&s_idx, |&(_, idx)| idx)
                .is_ok()
            {
                overlap_in_top += 1;
            }
        }
    }
    let non_overlap_in_top = top.len().saturating_sub(overlap_in_top);
    if non_overlap_in_top < target_m && tail_max > 0 {
        return Ok(None);
    }

    let mut overlap_resolved: Vec<Option<u64>> = vec![None; overlap_in_seg.len()];
    let mut winners: Vec<(StreamId, u64)> = Vec::with_capacity(target_m.min(non_overlap_in_top));
    for &(s_idx, count) in top {
        if count == 0 {
            continue;
        }
        if !overlap_in_seg.is_empty()
            && let Ok(slot_idx) = overlap_in_seg.binary_search_by_key(&s_idx, |&(_, idx)| idx)
        {
            overlap_resolved[slot_idx] = Some(count);
            continue;
        }
        if winners.len() < target_m
            && let Some(sid) = reader.stream_at(s_idx)
        {
            winners.push((sid, count));
        }
    }

    let mut overlap_counts: Vec<(StreamId, u64)> = Vec::with_capacity(overlap_in_seg.len());
    for (slot_idx, &(u_pos, s_idx)) in overlap_in_seg.iter().enumerate() {
        let count = if let Some(c) = overlap_resolved[slot_idx] {
            c
        } else if tail_max > 0 {
            tracker.check_deadline()?;
            sum_stream_idx_blocks(reader, s_idx, tracker)?
        } else {
            0
        };
        if count > 0 {
            overlap_counts.push((overlap[u_pos].clone(), count));
        }
    }

    let distinct_non_overlap = if tail_max == 0 {
        non_overlap_in_top
    } else {
        reader
            .stream_count()
            .saturating_sub(overlap_in_seg.len())
            .max(non_overlap_in_top)
    };
    Ok(Some(BucketStreamOutput {
        overlap_counts,
        winners,
        distinct_non_overlap,
    }))
}

#[allow(clippy::too_many_lines)]
fn try_multi_segment_bucket_fagin_ta(
    readers: &[Arc<SegmentReader>],
    overlap: &[StreamId],
    target_m: usize,
    tracker: &BudgetTracker,
) -> Result<Option<BucketStreamOutput>, StorageError> {
    let mut overlap_pos: HashMap<&StreamId, usize, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(overlap.len(), FastBuildHasher);
    for (u_pos, sid) in overlap.iter().enumerate() {
        overlap_pos.insert(sid, u_pos);
    }

    let mut t_unseen = 0u128;
    let mut cand: HashMap<StreamId, (u64, u128), FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut overlap_totals = vec![0u64; overlap.len()];
    let mut overlap_in_top: Vec<HashSet<usize, FastBuildHasher>> = if overlap.is_empty() {
        Vec::new()
    } else {
        (0..readers.len())
            .map(|_| HashSet::with_hasher(FastBuildHasher))
            .collect()
    };
    let mut top_idx_sets: Vec<Vec<u32>> = Vec::with_capacity(readers.len());
    let mut tail_maxes: Vec<u64> = Vec::with_capacity(readers.len());
    let mut non_overlap_top_counts: Vec<usize> = Vec::with_capacity(readers.len());

    for (seg_idx, reader) in readers.iter().enumerate() {
        let Some((top, tail_max)) = reader.top_streams() else {
            return Ok(None);
        };
        t_unseen = t_unseen.saturating_add(u128::from(tail_max));
        tail_maxes.push(tail_max);
        let mut idxs: Vec<u32> = top.iter().map(|&(s_idx, _)| s_idx).collect();
        idxs.sort_unstable();
        top_idx_sets.push(idxs);
        let mut non_ov_in_top = 0usize;
        for &(s_idx, count) in top {
            if count == 0 {
                continue;
            }
            let Some(sid) = reader.stream_at(s_idx) else {
                continue;
            };
            if let Some(&u_pos) = overlap_pos.get(&sid) {
                overlap_totals[u_pos] = overlap_totals[u_pos].saturating_add(count);
                if let Some(set) = overlap_in_top.get_mut(seg_idx) {
                    set.insert(u_pos);
                }
            } else {
                non_ov_in_top += 1;
                cand.entry(sid)
                    .and_modify(|(lb, cov)| {
                        *lb = lb.saturating_add(count);
                        *cov = cov.saturating_add(u128::from(tail_max));
                    })
                    .or_insert((count, u128::from(tail_max)));
            }
        }
        non_overlap_top_counts.push(non_ov_in_top);
    }

    let tau_m = nth_largest_u64(cand.values().map(|&(lb, _)| lb), target_m);
    if t_unseen > 0 && u128::from(tau_m) <= t_unseen {
        return Ok(None);
    }

    let mut promising: Vec<(StreamId, u64)> = if t_unseen == 0 {
        cand.iter()
            .map(|(sid, &(lb, _))| (sid.clone(), lb))
            .collect()
    } else {
        cand.iter()
            .filter_map(|(sid, &(lb, covered))| {
                let ub = u128::from(lb).saturating_add(t_unseen.saturating_sub(covered));
                (ub >= u128::from(tau_m)).then(|| (sid.clone(), lb))
            })
            .collect()
    };

    let mut has_unseen_non_overlap = false;
    if t_unseen > 0 {
        for (seg_idx, reader) in readers.iter().enumerate() {
            if tail_maxes[seg_idx] == 0 {
                continue;
            }
            let top_idxs = &top_idx_sets[seg_idx];
            for (sid, total) in &mut promising {
                if tracker.is_aborted() {
                    return Ok(None);
                }
                tracker.check_deadline()?;
                let Some(s_idx) = reader.stream_index(sid) else {
                    continue;
                };
                if top_idxs.binary_search(&s_idx).is_ok() {
                    continue;
                }
                let add = sum_stream_idx_blocks(reader, s_idx, tracker)?;
                *total = total.saturating_add(add);
            }
            let mut overlap_present_in_seg = 0usize;
            for (u_pos, sid) in overlap.iter().enumerate() {
                if tracker.is_aborted() {
                    return Ok(None);
                }
                let Some(s_idx) = reader.stream_index(sid) else {
                    continue;
                };
                overlap_present_in_seg += 1;
                if overlap_in_top
                    .get(seg_idx)
                    .is_some_and(|set| set.contains(&u_pos))
                {
                    continue;
                }
                tracker.check_deadline()?;
                let add = sum_stream_idx_blocks(reader, s_idx, tracker)?;
                overlap_totals[u_pos] = overlap_totals[u_pos].saturating_add(add);
            }
            let non_ov_in_seg = reader.stream_count().saturating_sub(overlap_present_in_seg);
            if non_ov_in_seg > non_overlap_top_counts[seg_idx] {
                has_unseen_non_overlap = true;
            }
        }
    }

    promising.sort_unstable_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
    promising.truncate(target_m);

    let overlap_counts: Vec<(StreamId, u64)> = overlap
        .iter()
        .zip(overlap_totals)
        .filter(|&(_, count)| count > 0)
        .map(|(sid, count)| (sid.clone(), count))
        .collect();
    let distinct_non_overlap = if has_unseen_non_overlap {
        cand.len().saturating_add(1).max(target_m.saturating_add(1))
    } else {
        cand.len()
    };
    Ok(Some(BucketStreamOutput {
        overlap_counts,
        winners: promising,
        distinct_non_overlap,
    }))
}

fn fold_segment_stream_pushdown(
    reader: &SegmentReader,
    stream_scope: Option<&StreamId>,
    ctx: &mut AggregateCtx<'_>,
) -> Result<(), StorageError> {
    if let Some(sid) = stream_scope {
        let mut total = 0u64;
        for_each_block_in_scope(reader, &BlockScope::Stream(sid), |meta| {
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

    let num_streams = reader.stream_count();
    let mut stream_counts = vec![0u64; num_streams];
    let mut blocks_seen = 0u32;
    for_each_block_in_scope(reader, &BlockScope::All, |meta| {
        if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
            if ctx.tracker.is_aborted() {
                return Ok(false);
            }
            ctx.tracker
                .check_deadline()
                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
        }
        blocks_seen = blocks_seen.wrapping_add(1);
        if let Some(slot) = stream_counts.get_mut(meta.stream_idx as usize) {
            *slot = slot.saturating_add(u64::from(meta.event_count));
        }
        Ok(true)
    })?;
    for (idx, count) in stream_counts.into_iter().enumerate() {
        if count > 0
            && let Some(sid) = reader.stream_at(u32::try_from(idx).unwrap_or(u32::MAX))
        {
            ctx.acc.add_group(GroupKey::Stream(sid), count);
        }
    }
    Ok(())
}

fn fold_segment_stream_ranges_pushdown(
    reader: &SegmentReader,
    ranges: &[(u32, u32)],
    ctx: &mut AggregateCtx<'_>,
) -> Result<(), StorageError> {
    let mut blocks_seen = 0u32;
    for &(lo, hi) in ranges {
        if ctx.tracker.is_aborted() {
            return Ok(());
        }
        let span = usize::try_from(hi.saturating_sub(lo).saturating_add(1)).unwrap_or(0);
        if span == 0 {
            continue;
        }
        let mut counts = vec![0u64; span];
        reader
            .for_each_stream_idx_range_block(lo, hi, |meta| {
                if (blocks_seen & BLOCK_PAGE_DEADLINE_MASK) == 0 {
                    if ctx.tracker.is_aborted() {
                        return Ok(false);
                    }
                    ctx.tracker
                        .check_deadline()
                        .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
                }
                blocks_seen = blocks_seen.wrapping_add(1);
                if let Some(off) = meta.stream_idx.checked_sub(lo)
                    && let Some(slot) = counts.get_mut(off as usize)
                {
                    *slot = slot.saturating_add(u64::from(meta.event_count));
                }
                Ok(true)
            })
            .map_err(|err: SegmentWalkErr| err.into_storage("scan source stream aggregate"))?;
        for (off, count) in counts.into_iter().enumerate() {
            if count > 0
                && let Ok(off_u32) = u32::try_from(off)
                && let Some(s_idx) = lo.checked_add(off_u32)
                && let Some(sid) = reader.stream_at(s_idx)
            {
                ctx.acc.add_group(GroupKey::Stream(sid), count);
            }
        }
    }
    Ok(())
}

fn for_each_block_in_scope(
    reader: &SegmentReader,
    block_scope: &BlockScope<'_>,
    mut f: impl FnMut(&BlockMeta) -> Result<bool, SegmentWalkErr>,
) -> Result<(), StorageError> {
    let res = match block_scope {
        BlockScope::All => reader.for_each_all_blocks(&mut f),
        BlockScope::Stream(sid) => reader.for_each_stream_block(sid, &mut f),
        BlockScope::StreamRanges(ranges) => {
            let mut keep_going = true;
            let mut walk_res = Ok(());
            for &(lo, hi) in ranges {
                if !keep_going {
                    break;
                }
                walk_res = reader.for_each_stream_idx_range_block(lo, hi, |meta| {
                    let cont = f(meta)?;
                    if !cont {
                        keep_going = false;
                    }
                    Ok(cont)
                });
                if walk_res.is_err() {
                    break;
                }
            }
            walk_res
        }
    };
    res.map_err(|err| err.into_storage("scan aggregate segment"))
}

const fn is_source_spec(spec: AggregateSpec) -> bool {
    matches!(
        spec,
        AggregateSpec::GroupBy {
            field: GroupField::Source
        } | AggregateSpec::TopK {
            field: GroupField::Source,
            ..
        } | AggregateSpec::CountDistinct {
            field: kernel::DistinctField::Source
        }
    )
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
    use crate::postings::count_delta_u32_in_ranges;
    use crate::segment::LabelFilter;

    use super::{SourceSet, allowed_stream_idx_ranges};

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

    fn expected_topk_streams(counts: &BTreeMap<StreamId, u64>, k: usize) -> Vec<(StreamId, u64)> {
        let mut ranked: Vec<(StreamId, u64)> = counts
            .iter()
            .filter(|&(_, &cnt)| cnt > 0)
            .map(|(sid, &cnt)| (sid.clone(), cnt))
            .collect();
        ranked.sort_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
        ranked.truncate(k);
        ranked
    }

    fn expected_topk_senders(counts: &BTreeMap<i64, u64>, k: usize) -> Vec<(i64, u64)> {
        let mut ranked: Vec<(i64, u64)> = counts
            .iter()
            .filter(|&(_, &cnt)| cnt > 0)
            .map(|(&sender, &cnt)| (sender, cnt))
            .collect();
        ranked.sort_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
        ranked.truncate(k);
        ranked
    }

    fn find_streams_in_bucket(source: &str, target_bucket: u8, count: usize) -> Vec<String> {
        let src = InstanceName::try_from(source).unwrap();
        let mut out = Vec::with_capacity(count);
        let mut n = 0usize;
        while out.len() < count {
            let name = format!("b{target_bucket:02x}-s-{n:05}");
            let sid = StreamId {
                source: src.clone(),
                stream: Stream::try_from(name.as_str()).unwrap(),
            };
            if kernel::stream_bucket(&sid) == target_bucket {
                out.push(name);
            }
            n += 1;
        }
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exact_topk_stream_directory_summary_single_and_multi_segment_buckets_with_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 1;
        cfg.l2_bucket_compaction_trigger = 4;
        cfg.reader_cache_entries = 128;
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(SenderTestShape("push"))];
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap();

        let b_clean = 11u8;
        let b_single = 23u8;
        let b_multi = 37u8;
        let clean_streams = find_streams_in_bucket("gh", b_clean, 72);
        let single_streams = find_streams_in_bucket("gh", b_single, 74);
        let multi_streams = find_streams_in_bucket("gh", b_multi, 76);

        let mut truth: BTreeMap<StreamId, u64> = BTreeMap::new();
        let mut ts = 1_736_899_200_000i64;
        let mut push_events = |batch: &mut Vec<Event>, stream: &str, copies: u64| {
            let sid = StreamId {
                source: InstanceName::try_from("gh").unwrap(),
                stream: Stream::try_from(stream).unwrap(),
            };
            for _ in 0..copies {
                batch.push(make_event("gh", stream, "push", ts, "s=1|ev"));
                ts += 10;
            }
            *truth.entry(sid).or_insert(0) += copies;
        };

        // Round 1: 4 sealed L0 segments -> compact_all produces 1 L2 segment in each of the 3 buckets.
        for seg_idx in 0..4usize {
            let mut batch = Vec::new();
            for (idx, name) in clean_streams.iter().enumerate() {
                if idx % 4 == seg_idx {
                    let cnt = if idx < 5 {
                        u64::try_from(80 - idx * 3).unwrap()
                    } else if idx < 64 {
                        3
                    } else {
                        1
                    };
                    push_events(&mut batch, name, cnt);
                }
            }
            for (idx, name) in single_streams.iter().enumerate() {
                if idx % 4 == seg_idx {
                    let cnt = if idx == 0 {
                        95
                    } else if idx < 64 {
                        4
                    } else {
                        1
                    };
                    push_events(&mut batch, name, cnt);
                }
            }
            for (idx, name) in multi_streams.iter().enumerate() {
                if idx % 4 == seg_idx {
                    let cnt = if idx == 0 {
                        70
                    } else if idx == 1 {
                        65
                    } else if idx < 64 {
                        3
                    } else {
                        1
                    };
                    push_events(&mut batch, name, cnt);
                }
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();

        // Round 2: 4 sealed L0 segments targeting ONLY b_multi -> compact_all produces a 2nd L2
        // segment in b_multi while b_clean and b_single remain single-segment buckets.
        for seg_idx in 0..4usize {
            let mut batch = Vec::new();
            for (idx, name) in multi_streams.iter().enumerate() {
                if idx % 4 == seg_idx {
                    let cnt = if idx == 0 {
                        50
                    } else if idx == 1 {
                        // Stream 1 falls into the tail of round 2's segment (count 1) while
                        // being heavy in round 1, verifying Fagin TA exact cold lookup!
                        1
                    } else if idx == 2 {
                        88
                    } else if idx < 65 {
                        3
                    } else {
                        1
                    };
                    push_events(&mut batch, name, cnt);
                }
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();

        // Verify bucket layout: b_clean=1 seg, b_single=1 seg, b_multi=2 segs.
        let live = store.manifest().unwrap().live_segments().unwrap();
        assert_eq!(live.iter().filter(|m| m.bucket == Some(b_clean)).count(), 1);
        assert_eq!(
            live.iter().filter(|m| m.bucket == Some(b_single)).count(),
            1
        );
        assert_eq!(live.iter().filter(|m| m.bucket == Some(b_multi)).count(), 2);

        // Add 1 unbucketed L0 segment + hot WAL rows overlapping:
        // - single_streams[0] (in top_streams of b_single)
        // - single_streams[73] (in the tail outside top_streams of b_single, boosted to top!)
        // - multi_streams[75] (in the tail of b_multi, boosted into top!)
        let mut l0_batch = Vec::new();
        push_events(&mut l0_batch, &single_streams[0], 15);
        push_events(&mut l0_batch, &single_streams[73], 120);
        push_events(&mut l0_batch, &multi_streams[75], 90);
        store.append(&l0_batch).unwrap();
        store.seal_wal().unwrap();

        let mut hot_batch = Vec::new();
        push_events(&mut hot_batch, &single_streams[73], 30);
        push_events(&mut hot_batch, &multi_streams[1], 40);
        push_events(&mut hot_batch, "hot-only-winner", 105);
        store.append(&hot_batch).unwrap();

        // Clear reader cache so we can verify zero BlockMeta page loads on b_clean!
        store.inner.read.readers.remove_where(|_| true);

        let res = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TopK {
                    field: GroupField::Stream,
                    k: 15,
                },
                budget: QueryBudget::default(),
                allowed_sources: None,
            })
            .unwrap();

        let AggregateResult::TopK { items, approximate } = res else {
            panic!("expected TopK Stream result");
        };
        assert!(
            !approximate,
            "single-node TopK(Stream) must be proven exact"
        );
        assert!(items.iter().all(|item| item.error_bound == 0));

        let got: Vec<(StreamId, u64)> = items
            .into_iter()
            .map(|item| match item.key {
                GroupKey::Stream(sid) => (sid, item.count),
                other => panic!("unexpected key {other:?}"),
            })
            .collect();
        assert_eq!(got, expected_topk_streams(&truth, 15));

        // Prove b_clean's Directory summary path skipped ALL BlockMeta page decodes.
        let clean_meta = live
            .iter()
            .find(|m| m.bucket == Some(b_clean))
            .unwrap()
            .clone();
        let clean_reader = store
            .inner
            .read
            .readers
            .get(clean_meta.seg_id, hash_seg_id(clean_meta.seg_id))
            .expect("clean bucket reader should be cached");
        assert_eq!(
            clean_reader.loaded_page_count(),
            0,
            "single-segment bucket with no tail overlap must skip all BlockMeta page decodes"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exact_topk_stream_bucket_disjoint_block_meta_fallback_above_summary_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 1;
        cfg.l2_bucket_compaction_trigger = 4;
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(SenderTestShape("push"))];
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap();

        let b0 = 5u8;
        let b1 = 19u8;
        let s0 = find_streams_in_bucket("gh", b0, 85);
        let s1 = find_streams_in_bucket("gh", b1, 85);

        let mut truth: BTreeMap<StreamId, u64> = BTreeMap::new();
        let mut ts = 1_736_899_200_000i64;
        let mut push_events = |batch: &mut Vec<Event>, stream: &str, copies: u64| {
            let sid = StreamId {
                source: InstanceName::try_from("gh").unwrap(),
                stream: Stream::try_from(stream).unwrap(),
            };
            for _ in 0..copies {
                batch.push(make_event("gh", stream, "push", ts, "s=1|ev"));
                ts += 10;
            }
            *truth.entry(sid).or_insert(0) += copies;
        };

        for seg_idx in 0..4usize {
            let mut batch = Vec::new();
            for (idx, name) in s0.iter().enumerate() {
                if idx % 4 == seg_idx {
                    let cnt = u64::try_from(1 + (idx % 17)).unwrap();
                    push_events(&mut batch, name, cnt);
                }
            }
            for (idx, name) in s1.iter().enumerate() {
                if idx % 4 == seg_idx {
                    let cnt = u64::try_from(1 + ((idx + 5) % 17)).unwrap();
                    push_events(&mut batch, name, cnt);
                }
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();
        let live = store.manifest().unwrap().live_segments().unwrap();
        assert_eq!(live.iter().filter(|m| m.bucket == Some(b0)).count(), 1);
        assert_eq!(live.iter().filter(|m| m.bucket == Some(b1)).count(), 1);
        let mut hot = Vec::new();
        push_events(&mut hot, &s0[70], 25);
        push_events(&mut hot, &s1[80], 25);
        store.append(&hot).unwrap();

        // k = 80 exceeds the 64-entry per-segment Directory summary, forcing BlockMeta fallback.
        let res = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TopK {
                    field: GroupField::Stream,
                    k: 80,
                },
                budget: QueryBudget::default(),
                allowed_sources: None,
            })
            .unwrap();

        let AggregateResult::TopK { items, approximate } = res else {
            panic!("expected TopK Stream result");
        };
        assert!(!approximate);
        assert!(items.iter().all(|item| item.error_bound == 0));
        let got: Vec<(StreamId, u64)> = items
            .into_iter()
            .map(|item| match item.key {
                GroupKey::Stream(sid) => (sid, item.count),
                other => panic!("unexpected key {other:?}"),
            })
            .collect();
        assert_eq!(got, expected_topk_streams(&truth, 80));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exact_topk_sender_fagin_ta_resolves_tail_candidates_without_cache_pollution() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(dir.path(), &["push"]);

        let mut truth: BTreeMap<i64, u64> = BTreeMap::new();
        let mut ts = 1_736_899_200_000i64;
        let mut add_sender = |batch: &mut Vec<Event>, sender: i64, copies: u64| {
            for _ in 0..copies {
                batch.push(make_event(
                    "gh",
                    "repo-fagin",
                    "push",
                    ts,
                    &format!("s={sender}|ev"),
                ));
                ts += 10;
            }
            *truth.entry(sender).or_insert(0) += copies;
        };

        // 4 sealed segments, each with >160 distinct senders so every segment has tail_max > 0
        // and builds a Fuse8 sender filter (>150 keys).
        let heavy_all = 1_001i64;
        let heavy_tail_in_seg2 = -7_777i64;
        let heavy_min_edge = i64::MIN + 5;
        let heavy_tied_a = -50i64;
        let heavy_tied_b = 50i64;

        for seg_idx in 0..4i64 {
            let mut batch = Vec::new();
            // 165 background senders per segment with small counts (2 for top 120, 1 for tail).
            for i in 0..165i64 {
                let sender = 10_000 + seg_idx * 1_000 + i;
                let copies = if i < 120 { 2 } else { 1 };
                add_sender(&mut batch, sender, copies);
            }
            // Heavy hitters creating tau_10 >> sum(tail_max) = 4.
            add_sender(&mut batch, heavy_all, 40);
            if seg_idx < 2 {
                add_sender(&mut batch, heavy_tail_in_seg2, 60);
            } else if seg_idx == 2 {
                // Present with count 1 in segment 2 so it lands strictly in the tail (not top_senders)
                // and must be recovered by Fagin TA exact cold lookup!
                add_sender(&mut batch, heavy_tail_in_seg2, 1);
            }
            if seg_idx == 0 {
                add_sender(&mut batch, heavy_min_edge, 75);
            } else if seg_idx == 1 {
                add_sender(&mut batch, heavy_min_edge, 1);
            }
            add_sender(&mut batch, heavy_tied_a, 25);
            add_sender(&mut batch, heavy_tied_b, 25);
            for h in 0..6i64 {
                add_sender(&mut batch, 200 + h, u64::try_from(18 + h * 3).unwrap());
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        // Hot WAL addition for heavy_min_edge and a hot-only sender.
        let mut hot = Vec::new();
        add_sender(&mut hot, heavy_min_edge, 10);
        add_sender(&mut hot, 999_999, 55);
        store.append(&hot).unwrap();

        // Clear posting page cache to verify cold lookup path leaves cache unpolluted.
        store.inner.read.posting_pages.remove_where(|_| true);

        let res = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TopK {
                    field: GroupField::Sender,
                    k: 10,
                },
                budget: QueryBudget::default(),
                allowed_sources: None,
            })
            .unwrap();

        let AggregateResult::TopK { items, approximate } = res else {
            panic!("expected TopK Sender result");
        };
        assert!(
            !approximate,
            "single-node TopK(Sender) must be proven exact"
        );
        assert!(items.iter().all(|item| item.error_bound == 0));

        let got: Vec<(i64, u64)> = items
            .into_iter()
            .map(|item| match item.key {
                GroupKey::Sender(sender) => (sender, item.count),
                other => panic!("unexpected key {other:?}"),
            })
            .collect();
        assert_eq!(got, expected_topk_senders(&truth, 10));
        // Explicitly check that tail-resolved sender got 60 + 60 + 1 = 121.
        assert!(got.contains(&(heavy_tail_in_seg2, 121)));
        assert_eq!(
            store.inner.read.posting_pages.approx_bytes(),
            0,
            "Fagin TA cold sender lookups must not pollute posting_pages cache"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exact_topk_sender_quantile_parallel_fallback_uniform_and_large_k() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(dir.path(), &["push"]);

        let mut truth: BTreeMap<i64, u64> = BTreeMap::new();
        let mut ts = 1_736_899_200_000i64;
        let mut add_sender = |batch: &mut Vec<Event>, sender: i64, copies: u64| {
            for _ in 0..copies {
                batch.push(make_event(
                    "gh",
                    "repo-quantile",
                    "push",
                    ts,
                    &format!("s={sender}|ev"),
                ));
                ts += 10;
            }
            *truth.entry(sender).or_insert(0) += copies;
        };

        // 4 sealed segments with uniform counts across 320 negative and positive senders
        // (including i64::MIN and i64::MAX), ensuring tau_m <= sum(tail_max) so Fagin TA
        // falls through to Quantile Key-Range Parallel Reduction.
        let mut senders: Vec<i64> = Vec::with_capacity(322);
        senders.push(i64::MIN);
        for i in -160i64..160i64 {
            senders.push(i * 13);
        }
        senders.push(i64::MAX);

        for seg_idx in 0..4usize {
            let mut batch = Vec::new();
            for (idx, &sender) in senders.iter().enumerate() {
                let copies = if (idx + seg_idx) % 7 == 0 { 2 } else { 1 };
                add_sender(&mut batch, sender, copies);
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        // Hot WAL overlap across boundary values (i64::MIN, i64::MAX, negative, positive).
        let mut hot = Vec::new();
        add_sender(&mut hot, i64::MIN, 2);
        add_sender(&mut hot, i64::MAX, 2);
        add_sender(&mut hot, -13, 3);
        add_sender(&mut hot, 0, 3);
        store.append(&hot).unwrap();

        for k in [20usize, 160usize] {
            store.inner.read.posting_pages.remove_where(|_| true);
            let res = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::TopK {
                        field: GroupField::Sender,
                        k,
                    },
                    budget: QueryBudget::default(),
                    allowed_sources: None,
                })
                .unwrap();

            let AggregateResult::TopK { items, approximate } = res else {
                panic!("expected TopK Sender result for k={k}");
            };
            assert!(!approximate);
            assert!(items.iter().all(|item| item.error_bound == 0));
            let got: Vec<(i64, u64)> = items
                .into_iter()
                .map(|item| match item.key {
                    GroupKey::Sender(sender) => (sender, item.count),
                    other => panic!("unexpected key {other:?}"),
                })
                .collect();
            assert_eq!(got, expected_topk_senders(&truth, k), "mismatch for k={k}");
            assert_eq!(
                store.inner.read.posting_pages.approx_bytes(),
                0,
                "quantile parallel sender topk must not pollute posting_pages cache (k={k})"
            );
        }

        // Also verify full-scan GroupBy(Sender) leaves posting_pages cache unpolluted.
        store.inner.read.posting_pages.remove_where(|_| true);
        let AggregateResult::GroupBy { groups, truncated } = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::GroupBy {
                    field: GroupField::Sender,
                },
                budget: QueryBudget::default(),
                allowed_sources: None,
            })
            .unwrap()
        else {
            panic!("expected GroupBy Sender result");
        };
        assert!(!truncated);
        let got_all: BTreeMap<i64, u64> = groups
            .into_iter()
            .map(|g| match g.key {
                GroupKey::Sender(s) => (s, g.count),
                other => panic!("unexpected key {other:?}"),
            })
            .collect();
        assert_eq!(got_all, truth);
        assert_eq!(
            store.inner.read.posting_pages.approx_bytes(),
            0,
            "full-scan GroupBy(Sender) must not pollute posting_pages cache"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn distributed_topk_partial_merge_matches_single_store_ground_truth() {
        // Part 1: Low cardinality (<= cap) produces exact merged results identical to single store.
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let dir_all = tempfile::tempdir().unwrap();
        let store_a = open_test_store(dir_a.path(), &["push"]);
        let store_b = open_test_store(dir_b.path(), &["push"]);
        let store_all = open_test_store(dir_all.path(), &["push"]);

        let base_ms = 1_736_899_200_000i64;
        let mut events_a = Vec::new();
        let mut events_b = Vec::new();
        for i in 0..12i64 {
            let stream = format!("repo-{i:02}");
            let sender = i * 10 - 50;
            let count_a = u64::try_from((i % 5) + 1).unwrap();
            let count_b = u64::try_from(((i + 2) % 6) + 1).unwrap();
            for c in 0..count_a {
                events_a.push(make_event(
                    "gh",
                    &stream,
                    "push",
                    base_ms + i * 1_000 + i64::try_from(c).unwrap() * 10,
                    &format!("s={sender}|a"),
                ));
            }
            for c in 0..count_b {
                events_b.push(make_event(
                    "gh",
                    &stream,
                    "push",
                    base_ms + 500_000 + i * 1_000 + i64::try_from(c).unwrap() * 10,
                    &format!("s={sender}|b"),
                ));
            }
        }
        store_a.append(&events_a).unwrap();
        store_a.seal_wal().unwrap();
        store_b.append(&events_b).unwrap();
        store_b.seal_wal().unwrap();
        store_all.append(&events_a).unwrap();
        store_all.seal_wal().unwrap();
        store_all.append(&events_b).unwrap();
        store_all.seal_wal().unwrap();

        for field in [GroupField::Stream, GroupField::Sender] {
            let query = AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TopK { field, k: 5 },
                budget: QueryBudget::default(),
                allowed_sources: None,
            };
            let part_a = store_a.aggregate_partial(&query).unwrap();
            let part_b = store_b.aggregate_partial(&query).unwrap();
            let mut ab = part_a.clone();
            ab.merge(part_b.clone()).unwrap();
            let mut ba = part_b;
            ba.merge(part_a).unwrap();
            let merged = ab.finalize();
            assert_eq!(merged, ba.finalize());
            assert_eq!(merged, store_all.aggregate(&query).unwrap());
        }

        // Part 2: High cardinality (> cap) keeps exact error_bound=0 on heavy hitters present on
        // both shards and sound Space-Saving bounds on all merged entries.
        let mut high_a = Vec::new();
        let mut high_b = Vec::new();
        let mut stream_truth: BTreeMap<StreamId, u64> = BTreeMap::new();
        let mut sender_truth: BTreeMap<i64, u64> = BTreeMap::new();
        let mut ts = base_ms + 2_000_000;
        let mut emit = |dst: &mut Vec<Event>, stream: &str, sender: i64, copies: u64| {
            let sid = StreamId {
                source: InstanceName::try_from("gh").unwrap(),
                stream: Stream::try_from(stream).unwrap(),
            };
            for _ in 0..copies {
                dst.push(make_event(
                    "gh",
                    stream,
                    "push",
                    ts,
                    &format!("s={sender}|hi"),
                ));
                ts += 5;
            }
            *stream_truth.entry(sid).or_insert(0) += copies;
            *sender_truth.entry(sender).or_insert(0) += copies;
        };
        for i in 0..160i64 {
            let name = format!("hi-stream-{i:03}");
            let ca = if i < 4 {
                40 + u64::try_from(i).unwrap() * 5
            } else {
                1
            };
            let cb = if i < 4 {
                35 + u64::try_from(i).unwrap() * 5
            } else {
                1
            };
            emit(&mut high_a, &name, 10_000 + i, ca);
            emit(&mut high_b, &name, 10_000 + i, cb);
        }
        // Extra heavy hitter only on shard B.
        emit(&mut high_b, "hi-only-b", 99_999, 120);

        let large_dir_left = tempfile::tempdir().unwrap();
        let large_dir_right = tempfile::tempdir().unwrap();
        let large_dir_union = tempfile::tempdir().unwrap();
        let large_left = open_test_store(large_dir_left.path(), &["push"]);
        let large_right = open_test_store(large_dir_right.path(), &["push"]);
        let large_union = open_test_store(large_dir_union.path(), &["push"]);
        large_left.append(&high_a).unwrap();
        large_left.seal_wal().unwrap();
        large_right.append(&high_b).unwrap();
        large_right.seal_wal().unwrap();
        large_union.append(&high_a).unwrap();
        large_union.seal_wal().unwrap();
        large_union.append(&high_b).unwrap();
        large_union.seal_wal().unwrap();

        for field in [GroupField::Stream, GroupField::Sender] {
            let query = AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TopK { field, k: 5 },
                budget: QueryBudget::default(),
                allowed_sources: None,
            };
            let part_a = large_left.aggregate_partial(&query).unwrap();
            let part_b = large_right.aggregate_partial(&query).unwrap();
            let mut ab = part_a.clone();
            ab.merge(part_b.clone()).unwrap();
            let mut ba = part_b;
            ba.merge(part_a).unwrap();
            let merged = ab.finalize();
            assert_eq!(merged, ba.finalize());

            let AggregateResult::TopK { items, approximate } = merged else {
                panic!("expected TopK result");
            };
            assert!(
                approximate,
                "merged partial across >cap shards must flag approximate"
            );

            let AggregateResult::TopK {
                items: single_items,
                approximate: single_approx,
            } = large_union.aggregate(&query).unwrap()
            else {
                panic!("expected single-store TopK result");
            };
            assert!(!single_approx);
            assert_eq!(items.len(), 5);
            assert_eq!(
                items.iter().map(|i| &i.key).collect::<Vec<_>>(),
                single_items.iter().map(|i| &i.key).collect::<Vec<_>>()
            );
            for item in &items {
                let truth = match &item.key {
                    GroupKey::Stream(sid) => stream_truth[sid],
                    GroupKey::Sender(sender) => sender_truth[sender],
                    other => panic!("unexpected key {other:?}"),
                };
                assert!(truth <= item.count);
                assert!(item.count.saturating_sub(item.error_bound) <= truth);
            }
        }
    }

    fn make_keyed_event(
        source: &str,
        stream: &str,
        kind: &str,
        key: Option<&str>,
        at_ms: i64,
        ingested_ms: i64,
        payload: &str,
    ) -> Event {
        Event {
            source: InstanceName::try_from(source).unwrap(),
            kind: Kind::try_from(kind).unwrap(),
            version: 1,
            stream: Stream::try_from(stream).unwrap(),
            key: key.map(|k| kernel::Key::try_from(k).unwrap()),
            at: Timestamp::from_millis(at_ms),
            ingested_at: Timestamp::from_millis(ingested_ms),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(payload.as_bytes().to_vec()),
        }
    }

    fn all_test_specs(topk_k: usize) -> Vec<AggregateSpec> {
        vec![
            AggregateSpec::Count,
            AggregateSpec::GroupBy {
                field: GroupField::Stream,
            },
            AggregateSpec::GroupBy {
                field: GroupField::Source,
            },
            AggregateSpec::GroupBy {
                field: GroupField::Kind,
            },
            AggregateSpec::GroupBy {
                field: GroupField::Sender,
            },
            AggregateSpec::TimeHistogram {
                bucket_ms: 3_600_000,
            },
            AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
            AggregateSpec::TopK {
                field: GroupField::Stream,
                k: topk_k,
            },
            AggregateSpec::TopK {
                field: GroupField::Source,
                k: topk_k,
            },
            AggregateSpec::TopK {
                field: GroupField::Kind,
                k: topk_k,
            },
            AggregateSpec::TopK {
                field: GroupField::Sender,
                k: topk_k,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Stream,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Source,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Kind,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Sender,
            },
        ]
    }

    fn oracle_aggregate_via_filter(store: &Store, query: &AggregateQuery) -> AggregateResult {
        let acc = kernel::PartialAggregate::identity(query.spec).unwrap();
        store
            .inner
            .aggregate_via_filter(query, acc)
            .unwrap()
            .finalize()
    }

    fn assert_matches_oracle_all_specs(
        store: &Store,
        filter: Option<&FilterExpr>,
        view: BiTemporalView,
        allowed_sources: Option<&[&str]>,
        topk_k: usize,
        expect_exact_topk: bool,
    ) {
        let allowed_names = allowed_sources.map(|list| {
            list.iter()
                .map(|s| InstanceName::try_from(*s).unwrap())
                .collect::<Vec<_>>()
        });
        for spec in all_test_specs(topk_k) {
            let query = AggregateQuery {
                filter: filter.cloned(),
                view,
                spec,
                budget: QueryBudget::default(),
                allowed_sources: allowed_names.clone(),
            };
            let got = store.aggregate(&query).unwrap();
            let oracle = oracle_aggregate_via_filter(store, &query);
            match (&got, &oracle) {
                (
                    AggregateResult::TopK {
                        items: got_items,
                        approximate: got_approx,
                    },
                    AggregateResult::TopK {
                        items: oracle_items,
                        ..
                    },
                ) if matches!(
                    spec,
                    AggregateSpec::TopK {
                        field: GroupField::Stream | GroupField::Sender,
                        ..
                    }
                ) =>
                {
                    if expect_exact_topk && !view.final_view {
                        assert!(
                            !got_approx,
                            "expected exact TopK for spec={spec:?}, filter={filter:?}"
                        );
                        assert!(
                            got_items.iter().all(|item| item.error_bound == 0),
                            "expected error_bound=0 for spec={spec:?}"
                        );
                    }
                    // When cardinality is below Space-Saving cap, oracle is exact too.
                    if oracle_items.iter().all(|i| i.error_bound == 0) {
                        assert_eq!(got_items, oracle_items, "TopK mismatch for spec={spec:?}");
                    }
                }
                _ => {
                    assert_eq!(
                        got, oracle,
                        "aggregate mismatch for spec={spec:?}, filter={filter:?}, view={view:?}"
                    );
                }
            }
            // Also verify aggregate_partial().finalize() agrees on non-TopK specs (and exact small-card TopK).
            let partial_final = store.aggregate_partial(&query).unwrap().finalize();
            match (&got, &partial_final) {
                (
                    AggregateResult::TopK {
                        items: a,
                        approximate: a_approx,
                    },
                    AggregateResult::TopK {
                        items: b,
                        approximate: b_approx,
                    },
                ) if !a_approx && !b_approx => {
                    assert_eq!(a, b, "partial TopK mismatch for spec={spec:?}");
                }
                (AggregateResult::TopK { .. }, AggregateResult::TopK { .. }) => {}
                _ => {
                    assert_eq!(
                        got, partial_final,
                        "aggregate_partial mismatch for spec={spec:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn source_scoped_single_source_store_parity_and_zero_io_count() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "pr", "release"];
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 4;
        cfg.l1_compaction_trigger = 1;
        cfg.l2_bucket_compaction_trigger = 8;
        cfg.reader_cache_entries = 128;
        let shapes: Vec<Arc<dyn Shape>> = kinds
            .iter()
            .map(|&kind| Arc::new(SenderTestShape(kind)) as Arc<dyn Shape>)
            .collect();
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap();

        let base_hour_ms = 1_736_899_200_000i64;
        let mut total_rows = 0u64;
        for seg_idx in 0..8i64 {
            let mut batch = Vec::with_capacity(40);
            for row in 0..40i64 {
                let global = seg_idx * 40 + row;
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let at_ms = base_hour_ms + (global % 5) * 3_600_000 + row * 1_500;
                let stream = format!("repo-{}", global % 11);
                let sender = 100 + (global % 7);
                batch.push(make_event(
                    "s1",
                    &stream,
                    kind,
                    at_ms,
                    &format!("s={sender}|ev-{global}"),
                ));
                total_rows += 1;
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();

        // Add 4 more L0 segments so both L0 and L2 segments exist.
        for seg_idx in 0..4i64 {
            let mut batch = Vec::with_capacity(20);
            for row in 0..20i64 {
                let global = 1_000 + seg_idx * 20 + row;
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let at_ms = base_hour_ms + (global % 4) * 3_600_000 + row * 900;
                let stream = format!("repo-{}", global % 9);
                let sender = 100 + (global % 10);
                batch.push(make_event(
                    "s1",
                    &stream,
                    kind,
                    at_ms,
                    &format!("s={sender}|l0-{global}"),
                ));
                total_rows += 1;
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        // Clear reader cache and prove COUNT(*) and GroupBy(Source) with allowed_sources=["s1"]
        // do ZERO segment-file opens!
        store.inner.read.readers.remove_where(|_| true);
        let live = store.manifest().unwrap().live_segments().unwrap();
        assert!(!live.is_empty());

        let s1_allowed = Some(vec![InstanceName::try_from("s1").unwrap()]);
        let count_res = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::Count,
                budget: QueryBudget::default(),
                allowed_sources: s1_allowed.clone(),
            })
            .unwrap();
        assert_eq!(count_res, AggregateResult::Count { count: total_rows });

        let src_res = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::GroupBy {
                    field: GroupField::Source,
                },
                budget: QueryBudget::default(),
                allowed_sources: s1_allowed.clone(),
            })
            .unwrap();
        let AggregateResult::GroupBy { groups, truncated } = src_res else {
            panic!("expected GroupBy Source result");
        };
        assert!(!truncated);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, total_rows);

        let opened_after_meta = live
            .iter()
            .filter(|m| {
                store
                    .inner
                    .read
                    .readers
                    .get(m.seg_id, hash_seg_id(m.seg_id))
                    .is_some()
            })
            .count();
        assert_eq!(
            opened_after_meta, 0,
            "single-source COUNT and GroupBy(Source) with allowed_sources must open zero segments"
        );

        // Append hot events too and verify full parity with unscoped and oracle across all specs.
        store
            .append(&[
                make_event(
                    "s1",
                    "repo-0",
                    "push",
                    base_hour_ms + 7_200_123,
                    "s=100|hot1",
                ),
                make_event(
                    "s1",
                    "repo-hot",
                    "pr",
                    base_hour_ms + 7_201_234,
                    "s=999|hot2",
                ),
            ])
            .unwrap();

        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s1"]),
            10,
            true,
        );
        for spec in all_test_specs(10) {
            let unscoped = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec,
                    budget: QueryBudget::default(),
                    allowed_sources: None,
                })
                .unwrap();
            let scoped = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec,
                    budget: QueryBudget::default(),
                    allowed_sources: s1_allowed.clone(),
                })
                .unwrap();
            assert_eq!(
                scoped, unscoped,
                "single-source allowed_sources must match unscoped for spec={spec:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn source_scoped_disjoint_segments_prune_other_sources_without_io() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "pr"];
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 64;
        cfg.reader_cache_entries = 128;
        let shapes: Vec<Arc<dyn Shape>> = kinds
            .iter()
            .map(|&kind| Arc::new(SenderTestShape(kind)) as Arc<dyn Shape>)
            .collect();
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap();

        let base_hour_ms = 1_736_899_200_000i64;
        let mut s1_seg_ids = Vec::new();
        let mut s2_seg_ids = Vec::new();
        for seg_idx in 0..8i64 {
            let is_s1 = seg_idx % 2 == 0;
            let src = if is_s1 { "s1" } else { "s2" };
            let mut batch = Vec::with_capacity(30);
            for row in 0..30i64 {
                let global = seg_idx * 30 + row;
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let at_ms = base_hour_ms + (global % 4) * 3_600_000 + row * 1_200;
                let stream = format!("st-{}", global % 7);
                let sender = if is_s1 {
                    10 + (row % 5)
                } else {
                    200 + (row % 5)
                };
                batch.push(make_event(
                    src,
                    &stream,
                    kind,
                    at_ms,
                    &format!("s={sender}|disjoint-{global}"),
                ));
            }
            store.append(&batch).unwrap();
            let sealed = store.seal_wal().unwrap();
            if is_s1 {
                s1_seg_ids.extend(sealed);
            } else {
                s2_seg_ids.extend(sealed);
            }
        }
        assert_eq!(s1_seg_ids.len(), 4);
        assert_eq!(s2_seg_ids.len(), 4);

        // Clear reader cache and query s1 only: COUNT opens 0 segments; all other specs open 0 s2 segments.
        store.inner.read.readers.remove_where(|_| true);
        let s1_allowed = Some(vec![InstanceName::try_from("s1").unwrap()]);
        assert_eq!(
            store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::Count,
                    budget: QueryBudget::default(),
                    allowed_sources: s1_allowed.clone(),
                })
                .unwrap(),
            AggregateResult::Count { count: 120 }
        );
        let any_opened = s1_seg_ids.iter().chain(s2_seg_ids.iter()).any(|id| {
            store
                .inner
                .read
                .readers
                .get(*id, hash_seg_id(*id))
                .is_some()
        });
        assert!(
            !any_opened,
            "disjoint-segment COUNT must open zero segments"
        );

        for spec in [
            AggregateSpec::GroupBy {
                field: GroupField::Kind,
            },
            AggregateSpec::TimeHistogram {
                bucket_ms: 3_600_000,
            },
            AggregateSpec::TopK {
                field: GroupField::Stream,
                k: 5,
            },
            AggregateSpec::TopK {
                field: GroupField::Sender,
                k: 5,
            },
        ] {
            let res = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec,
                    budget: QueryBudget::default(),
                    allowed_sources: s1_allowed.clone(),
                })
                .unwrap();
            if let AggregateResult::TopK { items, approximate } = res {
                assert!(!approximate);
                assert!(items.iter().all(|i| i.error_bound == 0));
            }
        }
        let s2_opened = s2_seg_ids
            .iter()
            .filter(|id| {
                store
                    .inner
                    .read
                    .readers
                    .get(**id, hash_seg_id(**id))
                    .is_some()
            })
            .count();
        assert_eq!(
            s2_opened, 0,
            "s2-only segments must be pruned without I/O when querying allowed_sources=[s1]"
        );

        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s1"]),
            10,
            true,
        );
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s2"]),
            10,
            true,
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn source_scoped_mixed_segments_exact_parity_across_all_specs() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "pr", "comment"];
        let mut cfg = StoreConfig::new(dir.path());
        cfg.l0_compaction_trigger = 2;
        cfg.l1_compaction_trigger = 1;
        cfg.l2_bucket_compaction_trigger = 4;
        let shapes: Vec<Arc<dyn Shape>> = kinds
            .iter()
            .map(|&kind| Arc::new(SenderTestShape(kind)) as Arc<dyn Shape>)
            .collect();
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap();

        let base_hour_ms = 1_736_899_200_000i64;
        let mut stream_truth_s1: BTreeMap<StreamId, u64> = BTreeMap::new();
        let mut sender_truth_s1: BTreeMap<i64, u64> = BTreeMap::new();
        let mut stream_truth_s1_s3: BTreeMap<StreamId, u64> = BTreeMap::new();
        let mut sender_truth_s1_s3: BTreeMap<i64, u64> = BTreeMap::new();

        let mut record = |batch: &mut Vec<Event>,
                          src: &str,
                          stream: &str,
                          kind: &str,
                          at_ms: i64,
                          sender: i64| {
            batch.push(make_event(
                src,
                stream,
                kind,
                at_ms,
                &format!("s={sender}|mixed"),
            ));
            let sid = StreamId {
                source: InstanceName::try_from(src).unwrap(),
                stream: Stream::try_from(stream).unwrap(),
            };
            if src == "s1" {
                *stream_truth_s1.entry(sid.clone()).or_insert(0) += 1;
                *sender_truth_s1.entry(sender).or_insert(0) += 1;
            }
            if src == "s1" || src == "s3" {
                *stream_truth_s1_s3.entry(sid).or_insert(0) += 1;
                *sender_truth_s1_s3.entry(sender).or_insert(0) += 1;
            }
        };

        // Round 1: 4 mixed L0 segments containing s1 + s2 + s3 -> compact to mixed L2 buckets!
        let sources_all = ["s1", "s2", "s3"];
        for seg_idx in 0..4i64 {
            let mut batch = Vec::new();
            for row in 0..90i64 {
                let global = seg_idx * 90 + row;
                let src = sources_all[usize::try_from(global).unwrap() % sources_all.len()];
                let stream = format!("chan-{}", global % 15);
                let kind = kinds[usize::try_from(global / 2).unwrap() % kinds.len()];
                let at_ms = base_hour_ms + (global % 6) * 3_600_000 + row * 750;
                // Deliberately share some sender IDs across sources AND keep some unique!
                let sender = if row % 3 == 0 {
                    42
                } else {
                    100 * i64::try_from(usize::try_from(global).unwrap() % 3 + 1).unwrap()
                        + (row % 11)
                };
                record(&mut batch, src, &stream, kind, at_ms, sender);
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        store.compact_all().unwrap();

        // Round 2: mix of a pure s1 (FullyCovered) segment, pure s4 (Disjoint) segment, and
        // 3 more mixed L0 segments so all three coverage classes run in the same query!
        let mut s1_only = Vec::new();
        for row in 0..25i64 {
            let stream = format!("chan-{}", row % 5);
            let kind = kinds[usize::try_from(row).unwrap() % kinds.len()];
            record(
                &mut s1_only,
                "s1",
                &stream,
                kind,
                base_hour_ms + 10 * 3_600_000 + row * 500,
                42 + (row % 4),
            );
        }
        store.append(&s1_only).unwrap();
        store.seal_wal().unwrap();

        let mut s4_only = Vec::new();
        for row in 0..20i64 {
            record(
                &mut s4_only,
                "s4",
                "other-stream",
                "push",
                base_hour_ms + 11 * 3_600_000 + row * 500,
                9_999,
            );
        }
        store.append(&s4_only).unwrap();
        store.seal_wal().unwrap();

        for seg_idx in 0..3i64 {
            let mut batch = Vec::new();
            for row in 0..36i64 {
                let global = 5_000 + seg_idx * 36 + row;
                let src = sources_all[usize::try_from(global).unwrap() % sources_all.len()];
                let stream = format!("l0-chan-{}", global % 9);
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let at_ms = base_hour_ms + (global % 5) * 3_600_000 + row * 1_100;
                let sender = -20 + (global % 13);
                record(&mut batch, src, &stream, kind, at_ms, sender);
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }

        // Also append hot events from s1, s2, s3.
        let mut hot = Vec::new();
        record(&mut hot, "s1", "chan-0", "push", base_hour_ms + 500, 42);
        record(&mut hot, "s2", "chan-0", "issue", base_hour_ms + 600, 42);
        record(&mut hot, "s3", "chan-1", "pr", base_hour_ms + 700, -20);
        store.append(&hot).unwrap();

        // Verify parity across ALL 15 specs for ["s1"], ["s1", "s3"], and duplicate unsorted ["s3", "s1", "s3"].
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s1"]),
            8,
            true,
        );
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s1", "s3"]),
            8,
            true,
        );
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s3", "s1", "s3"]),
            8,
            true,
        );

        // Explicitly check exact TopK(Stream) and TopK(Sender) ground truth!
        for (allowed, exp_streams, exp_senders) in [
            (vec!["s1"], &stream_truth_s1, &sender_truth_s1),
            (vec!["s1", "s3"], &stream_truth_s1_s3, &sender_truth_s1_s3),
        ] {
            let allowed_names: Vec<InstanceName> = allowed
                .iter()
                .map(|s| InstanceName::try_from(*s).unwrap())
                .collect();
            let AggregateResult::TopK {
                items: got_streams,
                approximate: approx_s,
            } = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::TopK {
                        field: GroupField::Stream,
                        k: 6,
                    },
                    budget: QueryBudget::default(),
                    allowed_sources: Some(allowed_names.clone()),
                })
                .unwrap()
            else {
                panic!("expected TopK Stream");
            };
            assert!(!approx_s);
            assert!(got_streams.iter().all(|i| i.error_bound == 0));
            let got_stream_pairs: Vec<(StreamId, u64)> = got_streams
                .into_iter()
                .map(|i| match i.key {
                    GroupKey::Stream(sid) => (sid, i.count),
                    other => panic!("unexpected key {other:?}"),
                })
                .collect();
            assert_eq!(got_stream_pairs, expected_topk_streams(exp_streams, 6));

            let AggregateResult::TopK {
                items: got_senders,
                approximate: approx_snd,
            } = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::TopK {
                        field: GroupField::Sender,
                        k: 6,
                    },
                    budget: QueryBudget::default(),
                    allowed_sources: Some(allowed_names),
                })
                .unwrap()
            else {
                panic!("expected TopK Sender");
            };
            assert!(!approx_snd);
            assert!(got_senders.iter().all(|i| i.error_bound == 0));
            let got_sender_pairs: Vec<(i64, u64)> = got_senders
                .into_iter()
                .map(|i| match i.key {
                    GroupKey::Sender(s) => (s, i.count),
                    other => panic!("unexpected key {other:?}"),
                })
                .collect();
            assert_eq!(got_sender_pairs, expected_topk_senders(exp_senders, 6));
        }
    }

    #[test]
    fn source_scoped_bloom_filter_over_64_sources_exact_parity() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue"];
        let store = open_test_store(dir.path(), &kinds);
        let base_hour_ms = 1_736_899_200_000i64;

        // 70 distinct sources in one segment forces SegmentFilter.sources to LabelFilter::Bloom!
        let mut many_batch = Vec::new();
        for src_idx in 0..70i64 {
            let src = format!("src-{src_idx:02}");
            for row in 0..3i64 {
                let kind = kinds[usize::try_from(src_idx + row).unwrap() % kinds.len()];
                let at_ms = base_hour_ms + (src_idx % 3) * 3_600_000 + row * 1_500;
                many_batch.push(make_event(
                    &src,
                    &format!("st-{}", row % 2),
                    kind,
                    at_ms,
                    &format!("s={}|bloom", 1_000 + (src_idx % 15)),
                ));
            }
        }
        store.append(&many_batch).unwrap();
        store.seal_wal().unwrap();

        // Add a second single-source segment outside the 70-source set.
        store
            .append(&[
                make_event("solo", "only-st", "push", base_hour_ms + 1_000, "s=7|solo1"),
                make_event(
                    "solo",
                    "only-st",
                    "issue",
                    base_hour_ms + 2_000,
                    "s=7|solo2",
                ),
            ])
            .unwrap();
        store.seal_wal().unwrap();

        // Verify the 70-source segment really uses a Bloom filter.
        let catalog = store.inner.read.catalog.load_full();
        let mut found_bloom = false;
        catalog.for_each_segment(|entry| {
            if let Some(Some(filter)) = entry.filter.get()
                && matches!(filter.sources, LabelFilter::Bloom(_))
            {
                found_bloom = true;
            }
            true
        });
        assert!(
            found_bloom,
            "expected 70-source segment to use LabelFilter::Bloom"
        );

        // 1. Mixed subset via NeedsReader -> Mixed.
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["src-00", "src-35", "src-69"]),
            5,
            true,
        );

        // 2. All 70 sources allowed -> NeedsReader -> FullyCovered on 70-source seg, Disjoint on solo.
        let all_70_owned: Vec<String> = (0..70).map(|i| format!("src-{i:02}")).collect();
        let all_70_refs: Vec<&str> = all_70_owned.iter().map(String::as_str).collect();
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&all_70_refs),
            10,
            true,
        );

        // 3. Only solo allowed -> solo FullyCovered, 70-source segment Disjoint.
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["solo"]),
            5,
            true,
        );

        // 4. Absent source -> Disjoint across all segments.
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["absent-source"]),
            5,
            true,
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn source_scoped_hot_overlap_as_of_and_final_view() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "delete"];
        let store = open_test_store(dir.path(), &kinds);
        let base_ms = 1_736_899_200_000i64;

        // First sealed segment: mixed s1 + s2 with keyed events and varying ingested_at.
        let seg1 = vec![
            make_keyed_event(
                "s1",
                "r1",
                "push",
                Some("k1"),
                base_ms + 1_000,
                base_ms + 1_000,
                "s=10|v1",
            ),
            make_keyed_event(
                "s1",
                "r1",
                "issue",
                Some("k2"),
                base_ms + 2_000,
                base_ms + 2_000,
                "s=11|v1",
            ),
            make_keyed_event(
                "s2",
                "r1",
                "push",
                Some("k1"),
                base_ms + 1_500,
                base_ms + 1_500,
                "s=20|v1",
            ),
            make_keyed_event(
                "s2",
                "r2",
                "issue",
                Some("k3"),
                base_ms + 2_500,
                base_ms + 2_500,
                "s=21|v1",
            ),
        ];
        store.append(&seg1).unwrap();
        store.seal_wal().unwrap();

        // Second batch: updates k1 on s1, tombstones k2 on s1, adds s2 events — then simulate
        // concurrent WAL seal overlap by re-publishing pre-trim HotState after seal_wal()!
        let overlap_batch = vec![
            make_keyed_event(
                "s1",
                "r1",
                "push",
                Some("k1"),
                base_ms + 3_000,
                base_ms + 3_000,
                "s=12|v2",
            ),
            make_keyed_event(
                "s1",
                "r1",
                "delete",
                Some("k2"),
                base_ms + 4_000,
                base_ms + 4_000,
                "s=11|del",
            ),
            make_keyed_event(
                "s1",
                "r2",
                "push",
                None,
                base_ms + 5_000,
                base_ms + 5_000,
                "s=10|extra",
            ),
            make_keyed_event(
                "s2",
                "r1",
                "push",
                Some("k1"),
                base_ms + 3_500,
                base_ms + 3_500,
                "s=22|v2",
            ),
            make_keyed_event(
                "s2",
                "r2",
                "push",
                None,
                base_ms + 5_500,
                base_ms + 5_500,
                "s=20|extra",
            ),
        ];
        store.append(&overlap_batch).unwrap();
        let overlapping_hot = store.inner.local().unwrap().write.hot.load_full();
        assert_eq!(overlapping_hot.total_events, 5);
        store.seal_wal().unwrap();
        store
            .inner
            .local()
            .unwrap()
            .write
            .hot
            .store(overlapping_hot);

        // 1. Live overlap (no double-counting!) for s1 and s2 across all 15 specs.
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s1"]),
            5,
            true,
        );
        assert_matches_oracle_all_specs(
            &store,
            None,
            BiTemporalView::default(),
            Some(&["s2"]),
            5,
            true,
        );

        // 2. Snapshot as_of_ingested straddling the overlapping boundary segment & hot state.
        let as_of_view = BiTemporalView {
            as_of_ingested: Some(Timestamp::from_millis(base_ms + 3_600)),
            final_view: false,
        };
        assert_matches_oracle_all_specs(&store, None, as_of_view, Some(&["s1"]), 5, true);
        assert_matches_oracle_all_specs(&store, None, as_of_view, Some(&["s2"]), 5, true);

        // 3. Bi-temporal FINAL view with allowed_sources must deduplicate keys and respect tombstones.
        let final_view = BiTemporalView {
            as_of_ingested: None,
            final_view: true,
        };
        assert_matches_oracle_all_specs(&store, None, final_view, Some(&["s1"]), 5, false);
        let final_as_of = BiTemporalView {
            as_of_ingested: Some(Timestamp::from_millis(base_ms + 3_600)),
            final_view: true,
        };
        assert_matches_oracle_all_specs(&store, None, final_as_of, Some(&["s1"]), 5, false);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn source_scoped_empty_missing_and_filter_expr_intersections() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(dir.path(), &["push", "issue"]);
        let base_ms = 1_736_899_200_000i64;

        let batch = vec![
            make_event("s1", "st-a", "push", base_ms + 1_000, "s=10|a"),
            make_event("s1", "st-b", "issue", base_ms + 2_000, "s=11|b"),
            make_event("s2", "st-a", "push", base_ms + 3_000, "s=20|c"),
            make_event("s3", "st-c", "issue", base_ms + 4_000, "s=30|d"),
        ];
        store.append(&batch).unwrap();
        store.seal_wal().unwrap();
        store
            .append(&[
                make_event("s1", "st-a", "push", base_ms + 5_000, "s=10|hot"),
                make_event("s2", "st-b", "issue", base_ms + 6_000, "s=21|hot"),
            ])
            .unwrap();

        // Empty allowed_sources = Some([]) and missing source return exact empty results for all specs.
        for allowed in [&[][..], &["missing"][..]] {
            assert_matches_oracle_all_specs(
                &store,
                None,
                BiTemporalView::default(),
                Some(allowed),
                5,
                true,
            );
            let allowed_names: Vec<InstanceName> = allowed
                .iter()
                .map(|s| InstanceName::try_from(*s).unwrap())
                .collect();
            let count = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::Count,
                    budget: QueryBudget::default(),
                    allowed_sources: Some(allowed_names.clone()),
                })
                .unwrap();
            assert_eq!(count, AggregateResult::Count { count: 0 });
            let topk = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec: AggregateSpec::TopK {
                        field: GroupField::Stream,
                        k: 5,
                    },
                    budget: QueryBudget::default(),
                    allowed_sources: Some(allowed_names),
                })
                .unwrap();
            assert_eq!(
                topk,
                AggregateResult::TopK {
                    items: Vec::new(),
                    approximate: false,
                }
            );
        }

        // FilterExpr::Source alone and intersected with allowed_sources.
        let src_s1 = FilterExpr::Source {
            source: InstanceName::try_from("s1").unwrap(),
        };
        let src_s3 = FilterExpr::Source {
            source: InstanceName::try_from("s3").unwrap(),
        };
        // Source(s1) + allowed_sources=None
        assert_matches_oracle_all_specs(
            &store,
            Some(&src_s1),
            BiTemporalView::default(),
            None,
            5,
            true,
        );
        // Source(s1) + allowed_sources=[s1, s2] -> only s1
        assert_matches_oracle_all_specs(
            &store,
            Some(&src_s1),
            BiTemporalView::default(),
            Some(&["s1", "s2"]),
            5,
            true,
        );
        // Source(s3) + allowed_sources=[s1, s2] -> empty intersection
        assert_matches_oracle_all_specs(
            &store,
            Some(&src_s3),
            BiTemporalView::default(),
            Some(&["s1", "s2"]),
            5,
            true,
        );
        // Source(s1) + allowed_sources=[] -> empty intersection
        assert_matches_oracle_all_specs(
            &store,
            Some(&src_s1),
            BiTemporalView::default(),
            Some(&[]),
            5,
            true,
        );

        // FilterExpr::Stream intersected with allowed_sources (allowed vs rejected).
        let stream_s1 = FilterExpr::Stream {
            stream: StreamId {
                source: InstanceName::try_from("s1").unwrap(),
                stream: Stream::try_from("st-a").unwrap(),
            },
        };
        assert_matches_oracle_all_specs(
            &store,
            Some(&stream_s1),
            BiTemporalView::default(),
            Some(&["s1", "s2"]),
            5,
            false,
        );
        assert_matches_oracle_all_specs(
            &store,
            Some(&stream_s1),
            BiTemporalView::default(),
            Some(&["s2"]),
            5,
            false,
        );
    }

    #[test]
    fn source_scoped_budget_enforces_max_scan_rows() {
        let dir = tempfile::tempdir().unwrap();
        let kinds = ["push", "issue", "pr"];
        let store = open_test_store(dir.path(), &kinds);
        let base_ms = 1_736_899_200_000i64;

        // 4 pure s1 segments + 4 mixed (s1 + s2) segments = 8 segments (engages parallel workers).
        for seg_idx in 0..8i64 {
            let mut batch = Vec::with_capacity(60);
            for row in 0..60i64 {
                let global = seg_idx * 60 + row;
                let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
                let at_ms = base_ms + global * 2_000;
                let src = if seg_idx < 4 || row < 30 { "s1" } else { "s2" };
                batch.push(make_event(
                    src,
                    "repo-budget",
                    kind,
                    at_ms,
                    &format!("s=5|ev-{global}"),
                ));
            }
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        // Total s1 rows = 4 * 60 + 4 * 30 = 360.
        let s1_allowed = Some(vec![InstanceName::try_from("s1").unwrap()]);

        for (spec, limit) in [
            (AggregateSpec::TimeHistogram { bucket_ms: 1_000 }, 25u64),
            (AggregateSpec::TimeHistogram { bucket_ms: 1_000 }, 150u64),
            // Mixed segments bypass kind_counts summary and charge multi-kind blocks.
            (
                AggregateSpec::GroupBy {
                    field: GroupField::Kind,
                },
                20u64,
            ),
        ] {
            let err = store
                .aggregate(&AggregateQuery {
                    filter: None,
                    view: BiTemporalView::default(),
                    spec,
                    budget: QueryBudget {
                        max_scan_rows: limit,
                        timeout_ms: 5_000,
                    },
                    allowed_sources: s1_allowed.clone(),
                })
                .expect_err("source-scoped aggregate exceeding max_scan_rows must fail");
            assert!(
                matches!(
                    err,
                    StorageError::Filter(FilterError::BudgetExceeded {
                        scanned_rows,
                        max_scan_rows,
                    }) if max_scan_rows == limit && scanned_rows > limit
                ),
                "expected BudgetExceeded for spec={spec:?} limit={limit}, got {err:?}"
            );
            assert_eq!(
                store.inner.read.active_queries.load(Ordering::Relaxed),
                0,
                "active query guard must release after budget error"
            );
        }

        // Exact sufficient budget (360 rows) succeeds and counts only the 360 s1 rows!
        let AggregateResult::TimeHistogram { buckets, .. } = store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec: AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
                budget: QueryBudget {
                    max_scan_rows: 360,
                    timeout_ms: 5_000,
                },
                allowed_sources: s1_allowed,
            })
            .unwrap()
        else {
            panic!("expected TimeHistogram result");
        };
        let total: u64 = buckets.iter().map(|b| b.count).sum();
        assert_eq!(total, 360);
    }

    #[test]
    fn count_delta_u32_in_ranges_and_source_stream_ranges_match_exact_bounds() {
        let mut encoded = Vec::new();
        let ids: Vec<u32> = vec![0, 1, 5, 10, 11, 20, 50, 100, 101, 250, 10_000];
        let mut prev = 0u32;
        for &id in &ids {
            crate::index::encode_uvarint(u64::from(id - prev), &mut encoded);
            prev = id;
        }
        assert_eq!(count_delta_u32_in_ranges(&encoded, &[]), 0);
        assert_eq!(count_delta_u32_in_ranges(&encoded, &[(0, 0)]), 1);
        assert_eq!(count_delta_u32_in_ranges(&encoded, &[(5, 11)]), 3);
        assert_eq!(
            count_delta_u32_in_ranges(&encoded, &[(1, 5), (20, 50), (101, 250)]),
            6
        );
        assert_eq!(
            count_delta_u32_in_ranges(&encoded, &[(0, 10_000)]),
            ids.len() as u64
        );
        assert_eq!(
            count_delta_u32_in_ranges(&encoded, &[(12, 19), (51, 99), (10_001, 20_000)]),
            0
        );

        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(dir.path(), &["push"]);
        let base_ms = 1_736_899_200_000i64;
        let batch = vec![
            make_event("alpha", "a1", "push", base_ms + 1, "s=1|x"),
            make_event("alpha", "a2", "push", base_ms + 2, "s=1|x"),
            make_event("beta", "b1", "push", base_ms + 3, "s=2|x"),
            make_event("gamma", "g1", "push", base_ms + 4, "s=3|x"),
            make_event("gamma", "g2", "push", base_ms + 5, "s=3|x"),
            make_event("gamma", "g3", "push", base_ms + 6, "s=3|x"),
        ];
        store.append(&batch).unwrap();
        store.seal_wal().unwrap();

        let seg_meta = store
            .manifest()
            .unwrap()
            .live_segments()
            .unwrap()
            .pop()
            .unwrap();
        let reader = store.inner.open_segment(&seg_meta).unwrap();
        assert_eq!(
            reader.source_stream_idx_range(&InstanceName::try_from("alpha").unwrap()),
            Some((0, 1))
        );
        assert_eq!(
            reader.source_stream_idx_range(&InstanceName::try_from("beta").unwrap()),
            Some((2, 2))
        );
        assert_eq!(
            reader.source_stream_idx_range(&InstanceName::try_from("gamma").unwrap()),
            Some((3, 5))
        );
        assert_eq!(
            reader.source_stream_idx_range(&InstanceName::try_from("delta").unwrap()),
            None
        );

        let set = SourceSet::from_slice(&[
            InstanceName::try_from("gamma").unwrap(),
            InstanceName::try_from("alpha").unwrap(),
        ])
        .unwrap();
        assert_eq!(
            allowed_stream_idx_ranges(&reader, &set),
            vec![(0, 1), (3, 5)]
        );

        let coalesced_set = SourceSet::from_slice(&[
            InstanceName::try_from("alpha").unwrap(),
            InstanceName::try_from("beta").unwrap(),
        ])
        .unwrap();
        assert_eq!(
            allowed_stream_idx_ranges(&reader, &coalesced_set),
            vec![(0, 2)]
        );
    }
}
