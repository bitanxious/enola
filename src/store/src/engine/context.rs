//! Context-window search (`grep -C N`): single-segment zero-extra-I/O `CachedBlock` fast path,
//! multi-segment / hot-WAL / `FINAL` symmetric forward cursor fallback, and bounded streaming
//! window merging.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::ops::Range;
use std::sync::Arc;

use kernel::{
    BiTemporalView, ContextQuery, ContextWindow, Cursor, Sequence, StorageError, StoredEvent,
    StreamId, stream_bucket,
};

use crate::index::FastBuildHasher;
use crate::manifest::SegmentId;
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, LazyBlock, LazyScratch, SegmentError, SegmentReader,
};

use super::bitemporal::FinalResolver;
use super::catalog::{LiveCatalog, SegmentEntry};
use super::filter::BudgetTracker;
use super::write::HotSnapshot;
use super::{CachedBlockEntry, StoreInner, to_storage_err};

struct RawHitNeighborhood {
    hit_seq: Sequence,
    events: Vec<StoredEvent>,
    next_visible_cursor: Option<Cursor>,
}

struct ContextWalkCtx<'a> {
    hot: &'a HotSnapshot,
    catalog: &'a LiveCatalog,
    view: BiTemporalView,
    before: usize,
    after: usize,
    max_total_rows: usize,
    total_rows: usize,
    tracker: &'a mut BudgetTracker,
    resolver: Option<&'a mut FinalResolver>,
}

struct SingleSegLocate<'a> {
    seg_id: SegmentId,
    reader: &'a SegmentReader,
    lo_bid: u32,
    hi_bid: u32,
    target_bid: u32,
    hit_row: usize,
    hit_block: &'a CachedBlock,
}

enum ForwardBlock {
    Cached(Arc<CachedBlockEntry>),
    LazyMeta {
        meta: BlockMeta,
        times: Box<[i64]>,
        sequences: Box<[u64]>,
    },
    LazyRows {
        meta: BlockMeta,
        times: Box<[i64]>,
        sequences: Box<[u64]>,
        start_row: usize,
        rows: Vec<StoredEvent>,
    },
}

/// Symmetric ascending `(at, seq)` stream cursor over one segment's blocks.
struct OpenSegForwardCursor {
    seg_id: SegmentId,
    reader: Arc<SegmentReader>,
    stream_idx: u32,
    next_page: usize,
    end_page: usize,
    cur_page: usize,
    cur_block_idx: usize,
    cur_block_len: usize,
    cur_block: Option<ForwardBlock>,
    cur_row: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ForwardSource {
    Hot,
    Segment(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ForwardHeapItem {
    cursor: Cursor,
    source: ForwardSource,
}

struct MergedContextGroup {
    events: Vec<StoredEvent>,
    hit_seqs: HashSet<Sequence, FastBuildHasher>,
    last_cursor: Option<Cursor>,
    next_visible_cursor: Option<Cursor>,
}

impl ForwardBlock {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Cached(entry) => entry.as_block().map_or(0, CachedBlock::len),
            Self::LazyMeta { sequences, .. } | Self::LazyRows { sequences, .. } => sequences.len(),
        }
    }

    #[inline]
    fn cursor_at(&self, row: usize) -> Option<Cursor> {
        match self {
            Self::Cached(entry) => entry.as_block()?.cursor_at(row),
            Self::LazyMeta {
                times, sequences, ..
            }
            | Self::LazyRows {
                times, sequences, ..
            } => {
                let at = kernel::Timestamp::from_millis(*times.get(row)?);
                let seq = NonZeroU64::new(*sequences.get(row)?)?;
                Some(Cursor {
                    at,
                    sequence: Sequence::new(seq),
                })
            }
        }
    }
}

impl OpenSegForwardCursor {
    fn new(
        seg_id: SegmentId,
        reader: Arc<SegmentReader>,
        stream_idx: u32,
        page_range: Range<usize>,
    ) -> Self {
        Self {
            seg_id,
            reader,
            stream_idx,
            next_page: page_range.start,
            end_page: page_range.end,
            cur_page: page_range.start,
            cur_block_idx: 0,
            cur_block_len: 0,
            cur_block: None,
            cur_row: 0,
        }
    }

    fn next_block_meta(&mut self) -> Result<Option<BlockMeta>, SegmentError> {
        loop {
            if self.cur_block_idx < self.cur_block_len {
                let blocks = self
                    .reader
                    .stream_blocks_on_page(self.cur_page, self.stream_idx)?;
                let meta = blocks[self.cur_block_idx];
                self.cur_block_idx += 1;
                return Ok(Some(meta));
            }
            if self.next_page >= self.end_page {
                return Ok(None);
            }
            self.cur_page = self.next_page;
            self.next_page += 1;
            let blocks = self
                .reader
                .stream_blocks_on_page(self.cur_page, self.stream_idx)?;
            self.cur_block_idx = 0;
            self.cur_block_len = blocks.len();
        }
    }

    fn seek_after(
        &mut self,
        store: &StoreInner,
        after: Cursor,
        tracker: &BudgetTracker,
        lazy_scratch: &mut LazyScratch,
    ) -> Result<Option<Cursor>, StorageError> {
        loop {
            tracker.check_deadline()?;
            let Some(meta) = self
                .next_block_meta()
                .map_err(|err| to_storage_err("advance forward cursor block", err))?
            else {
                self.cur_block = None;
                return Ok(None);
            };
            if meta.latest_at < after.at
                || (meta.latest_at == after.at && meta.max_seq <= after.sequence)
            {
                continue;
            }
            let key = (self.seg_id, meta.block_id);
            let hash = super::hash_seg_u32(self.seg_id, meta.block_id);
            if let Some(entry) = store.read.blocks.get(key, hash)
                && let Some(block) = entry.as_block()
            {
                let start = block.partition_point_cursor_le(after);
                if start < block.len() {
                    let cur = block.cursor_at(start);
                    self.cur_row = start;
                    self.cur_block = Some(ForwardBlock::Cached(entry));
                    return Ok(cur);
                }
                continue;
            }
            let (times, sequences) = self
                .reader
                .read_block_times_and_sequences(&meta, lazy_scratch)
                .map_err(|err| to_storage_err("read forward cursor metadata", err))?;
            let start = crate::segment::partition_point_times_seqs_le(&times, &sequences, after);
            if start < sequences.len() {
                let fb = ForwardBlock::LazyMeta {
                    meta,
                    times,
                    sequences,
                };
                let cur = fb.cursor_at(start);
                self.cur_row = start;
                self.cur_block = Some(fb);
                return Ok(cur);
            }
        }
    }

    fn materialize_current(
        &mut self,
        lazy_scratch: &mut LazyScratch,
    ) -> Result<Option<StoredEvent>, StorageError> {
        let row = self.cur_row;
        let Some(block) = self.cur_block.as_mut() else {
            return Ok(None);
        };
        match block {
            ForwardBlock::Cached(entry) => {
                Ok(entry.as_block().and_then(|b| b.materialize_row(row)))
            }
            ForwardBlock::LazyRows {
                start_row, rows, ..
            } if row >= *start_row && row < start_row.saturating_add(rows.len()) => {
                Ok(Some(rows[row - *start_row].clone()))
            }
            ForwardBlock::LazyMeta {
                meta,
                times,
                sequences,
            } => {
                let meta_copy = *meta;
                let end = (row + 32).min(sequences.len());
                let mut lazy = LazyBlock::open_with_scratch(
                    &self.reader,
                    &meta_copy,
                    BlockReadHint::MetadataPrefix,
                    lazy_scratch,
                )
                .map_err(|err| to_storage_err("open forward cursor block", err))?;
                let mut decoded = Vec::with_capacity(end - row);
                lazy.decode_row_range(row, end, &mut decoded)
                    .map_err(|err| to_storage_err("decode forward cursor rows", err))?;
                let first = decoded.first().cloned();
                let owned_times = std::mem::take(times);
                let owned_seqs = std::mem::take(sequences);
                *block = ForwardBlock::LazyRows {
                    meta: meta_copy,
                    times: owned_times,
                    sequences: owned_seqs,
                    start_row: row,
                    rows: decoded,
                };
                Ok(first)
            }
            ForwardBlock::LazyRows {
                meta,
                sequences,
                start_row,
                rows,
                ..
            } => {
                let end = (row + 32).min(sequences.len());
                let mut lazy = LazyBlock::open_with_scratch(
                    &self.reader,
                    meta,
                    BlockReadHint::MetadataPrefix,
                    lazy_scratch,
                )
                .map_err(|err| to_storage_err("open forward cursor block", err))?;
                rows.clear();
                lazy.decode_row_range(row, end, rows)
                    .map_err(|err| to_storage_err("decode forward cursor rows", err))?;
                *start_row = row;
                Ok(rows.first().cloned())
            }
        }
    }

    fn advance(
        &mut self,
        store: &StoreInner,
        tracker: &BudgetTracker,
        lazy_scratch: &mut LazyScratch,
    ) -> Result<Option<Cursor>, StorageError> {
        if let Some(block) = &self.cur_block
            && self.cur_row + 1 < block.len()
        {
            self.cur_row += 1;
            return Ok(block.cursor_at(self.cur_row));
        }
        loop {
            tracker.check_deadline()?;
            let Some(meta) = self
                .next_block_meta()
                .map_err(|err| to_storage_err("advance forward cursor block", err))?
            else {
                self.cur_block = None;
                return Ok(None);
            };
            if meta.event_count == 0 {
                continue;
            }
            let key = (self.seg_id, meta.block_id);
            let hash = super::hash_seg_u32(self.seg_id, meta.block_id);
            if let Some(entry) = store.read.blocks.get(key, hash)
                && let Some(block) = entry.as_block()
            {
                self.cur_row = 0;
                let cur = block.cursor_at(0);
                self.cur_block = Some(ForwardBlock::Cached(entry));
                return Ok(cur);
            }
            let (times, sequences) = self
                .reader
                .read_block_times_and_sequences(&meta, lazy_scratch)
                .map_err(|err| to_storage_err("read forward cursor metadata", err))?;
            if !sequences.is_empty() {
                let fb = ForwardBlock::LazyMeta {
                    meta,
                    times,
                    sequences,
                };
                let cur = fb.cursor_at(0);
                self.cur_row = 0;
                self.cur_block = Some(fb);
                return Ok(cur);
            }
        }
    }
}

impl MergedContextGroup {
    fn from_hood(hood: RawHitNeighborhood) -> Self {
        let last_cursor = hood.events.last().map(Cursor::of);
        let mut hit_seqs = HashSet::with_hasher(FastBuildHasher);
        hit_seqs.insert(hood.hit_seq);
        Self {
            events: hood.events,
            hit_seqs,
            last_cursor,
            next_visible_cursor: hood.next_visible_cursor,
        }
    }

    fn can_merge(&self, hood: &RawHitNeighborhood) -> bool {
        let first_cur = hood.events.first().map(Cursor::of);
        match (first_cur, self.last_cursor) {
            (Some(f), Some(l)) if f <= l => true,
            (Some(f), _) if self.next_visible_cursor == Some(f) => true,
            _ => false,
        }
    }

    fn merge(&mut self, hood: RawHitNeighborhood) {
        let last_cur = hood.events.last().map(Cursor::of);
        let overlap = hood
            .events
            .first()
            .map(Cursor::of)
            .zip(self.last_cursor)
            .is_some_and(|(f, l)| f <= l);
        self.events.extend(hood.events);
        if overlap {
            self.events.sort_by_key(Cursor::of);
            self.events.dedup_by_key(|ev| ev.sequence);
        }
        self.hit_seqs.insert(hood.hit_seq);
        if last_cur >= self.last_cursor {
            self.last_cursor = last_cur;
            self.next_visible_cursor = hood.next_visible_cursor;
        }
    }

    /// Returns the cutoff cursor once this merged window already holds every row that
    /// `anchored_window_range` can possibly emit within `rem` remaining rows.
    fn saturation_cutoff_cursor(&self, rem: usize) -> Option<Cursor> {
        if rem == 0 || self.events.len() < rem {
            return None;
        }
        let first_hit = self
            .events
            .iter()
            .position(|ev| self.hit_seqs.contains(&ev.sequence))?;
        let needed_end = if first_hit < rem {
            rem
        } else {
            let half_before = rem.saturating_sub(1) / 2;
            first_hit.saturating_sub(half_before).saturating_add(rem)
        };
        if self.events.len() < needed_end {
            return None;
        }
        self.events.get(needed_end - 1).map(Cursor::of)
    }
}

impl StoreInner {
    pub(super) fn search_context(
        &self,
        query: &ContextQuery,
    ) -> Result<Vec<ContextWindow>, StorageError> {
        query.validate()?;
        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let mut tracker = BudgetTracker::new(query.query.budget);

        let mut hits = Vec::new();
        self.visit_filter_with_snapshot(&hot, &catalog, &query.query, &mut tracker, &mut |ev| {
            hits.push(ev.to_owned());
            true
        })?;
        if hits.is_empty() {
            return Ok(Vec::new());
        }

        let mut hits_by_stream: HashMap<StreamId, Vec<StoredEvent>, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        for hit in hits {
            hits_by_stream
                .entry(StreamId::of(&hit.event))
                .or_default()
                .push(hit);
        }

        let mut stream_ids: Vec<StreamId> = hits_by_stream.keys().cloned().collect();
        stream_ids.sort();

        let max_total_rows = query.effective_max_total_rows();
        let mut windows = Vec::new();
        let mut resolver = query.query.view.final_view.then(|| {
            FinalResolver::from_snapshot(
                Arc::clone(&hot),
                Arc::clone(&catalog),
                query.query.view.as_of_ingested,
            )
        });
        let mut walk_ctx = ContextWalkCtx {
            hot: &hot,
            catalog: &catalog,
            view: query.query.view,
            before: query.before,
            after: query.after,
            max_total_rows,
            total_rows: 0,
            tracker: &mut tracker,
            resolver: resolver.as_mut(),
        };

        for sid in stream_ids {
            if walk_ctx.total_rows >= walk_ctx.max_total_rows {
                break;
            }
            let Some(mut stream_hits) = hits_by_stream.remove(&sid) else {
                continue;
            };
            stream_hits.sort_by_key(Cursor::of);
            stream_hits.dedup_by_key(|ev| ev.sequence);

            let single_seg =
                try_find_single_segment_for_stream(&hot, &catalog, &sid, query.query.view);
            self.collect_stream_windows(
                &sid,
                stream_hits,
                single_seg.as_deref(),
                &mut walk_ctx,
                &mut windows,
            )?;
        }
        Ok(windows)
    }

    fn collect_stream_windows(
        &self,
        sid: &StreamId,
        stream_hits: Vec<StoredEvent>,
        single_seg: Option<&SegmentEntry>,
        ctx: &mut ContextWalkCtx<'_>,
        windows: &mut Vec<ContextWindow>,
    ) -> Result<(), StorageError> {
        let mut active: Option<MergedContextGroup> = None;

        for hit in stream_hits {
            let rem = ctx.max_total_rows.saturating_sub(ctx.total_rows);
            if rem == 0 {
                break;
            }
            if let Some(ref mut cur) = active
                && let Some(cutoff) = cur.saturation_cutoff_cursor(rem)
            {
                if Cursor::of(&hit) <= cutoff {
                    cur.hit_seqs.insert(hit.sequence);
                    continue;
                }
                break;
            }

            let hood = if let Some(seg_entry) = single_seg {
                self.collect_single_segment_neighborhood(
                    seg_entry,
                    sid,
                    &hit,
                    ctx.before,
                    ctx.after,
                    ctx.tracker,
                )?
            } else {
                self.collect_general_neighborhood(sid, &hit, ctx.before, ctx.after, ctx)?
            };

            if let Some(ref mut cur) = active {
                if cur.can_merge(&hood) {
                    cur.merge(hood);
                } else {
                    let prev = active.replace(MergedContextGroup::from_hood(hood));
                    if let Some(finished) = prev {
                        emit_merged_group(
                            sid,
                            finished,
                            ctx.max_total_rows,
                            &mut ctx.total_rows,
                            windows,
                        );
                        if ctx.total_rows >= ctx.max_total_rows {
                            active = None;
                            break;
                        }
                    }
                }
            } else {
                active = Some(MergedContextGroup::from_hood(hood));
            }
        }

        if let Some(finished) = active {
            emit_merged_group(
                sid,
                finished,
                ctx.max_total_rows,
                &mut ctx.total_rows,
                windows,
            );
        }
        Ok(())
    }

    /// Zero-extra-I/O single-segment neighbor lookup reading `[r - before ..= r + after]` from
    /// cached blocks and touching adjacent `block_id +/- 1` only when crossing block boundaries.
    fn collect_single_segment_neighborhood(
        &self,
        entry: &SegmentEntry,
        stream: &StreamId,
        hit: &StoredEvent,
        before: usize,
        after: usize,
        tracker: &mut BudgetTracker,
    ) -> Result<RawHitNeighborhood, StorageError> {
        tracker.check_deadline()?;
        let seg_id = entry.meta.seg_id;
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open context segment", err))?;
        let Some((lo_bid, hi_bid)) = reader
            .stream_block_id_range(stream)
            .map_err(|err| to_storage_err("locate context stream blocks", err))?
        else {
            return Ok(single_hit_neighborhood(hit));
        };

        let hit_cursor = Cursor::of(hit);
        let Some((target_bid, hit_row, hit_block_entry)) = self
            .locate_hit_in_single_segment(seg_id, &reader, lo_bid, hi_bid, hit_cursor, tracker)?
        else {
            return Ok(single_hit_neighborhood(hit));
        };
        let Some(hit_block) = hit_block_entry.as_block() else {
            return Ok(single_hit_neighborhood(hit));
        };

        let loc = SingleSegLocate {
            seg_id,
            reader: &reader,
            lo_bid,
            hi_bid,
            target_bid,
            hit_row,
            hit_block,
        };
        let mut events = self.collect_single_seg_before(&loc, before, tracker)?;
        events.push(hit.clone());
        let next_visible_cursor =
            self.collect_single_seg_after(&loc, after, tracker, &mut events)?;

        Ok(RawHitNeighborhood {
            hit_seq: hit.sequence,
            events,
            next_visible_cursor,
        })
    }

    fn collect_single_seg_before(
        &self,
        loc: &SingleSegLocate<'_>,
        before: usize,
        tracker: &mut BudgetTracker,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut before_rows: Vec<StoredEvent> = Vec::with_capacity(before);
        let in_block_start = loc.hit_row.saturating_sub(before);
        let mut need_before = before.saturating_sub(loc.hit_row);
        if need_before > 0 {
            let mut cur_bid = loc.target_bid;
            let mut rev_prev = Vec::with_capacity(need_before);
            while need_before > 0 && cur_bid > loc.lo_bid {
                tracker.check_deadline()?;
                cur_bid -= 1;
                let Some(prev_meta) = loc
                    .reader
                    .block_meta_by_id(cur_bid)
                    .map_err(|err| to_storage_err("read context prev block meta", err))?
                else {
                    break;
                };
                let prev_entry = self
                    .read_block_cached(loc.seg_id, loc.reader, &prev_meta)
                    .map_err(|err| to_storage_err("read context prev block", err))?;
                let Some(prev_block) = prev_entry.as_block() else {
                    break;
                };
                let take = need_before.min(prev_block.len());
                for r in (prev_block.len() - take..prev_block.len()).rev() {
                    tracker.charge_hot_row()?;
                    if let Some(ev) = prev_block.materialize_row(r) {
                        rev_prev.push(ev);
                    }
                }
                need_before -= take;
            }
            rev_prev.reverse();
            before_rows.extend(rev_prev);
        }
        for r in in_block_start..loc.hit_row {
            tracker.charge_hot_row()?;
            if let Some(ev) = loc.hit_block.materialize_row(r) {
                before_rows.push(ev);
            }
        }
        Ok(before_rows)
    }

    fn collect_single_seg_after(
        &self,
        loc: &SingleSegLocate<'_>,
        after: usize,
        tracker: &mut BudgetTracker,
        events: &mut Vec<StoredEvent>,
    ) -> Result<Option<Cursor>, StorageError> {
        let mut remaining_after = after;
        let mut next_row_in_hit = loc.hit_row + 1;
        while remaining_after > 0 && next_row_in_hit < loc.hit_block.len() {
            tracker.charge_hot_row()?;
            if let Some(ev) = loc.hit_block.materialize_row(next_row_in_hit) {
                events.push(ev);
            }
            next_row_in_hit += 1;
            remaining_after -= 1;
        }

        let mut next_visible_cursor =
            if remaining_after == 0 && next_row_in_hit < loc.hit_block.len() {
                loc.hit_block.cursor_at(next_row_in_hit)
            } else {
                None
            };

        let mut cur_bid = loc.target_bid;
        while (remaining_after > 0 || next_visible_cursor.is_none()) && cur_bid < loc.hi_bid {
            tracker.check_deadline()?;
            cur_bid += 1;
            let Some(next_meta) = loc
                .reader
                .block_meta_by_id(cur_bid)
                .map_err(|err| to_storage_err("read context next block meta", err))?
            else {
                break;
            };
            let next_entry = self
                .read_block_cached(loc.seg_id, loc.reader, &next_meta)
                .map_err(|err| to_storage_err("read context next block", err))?;
            let Some(next_block) = next_entry.as_block() else {
                break;
            };
            let mut r = 0usize;
            while remaining_after > 0 && r < next_block.len() {
                tracker.charge_hot_row()?;
                if let Some(ev) = next_block.materialize_row(r) {
                    events.push(ev);
                }
                r += 1;
                remaining_after -= 1;
            }
            if remaining_after == 0 && r < next_block.len() {
                next_visible_cursor = next_block.cursor_at(r);
                break;
            }
        }
        Ok(next_visible_cursor)
    }

    fn locate_hit_in_single_segment(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        lo_bid: u32,
        hi_bid: u32,
        hit_cursor: Cursor,
        tracker: &BudgetTracker,
    ) -> Result<Option<(u32, usize, Arc<CachedBlockEntry>)>, StorageError> {
        let mut lo = lo_bid;
        let mut hi = hi_bid;
        while lo < hi {
            tracker.check_deadline()?;
            let mid = lo + (hi - lo) / 2;
            let Some(meta) = reader
                .block_meta_by_id(mid)
                .map_err(|err| to_storage_err("search context block meta", err))?
            else {
                break;
            };
            if meta.latest_at < hit_cursor.at
                || (meta.latest_at == hit_cursor.at && meta.max_seq < hit_cursor.sequence)
            {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut bid = lo;
        while bid <= hi_bid {
            tracker.check_deadline()?;
            let Some(meta) = reader
                .block_meta_by_id(bid)
                .map_err(|err| to_storage_err("read context block meta", err))?
            else {
                break;
            };
            if meta.earliest_at > hit_cursor.at {
                break;
            }
            let block_entry = self
                .read_block_cached(seg_id, reader, &meta)
                .map_err(|err| to_storage_err("read context block", err))?;
            if let Some(block) = block_entry.as_block() {
                let pos = block.partition_point_cursor_lt(hit_cursor);
                if pos < block.len() && block.cursor_at(pos) == Some(hit_cursor) {
                    return Ok(Some((bid, pos, block_entry)));
                }
            }
            bid += 1;
        }
        Ok(None)
    }

    fn collect_general_neighborhood(
        &self,
        stream: &StreamId,
        hit: &StoredEvent,
        before: usize,
        after: usize,
        ctx: &mut ContextWalkCtx<'_>,
    ) -> Result<RawHitNeighborhood, StorageError> {
        let hit_cursor = Cursor::of(hit);
        let before_events = if before > 0 {
            self.collect_before_neighbors(stream, hit_cursor, before, ctx)?
        } else {
            Vec::new()
        };
        let (after_events, next_visible_cursor) =
            self.collect_after_neighbors(stream, hit_cursor, after, ctx)?;
        let mut events = Vec::with_capacity(before_events.len() + 1 + after_events.len());
        events.extend(before_events);
        events.push(hit.clone());
        events.extend(after_events);
        Ok(RawHitNeighborhood {
            hit_seq: hit.sequence,
            events,
            next_visible_cursor,
        })
    }

    fn collect_before_neighbors(
        &self,
        stream: &StreamId,
        hit_cursor: Cursor,
        want: usize,
        ctx: &mut ContextWalkCtx<'_>,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut collected = Vec::with_capacity(want);
        let mut cursor = Some(hit_cursor);
        let step_size = NonZeroUsize::new((want * 2).clamp(16, 256)).unwrap_or(NonZeroUsize::MIN);

        while collected.len() < want {
            ctx.tracker.check_deadline()?;
            let page =
                self.latest_with_snapshot(ctx.hot, ctx.catalog, stream, cursor, step_size)?;
            if page.is_empty() {
                break;
            }
            let last_seen_cursor = page.last().map(Cursor::of);
            for ev in page {
                ctx.tracker.charge_hot_row()?;
                if let Some(as_of) = ctx.view.as_of_ingested
                    && ev.event.ingested_at > as_of
                {
                    continue;
                }
                if ctx.view.final_view
                    && let Some(key) = &ev.event.key
                    && let Some(res) = ctx.resolver.as_deref_mut()
                    && !res.is_live_event(
                        self,
                        stream,
                        key,
                        ev.sequence,
                        &ev.event.kind,
                        ctx.tracker,
                    )?
                {
                    continue;
                }
                collected.push(ev);
                if collected.len() >= want {
                    break;
                }
            }
            if last_seen_cursor == cursor || last_seen_cursor.is_none() {
                break;
            }
            cursor = last_seen_cursor;
        }
        collected.reverse();
        Ok(collected)
    }

    fn collect_after_neighbors(
        &self,
        stream: &StreamId,
        hit_cursor: Cursor,
        want: usize,
        ctx: &mut ContextWalkCtx<'_>,
    ) -> Result<(Vec<StoredEvent>, Option<Cursor>), StorageError> {
        let hot_rows = collect_hot_after_rows(ctx.hot, stream, hit_cursor, ctx.tracker)?;
        let mut lazy_scratch = LazyScratch::new();
        let (mut seg_cursors, mut heap) =
            self.init_after_heap(ctx, stream, hit_cursor, &hot_rows, &mut lazy_scratch)?;

        let mut after_events = Vec::with_capacity(want);
        let mut next_visible_cursor: Option<Cursor> = None;
        let mut hot_idx = 0usize;
        let mut seen_seqs: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);

        while let Some(Reverse(item)) = heap.pop() {
            ctx.tracker.charge_hot_row()?;
            let ev_opt = match item.source {
                ForwardSource::Hot => {
                    let ev = hot_rows.get(hot_idx).cloned();
                    hot_idx += 1;
                    if let Some(next_hot) = hot_rows.get(hot_idx) {
                        heap.push(Reverse(ForwardHeapItem {
                            cursor: Cursor::of(next_hot),
                            source: ForwardSource::Hot,
                        }));
                    }
                    ev
                }
                ForwardSource::Segment(slot) => {
                    let ev = seg_cursors[slot].materialize_current(&mut lazy_scratch)?;
                    if let Some(next_cur) =
                        seg_cursors[slot].advance(self, ctx.tracker, &mut lazy_scratch)?
                    {
                        heap.push(Reverse(ForwardHeapItem {
                            cursor: next_cur,
                            source: ForwardSource::Segment(slot),
                        }));
                    }
                    ev
                }
            };
            let Some(ev) = ev_opt else {
                continue;
            };
            if !seen_seqs.insert(ev.sequence) {
                continue;
            }
            if let Some(as_of) = ctx.view.as_of_ingested
                && ev.event.ingested_at > as_of
            {
                continue;
            }
            if ctx.view.final_view
                && let Some(key) = &ev.event.key
                && let Some(res) = ctx.resolver.as_deref_mut()
                && !res.is_live_event(
                    self,
                    stream,
                    key,
                    ev.sequence,
                    &ev.event.kind,
                    ctx.tracker,
                )?
            {
                continue;
            }
            if after_events.len() < want {
                after_events.push(ev);
            } else {
                next_visible_cursor = Some(Cursor::of(&ev));
                break;
            }
        }
        Ok((after_events, next_visible_cursor))
    }

    fn init_after_heap(
        &self,
        ctx: &ContextWalkCtx<'_>,
        stream: &StreamId,
        hit_cursor: Cursor,
        hot_rows: &[StoredEvent],
        lazy_scratch: &mut LazyScratch,
    ) -> Result<
        (
            Vec<OpenSegForwardCursor>,
            BinaryHeap<Reverse<ForwardHeapItem>>,
        ),
        StorageError,
    > {
        let mut seg_entries: Vec<Arc<SegmentEntry>> = Vec::new();
        ctx.catalog
            .for_each_bucket_segment(stream_bucket(stream), |entry| {
                if entry.meta.latest_at < hit_cursor.at {
                    return true;
                }
                if let Some(as_of) = ctx.view.as_of_ingested
                    && entry.meta.earliest_ingested_at > as_of
                {
                    return true;
                }
                if entry.may_contain_source(&stream.source)
                    && entry.may_contain_stream(&stream.stream)
                {
                    seg_entries.push(Arc::clone(entry));
                }
                true
            });

        let mut seg_cursors: Vec<OpenSegForwardCursor> = Vec::with_capacity(seg_entries.len());
        let mut heap: BinaryHeap<Reverse<ForwardHeapItem>> = BinaryHeap::new();
        if let Some(first_hot) = hot_rows.first() {
            heap.push(Reverse(ForwardHeapItem {
                cursor: Cursor::of(first_hot),
                source: ForwardSource::Hot,
            }));
        }

        for entry in &seg_entries {
            ctx.tracker.check_deadline()?;
            let reader = self
                .open_segment(&entry.meta)
                .map_err(|err| to_storage_err("open forward context segment", err))?;
            let Some((stream_idx, page_range)) = reader.stream_page_range_for(stream) else {
                continue;
            };
            let mut cursor =
                OpenSegForwardCursor::new(entry.meta.seg_id, reader, stream_idx, page_range);
            if let Some(first_cur) =
                cursor.seek_after(self, hit_cursor, ctx.tracker, lazy_scratch)?
            {
                let seg_slot = seg_cursors.len();
                seg_cursors.push(cursor);
                heap.push(Reverse(ForwardHeapItem {
                    cursor: first_cur,
                    source: ForwardSource::Segment(seg_slot),
                }));
            }
        }
        Ok((seg_cursors, heap))
    }
}

fn single_hit_neighborhood(hit: &StoredEvent) -> RawHitNeighborhood {
    RawHitNeighborhood {
        hit_seq: hit.sequence,
        events: vec![hit.clone()],
        next_visible_cursor: None,
    }
}

fn collect_hot_after_rows(
    hot: &HotSnapshot,
    stream: &StreamId,
    hit_cursor: Cursor,
    tracker: &mut BudgetTracker,
) -> Result<Vec<StoredEvent>, StorageError> {
    let mut hot_rows: Vec<StoredEvent> = Vec::new();
    for page in &hot.pages {
        if !page.may_match_stream(stream) || page.max_at < hit_cursor.at {
            continue;
        }
        for (idx, ev) in page.events().iter().enumerate() {
            tracker.charge_hot_row()?;
            if !stream.holds(ev) {
                continue;
            }
            let seq = page.first_seq.plus(idx as u64);
            let c = Cursor {
                at: ev.at,
                sequence: seq,
            };
            if c > hit_cursor {
                hot_rows.push(StoredEvent {
                    sequence: seq,
                    event: ev.clone(),
                });
            }
        }
    }
    for chunk in &hot.tail.chunks {
        for (idx, ev) in chunk.events().iter().enumerate() {
            tracker.charge_hot_row()?;
            if !stream.holds(ev) {
                continue;
            }
            let seq = chunk.first_seq.plus(idx as u64);
            let c = Cursor {
                at: ev.at,
                sequence: seq,
            };
            if c > hit_cursor {
                hot_rows.push(StoredEvent {
                    sequence: seq,
                    event: ev.clone(),
                });
            }
        }
    }
    hot_rows.sort_by_key(Cursor::of);
    hot_rows.dedup_by_key(|ev| ev.sequence);
    Ok(hot_rows)
}

fn try_find_single_segment_for_stream(
    hot: &HotSnapshot,
    catalog: &LiveCatalog,
    stream: &StreamId,
    view: BiTemporalView,
) -> Option<Arc<SegmentEntry>> {
    if view.final_view || hot_may_hold_stream(hot, stream) {
        return None;
    }
    let mut found: Option<Arc<SegmentEntry>> = None;
    let mut multiple = false;
    catalog.for_each_bucket_segment(stream_bucket(stream), |entry| {
        if !entry.may_contain_source(&stream.source) || !entry.may_contain_stream(&stream.stream) {
            return true;
        }
        if found.is_some() {
            multiple = true;
            return false;
        }
        found = Some(Arc::clone(entry));
        true
    });
    if multiple {
        return None;
    }
    let entry = found?;
    if let Some(as_of) = view.as_of_ingested
        && entry.meta.latest_ingested_at > as_of
    {
        return None;
    }
    Some(entry)
}

fn hot_may_hold_stream(hot: &HotSnapshot, stream: &StreamId) -> bool {
    if hot.total_events == 0 {
        return false;
    }
    if hot.pages.iter().any(|p| p.may_match_stream(stream)) {
        return true;
    }
    hot.tail
        .chunks
        .iter()
        .any(|chunk| chunk.events().iter().any(|ev| stream.holds(ev)))
}

fn anchored_window_range(len: usize, first_hit: usize, rem: usize) -> Range<usize> {
    let take = len.min(rem);
    if first_hit < take {
        return 0..take;
    }
    let half_before = take.saturating_sub(1) / 2;
    let start = first_hit.saturating_sub(half_before).min(len - take);
    start..(start + take)
}

fn emit_merged_group(
    stream: &StreamId,
    mut group: MergedContextGroup,
    max_total_rows: usize,
    total_rows: &mut usize,
    out: &mut Vec<ContextWindow>,
) {
    let rem = max_total_rows.saturating_sub(*total_rows);
    if rem == 0 {
        return;
    }
    group.events.sort_by_key(Cursor::of);
    group.events.dedup_by_key(|ev| ev.sequence);
    let Some(first_hit) = group
        .events
        .iter()
        .position(|ev| group.hit_seqs.contains(&ev.sequence))
    else {
        return;
    };
    let events = if group.events.len() > rem {
        let range = anchored_window_range(group.events.len(), first_hit, rem);
        group.events.drain(range).collect()
    } else {
        group.events
    };
    let hit_indices: Vec<usize> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| group.hit_seqs.contains(&ev.sequence).then_some(idx))
        .collect();
    if hit_indices.is_empty() {
        return;
    }
    *total_rows = total_rows.saturating_add(events.len());
    out.push(ContextWindow {
        stream: stream.clone(),
        events,
        hit_indices,
    });
}
