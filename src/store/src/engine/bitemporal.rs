//! Bi-temporal `FINAL` resolution: current `FINAL` via overlays + `KeyFilterPage` and
//! historical `as_of_ingested` `FINAL` via column-projected `scan_bitemporal_keys`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kernel::{
    FilterError, FilterQuery, Key, Kind, Sequence, StorageError, StoredEvent, StoredEventRef,
    StreamId, Timestamp, stream_bucket,
};

use crate::index::{BlockBloomProbe, FastBuildHasher};
use crate::segment::{
    BitemporalKeyRow, BlockMeta, BlockReadHint, LazyBlock, LazyScratch, SegmentReader,
};

use super::catalog::{LiveCatalog, SegmentEntry};
use super::filter::{BudgetTracker, CompiledFilter};
use super::write::HotSnapshot;
use super::{SegmentWalkErr, StoreInner, hash_seg_u32, to_storage_err};

/// Maximum number of distinct `(stream, key)` pairs tracked during a single `FINAL` query.
pub(crate) const MAX_FINAL_TRACKED_KEYS: usize = 1_000_000;
const OVERLAY_POINT_LOOKUP_MAX: usize = 8;

type KeyBestMap = HashMap<Key, (Sequence, bool), FastBuildHasher>;
type WinnerMap = HashMap<(StreamId, Key), (Sequence, bool, WinnerLocation), FastBuildHasher>;

/// Cached per-query resolver for authoritative `(latest_seq, deleted)` per `(stream, key)`.
pub(super) struct FinalResolver {
    as_of: Option<Timestamp>,
    hot: HotSnapshot,
    catalog: Arc<LiveCatalog>,
    cache: HashMap<(StreamId, Key), (Sequence, bool), FastBuildHasher>,
}

struct KeyScanScratch<'a> {
    tracker: &'a mut BudgetTracker,
    lazy_scratch: LazyScratch,
    key_rows: Vec<BitemporalKeyRow>,
}

struct SegmentKeyScan<'a, 'b> {
    store: &'a StoreInner,
    entry: &'a SegmentEntry,
    reader: &'a SegmentReader,
    as_of: Option<Timestamp>,
    best: &'a mut KeyBestMap,
    scan: &'a mut KeyScanScratch<'b>,
}

struct HistoricalEmitCtx<'a> {
    store: &'a StoreInner,
    hot: &'a HotSnapshot,
    segments: &'a [Arc<SegmentEntry>],
    readers: &'a [Arc<SegmentReader>],
    limit: usize,
    tracker: &'a BudgetTracker,
    lazy_scratch: &'a mut LazyScratch,
}

#[derive(Clone, Copy)]
enum WinnerLocation {
    HotPage {
        page_idx: usize,
        row: usize,
    },
    HotTail {
        chunk_idx: usize,
        row: usize,
    },
    Segment {
        seg_idx: usize,
        block_id: u32,
        row: usize,
    },
}

struct HistoricalWinners {
    winners: WinnerMap,
    unkeyed: Vec<(Sequence, WinnerLocation)>,
    hot_seen_seqs: HashSet<Sequence, FastBuildHasher>,
}

impl FinalResolver {
    pub(super) fn from_snapshot(
        hot: HotSnapshot,
        catalog: Arc<LiveCatalog>,
        as_of: Option<Timestamp>,
    ) -> Self {
        Self {
            as_of,
            hot,
            catalog,
            cache: HashMap::with_hasher(FastBuildHasher),
        }
    }

    pub(super) fn is_live_event(
        &mut self,
        store: &StoreInner,
        stream: &StreamId,
        key: &Key,
        sequence: Sequence,
        kind: &Kind,
        tracker: &mut BudgetTracker,
    ) -> Result<bool, StorageError> {
        if kind.is_tombstone() {
            return Ok(false);
        }
        let lookup_key = (stream.clone(), key.clone());
        if let Some(&(latest_seq, deleted)) = self.cache.get(&lookup_key) {
            return Ok(latest_seq == sequence && !deleted);
        }
        self.resolve_stream_keys(store, stream, std::slice::from_ref(key), tracker)?;
        Ok(self
            .cache
            .get(&lookup_key)
            .is_some_and(|&(latest_seq, deleted)| latest_seq == sequence && !deleted))
    }

    pub(super) fn resolve_stream_keys(
        &mut self,
        store: &StoreInner,
        stream: &StreamId,
        keys: &[Key],
        tracker: &mut BudgetTracker,
    ) -> Result<(), StorageError> {
        let mut missing: Vec<Key> = Vec::new();
        let mut seen_missing: HashSet<Key, FastBuildHasher> = HashSet::with_hasher(FastBuildHasher);
        for key in keys {
            let pair = (stream.clone(), key.clone());
            if !self.cache.contains_key(&pair) && seen_missing.insert(key.clone()) {
                missing.push(key.clone());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        if self.cache.len().saturating_add(missing.len()) > MAX_FINAL_TRACKED_KEYS {
            return Err(FilterError::FinalKeyLimitExceeded {
                tracked_keys: self.cache.len().saturating_add(missing.len()),
                max_keys: MAX_FINAL_TRACKED_KEYS,
            }
            .into());
        }

        let mut best: KeyBestMap =
            HashMap::with_capacity_and_hasher(missing.len(), FastBuildHasher);
        self.scan_hot_for_keys(stream, &seen_missing, tracker, &mut best)?;

        let candidate_segs = self.collect_candidate_segments(stream);
        let mut scan = KeyScanScratch {
            tracker,
            lazy_scratch: LazyScratch::new(),
            key_rows: Vec::new(),
        };
        for entry in &candidate_segs {
            scan.tracker.check_deadline()?;
            self.scan_segment_for_keys(store, entry, stream, &missing, &mut best, &mut scan)?;
        }

        for key in missing {
            if let Some(&winner) = best.get(&key) {
                self.cache.insert((stream.clone(), key), winner);
            }
        }
        Ok(())
    }

    fn collect_candidate_segments(&self, stream: &StreamId) -> Vec<Arc<SegmentEntry>> {
        let mut segs: Vec<Arc<SegmentEntry>> = Vec::new();
        self.catalog
            .for_each_bucket_segment(stream_bucket(stream), |entry| {
                if let Some(as_of) = self.as_of
                    && entry.meta.earliest_ingested_at > as_of
                {
                    return true;
                }
                if entry.may_contain_source(&stream.source)
                    && entry.may_contain_stream(&stream.stream)
                {
                    segs.push(Arc::clone(entry));
                }
                true
            });
        segs.sort_unstable_by(|a, b| {
            b.meta
                .max_seq
                .cmp(&a.meta.max_seq)
                .then_with(|| b.meta.seg_id.cmp(&a.meta.seg_id))
        });
        segs
    }

    fn scan_hot_for_keys(
        &self,
        stream: &StreamId,
        wanted: &HashSet<Key, FastBuildHasher>,
        tracker: &mut BudgetTracker,
        best: &mut KeyBestMap,
    ) -> Result<(), StorageError> {
        for page in &self.hot.pages {
            if let Some(as_of) = self.as_of
                && page.min_ingested > as_of
            {
                continue;
            }
            if !page.has_keys || !page.may_match_stream(stream) {
                continue;
            }
            scan_hot_slice_for_keys(
                page.first_seq,
                page.events(),
                stream,
                self.as_of,
                wanted,
                tracker,
                best,
            )?;
        }
        for chunk in &self.hot.tail.chunks {
            scan_hot_slice_for_keys(
                chunk.first_seq,
                chunk.events(),
                stream,
                self.as_of,
                wanted,
                tracker,
                best,
            )?;
        }
        Ok(())
    }

    fn scan_segment_for_keys(
        &self,
        store: &StoreInner,
        entry: &SegmentEntry,
        stream: &StreamId,
        keys: &[Key],
        best: &mut KeyBestMap,
        scan: &mut KeyScanScratch<'_>,
    ) -> Result<(), StorageError> {
        let mut active: Vec<&Key> = keys
            .iter()
            .filter(|k| {
                entry.may_contain_key(k.as_bytes())
                    && best
                        .get(*k)
                        .is_none_or(|&(cur_seq, _)| entry.meta.max_seq > cur_seq)
            })
            .collect();
        if active.is_empty() {
            return Ok(());
        }

        let reader = store
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open bitemporal segment", err))?;
        let Some(stream_idx) = reader.stream_index(stream) else {
            return Ok(());
        };

        let overlays_valid = self
            .as_of
            .is_none_or(|as_of| entry.meta.latest_ingested_at <= as_of);
        if overlays_valid && reader.has_overlays() {
            scan.tracker.check_deadline()?;
            resolve_segment_overlays(&reader, stream, stream_idx, &mut active, best)?;
        }
        if active.is_empty() {
            return Ok(());
        }

        let mut seg_scan = SegmentKeyScan {
            store,
            entry,
            reader: &reader,
            as_of: self.as_of,
            best,
            scan,
        };
        scan_segment_key_pages(&mut seg_scan, stream, &active)
    }
}

fn scan_segment_key_pages(
    ctx: &mut SegmentKeyScan<'_, '_>,
    stream: &StreamId,
    active: &[&Key],
) -> Result<(), StorageError> {
    let probes: Vec<(&Key, BlockBloomProbe)> = active
        .iter()
        .map(|&k| (k, BlockBloomProbe::for_bytes(k.as_bytes())))
        .collect();
    let seg_id = ctx.entry.meta.seg_id;
    let max_seq = ctx.entry.meta.max_seq;
    let as_of = ctx.as_of;
    let store = ctx.store;
    let reader = ctx.reader;

    reader
        .for_each_stream_page_rev(stream, |page_idx, slot_start, blocks| {
            ctx.scan
                .tracker
                .check_deadline()
                .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
            if reader.page_key_filters_all_empty(page_idx) {
                return Ok::<bool, SegmentWalkErr>(true);
            }
            let filter_page = store
                .load_key_filter_page(seg_id, reader, page_idx)
                .map_err(|err| SegmentWalkErr::Storage(to_storage_err("load key filter", err)))?;
            let slot_end = slot_start + blocks.len();
            let mut block_mask = 0u128;
            for &(key, probe) in &probes {
                if ctx
                    .best
                    .get(key)
                    .is_some_and(|&(cur_seq, _)| max_seq <= cur_seq)
                {
                    continue;
                }
                block_mask |=
                    filter_page.probe_page_mask(key.as_bytes(), probe, slot_start, slot_end);
            }
            if block_mask == 0 {
                return Ok(true);
            }

            for (rel_idx, meta) in blocks.iter().enumerate().rev() {
                if ((block_mask >> rel_idx) & 1) == 0 {
                    continue;
                }
                if let Some(t_sys) = as_of
                    && meta.earliest_ingested_at > t_sys
                {
                    continue;
                }
                let mut wanted_bytes: HashSet<&[u8], FastBuildHasher> =
                    HashSet::with_hasher(FastBuildHasher);
                for &(key, _) in &probes {
                    if ctx
                        .best
                        .get(key)
                        .is_none_or(|&(cur_seq, _)| meta.max_seq > cur_seq)
                    {
                        wanted_bytes.insert(key.as_bytes());
                    }
                }
                if wanted_bytes.is_empty() {
                    continue;
                }
                scan_block_for_wanted_keys(ctx, meta, &wanted_bytes)?;
            }
            Ok(true)
        })
        .map_err(|err| err.into_storage("scan bitemporal segment keys"))?;
    Ok(())
}

fn scan_hot_slice_for_keys(
    first_seq: Sequence,
    events: &[kernel::Event],
    stream: &StreamId,
    as_of: Option<Timestamp>,
    wanted: &HashSet<Key, FastBuildHasher>,
    tracker: &mut BudgetTracker,
    best: &mut KeyBestMap,
) -> Result<(), StorageError> {
    for (idx, ev) in events.iter().enumerate() {
        tracker.charge_hot_row()?;
        if let Some(t_sys) = as_of
            && ev.ingested_at > t_sys
        {
            continue;
        }
        if !stream.holds(ev) {
            continue;
        }
        let Some(key) = &ev.key else {
            continue;
        };
        if !wanted.contains(key) {
            continue;
        }
        record_best(
            best,
            key,
            first_seq.plus(idx as u64),
            ev.kind.is_tombstone(),
        );
    }
    Ok(())
}

fn resolve_segment_overlays(
    reader: &SegmentReader,
    stream: &StreamId,
    stream_idx: u32,
    active: &mut Vec<&Key>,
    best: &mut KeyBestMap,
) -> Result<(), StorageError> {
    let mut resolved: HashSet<&[u8], FastBuildHasher> = HashSet::with_hasher(FastBuildHasher);
    if active.len() <= OVERLAY_POINT_LOOKUP_MAX {
        for &key in active.iter() {
            if let Some(ov) = reader
                .overlay_for(stream, key)
                .map_err(|err| to_storage_err("read segment overlay", err))?
            {
                record_best(best, key, ov.latest_seq, ov.deleted);
                resolved.insert(key.as_bytes());
            }
        }
    } else {
        let all_overlays = reader
            .read_all_overlays()
            .map_err(|err| to_storage_err("read segment overlays", err))?;
        if let Some(stream_ov) = all_overlays.get(&stream_idx) {
            for &key in active.iter() {
                if let Ok(pos) = stream_ov.binary_search_by(|(k, _)| k.cmp(key)) {
                    let ov = stream_ov[pos].1;
                    record_best(best, key, ov.latest_seq, ov.deleted);
                    resolved.insert(key.as_bytes());
                }
            }
        }
    }
    if !resolved.is_empty() {
        active.retain(|k| !resolved.contains(k.as_bytes()));
    }
    Ok(())
}

fn scan_block_for_wanted_keys(
    ctx: &mut SegmentKeyScan<'_, '_>,
    meta: &BlockMeta,
    wanted_bytes: &HashSet<&[u8], FastBuildHasher>,
) -> Result<(), SegmentWalkErr> {
    ctx.scan
        .tracker
        .charge_block(u64::from(meta.event_count))
        .map_err(|err| SegmentWalkErr::Storage(err.into()))?;
    let seg_id = ctx.entry.meta.seg_id;
    let key = (seg_id, meta.block_id);
    let hash = hash_seg_u32(seg_id, meta.block_id);
    if let Some(cached_entry) = ctx.store.read.blocks.get(key, hash)
        && let Some(block) = cached_entry.as_block()
    {
        let as_of_ms = ctx.as_of.map(Timestamp::as_millis);
        for row in 0..block.len() {
            let Some(k_str) = block.key_str_at(row) else {
                continue;
            };
            if !wanted_bytes.contains(k_str.as_bytes()) {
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
            let Some(seq) = block.sequence_at(row) else {
                continue;
            };
            let Some((kind, _)) = block.kind_at(row) else {
                continue;
            };
            if let Ok(parsed_key) = Key::try_from(k_str) {
                record_best(ctx.best, &parsed_key, seq, kind.is_tombstone());
            }
        }
        return Ok(());
    }

    let mut lazy = LazyBlock::open_with_scratch(
        ctx.reader,
        meta,
        BlockReadHint::MetadataPrefix,
        &mut ctx.scan.lazy_scratch,
    )?;
    ctx.scan.key_rows.clear();
    lazy.scan_bitemporal_keys(ctx.as_of, Some(wanted_bytes), &mut ctx.scan.key_rows, None)?;
    for item in &ctx.scan.key_rows {
        record_best(ctx.best, &item.key, item.sequence, item.deleted);
    }
    Ok(())
}

#[inline]
fn record_best(best: &mut KeyBestMap, key: &Key, seq: Sequence, deleted: bool) {
    best.entry(key.clone())
        .and_modify(|cur| {
            if seq >= cur.0 {
                *cur = (seq, deleted);
            }
        })
        .or_insert((seq, deleted));
}

/// Executes a `FilterQuery` with `view.final_view == true` over a single shared `(hot, catalog)`
/// snapshot and `BudgetTracker`.
pub(super) fn visit_bitemporal_filter_with_snapshot(
    store: &StoreInner,
    hot: &HotSnapshot,
    catalog: &Arc<LiveCatalog>,
    query: &FilterQuery,
    tracker: &mut BudgetTracker,
    visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
) -> Result<(), StorageError> {
    if query.filter.is_none()
        && query.allowed_sources.is_none()
        && let Some(as_of) = query.view.as_of_ingested
    {
        return visit_historical_unfiltered_final(
            store, hot, catalog, query, as_of, tracker, visit,
        );
    }

    let effective_compiled = CompiledFilter::compile_with_guards(
        query.filter.as_ref(),
        query.allowed_sources.as_deref(),
        query.view.as_of_ingested,
    )?;

    let limit = if query.limit == 0 {
        usize::MAX
    } else {
        query.limit
    };
    let flush_batch_size = limit.clamp(32, 1_024);
    let mut resolver = FinalResolver::from_snapshot(
        Arc::clone(hot),
        Arc::clone(catalog),
        query.view.as_of_ingested,
    );
    let mut pending_keyed: Vec<StoredEvent> = Vec::with_capacity(flush_batch_size);
    let mut emitted = 0usize;
    let mut stopped = false;

    store.visit_filter_raw_with_snapshot(
        hot,
        catalog,
        effective_compiled.as_ref(),
        0,
        tracker,
        &mut |ev_ref, tr| {
            if stopped || emitted >= limit {
                return Ok(false);
            }
            if ev_ref.key.is_none() {
                if !pending_keyed.is_empty()
                    && !flush_keyed_candidates(
                        store,
                        &mut resolver,
                        &mut pending_keyed,
                        limit,
                        &mut emitted,
                        tr,
                        visit,
                    )?
                {
                    stopped = true;
                    return Ok(false);
                }
                emitted += 1;
                if !visit(ev_ref) || emitted >= limit {
                    stopped = true;
                    return Ok(false);
                }
                return Ok(true);
            }
            if ev_ref.kind.is_tombstone() {
                return Ok(true);
            }
            pending_keyed.push(ev_ref.to_owned());
            if pending_keyed.len() >= flush_batch_size
                && !flush_keyed_candidates(
                    store,
                    &mut resolver,
                    &mut pending_keyed,
                    limit,
                    &mut emitted,
                    tr,
                    visit,
                )?
            {
                stopped = true;
                return Ok(false);
            }
            Ok(true)
        },
    )?;

    if !stopped && !pending_keyed.is_empty() && emitted < limit {
        let _ = flush_keyed_candidates(
            store,
            &mut resolver,
            &mut pending_keyed,
            limit,
            &mut emitted,
            tracker,
            visit,
        )?;
    }
    Ok(())
}

fn flush_keyed_candidates(
    store: &StoreInner,
    resolver: &mut FinalResolver,
    pending: &mut Vec<StoredEvent>,
    limit: usize,
    emitted: &mut usize,
    tracker: &mut BudgetTracker,
    visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
) -> Result<bool, StorageError> {
    let mut keys_by_stream: HashMap<StreamId, Vec<Key>, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    for stored in pending.iter() {
        if let Some(key) = &stored.event.key {
            keys_by_stream
                .entry(StreamId::of(&stored.event))
                .or_default()
                .push(key.clone());
        }
    }
    for (sid, keys) in &keys_by_stream {
        resolver.resolve_stream_keys(store, sid, keys, tracker)?;
    }
    for stored in pending.drain(..) {
        let Some(key) = &stored.event.key else {
            continue;
        };
        let sid = StreamId::of(&stored.event);
        if resolver.is_live_event(
            store,
            &sid,
            key,
            stored.sequence,
            &stored.event.kind,
            tracker,
        )? {
            *emitted += 1;
            if !visit(stored.as_ref()) || *emitted >= limit {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Two-phase unfiltered historical `as_of_ingested` `FINAL` scanner that resolves winning
/// non-deleted keys reading only `Keys`/`Kinds`/`Sequences`/`IngestedTimes` and defers
/// `Text`/`Rest` strictly to winning non-deleted rows.
fn visit_historical_unfiltered_final(
    store: &StoreInner,
    hot: &HotSnapshot,
    catalog: &LiveCatalog,
    query: &FilterQuery,
    as_of: Timestamp,
    tracker: &mut BudgetTracker,
    visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
) -> Result<(), StorageError> {
    let limit = if query.limit == 0 {
        usize::MAX
    } else {
        query.limit
    };
    let mut segments: Vec<Arc<SegmentEntry>> = Vec::new();
    catalog.for_each_segment(|entry| {
        if entry.meta.earliest_ingested_at <= as_of {
            segments.push(Arc::clone(entry));
        }
        true
    });
    segments.sort_unstable_by(|a, b| {
        b.meta
            .max_seq
            .cmp(&a.meta.max_seq)
            .then_with(|| b.meta.seg_id.cmp(&a.meta.seg_id))
    });

    let mut acc = HistoricalWinners {
        winners: HashMap::with_hasher(FastBuildHasher),
        unkeyed: Vec::new(),
        hot_seen_seqs: HashSet::with_hasher(FastBuildHasher),
    };
    collect_historical_hot_winners(hot, as_of, tracker, &mut acc)?;

    let mut lazy_scratch = LazyScratch::new();
    let readers = collect_historical_segment_winners(
        store,
        &segments,
        hot.min_seq,
        as_of,
        tracker,
        &mut lazy_scratch,
        &mut acc,
    )?;

    let mut emit_ctx = HistoricalEmitCtx {
        store,
        hot,
        segments: &segments,
        readers: &readers,
        limit,
        tracker,
        lazy_scratch: &mut lazy_scratch,
    };
    emit_historical_winners(&mut emit_ctx, acc, visit)
}

fn collect_historical_hot_winners(
    hot: &HotSnapshot,
    as_of: Timestamp,
    tracker: &mut BudgetTracker,
    acc: &mut HistoricalWinners,
) -> Result<(), StorageError> {
    for (page_idx, page) in hot.pages.iter().enumerate() {
        if page.min_ingested > as_of {
            continue;
        }
        for (row, ev) in page.events().iter().enumerate() {
            tracker.charge_hot_row()?;
            if ev.ingested_at > as_of {
                continue;
            }
            let seq = page.first_seq.plus(row as u64);
            acc.hot_seen_seqs.insert(seq);
            let loc = WinnerLocation::HotPage { page_idx, row };
            if let Some(key) = &ev.key {
                insert_historical_winner(
                    &mut acc.winners,
                    StreamId::of(ev),
                    key.clone(),
                    seq,
                    ev.kind.is_tombstone(),
                    loc,
                )?;
            } else {
                acc.unkeyed.push((seq, loc));
            }
        }
    }
    for (chunk_idx, chunk) in hot.tail.chunks.iter().enumerate() {
        for (row, ev) in chunk.events().iter().enumerate() {
            tracker.charge_hot_row()?;
            if ev.ingested_at > as_of {
                continue;
            }
            let seq = chunk.first_seq.plus(row as u64);
            acc.hot_seen_seqs.insert(seq);
            let loc = WinnerLocation::HotTail { chunk_idx, row };
            if let Some(key) = &ev.key {
                insert_historical_winner(
                    &mut acc.winners,
                    StreamId::of(ev),
                    key.clone(),
                    seq,
                    ev.kind.is_tombstone(),
                    loc,
                )?;
            } else {
                acc.unkeyed.push((seq, loc));
            }
        }
    }
    Ok(())
}

fn collect_historical_segment_winners(
    store: &StoreInner,
    segments: &[Arc<SegmentEntry>],
    hot_min_seq: Option<Sequence>,
    as_of: Timestamp,
    tracker: &mut BudgetTracker,
    lazy_scratch: &mut LazyScratch,
    acc: &mut HistoricalWinners,
) -> Result<Vec<Arc<SegmentReader>>, StorageError> {
    let mut readers = Vec::with_capacity(segments.len());
    let mut key_rows = Vec::new();
    let mut block_unkeyed = Vec::new();

    for (seg_idx, entry) in segments.iter().enumerate() {
        tracker.check_deadline()?;
        let reader = store
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open historical segment", err))?;
        let check_overlap = hot_min_seq
            .is_some_and(|hmin| entry.meta.max_seq >= hmin && !acc.hot_seen_seqs.is_empty());

        let blocks = reader
            .all_blocks()
            .map_err(|err| to_storage_err("list historical blocks", err))?;
        for meta in &blocks {
            if meta.earliest_ingested_at > as_of {
                continue;
            }
            tracker.charge_block(u64::from(meta.event_count))?;
            let Some(sid) = reader.stream_at(meta.stream_idx) else {
                continue;
            };
            let mut lazy = LazyBlock::open_with_scratch(
                &reader,
                meta,
                BlockReadHint::MetadataPrefix,
                lazy_scratch,
            )
            .map_err(|err| to_storage_err("open historical lazy block", err))?;
            key_rows.clear();
            block_unkeyed.clear();
            lazy.scan_bitemporal_keys(Some(as_of), None, &mut key_rows, Some(&mut block_unkeyed))
                .map_err(|err| to_storage_err("scan historical keys", err))?;

            for item in &key_rows {
                if check_overlap && acc.hot_seen_seqs.contains(&item.sequence) {
                    continue;
                }
                insert_historical_winner(
                    &mut acc.winners,
                    sid.clone(),
                    item.key.clone(),
                    item.sequence,
                    item.deleted,
                    WinnerLocation::Segment {
                        seg_idx,
                        block_id: meta.block_id,
                        row: item.row,
                    },
                )?;
            }
            for &(row, seq) in &block_unkeyed {
                if check_overlap && acc.hot_seen_seqs.contains(&seq) {
                    continue;
                }
                acc.unkeyed.push((
                    seq,
                    WinnerLocation::Segment {
                        seg_idx,
                        block_id: meta.block_id,
                        row,
                    },
                ));
            }
        }
        readers.push(reader);
    }
    Ok(readers)
}

fn emit_historical_winners(
    ctx: &mut HistoricalEmitCtx<'_>,
    acc: HistoricalWinners,
    visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
) -> Result<(), StorageError> {
    let mut to_emit: Vec<(Sequence, WinnerLocation)> =
        Vec::with_capacity(acc.winners.len() + acc.unkeyed.len());
    for (_, (seq, deleted, loc)) in acc.winners {
        if !deleted {
            to_emit.push((seq, loc));
        }
    }
    to_emit.extend(acc.unkeyed);
    to_emit.sort_unstable_by(|a, b| b.0.cmp(&a.0));

    let mut emitted = 0usize;
    let mut seg_rows_buf = Vec::new();
    let mut payload_buf = Vec::new();
    for (seq, loc) in to_emit {
        if emitted >= ctx.limit {
            break;
        }
        ctx.tracker.check_deadline()?;
        match loc {
            WinnerLocation::HotPage { page_idx, row } => {
                if let Some(ev) = ctx
                    .hot
                    .pages
                    .get(page_idx)
                    .and_then(|p| p.events().get(row))
                {
                    emitted += 1;
                    if !visit(StoredEventRef::from_parts(seq, ev)) {
                        break;
                    }
                }
            }
            WinnerLocation::HotTail { chunk_idx, row } => {
                if let Some(ev) = ctx
                    .hot
                    .tail
                    .chunks
                    .get(chunk_idx)
                    .and_then(|c| c.events().get(row))
                {
                    emitted += 1;
                    if !visit(StoredEventRef::from_parts(seq, ev)) {
                        break;
                    }
                }
            }
            WinnerLocation::Segment {
                seg_idx,
                block_id,
                row,
            } => {
                let seg_id = ctx.segments[seg_idx].meta.seg_id;
                let key = (seg_id, block_id);
                let hash = hash_seg_u32(seg_id, block_id);
                if let Some(cached) = ctx.store.read.blocks.get(key, hash)
                    && let Some(block) = cached.as_block()
                    && let Some(ev_ref) = block.row_ref(row, &mut payload_buf)
                {
                    emitted += 1;
                    if !visit(ev_ref) {
                        break;
                    }
                    continue;
                }
                let reader = &ctx.readers[seg_idx];
                let Some(meta) = reader
                    .block_meta_by_id(block_id)
                    .map_err(|err| to_storage_err("read winning block meta", err))?
                else {
                    continue;
                };
                let lazy = LazyBlock::open_with_scratch(
                    reader,
                    &meta,
                    BlockReadHint::MetadataPrefix,
                    ctx.lazy_scratch,
                )
                .map_err(|err| to_storage_err("open winning block", err))?;
                seg_rows_buf.clear();
                lazy.decode_selected_rows(&[row], &mut seg_rows_buf)
                    .map_err(|err| to_storage_err("decode winning row", err))?;
                if let Some(stored) = seg_rows_buf.first() {
                    emitted += 1;
                    if !visit(stored.as_ref()) {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn insert_historical_winner(
    winners: &mut WinnerMap,
    stream: StreamId,
    key: Key,
    seq: Sequence,
    deleted: bool,
    loc: WinnerLocation,
) -> Result<(), StorageError> {
    let map_key = (stream, key);
    if let Some(cur) = winners.get_mut(&map_key) {
        if seq >= cur.0 {
            *cur = (seq, deleted, loc);
        }
        return Ok(());
    }
    if winners.len() >= MAX_FINAL_TRACKED_KEYS {
        return Err(FilterError::FinalKeyLimitExceeded {
            tracked_keys: winners.len().saturating_add(1),
            max_keys: MAX_FINAL_TRACKED_KEYS,
        }
        .into());
    }
    winners.insert(map_key, (seq, deleted, loc));
    Ok(())
}
