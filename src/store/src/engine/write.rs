//! Write path: WAL buffer management, group-commit batching, and parallel WAL sealing.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use kernel::{
    Event, FileHash, InstanceName, JournalWriter, Key, Payload, Query, Sequence, Shape,
    StorageError, StoredEvent, StreamId, Timestamp,
};
use parking_lot::{Condvar, Mutex};

use crate::index::{Bloom128, Bloom256, Bloom2048, hash_i64_u64, stream_bucket_parts};
use crate::manifest::{PackId, SegmentId, SegmentLevel, SegmentMeta};
use crate::pool::segment_pool;
use crate::segment::{
    OwnedWriteOptions, SegmentFilter, SegmentSummary, write_segment_from_wal_chunks,
    write_segment_from_wal_chunks_staged,
};
use crate::wal::{
    FRAME_BATCH_META_BYTES, MAX_FRAME_BYTES, PreEncodedChunk, StandbyWal, pre_encode_events,
    sync_dir,
};

use super::compact::{meta_from_summary, resolve_compaction_workers, split_worker_budget};
use super::filter::PruneNode;
use super::{LocalWriteHandle, Store, StoreError, StoreInner, segment_rel_path, to_storage_err};

pub(super) const MAX_GROUP_COMMIT_BYTES: usize = 16 << 20;
const MAX_LEADER_DRAIN_ROUNDS: usize = 32;
pub(super) const HOT_PAGE_EVENTS: usize = 512;
const HOT_TAIL_MAX_CHUNKS: usize = 16;
const HOT_SLAB_PAYLOAD_MAX: usize = 4_096;
const HOT_EVENT_HEAP_OVERHEAD_BYTES: usize = 64;

type SealableWal = (u64, PathBuf, Arc<WalFrozen>);

struct BuiltSeal {
    wal_id: u64,
    wal_path: PathBuf,
    seg_id: SegmentId,
    abs_path: PathBuf,
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
    referenced_file_hashes: Vec<FileHash>,
}

struct SealJob {
    wal_id: u64,
    wal_path: PathBuf,
    frozen: Arc<WalFrozen>,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
}

#[derive(Clone)]
enum WalChunkEvents {
    Vec(Arc<Vec<Event>>),
    Page(Arc<HotPage>),
}

#[derive(Clone)]
pub(crate) struct WalChunk {
    pub first_seq: Sequence,
    events: WalChunkEvents,
}

pub(crate) struct WalFrozen {
    pub chunks: Vec<WalChunk>,
    pub total_events: usize,
}

pub(super) enum HotPageRows {
    Slice {
        events: Arc<Vec<Event>>,
        start: usize,
        len: usize,
    },
    Owned(Box<[Event]>),
}

pub(super) struct HotTextIndex {
    pub(super) slab: Arc<Vec<u8>>,
    pub(super) offsets: Box<[u32]>,
}

pub(super) struct HotSenderIndex {
    pub(super) bloom: Bloom2048,
    pub(super) entries: Box<[(i64, u16)]>,
}

pub(super) struct HotPage {
    pub(super) wal_id: u64,
    pub(super) first_seq: Sequence,
    pub(super) last_seq: Sequence,
    pub(super) min_at: Timestamp,
    pub(super) max_at: Timestamp,
    pub(super) min_ingested: Timestamp,
    pub(super) max_ingested: Timestamp,
    pub(super) source_bloom: Bloom128,
    pub(super) stream_bloom: Bloom128,
    pub(super) kind_bloom: Bloom128,
    pub(super) key_bloom: Bloom256,
    pub(super) has_keys: bool,
    pub(super) has_parents: bool,
    pub(super) approx_bytes: u64,
    pub(super) rows: HotPageRows,
    shared_slab: Option<Arc<Vec<u8>>>,
    text_index: OnceLock<Option<HotTextIndex>>,
    sender_index: OnceLock<HotSenderIndex>,
}

#[derive(Clone)]
pub(super) struct HotWalMeta {
    pub(super) wal_id: u64,
    pub(super) path: PathBuf,
    pub(super) event_count: usize,
}

#[derive(Clone, Default)]
pub(super) struct ActiveHotTail {
    pub(super) wal_id: Option<u64>,
    pub(super) chunks: Box<[WalChunk]>,
    pub(super) event_count: usize,
}

#[derive(Default)]
pub(super) struct HotState {
    pub(super) pages: Box<[Arc<HotPage>]>,
    pub(super) tail: ActiveHotTail,
    pub(super) wals: Box<[HotWalMeta]>,
    pub(crate) min_seq: Option<Sequence>,
    pub(super) max_seq: Option<Sequence>,
    pub(super) total_events: usize,
    pub(super) total_bytes: u64,
}

pub(super) type HotSnapshot = Arc<HotState>;

struct PendingEntry {
    pre_encoded: PreEncodedChunk,
    events: Arc<Vec<Event>>,
}

enum RoundOutcome {
    Pending,
    Committed(Result<Sequence, String>),
    Handoff(Vec<Option<PendingEntry>>),
}

struct RoundCompletion {
    state: Mutex<RoundOutcome>,
    cv: Condvar,
}

pub(super) struct PendingRound {
    entries: Vec<PendingEntry>,
    wire_bytes: usize,
    total_events: u64,
    completion: Arc<RoundCompletion>,
}

#[derive(Default)]
pub(super) struct StandbyState {
    pub(super) ready: Option<StandbyWal>,
    pub(super) worker: Option<std::thread::JoinHandle<()>>,
    pub(super) inflight: bool,
}

#[derive(Default)]
pub(super) struct GroupCommitQueue {
    pub(super) leader_active: bool,
    rounds: VecDeque<PendingRound>,
}

struct LeaderGuard<'a> {
    queue: &'a Mutex<GroupCommitQueue>,
    active: bool,
}

struct DrainedRoundGuard {
    completion: Option<Arc<RoundCompletion>>,
}

impl RoundCompletion {
    fn new() -> Self {
        Self {
            state: Mutex::new(RoundOutcome::Pending),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: RoundOutcome) {
        let mut state = self.state.lock();
        if matches!(*state, RoundOutcome::Pending) {
            *state = outcome;
            self.cv.notify_all();
        }
    }
}

impl GroupCommitQueue {
    #[cfg(test)]
    pub(super) fn queued_waiters(&self) -> usize {
        self.rounds.iter().map(|round| round.entries.len()).sum()
    }

    fn enqueue_waiter(
        &mut self,
        entry: PendingEntry,
        max_batch_bytes: usize,
    ) -> Option<(Arc<RoundCompletion>, usize, u64)> {
        let entry_bytes = entry.pre_encoded.bytes.len();
        let entry_events = u64::from(entry.pre_encoded.event_count);
        let fits_back = self.rounds.back().is_some_and(|back| {
            back.wire_bytes.saturating_add(entry_bytes) <= max_batch_bytes
                && u32::try_from(back.total_events.saturating_add(entry_events)).is_ok()
        });
        if !fits_back {
            self.rounds.push_back(PendingRound {
                entries: Vec::new(),
                wire_bytes: FRAME_BATCH_META_BYTES,
                total_events: 0,
                completion: Arc::new(RoundCompletion::new()),
            });
        }
        let round = self.rounds.back_mut()?;
        let slot_idx = round.entries.len();
        let offset = round.total_events;
        round.wire_bytes = round.wire_bytes.saturating_add(entry_bytes);
        round.total_events = round.total_events.saturating_add(entry_events);
        round.entries.push(entry);
        Some((Arc::clone(&round.completion), slot_idx, offset))
    }
}

impl DrainedRoundGuard {
    fn complete(mut self, result: Result<Sequence, String>) {
        if let Some(completion) = self.completion.take() {
            completion.complete(RoundOutcome::Committed(result));
        }
    }
}

impl WalChunk {
    pub(crate) fn from_arc(first_seq: Sequence, events: Arc<Vec<Event>>) -> Self {
        Self {
            first_seq,
            events: WalChunkEvents::Vec(events),
        }
    }

    fn from_page(page: Arc<HotPage>) -> Self {
        Self {
            first_seq: page.first_seq,
            events: WalChunkEvents::Page(page),
        }
    }

    #[inline]
    pub(crate) fn events(&self) -> &[Event] {
        match &self.events {
            WalChunkEvents::Vec(arc) => arc.as_slice(),
            WalChunkEvents::Page(page) => page.events(),
        }
    }

    pub(crate) fn into_stored_events(self, out: &mut Vec<StoredEvent>) {
        let first = self.first_seq;
        match self.events {
            WalChunkEvents::Vec(arc) => match Arc::try_unwrap(arc) {
                Ok(vec) => {
                    out.reserve(vec.len());
                    for (offset, event) in vec.into_iter().enumerate() {
                        out.push(StoredEvent {
                            sequence: first.plus(offset as u64),
                            event,
                        });
                    }
                }
                Err(shared) => {
                    out.reserve(shared.len());
                    for (offset, event) in shared.iter().enumerate() {
                        out.push(StoredEvent {
                            sequence: first.plus(offset as u64),
                            event: event.clone(),
                        });
                    }
                }
            },
            WalChunkEvents::Page(page) => {
                let slice = page.events();
                out.reserve(slice.len());
                for (offset, event) in slice.iter().enumerate() {
                    out.push(StoredEvent {
                        sequence: first.plus(offset as u64),
                        event: event.clone(),
                    });
                }
            }
        }
    }
}

impl HotPageRows {
    #[inline]
    pub(super) fn as_slice(&self) -> &[Event] {
        match self {
            Self::Slice { events, start, len } => {
                events.get(*start..(*start + *len)).unwrap_or(&[])
            }
            Self::Owned(events) => events.as_ref(),
        }
    }
}

impl HotPage {
    pub(super) fn from_rows(
        wal_id: u64,
        first_seq: Sequence,
        mut rows: HotPageRows,
    ) -> Option<Arc<Self>> {
        let shared_slab = pack_owned_page_slab(&mut rows);
        let slice = rows.as_slice();
        let last_off = slice.len().checked_sub(1)?;
        let first_ev = &slice[0];
        let last_seq = first_seq.plus(last_off as u64);

        let mut min_at = first_ev.at;
        let mut max_at = first_ev.at;
        let mut min_ingested = first_ev.ingested_at;
        let mut max_ingested = first_ev.ingested_at;
        let mut source_bloom = Bloom128::default();
        let mut stream_bloom = Bloom128::default();
        let mut kind_bloom = Bloom128::default();
        let mut key_bloom = Bloom256::default();
        let mut has_keys = false;
        let mut has_parents = false;
        let mut approx_bytes = 0u64;

        for ev in slice {
            min_at = min_at.min(ev.at);
            max_at = max_at.max(ev.at);
            min_ingested = min_ingested.min(ev.ingested_at);
            max_ingested = max_ingested.max(ev.ingested_at);
            source_bloom.insert_bytes(ev.source.as_bytes());
            stream_bloom.insert_bytes(ev.stream.as_bytes());
            kind_bloom.insert_bytes(ev.kind.as_bytes());
            approx_bytes = approx_bytes.saturating_add(event_approx_bytes(ev));
            if let Some(key) = &ev.key {
                has_keys = true;
                key_bloom.insert_bytes(key.as_bytes());
            }
            if ev.parent.is_some() {
                has_parents = true;
            }
        }

        Some(Arc::new(Self {
            wal_id,
            first_seq,
            last_seq,
            min_at,
            max_at,
            min_ingested,
            max_ingested,
            source_bloom,
            stream_bloom,
            kind_bloom,
            key_bloom,
            has_keys,
            has_parents,
            approx_bytes,
            rows,
            shared_slab,
            text_index: OnceLock::new(),
            sender_index: OnceLock::new(),
        }))
    }

    #[inline]
    pub(super) fn events(&self) -> &[Event] {
        self.rows.as_slice()
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.rows.as_slice().len()
    }

    pub(super) fn text_index(&self) -> Option<&HotTextIndex> {
        self.text_index
            .get_or_init(|| {
                let slab = Arc::clone(self.shared_slab.as_ref()?);
                let events = self.events();
                let mut offsets = Vec::with_capacity(events.len() + 1);
                let mut pos = 0u32;
                offsets.push(0u32);
                for ev in events {
                    let len = u32::try_from(ev.payload.as_slice().len()).ok()?;
                    pos = pos.checked_add(len)?;
                    offsets.push(pos);
                }
                if pos as usize != slab.len() {
                    return None;
                }
                Some(HotTextIndex {
                    slab,
                    offsets: offsets.into_boxed_slice(),
                })
            })
            .as_ref()
    }

    pub(super) fn sender_index(&self, shapes: &[Arc<dyn Shape>]) -> &HotSenderIndex {
        self.sender_index.get_or_init(|| {
            if !shapes.iter().any(|shape| shape.has_sender_extractor()) {
                return HotSenderIndex {
                    bloom: Bloom2048::default(),
                    entries: Box::new([]),
                };
            }
            let mut bloom = Bloom2048::default();
            let mut entries = Vec::new();
            let mut cached: Option<(&[u8], u16, Option<usize>)> = None;
            for (row_idx, ev) in self.events().iter().enumerate() {
                let Ok(row_u16) = u16::try_from(row_idx) else {
                    break;
                };
                let kind_bytes = ev.kind.as_bytes();
                let shape_idx = match cached {
                    Some((prev_kind, prev_ver, idx))
                        if prev_ver == ev.version && prev_kind == kind_bytes =>
                    {
                        idx
                    }
                    _ => {
                        let found = shapes
                            .iter()
                            .position(|shape| shape.kind().matches(&ev.kind, ev.version));
                        cached = Some((kind_bytes, ev.version, found));
                        found
                    }
                };
                let Some(idx) = shape_idx else {
                    continue;
                };
                let shape = &shapes[idx];
                if !shape.has_sender_extractor() {
                    continue;
                }
                if let Some(sender) = shape.extract_sender(ev.payload.as_slice()) {
                    bloom.insert_u64(hash_i64_u64(sender));
                    entries.push((sender, row_u16));
                }
            }
            entries.sort_unstable();
            HotSenderIndex {
                bloom,
                entries: entries.into_boxed_slice(),
            }
        })
    }

    pub(super) fn matching_sender_rows<'a>(
        &'a self,
        target: i64,
        shapes: &[Arc<dyn Shape>],
    ) -> Option<&'a [(i64, u16)]> {
        let index = self.sender_index(shapes);
        if !index.bloom.might_contain_u64(hash_i64_u64(target)) {
            return None;
        }
        let start = index
            .entries
            .partition_point(|&(sender, _)| sender < target);
        let rest = index.entries.get(start..)?;
        let len = rest.partition_point(|&(sender, _)| sender == target);
        if len == 0 {
            return None;
        }
        rest.get(..len)
    }

    #[inline]
    pub(super) fn may_match_source(&self, source: &InstanceName) -> bool {
        self.source_bloom.might_contain_bytes(source.as_bytes())
    }

    #[inline]
    pub(super) fn may_match_stream(&self, stream: &StreamId) -> bool {
        self.source_bloom
            .might_contain_bytes(stream.source.as_bytes())
            && self
                .stream_bloom
                .might_contain_bytes(stream.stream.as_bytes())
    }

    #[inline]
    pub(super) fn may_match_stream_key(&self, stream: &StreamId, key: &Key) -> bool {
        self.has_keys
            && self.may_match_stream(stream)
            && self.key_bloom.might_contain_bytes(key.as_bytes())
    }

    pub(super) fn may_match_any_key(&self, keys: &HashSet<Key>) -> bool {
        self.has_keys
            && keys
                .iter()
                .any(|key| self.key_bloom.might_contain_bytes(key.as_bytes()))
    }

    pub(super) fn may_match_query(&self, query: &Query) -> bool {
        if let Some(since) = query.since
            && self.max_at < since
        {
            return false;
        }
        if let Some(until) = query.until
            && self.min_at > until
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && self.max_ingested < since
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && self.min_ingested > until
        {
            return false;
        }
        if let Some(source) = &query.source
            && !self.source_bloom.might_contain_bytes(source.as_bytes())
        {
            return false;
        }
        if let Some(stream) = &query.stream
            && !self.may_match_stream(stream)
        {
            return false;
        }
        if let Some(kind) = &query.kind
            && !self.kind_bloom.might_contain_bytes(kind.as_bytes())
        {
            return false;
        }
        if query.parent.is_some() && !self.has_parents {
            return false;
        }
        true
    }

    /// Evaluates a positive [`PruneNode`] against this hot WAL page's bloom and time summaries.
    pub(super) fn may_match_prune(&self, plan: &PruneNode) -> bool {
        match plan {
            PruneNode::All | PruneNode::Sender { .. } | PruneNode::TextTerms { .. } => true,
            PruneNode::None => false,
            PruneNode::And(items) => items.iter().all(|item| self.may_match_prune(item)),
            PruneNode::Or(items) => items.iter().any(|item| self.may_match_prune(item)),
            PruneNode::Source(source) | PruneNode::StreamPrefix { source, .. } => {
                self.source_bloom.might_contain_bytes(source.as_bytes())
            }
            PruneNode::Stream(stream) => self.may_match_stream(stream),
            PruneNode::Kind(kind) => self.kind_bloom.might_contain_bytes(kind.as_bytes()),
            PruneNode::Parent { .. } => self.has_parents,
            PruneNode::TimeRange { since, until } => {
                since.is_none_or(|s| self.max_at >= s) && until.is_none_or(|u| self.min_at <= u)
            }
            PruneNode::IngestedRange { since, until, .. } => {
                since.is_none_or(|s| self.max_ingested >= s)
                    && until.is_none_or(|u| self.min_ingested <= u)
            }
        }
    }
}

impl HotState {
    pub(super) fn build(
        pages: Vec<Arc<HotPage>>,
        tail: ActiveHotTail,
        wals: Vec<HotWalMeta>,
    ) -> Self {
        let mut min_seq: Option<Sequence> = None;
        let mut max_seq: Option<Sequence> = None;
        let mut total_events = 0usize;
        let mut total_bytes = 0u64;
        for page in &pages {
            total_events = total_events.saturating_add(page.len());
            total_bytes = total_bytes.saturating_add(page.approx_bytes);
            min_seq = Some(min_seq.map_or(page.first_seq, |m| m.min(page.first_seq)));
            max_seq = Some(max_seq.map_or(page.last_seq, |m| m.max(page.last_seq)));
        }
        for chunk in &tail.chunks {
            let Some(last_off) = chunk.events().len().checked_sub(1) else {
                continue;
            };
            let first = chunk.first_seq;
            let last = first.plus(last_off as u64);
            total_events = total_events.saturating_add(chunk.events().len());
            for ev in chunk.events() {
                total_bytes = total_bytes.saturating_add(event_approx_bytes(ev));
            }
            min_seq = Some(min_seq.map_or(first, |m| m.min(first)));
            max_seq = Some(max_seq.map_or(last, |m| m.max(last)));
        }
        Self {
            pages: pages.into_boxed_slice(),
            tail,
            wals: wals.into_boxed_slice(),
            min_seq,
            max_seq,
            total_events,
            total_bytes,
        }
    }

    pub(super) fn from_recovered_wal_chunks(
        recovered: Vec<(u64, PathBuf, Vec<WalChunk>, usize)>,
    ) -> Self {
        let mut pages = Vec::new();
        let mut wals = Vec::with_capacity(recovered.len());
        for (wal_id, path, chunks, event_count) in recovered {
            if event_count == 0 {
                continue;
            }
            let mut pending_small: Vec<WalChunk> = Vec::new();
            let mut pending_events = 0usize;
            for chunk in chunks {
                let len = chunk.events().len();
                if len == 0 {
                    continue;
                }
                if len >= HOT_PAGE_EVENTS {
                    if !pending_small.is_empty() {
                        flush_tail_into_pages(wal_id, &mut pending_small, &mut pages);
                        pending_events = 0;
                    }
                    match chunk.events {
                        WalChunkEvents::Vec(arc) => {
                            push_arc_batch_as_pages(wal_id, chunk.first_seq, arc, &mut pages);
                        }
                        WalChunkEvents::Page(page) => pages.push(page),
                    }
                } else {
                    pending_small.push(chunk);
                    pending_events = pending_events.saturating_add(len);
                    if pending_events >= HOT_PAGE_EVENTS {
                        flush_tail_into_pages(wal_id, &mut pending_small, &mut pages);
                        pending_events = 0;
                    }
                }
            }
            if !pending_small.is_empty() {
                flush_tail_into_pages(wal_id, &mut pending_small, &mut pages);
            }
            wals.push(HotWalMeta {
                wal_id,
                path,
                event_count,
            });
        }
        Self::build(pages, ActiveHotTail::default(), wals)
    }

    #[inline]
    pub(super) const fn is_empty(&self) -> bool {
        self.total_events == 0
    }

    pub(super) fn for_each_entry(&self, mut visit: impl FnMut(Sequence, &Event) -> bool) {
        for page in &self.pages {
            for (offset, event) in page.events().iter().enumerate() {
                if !visit(page.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                if !visit(chunk.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
    }

    pub(super) fn for_each_entry_from(
        &self,
        min_wanted: Sequence,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &self.pages {
            if page.last_seq < min_wanted {
                continue;
            }
            let start_off = if min_wanted > page.first_seq {
                usize::try_from(min_wanted.get() - page.first_seq.get()).unwrap_or(0)
            } else {
                0
            };
            for (offset, event) in page.events().iter().enumerate().skip(start_off) {
                if !visit(page.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            let slice = chunk.events();
            let Some(last_off) = slice.len().checked_sub(1) else {
                continue;
            };
            let chunk_last = chunk.first_seq.plus(last_off as u64);
            if chunk_last < min_wanted {
                continue;
            }
            let start_off = if min_wanted > chunk.first_seq {
                usize::try_from(min_wanted.get() - chunk.first_seq.get()).unwrap_or(0)
            } else {
                0
            };
            for (offset, event) in slice.iter().enumerate().skip(start_off) {
                if !visit(chunk.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
    }

    pub(super) fn for_each_stream_key(
        &self,
        stream: &StreamId,
        key: &Key,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &self.pages {
            if !page.may_match_stream_key(stream, key) {
                continue;
            }
            for (offset, event) in page.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref() == Some(key)
                    && !visit(page.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref() == Some(key)
                    && !visit(chunk.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
    }

    pub(super) fn for_each_stream_keys(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &self.pages {
            if !page.has_keys || !page.may_match_stream(stream) || !page.may_match_any_key(keys) {
                continue;
            }
            for (offset, event) in page.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref().is_some_and(|k| keys.contains(k))
                    && !visit(page.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref().is_some_and(|k| keys.contains(k))
                    && !visit(chunk.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
    }
}

fn handoff_rounds(rounds: Vec<PendingRound>) {
    for round in rounds {
        let slots = round.entries.into_iter().map(Some).collect();
        round.completion.complete(RoundOutcome::Handoff(slots));
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let drained: Vec<PendingRound> = {
            let mut gc = self.queue.lock();
            gc.leader_active = false;
            gc.rounds.drain(..).collect()
        };
        handoff_rounds(drained);
    }
}

impl Drop for DrainedRoundGuard {
    fn drop(&mut self) {
        if let Some(completion) = self.completion.take() {
            completion.complete(RoundOutcome::Committed(Err(
                "group commit leader aborted".to_owned()
            )));
        }
    }
}

#[inline]
fn event_approx_bytes(ev: &Event) -> u64 {
    let bytes = std::mem::size_of::<Event>()
        .saturating_add(ev.source.as_bytes().len())
        .saturating_add(ev.stream.as_bytes().len())
        .saturating_add(ev.kind.as_bytes().len())
        .saturating_add(ev.key.as_ref().map_or(0, |key| key.as_bytes().len()))
        .saturating_add(ev.payload.as_slice().len())
        .saturating_add(HOT_EVENT_HEAP_OVERHEAD_BYTES);
    bytes as u64
}

fn pack_owned_page_slab(rows: &mut HotPageRows) -> Option<Arc<Vec<u8>>> {
    let HotPageRows::Owned(events) = rows else {
        return None;
    };
    let mut total_bytes = 0usize;
    for ev in events.iter() {
        let len = ev.payload.as_slice().len();
        if len > HOT_SLAB_PAYLOAD_MAX {
            return None;
        }
        total_bytes = total_bytes.checked_add(len)?;
    }
    if total_bytes == 0 || u32::try_from(total_bytes).is_err() {
        return None;
    }
    let mut slab = Vec::with_capacity(total_bytes);
    let mut ranges = Vec::with_capacity(events.len());
    for ev in events.iter() {
        let slice = ev.payload.as_slice();
        let start = slab.len();
        slab.extend_from_slice(slice);
        ranges.push((start, slice.len()));
    }
    let shared = Arc::new(slab);
    for (ev, (start, len)) in events.iter_mut().zip(ranges) {
        if len == 0 {
            ev.payload = Payload::default();
        } else if let Some(payload) = Payload::from_shared_vec(Arc::clone(&shared), start, len) {
            ev.payload = payload;
        } else {
            return None;
        }
    }
    Some(shared)
}

fn push_arc_batch_as_pages(
    wal_id: u64,
    first_seq: Sequence,
    batch: Arc<Vec<Event>>,
    pages: &mut Vec<Arc<HotPage>>,
) {
    match Arc::try_unwrap(batch) {
        Ok(mut owned) => {
            let mut cursor = first_seq;
            if owned.len() <= HOT_PAGE_EVENTS {
                if let Some(page) =
                    HotPage::from_rows(wal_id, cursor, HotPageRows::Owned(owned.into_boxed_slice()))
                {
                    pages.push(page);
                }
                return;
            }
            let mut iter = owned.drain(..);
            loop {
                let chunk: Vec<Event> = iter.by_ref().take(HOT_PAGE_EVENTS).collect();
                if chunk.is_empty() {
                    break;
                }
                let len = chunk.len();
                if let Some(page) =
                    HotPage::from_rows(wal_id, cursor, HotPageRows::Owned(chunk.into_boxed_slice()))
                {
                    pages.push(page);
                }
                cursor = cursor.plus(len as u64);
            }
        }
        Err(shared) => {
            let mut start = 0usize;
            let mut cursor = first_seq;
            while start < shared.len() {
                let len = (shared.len() - start).min(HOT_PAGE_EVENTS);
                if let Some(page) = HotPage::from_rows(
                    wal_id,
                    cursor,
                    HotPageRows::Slice {
                        events: Arc::clone(&shared),
                        start,
                        len,
                    },
                ) {
                    pages.push(page);
                }
                cursor = cursor.plus(len as u64);
                start += len;
            }
        }
    }
}

fn flush_tail_into_pages(
    wal_id: u64,
    tail_chunks: &mut Vec<WalChunk>,
    pages: &mut Vec<Arc<HotPage>>,
) {
    if tail_chunks.is_empty() {
        return;
    }
    if tail_chunks.len() == 1
        && let Some(chunk) = tail_chunks.pop()
    {
        match chunk.events {
            WalChunkEvents::Vec(arc) => {
                push_arc_batch_as_pages(wal_id, chunk.first_seq, arc, pages);
            }
            WalChunkEvents::Page(page) => {
                pages.push(page);
            }
        }
        return;
    }

    let mut buf: Vec<Event> = Vec::with_capacity(HOT_PAGE_EVENTS);
    let mut buf_first_seq: Option<Sequence> = None;
    for chunk in tail_chunks.drain(..) {
        let slice = chunk.events();
        if slice.is_empty() {
            continue;
        }
        let mut off = 0usize;
        while off < slice.len() {
            let cur_seq = chunk.first_seq.plus(off as u64);
            let contiguous =
                buf_first_seq.is_some_and(|first| cur_seq == first.plus(buf.len() as u64));
            if !buf.is_empty()
                && (!contiguous || buf.len() >= HOT_PAGE_EVENTS)
                && let Some(first) = buf_first_seq.take()
                && let Some(page) = HotPage::from_rows(
                    wal_id,
                    first,
                    HotPageRows::Owned(std::mem::take(&mut buf).into_boxed_slice()),
                )
            {
                pages.push(page);
            }
            if buf.is_empty() {
                buf_first_seq = Some(cur_seq);
            }
            let space = HOT_PAGE_EVENTS - buf.len();
            let take = (slice.len() - off).min(space);
            buf.extend_from_slice(&slice[off..off + take]);
            off += take;
        }
    }
    if let Some(first) = buf_first_seq
        && !buf.is_empty()
        && let Some(page) =
            HotPage::from_rows(wal_id, first, HotPageRows::Owned(buf.into_boxed_slice()))
    {
        pages.push(page);
    }
}

impl StoreInner {
    /// Rotates and seals unsealed WAL files into immutable L0 segment files.
    pub(super) fn seal_wal(&self) -> Result<Vec<SegmentId>, StoreError> {
        let local = self.require_local()?;
        let _seal_guard = local.seal_mu.lock();
        let to_seal = Self::drain_sealable_wals(local)?;
        if to_seal.is_empty() {
            return Ok(Vec::new());
        }
        let mut non_empty = Vec::with_capacity(to_seal.len());
        let mut empty_wals = Vec::new();
        for item in to_seal {
            if item.2.total_events == 0 {
                empty_wals.push((item.0, item.1));
            } else {
                non_empty.push(item);
            }
        }
        if !empty_wals.is_empty() {
            let empty_ids: HashSet<u64> = empty_wals.iter().map(|(id, _)| *id).collect();
            drop_hot_wals(local, &empty_ids);
            for (_, path) in empty_wals {
                let _ = fs::remove_file(path);
            }
        }
        if non_empty.is_empty() {
            return Ok(Vec::new());
        }
        match self.seal_wal_batch(local, non_empty) {
            Ok(created) => {
                if !created.is_empty() {
                    self.health_errors.lock().last_seal = None;
                }
                Ok(created)
            }
            Err(error) => {
                self.health_errors.lock().last_seal = Some(error.to_string());
                Err(error)
            }
        }
    }

    fn drain_sealable_wals(local: &LocalWriteHandle) -> Result<Vec<SealableWal>, StoreError> {
        let new_active_id = {
            let mut wal = local.write.wal.lock();
            let active_id = wal.wal_id();
            let active_has_events = local
                .write
                .hot
                .load()
                .wals
                .iter()
                .any(|meta| meta.wal_id == active_id && meta.event_count > 0);
            if active_has_events {
                let standby = take_matching_standby(local, active_id.saturating_add(1));
                let _ = wal.rotate_with_standby(standby)?;
            }
            wal.wal_id()
        };

        let state = {
            let _hot_guard = local.write.hot_mu.lock();
            roll_active_tail_locked(local, new_active_id.saturating_sub(1))
        };

        let mut ready = Vec::new();
        for meta in &state.wals {
            if meta.wal_id >= new_active_id {
                continue;
            }
            let mut chunks = Vec::new();
            let mut total_events = 0usize;
            for page in &state.pages {
                if page.wal_id == meta.wal_id {
                    total_events = total_events.saturating_add(page.len());
                    chunks.push(WalChunk::from_page(Arc::clone(page)));
                }
            }
            let frozen = Arc::new(WalFrozen {
                chunks,
                total_events,
            });
            ready.push((meta.wal_id, meta.path.clone(), frozen));
        }
        Ok(ready)
    }

    fn seal_wal_batch(
        &self,
        local: &LocalWriteHandle,
        batch: Vec<SealableWal>,
    ) -> Result<Vec<SegmentId>, StoreError> {
        let epoch = self.writer_epoch();
        let opts = self.owned_write_options_for(local, SegmentLevel::L0, true, false);
        let budget = resolve_compaction_workers(local.config.compaction_workers);
        let max_events = batch
            .iter()
            .map(|(_, _, frozen)| frozen.total_events)
            .max()
            .unwrap_or(0);
        let sum_events: usize = batch.iter().map(|(_, _, frozen)| frozen.total_events).sum();
        let (outer_workers, inner_workers) = if batch.len() <= 1
            || budget <= 1
            || max_events.saturating_mul(2) >= sum_events
            || (batch.len() <= 2 && max_events >= 8_192)
        {
            (1, budget.max(1))
        } else {
            split_worker_budget(budget, batch.len())
        };

        let mut jobs: Vec<SealJob> = batch
            .into_iter()
            .map(|(wal_id, wal_path, frozen)| {
                let seg_id = local.manifest.alloc_segment_id();
                let rel_path = segment_rel_path(SegmentLevel::L0, None, seg_id);
                let abs_path = local.config.data_dir.join(&rel_path);
                SealJob {
                    wal_id,
                    wal_path,
                    frozen,
                    seg_id,
                    rel_path,
                    abs_path,
                }
            })
            .collect();
        jobs.sort_by(|a, b| {
            b.frozen
                .total_events
                .cmp(&a.frozen.total_events)
                .then_with(|| a.wal_id.cmp(&b.wal_id))
        });

        let l0_dir = local.config.data_dir.join("blocks/L0");
        fs::create_dir_all(&l0_dir)?;
        let built = run_seal_jobs(jobs, epoch, &opts, outer_workers, inner_workers);
        if built.iter().any(Result::is_ok)
            && let Err(error) = sync_dir(&l0_dir)
        {
            for item in built.into_iter().flatten() {
                let _ = fs::remove_file(item.abs_path);
            }
            return Err(StoreError::Io(error));
        }
        self.commit_sealed_batch(local, built)
    }

    fn commit_sealed_batch(
        &self,
        local: &LocalWriteHandle,
        built: Vec<Result<BuiltSeal, StoreError>>,
    ) -> Result<Vec<SegmentId>, StoreError> {
        let epoch = self.writer_epoch();
        let mut ready = Vec::with_capacity(built.len());
        let mut first_err: Option<StoreError> = None;

        for item in built {
            match item {
                Ok(seal) => {
                    if first_err.is_some() {
                        let _ = fs::remove_file(&seal.abs_path);
                    } else {
                        ready.push(seal);
                    }
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }

        ready.sort_by_key(|item| item.wal_id);
        let mut created = Vec::with_capacity(ready.len());
        let mut sealed_wals: Vec<(u64, PathBuf)> = Vec::with_capacity(ready.len());
        if !ready.is_empty() {
            let mut resolved_pack_refs: Vec<Vec<PackId>> = Vec::with_capacity(ready.len());
            for item in &ready {
                match Self::resolve_pack_refs(local, &item.referenced_file_hashes) {
                    Ok(packs) => resolved_pack_refs.push(packs),
                    Err(error) => {
                        for item in ready {
                            let _ = fs::remove_file(item.abs_path);
                        }
                        return Err(error);
                    }
                }
            }
            let prev = {
                let catalog_guard = local.catalog_mu.lock();
                let batch_refs: Vec<(u64, &SegmentMeta, &[u8], &[PackId])> = ready
                    .iter()
                    .zip(resolved_pack_refs.iter())
                    .map(|(item, packs)| {
                        (
                            item.wal_id,
                            &item.meta,
                            item.filter_blob.as_slice(),
                            packs.as_slice(),
                        )
                    })
                    .collect();
                if let Err(error) = local
                    .manifest
                    .commit_sealed_wal_batch_with_refs(epoch, &batch_refs)
                {
                    drop(catalog_guard);
                    for item in ready {
                        let _ = fs::remove_file(item.abs_path);
                    }
                    return Err(StoreError::Manifest(error));
                }
                let mut added = Vec::with_capacity(ready.len());
                for item in ready {
                    created.push(item.seg_id);
                    sealed_wals.push((item.wal_id, item.wal_path));
                    added.push((item.meta, Some(item.filter)));
                }
                let swapped = self.apply_catalog_delta_locked(local, &[], added);
                drop(catalog_guard);
                swapped
            };
            drop(prev);

            let sealed_ids: HashSet<u64> = sealed_wals.iter().map(|(id, _)| *id).collect();
            drop_hot_wals(local, &sealed_ids);
            let mut synced_dir: Option<PathBuf> = None;
            for (_, wal_path) in sealed_wals {
                if fs::remove_file(&wal_path).is_ok()
                    && synced_dir.is_none()
                    && let Some(parent) = wal_path.parent()
                {
                    synced_dir = Some(parent.to_path_buf());
                }
            }
            if let Some(dir) = synced_dir {
                let _ = sync_dir(&dir);
            }
        }

        if let Some(error) = first_err {
            return Err(error);
        }
        Ok(created)
    }

    #[inline]
    pub(super) fn capture_hot_snapshot(&self) -> HotSnapshot {
        match self.local() {
            Some(local) => local.write.hot.load_full(),
            None => Arc::clone(&self.read.empty_hot),
        }
    }

    /// Wait-free snapshot of hot WAL state, returning `None` if total events exceed `max_events`.
    #[inline]
    pub(super) fn try_capture_hot_snapshot_warm(&self, max_events: usize) -> Option<HotSnapshot> {
        let state = self.capture_hot_snapshot();
        (state.total_events <= max_events).then_some(state)
    }

    fn append_committed_chunks(
        &self,
        local: &LocalWriteHandle,
        chunks: &[&PreEncodedChunk],
        event_batches: Vec<Arc<Vec<Event>>>,
        mut round_guard: Option<DrainedRoundGuard>,
    ) -> Result<Sequence, StorageError> {
        let total_added: usize = event_batches.iter().map(|b| b.len()).sum();
        let Some(last_off) = total_added.checked_sub(1) else {
            let seq = self.load_last_seq().unwrap_or(Sequence::FIRST);
            if let Some(guard) = round_guard.take() {
                guard.complete(Ok(seq));
            }
            return Ok(seq);
        };

        let (first, arm_standby, rotated) = {
            let mut wal = local.write.wal.lock();
            let first = self
                .load_last_seq()
                .map_or(Sequence::FIRST, |seq| seq.plus(1));
            let wal_size = match wal.append_vectored(first, chunks) {
                Ok(size) => size,
                Err(error) => {
                    let storage_err = to_storage_err("append wal batch", error);
                    if let Some(guard) = round_guard.take() {
                        guard.complete(Err(storage_err.to_string()));
                    }
                    return Err(storage_err);
                }
            };
            let wal_id = wal.wal_id();
            let wal_path = wal.path().to_path_buf();
            let last = first.plus(last_off as u64);

            append_batches_to_hot_state(local, wal_id, wal_path, first, total_added, event_batches);
            self.read.last_seq.store(last.get(), Ordering::Release);

            if let Some(guard) = round_guard.take() {
                guard.complete(Ok(first));
            }

            let mut arm_standby = None;
            let mut rotated = false;
            if wal_size >= local.config.wal_rotate_bytes {
                let next_id = wal.wal_id().saturating_add(1);
                let standby = take_matching_standby(local, next_id);
                match wal.rotate_with_standby(standby) {
                    Ok(_) => {
                        let _hot_guard = local.write.hot_mu.lock();
                        let _ = roll_active_tail_locked(local, wal_id);
                        rotated = true;
                    }
                    Err(error) => {
                        self.health_errors.lock().last_seal =
                            Some(format!("rotate wal file: {error}"));
                    }
                }
            } else if wal_size >= local.config.wal_rotate_bytes / 2 {
                arm_standby = Some((wal.dir().to_path_buf(), wal.wal_id().saturating_add(1)));
            }
            (first, arm_standby, rotated)
        };

        if let Some((wal_dir, next_id)) = arm_standby {
            maybe_prepare_standby(local, &wal_dir, next_id);
        }
        let max_hot = local.config.max_hot_bytes;
        let auto_seal_rotated = rotated && local.config.wal_rotate_bytes >= (1 << 20);
        if max_hot > 0
            && (auto_seal_rotated || local.write.hot_bytes.load(Ordering::Acquire) >= max_hot / 2)
        {
            local.hot_maint.notify_work();
        }
        Ok(first)
    }

    fn append_leader_drain(
        &self,
        local: &LocalWriteHandle,
        mut leader_guard: LeaderGuard<'_>,
        leader_chunk: &PreEncodedChunk,
        leader_events: Arc<Vec<Event>>,
    ) -> Result<Sequence, StorageError> {
        let leader_res =
            self.append_committed_chunks(local, &[leader_chunk], vec![leader_events], None);
        let mut rounds = 0usize;
        loop {
            let round = {
                let mut gc = local.write.group_commit.lock();
                if gc.rounds.is_empty() {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    return leader_res;
                }
                if rounds >= MAX_LEADER_DRAIN_ROUNDS {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    let drained: Vec<PendingRound> = gc.rounds.drain(..).collect();
                    drop(gc);
                    handoff_rounds(drained);
                    return leader_res;
                }
                gc.rounds.pop_front()
            };
            let Some(round) = round else {
                continue;
            };
            rounds += 1;
            let round_guard = DrainedRoundGuard {
                completion: Some(round.completion),
            };
            let mut pre_chunks: Vec<PreEncodedChunk> = Vec::with_capacity(round.entries.len());
            let mut event_arcs: Vec<Arc<Vec<Event>>> = Vec::with_capacity(round.entries.len());
            for entry in round.entries {
                pre_chunks.push(entry.pre_encoded);
                event_arcs.push(entry.events);
            }
            let chunk_refs: Vec<&PreEncodedChunk> = pre_chunks.iter().collect();
            let _ = self.append_committed_chunks(local, &chunk_refs, event_arcs, Some(round_guard));
        }
    }

    fn append_shared_impl(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        let local = self
            .local()
            .ok_or_else(|| to_storage_err("append events", StoreError::ReadOnly))?;
        let max_hot = local.config.max_hot_bytes;
        if max_hot > 0 {
            local
                .hot_maint
                .wait_for_hot_space(&local.write.hot_bytes, max_hot);
        }
        let full_partition = local.config.partition.bucket_start == 0
            && local.config.partition.bucket_end == u8::MAX;
        if !full_partition {
            for event in events.iter() {
                let bucket = stream_bucket_parts(event.source.as_ref(), event.stream.as_ref());
                if !local.config.partition.contains_bucket(bucket) {
                    return Err(to_storage_err(
                        "check event partition",
                        StoreError::WrongPartition {
                            stream: StreamId::of(event),
                            bucket,
                            partition_id: local.config.partition.partition_id,
                        },
                    ));
                }
            }
        }

        let max_batch_bytes = MAX_GROUP_COMMIT_BYTES.min(MAX_FRAME_BYTES);
        let pre_encoded = pre_encode_events(&events)
            .map_err(|error| to_storage_err("encode wal batch", error))?;
        let mut pending_entry = Some(PendingEntry {
            pre_encoded,
            events,
        });
        loop {
            let (waiter, leader_guard) = {
                let mut gc = local.write.group_commit.lock();
                if gc.leader_active {
                    let Some(entry) = pending_entry.take() else {
                        return Err(StorageError::Failed {
                            action: "group commit wal",
                            source: Box::new(io::Error::other("missing pre-encoded wal batch")),
                        });
                    };
                    let Some(ticket) = gc.enqueue_waiter(entry, max_batch_bytes) else {
                        return Err(StorageError::Failed {
                            action: "group commit wal",
                            source: Box::new(io::Error::other("missing group commit round")),
                        });
                    };
                    (Some(ticket), None)
                } else {
                    gc.leader_active = true;
                    (
                        None,
                        Some(LeaderGuard {
                            queue: &local.write.group_commit,
                            active: true,
                        }),
                    )
                }
            };

            if let Some((completion, slot_idx, offset)) = waiter {
                let mut state = completion.state.lock();
                while matches!(*state, RoundOutcome::Pending) {
                    completion.cv.wait(&mut state);
                }
                match &mut *state {
                    RoundOutcome::Pending => {}
                    RoundOutcome::Committed(Ok(first)) => return Ok(first.plus(offset)),
                    RoundOutcome::Committed(Err(msg)) => {
                        return Err(StorageError::Failed {
                            action: "group commit wal",
                            source: Box::new(io::Error::other(msg.clone())),
                        });
                    }
                    RoundOutcome::Handoff(slots) => {
                        let Some(entry) = slots.get_mut(slot_idx).and_then(Option::take) else {
                            return Err(StorageError::Failed {
                                action: "group commit wal",
                                source: Box::new(io::Error::other("missing handoff wal batch")),
                            });
                        };
                        drop(state);
                        pending_entry = Some(entry);
                        continue;
                    }
                }
            }

            let Some(leader_guard) = leader_guard else {
                continue;
            };
            let Some(entry) = pending_entry.take() else {
                return Err(StorageError::Failed {
                    action: "group commit wal",
                    source: Box::new(io::Error::other("missing pre-encoded wal batch")),
                });
            };
            return self.append_leader_drain(local, leader_guard, &entry.pre_encoded, entry.events);
        }
    }
}

fn drop_hot_wals(local: &LocalWriteHandle, remove_ids: &HashSet<u64>) {
    let _hot_guard = local.write.hot_mu.lock();
    let cur = local.write.hot.load();
    let pages: Vec<Arc<HotPage>> = cur
        .pages
        .iter()
        .filter(|page| !remove_ids.contains(&page.wal_id))
        .cloned()
        .collect();
    let wals: Vec<HotWalMeta> = cur
        .wals
        .iter()
        .filter(|meta| !remove_ids.contains(&meta.wal_id))
        .cloned()
        .collect();
    let tail = if cur.tail.wal_id.is_some_and(|id| remove_ids.contains(&id)) {
        ActiveHotTail::default()
    } else {
        cur.tail.clone()
    };
    let next = HotState::build(pages, tail, wals);
    let remaining = next.total_events;
    let remaining_bytes = next.total_bytes;
    local.write.hot.store(Arc::new(next));
    local.write.hot_events.store(remaining, Ordering::Release);
    local
        .write
        .hot_bytes
        .store(remaining_bytes, Ordering::Release);
    local.hot_maint.notify_space();
}

fn roll_active_tail_locked(local: &LocalWriteHandle, max_wal_id: u64) -> Arc<HotState> {
    let cur = local.write.hot.load_full();
    let Some(tail_wid) = cur.tail.wal_id else {
        return cur;
    };
    if tail_wid > max_wal_id || cur.tail.chunks.is_empty() {
        return cur;
    }
    let mut pages = cur.pages.to_vec();
    let mut tail_chunks = cur.tail.chunks.to_vec();
    flush_tail_into_pages(tail_wid, &mut tail_chunks, &mut pages);
    let next = Arc::new(HotState::build(
        pages,
        ActiveHotTail::default(),
        cur.wals.to_vec(),
    ));
    local.write.hot.store(Arc::clone(&next));
    next
}

fn take_matching_standby(local: &LocalWriteHandle, expected_wal_id: u64) -> Option<StandbyWal> {
    let (matched, stale) = {
        let mut state = local.write.standby_slot.lock();
        if state
            .ready
            .as_ref()
            .is_some_and(|s| s.expected_wal_id() == expected_wal_id)
        {
            (state.ready.take(), None)
        } else {
            (None, state.ready.take())
        }
    };
    drop(stale);
    matched
}

fn maybe_prepare_standby(local: &LocalWriteHandle, wal_dir: &Path, next_id: u64) {
    let (discarded, old_worker, should_spawn) = {
        let mut state = local.write.standby_slot.lock();
        let discarded = if state
            .ready
            .as_ref()
            .is_some_and(|s| s.expected_wal_id() != next_id)
        {
            state.ready.take()
        } else {
            None
        };
        if state.ready.is_none() && !state.inflight {
            state.inflight = true;
            (discarded, state.worker.take(), true)
        } else {
            (discarded, None, false)
        }
    };
    drop(discarded);
    if let Some(handle) = old_worker {
        let _ = handle.join();
    }
    if !should_spawn {
        return;
    }
    let slot = Arc::clone(&local.write.standby_slot);
    let dir = wal_dir.to_path_buf();
    match std::thread::Builder::new()
        .name("enola-wal-standby".to_owned())
        .spawn(move || {
            let prepared = StandbyWal::prepare(&dir, next_id).ok();
            let mut state = slot.lock();
            state.inflight = false;
            if let Some(standby) = prepared
                && state.ready.is_none()
            {
                state.ready = Some(standby);
            }
        }) {
        Ok(handle) => {
            local.write.standby_slot.lock().worker = Some(handle);
        }
        Err(_) => {
            local.write.standby_slot.lock().inflight = false;
        }
    }
}

fn append_batches_to_hot_state(
    local: &LocalWriteHandle,
    wal_id: u64,
    wal_path: PathBuf,
    first: Sequence,
    total_added: usize,
    event_batches: Vec<Arc<Vec<Event>>>,
) {
    let _hot_guard = local.write.hot_mu.lock();
    let cur = local.write.hot.load();
    let mut pages = cur.pages.to_vec();
    let mut tail_wal_id = cur.tail.wal_id;
    let mut tail_chunks = cur.tail.chunks.to_vec();
    let mut tail_events = cur.tail.event_count;
    let mut wals = cur.wals.to_vec();

    if let Some(prev_wid) = tail_wal_id
        && prev_wid != wal_id
        && !tail_chunks.is_empty()
    {
        flush_tail_into_pages(prev_wid, &mut tail_chunks, &mut pages);
        tail_events = 0;
    }
    tail_wal_id = Some(wal_id);

    if let Some(meta) = wals.last_mut().filter(|meta| meta.wal_id == wal_id) {
        meta.event_count = meta.event_count.saturating_add(total_added);
    } else {
        wals.push(HotWalMeta {
            wal_id,
            path: wal_path,
            event_count: total_added,
        });
    }

    let mut cursor = first;
    for batch in event_batches {
        let len = batch.len();
        if len == 0 {
            continue;
        }
        if len >= HOT_PAGE_EVENTS {
            if !tail_chunks.is_empty() {
                flush_tail_into_pages(wal_id, &mut tail_chunks, &mut pages);
                tail_events = 0;
            }
            push_arc_batch_as_pages(wal_id, cursor, batch, &mut pages);
        } else {
            tail_chunks.push(WalChunk::from_arc(cursor, batch));
            tail_events = tail_events.saturating_add(len);
            if tail_events >= HOT_PAGE_EVENTS || tail_chunks.len() >= HOT_TAIL_MAX_CHUNKS {
                flush_tail_into_pages(wal_id, &mut tail_chunks, &mut pages);
                tail_events = 0;
            }
        }
        cursor = cursor.plus(len as u64);
    }

    let tail = if tail_chunks.is_empty() {
        ActiveHotTail::default()
    } else {
        ActiveHotTail {
            wal_id: tail_wal_id,
            chunks: tail_chunks.into_boxed_slice(),
            event_count: tail_events,
        }
    };
    let next = HotState::build(pages, tail, wals);
    let total = next.total_events;
    let total_bytes = next.total_bytes;
    local.write.hot.store(Arc::new(next));
    local.write.hot_events.store(total, Ordering::Release);
    local.write.hot_bytes.store(total_bytes, Ordering::Release);
}

impl JournalWriter for Store {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.inner.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        self.inner.append_shared_impl(Arc::new(events.to_vec()))
    }

    fn append_shared(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.inner.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        self.inner.append_shared_impl(events)
    }

    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.inner.load_last_seq())
    }
}

fn build_seal_from_summary(job: &SealJob, epoch: u64, summary: SegmentSummary) -> BuiltSeal {
    let meta = meta_from_summary(
        job.seg_id,
        SegmentLevel::L0,
        None,
        job.rel_path.clone(),
        epoch,
        &summary,
    );
    BuiltSeal {
        wal_id: job.wal_id,
        wal_path: job.wal_path.clone(),
        seg_id: job.seg_id,
        abs_path: job.abs_path.clone(),
        meta,
        filter: summary.filter,
        filter_blob: summary.filter_blob,
        referenced_file_hashes: summary.referenced_file_hashes,
    }
}

fn run_single_seal_job(
    job: &SealJob,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<BuiltSeal, StoreError> {
    let summary =
        write_segment_from_wal_chunks(&job.abs_path, Arc::clone(&job.frozen), opts, inner_workers)?;
    Ok(build_seal_from_summary(job, epoch, summary))
}

fn run_seal_jobs_pipelined_publish(
    jobs: Vec<SealJob>,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Vec<Result<BuiltSeal, StoreError>> {
    let abs_paths: Vec<PathBuf> = jobs.iter().map(|job| job.abs_path.clone()).collect();
    let total = jobs.len();
    let mut results: Vec<Result<BuiltSeal, StoreError>> = Vec::with_capacity(total);
    let mut panicked = false;

    std::thread::scope(|scope| {
        let mut prev_publish: Option<
            std::thread::ScopedJoinHandle<'_, Result<BuiltSeal, StoreError>>,
        > = None;
        for (idx, job) in jobs.into_iter().enumerate() {
            let staged = write_segment_from_wal_chunks_staged(
                &job.abs_path,
                Arc::clone(&job.frozen),
                opts,
                inner_workers,
            );
            if let Some(handle) = prev_publish.take() {
                if let Ok(res) = handle.join() {
                    results.push(res);
                } else {
                    panicked = true;
                    break;
                }
            }
            match staged {
                Ok(staged_seg) => {
                    if idx + 1 == total {
                        let published = staged_seg
                            .publish()
                            .map(|summary| build_seal_from_summary(&job, epoch, summary))
                            .map_err(StoreError::from);
                        results.push(published);
                    } else {
                        prev_publish = Some(scope.spawn(move || {
                            let summary = staged_seg.publish()?;
                            Ok(build_seal_from_summary(&job, epoch, summary))
                        }));
                    }
                }
                Err(error) => results.push(Err(StoreError::from(error))),
            }
        }
        if let Some(handle) = prev_publish.take() {
            match handle.join() {
                Ok(res) => results.push(res),
                Err(_) => panicked = true,
            }
        }
    });

    if panicked {
        for path in abs_paths {
            let _ = fs::remove_file(path);
        }
        return vec![Err(StoreError::Io(io::Error::other(
            "seal publish worker panicked",
        )))];
    }
    results
}

fn run_seal_jobs(
    jobs: Vec<SealJob>,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    outer_workers: usize,
    inner_workers: usize,
) -> Vec<Result<BuiltSeal, StoreError>> {
    if jobs.len() <= 1 {
        return jobs
            .iter()
            .map(|job| run_single_seal_job(job, epoch, opts, inner_workers))
            .collect();
    }
    if outer_workers <= 1 {
        return run_seal_jobs_pipelined_publish(jobs, epoch, opts, inner_workers);
    }

    let job_count = jobs.len();
    let jobs_arc: Arc<[SealJob]> = Arc::from(jobs);
    let jobs_ref = Arc::clone(&jobs_arc);
    let opts_ref = Arc::clone(opts);
    if let Ok(results) = segment_pool().run_collect(job_count, outer_workers, move |idx| {
        run_single_seal_job(&jobs_ref[idx], epoch, &opts_ref, inner_workers)
    }) {
        results
    } else {
        for job in jobs_arc.iter() {
            let _ = fs::remove_file(&job.abs_path);
        }
        vec![Err(StoreError::Io(io::Error::other(
            "seal worker panicked",
        )))]
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use kernel::{Codecs, Extracted, InstanceName, JournalReader, Kind, KindVersion, Stream};

    use crate::engine::StoreConfig;
    use crate::index::QueryTerms;

    use super::*;

    struct TestSenderShape {
        kind: &'static str,
        version: u16,
        supports_sender: bool,
        calls: Arc<AtomicUsize>,
    }

    impl Shape for TestSenderShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new(self.kind, self.version)
        }

        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            out.sender = self.extract_sender(payload);
        }

        fn has_sender_extractor(&self) -> bool {
            self.supports_sender
        }

        fn extract_sender(&self, payload: &[u8]) -> Option<i64> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if !self.supports_sender {
                return None;
            }
            let text = std::str::from_utf8(payload).ok()?;
            let rest = text.strip_prefix("s=")?;
            let end = rest.find('|').unwrap_or(rest.len());
            rest[..end].parse::<i64>().ok()
        }
    }

    fn make_event(
        source: &str,
        stream: &str,
        kind: &str,
        key: Option<&str>,
        payload: impl Into<Payload>,
    ) -> Event {
        let mut ev = Event::new(
            InstanceName::try_from(source).unwrap(),
            Stream::try_from(stream).unwrap(),
            Kind::try_from(kind).unwrap(),
            payload,
        );
        if let Some(k) = key {
            ev = ev.with_key(Key::try_from(k).unwrap());
        }
        ev
    }

    #[test]
    fn hot_sender_index_is_exact_sorted_and_lazy() {
        let msg_calls = Arc::new(AtomicUsize::new(0));
        let no_sender_calls = Arc::new(AtomicUsize::new(0));
        let shapes: Vec<Arc<dyn Shape>> = vec![
            Arc::new(TestSenderShape {
                kind: "msg",
                version: 1,
                supports_sender: true,
                calls: Arc::clone(&msg_calls),
            }),
            Arc::new(TestSenderShape {
                kind: "metric",
                version: 1,
                supports_sender: false,
                calls: Arc::clone(&no_sender_calls),
            }),
        ];

        let events = vec![
            make_event("app", "room", "msg", None, b"s=42|first".to_vec()),
            make_event("app", "room", "metric", None, b"s=42|ignored-kind".to_vec()),
            make_event("app", "room", "msg", None, b"s=-7|negative".to_vec()),
            make_event("app", "room", "msg", None, b"s=42|second".to_vec()),
            make_event("app", "room", "msg", None, b"no-sender".to_vec()),
            make_event(
                "app",
                "room",
                "msg",
                None,
                format!("s={}|min", i64::MIN).into_bytes(),
            ),
            make_event(
                "app",
                "room",
                "msg",
                None,
                format!("s={}|max", i64::MAX).into_bytes(),
            ),
            make_event("app", "room", "msg", None, b"s=42|third".to_vec()),
        ];

        let page = HotPage::from_rows(
            1,
            Sequence::FIRST,
            HotPageRows::Owned(events.into_boxed_slice()),
        )
        .unwrap();
        assert_eq!(msg_calls.load(Ordering::Relaxed), 0);

        let idx_a = page.sender_index(&shapes);
        let calls_after_build = msg_calls.load(Ordering::Relaxed);
        assert_eq!(calls_after_build, 7);
        assert_eq!(no_sender_calls.load(Ordering::Relaxed), 0);

        // Cached in OnceLock: repeated lookups do not re-extract payloads.
        let idx_b = page.sender_index(&shapes);
        assert!(std::ptr::eq(idx_a, idx_b));
        assert_eq!(msg_calls.load(Ordering::Relaxed), calls_after_build);

        assert_eq!(
            page.matching_sender_rows(42, &shapes),
            Some([(42, 0), (42, 3), (42, 7)].as_slice())
        );
        assert_eq!(
            page.matching_sender_rows(-7, &shapes),
            Some([(-7, 2)].as_slice())
        );
        assert_eq!(
            page.matching_sender_rows(i64::MIN, &shapes),
            Some([(i64::MIN, 5)].as_slice())
        );
        assert_eq!(
            page.matching_sender_rows(i64::MAX, &shapes),
            Some([(i64::MAX, 6)].as_slice())
        );
        assert_eq!(page.matching_sender_rows(999_999, &shapes), None);

        // Page with only non-sender shapes skips all extraction immediately.
        let no_sender_only: Vec<Arc<dyn Shape>> = vec![Arc::new(TestSenderShape {
            kind: "msg",
            version: 1,
            supports_sender: false,
            calls: Arc::clone(&no_sender_calls),
        })];
        let page2 = HotPage::from_rows(
            1,
            Sequence::FIRST,
            HotPageRows::Owned(
                vec![make_event("app", "room", "msg", None, b"s=42|x".to_vec())].into_boxed_slice(),
            ),
        )
        .unwrap();
        assert!(page2.sender_index(&no_sender_only).entries.is_empty());
        assert_eq!(page2.matching_sender_rows(42, &no_sender_only), None);
        assert_eq!(no_sender_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn hot_page_may_match_prune_keeps_text_terms_and_prunes_metadata() {
        let events = vec![make_event(
            "app",
            "room",
            "msg",
            None,
            br#"{"body":"Hello World"}"#.to_vec(),
        )];
        let page = HotPage::from_rows(
            1,
            Sequence::FIRST,
            HotPageRows::Owned(events.into_boxed_slice()),
        )
        .unwrap();

        let text_prune = PruneNode::TextTerms {
            fts_terms: QueryTerms::from_needle("xyzzy_absent_token")
                .as_slice()
                .to_vec(),
            short_term: None,
            ascii_chars_mask: None,
        };
        assert!(page.may_match_prune(&text_prune));
        assert!(page.may_match_prune(&PruneNode::Source(InstanceName::try_from("app").unwrap())));
        assert!(!page.may_match_prune(&PruneNode::Source(
            InstanceName::try_from("other-source").unwrap()
        )));
        assert!(page.may_match_prune(&PruneNode::Kind(Kind::try_from("msg").unwrap())));
        assert!(!page.may_match_prune(&PruneNode::Kind(Kind::try_from("other-kind").unwrap())));
        assert!(!page.may_match_prune(&PruneNode::None));
    }

    #[test]
    fn hot_text_index_shares_slab_zero_copy_and_skips_oversized_or_unshared_pages() {
        // 1. Owned small payloads share the exact same Arc<Vec<u8>> backing buffer as HotTextIndex.
        let small_events: Vec<Event> = (0..16)
            .map(|i| {
                let body = if i == 5 {
                    Vec::new()
                } else {
                    format!("event-payload-{i:02}").into_bytes()
                };
                make_event("app", "room", "msg", None, body)
            })
            .collect();
        let page = HotPage::from_rows(
            1,
            Sequence::FIRST,
            HotPageRows::Owned(small_events.into_boxed_slice()),
        )
        .unwrap();
        let idx = page
            .text_index()
            .expect("small owned page should build shared HotTextIndex");
        let slab_start = idx.slab.as_ptr() as usize;
        let slab_end = slab_start + idx.slab.len();
        assert_eq!(idx.offsets.len(), page.len() + 1);
        for (row, ev) in page.events().iter().enumerate() {
            let slice = ev.payload.as_slice();
            let off_start = idx.offsets[row] as usize;
            let off_end = idx.offsets[row + 1] as usize;
            assert_eq!(&idx.slab[off_start..off_end], slice);
            if !slice.is_empty() {
                let ptr = slice.as_ptr() as usize;
                assert!(
                    ptr >= slab_start && ptr + slice.len() <= slab_end,
                    "row {row} payload was not backed by HotTextIndex slab"
                );
                assert_eq!(ptr - slab_start, off_start);
            }
        }

        // 2. push_arc_batch_as_pages with a unique Arc<Vec<Event>> across multiple pages also shares slabs.
        let batch: Vec<Event> = (0..(HOT_PAGE_EVENTS + 10))
            .map(|i| make_event("app", "room", "msg", None, format!("bulk-{i}").into_bytes()))
            .collect();
        let mut pages = Vec::new();
        push_arc_batch_as_pages(1, Sequence::FIRST, Arc::new(batch), &mut pages);
        assert_eq!(pages.len(), 2);
        for p in &pages {
            let p_idx = p.text_index().expect("unique batch page should share slab");
            let first_slice = p.events()[0].payload.as_slice();
            assert_eq!(first_slice.as_ptr(), p_idx.slab.as_ptr());
        }

        // 3. Page containing any > 4 KiB payload does not copy into a duplicate slab.
        let oversized = vec![
            make_event("app", "room", "msg", None, b"small".to_vec()),
            make_event(
                "app",
                "room",
                "msg",
                None,
                vec![b'z'; HOT_SLAB_PAYLOAD_MAX + 1],
            ),
        ];
        let big_page = HotPage::from_rows(
            1,
            Sequence::FIRST,
            HotPageRows::Owned(oversized.into_boxed_slice()),
        )
        .unwrap();
        assert!(big_page.text_index().is_none());

        // 4. Shared Slice page (strong_count > 1) avoids duplicating payloads into an uncounted slab.
        let shared_batch = Arc::new(vec![
            make_event("app", "room", "msg", None, b"shared-0".to_vec()),
            make_event("app", "room", "msg", None, b"shared-1".to_vec()),
        ]);
        let mut shared_pages = Vec::new();
        push_arc_batch_as_pages(
            1,
            Sequence::FIRST,
            Arc::clone(&shared_batch),
            &mut shared_pages,
        );
        assert_eq!(shared_pages.len(), 1);
        assert!(shared_pages[0].text_index().is_none());
        drop(shared_batch);
    }

    #[test]
    fn hot_page_approx_bytes_counts_event_struct_labels_key_payload_and_overhead() {
        let long_source = "src_".to_owned() + &"a".repeat(30);
        let long_stream = "stream_".to_owned() + &"b".repeat(40);
        let long_kind = "kind_".to_owned() + &"c".repeat(25);
        let long_key = "key_".to_owned() + &"d".repeat(35);
        let ev_a = make_event(
            &long_source,
            &long_stream,
            &long_kind,
            Some(&long_key),
            vec![b'x'; 512],
        );
        let ev_b = make_event("s", "r", "k", None, b"hi".to_vec());

        let expected_a = (std::mem::size_of::<Event>()
            + long_source.len()
            + long_stream.len()
            + long_kind.len()
            + long_key.len()
            + 512
            + HOT_EVENT_HEAP_OVERHEAD_BYTES) as u64;
        let expected_b =
            (std::mem::size_of::<Event>() + 1 + 1 + 1 + 2 + HOT_EVENT_HEAP_OVERHEAD_BYTES) as u64;

        assert_eq!(event_approx_bytes(&ev_a), expected_a);
        assert_eq!(event_approx_bytes(&ev_b), expected_b);

        let page = HotPage::from_rows(
            1,
            Sequence::FIRST,
            HotPageRows::Owned(vec![ev_a.clone(), ev_b.clone()].into_boxed_slice()),
        )
        .unwrap();
        assert_eq!(page.approx_bytes, expected_a + expected_b);

        let tail = ActiveHotTail {
            wal_id: Some(1),
            chunks: vec![WalChunk::from_arc(
                Sequence::FIRST.plus(2),
                Arc::new(vec![ev_b]),
            )]
            .into_boxed_slice(),
            event_count: 1,
        };
        let state = HotState::build(vec![page], tail, Vec::new());
        assert_eq!(state.total_bytes, expected_a + expected_b + expected_b);
    }

    #[test]
    fn wal_rotation_triggers_immediate_background_sealing_below_half_hot_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 1 << 20;
        cfg.max_hot_bytes = 32 << 20;
        let store = Store::open(cfg, Arc::new(Codecs::default()), Vec::new()).unwrap();

        let batch: Vec<Event> = (0..320)
            .map(|i| {
                make_event(
                    "app",
                    "room",
                    "msg",
                    Some(&format!("k-{i}")),
                    vec![b'a'; 4_096],
                )
            })
            .collect();
        store.append(&batch).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if store.health().unsealed_events == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            store.health().unsealed_events,
            0,
            "rotated WAL should be sealed immediately without waiting for max_hot_bytes / 2"
        );
    }
}
