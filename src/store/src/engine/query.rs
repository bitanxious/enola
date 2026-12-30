//! Query execution, row matching, lazy cold scans, hot scans, replay windows, and `JournalReader`.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::ops::{Deref, DerefMut, Range};
use std::sync::Arc;

use kernel::{
    Cursor, DedupKey, Event, Extracted, InstanceName, JournalReader, Key, Kind, Query, ReplayOrder,
    Sequence, StorageError, StoreHealth, StoredEvent, StoredEventRef, Stream, StreamId, Timestamp,
    WarmVisit,
};

use crate::cache::{BorrowedHit, ShardedArcCache};
use crate::index::{
    BlockBloomProbe, FastBuildHasher, INGESTED_SHIFT_COARSE, INGESTED_SHIFT_FINE, QueryTerms,
    TextMatcher, ascii_query_mask, fts_trigram_rarities, hash_i64_u64, hash_origin,
    ingested_coarse_hash, ingested_fine_hash, quick_text_contains_ci, short_query_term,
    stream_bucket,
};
use crate::manifest::{SegmentId, SegmentMeta};
use crate::pool::segment_pool;
use crate::postings::{
    DecodedPostingPage, INGESTED_PAGE_ROWS, LeapfrogDeltaIter, PostingEntryRef,
    RowWithBlockFilterIter, gallop_advance,
};
use crate::segment::{
    BlockMeta, BlockReadHint, COALESCE_GAP_BYTES, COALESCE_MAX_SPAN_BYTES, COLUMN_COUNT,
    CachedBlock, CachedLookup, ColumnKind, KeyFilterPage, LAZY_SINGLE_READ_MAX_BYTES, LazyBlock,
    LazyScratch, PostingSectionKind, SegmentError, SegmentReader, plan_coalesced_spans,
};

use super::catalog::{LiveCatalog, SegmentEntry, sort_entries_newest_first};
use super::write::{HOT_PAGE_EVENTS, HotPage, HotSnapshot, HotState};
use super::{
    CachedBlockEntry, Store, StoreError, StoreInner, hash_seg_id, hash_seg_kind_page, hash_seg_u32,
    to_storage_err,
};

const STACK_KEY_SPECS: usize = 32;
const ROW_VERIFY_BMH_THRESHOLD: usize = 4;
pub(super) const SELECTIVE_BYPASS_MAX: usize = 16;
const INGESTED_INDEX_SKIP_DOCS: usize = 64;
const REPLAY_WINDOW_INITIAL_MAX: u64 = 65_536;
const PARALLEL_COLD_SEG_THRESHOLD: usize = 2;
const PARALLEL_COLD_MISS_THRESHOLD: usize = 2;
const COLD_SEG_WAVE_SIZE: usize = 8;
const BLOCK_WAVE_MAX_SIZE: usize = 256;
const LOCAL_WAVE_COALESCE_GAP_BYTES: u64 = 64 << 10;
/// Cap simultaneous borrowed posting page guards below `arc-swap`'s 8 fast TLS debt slots
/// (1 reader guard + up to 6 posting page guards = 7 slots).
const MAX_BORROWED_POSTING_HITS: usize = 6;
const SCRATCH_MAX_BYTES: usize = 256 << 10;
const SCRATCH_MAX_ELEMS: usize = 4_096;
const INLINE_MAX_LIMIT: usize = 256;
const INLINE_MAX_SEGMENTS: usize = 32;
const INLINE_MAX_BLOCKS: usize = 16;
const INLINE_MAX_HOT_EVENTS: usize = INLINE_MAX_BLOCKS * HOT_PAGE_EVENTS;

#[derive(Clone, Copy)]
enum HotRowLoc {
    Page { page_idx: usize, row_idx: usize },
    Tail { chunk_idx: usize, row_idx: usize },
}

thread_local! {
    static QUERY_SCRATCH: RefCell<Option<QueryScratch>> = const { RefCell::new(None) };
    static WORKER_SCAN_SCRATCH: RefCell<Option<ScanScratch>> = const { RefCell::new(None) };
    static PAYLOAD_SCRATCH: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    static LAZY_SCRATCH: RefCell<Option<LazyScratch>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LatestSource {
    Hot,
    Segment(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LatestHeapItem {
    cursor: Cursor,
    source: LatestSource,
}

struct OpenSegCursor {
    seg_id: SegmentId,
    reader: Arc<SegmentReader>,
    blocks: Vec<BlockMeta>,
    next_block_rev: usize,
    cur_block: Option<Arc<CachedBlockEntry>>,
    cur_row: usize,
}

#[derive(Clone, Copy)]
enum WarmCursorStep {
    Next(Cursor),
    Done,
    NeedsBlocking,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TermOrigin {
    Parent,
    Sender,
    Fts,
}

struct ActiveKeySpecs<'a> {
    inline: [Option<(&'a Key, BlockBloomProbe)>; STACK_KEY_SPECS],
    len: usize,
    overflow: Option<Vec<(&'a Key, BlockBloomProbe)>>,
}

pub(super) struct QueryPlan<'a> {
    pub(super) raw_text: Option<&'a str>,
    fts_terms: Option<QueryTerms>,
    pub(super) short_term: Option<u64>,
    pub(super) ascii_chars_mask: Option<[u64; 2]>,
    pub(super) sender_hash: Option<u64>,
    pub(super) parent_hash: Option<u64>,
    pub(super) ingested_probes: IngestedWindowProbes,
}

pub(super) enum IngestedWindowProbes {
    None,
    FineOrCoarse {
        fine: [u64; 8],
        fine_len: usize,
        coarse: [u64; 8],
        coarse_len: usize,
    },
    CoarseOnly {
        coarse: [u64; 8],
        coarse_len: usize,
    },
}

struct MatchScratch {
    extracted: Extracted,
    lower: String,
    matcher: Option<Arc<TextMatcher>>,
}

struct ScanScratch {
    match_buf: MatchScratch,
    payload_buf: Vec<u8>,
    ids_a: Vec<u32>,
    row_buf: Vec<usize>,
    decoded_buf: Vec<StoredEvent>,
    lazy: LazyScratch,
}

struct QueryScratch {
    local_hits: Vec<Arc<SegmentEntry>>,
    remote_hits: Vec<Arc<SegmentEntry>>,
    overlap_seen: HashSet<Sequence, FastBuildHasher>,
    scan: ScanScratch,
}

/// RAII re-entrant-safe guard checking out per-thread query scratch buffers.
struct QueryScratchGuard {
    scratch: QueryScratch,
}

/// RAII re-entrant-safe guard checking out per-worker scan scratch buffers.
struct ScanScratchGuard {
    scratch: ScanScratch,
}

/// Lightweight RAII guard checking out a reusable payload reconstruction scratch buffer.
struct PayloadBufGuard {
    buf: Vec<u8>,
}

/// Lightweight RAII guard checking out a reusable cold lazy-block decode buffer pool.
struct LazyScratchGuard {
    scratch: LazyScratch,
}

enum PostingPageHandle {
    Borrowed(BorrowedHit<(SegmentId, u8, u32), DecodedPostingPage>),
    Owned(Arc<DecodedPostingPage>),
}

/// Static-dispatch row sink avoiding payload copies for owned `Store::query` while keeping
/// streaming `visit_query` callers 100% zero-allocation via [`StoredEventRef`].
trait RowSink {
    fn emit_cached(&mut self, block: &CachedBlock, row: usize, payload_buf: &mut Vec<u8>) -> bool;
    fn emit_owned(&mut self, stored: StoredEvent) -> bool;
}

struct RefRowSink<F>(F);

struct OwnedRowSink<'a> {
    out: &'a mut Vec<StoredEvent>,
    cap: usize,
}

impl<F: FnMut(StoredEventRef<'_>) -> bool> RowSink for RefRowSink<F> {
    #[inline]
    fn emit_cached(&mut self, block: &CachedBlock, row: usize, payload_buf: &mut Vec<u8>) -> bool {
        block
            .row_ref(row, payload_buf)
            .is_none_or(|stored| (self.0)(stored))
    }

    #[inline]
    fn emit_owned(&mut self, stored: StoredEvent) -> bool {
        (self.0)(stored.as_ref())
    }
}

impl RowSink for OwnedRowSink<'_> {
    #[inline]
    fn emit_cached(&mut self, block: &CachedBlock, row: usize, payload_buf: &mut Vec<u8>) -> bool {
        if let Some(stored) = block.materialize_row_with_scratch(row, payload_buf) {
            self.out.push(stored);
            return self.out.len() < self.cap;
        }
        true
    }

    #[inline]
    fn emit_owned(&mut self, stored: StoredEvent) -> bool {
        self.out.push(stored);
        self.out.len() < self.cap
    }
}

enum SegmentMatchStream {
    ExactDocsVec {
        docs: Vec<u32>,
        sender_filtered: bool,
    },
    ExactDocsStream {
        row_terms: Vec<(PostingPageHandle, PostingEntryRef)>,
        block_terms: Vec<(PostingPageHandle, PostingEntryRef)>,
        bid_range: Option<(u32, u32)>,
        sender_filtered: bool,
    },
    BlockIdsStream {
        block_terms: Vec<(PostingPageHandle, PostingEntryRef)>,
        bid_range: Option<(u32, u32)>,
    },
    AllBlocks,
    Empty,
}

#[derive(Clone, Copy)]
struct UncachedTerm {
    kind: PostingSectionKind,
    origin: TermOrigin,
    page_idx: usize,
    term: u64,
    rarity: u32,
}

enum ProbeCachedOutcome {
    Hit,
    Uncached,
    Empty,
}

enum PeekDocs {
    Empty,
    Small(Vec<u32>),
    More,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PruneOutcome {
    Keep { text_verified: bool },
    RejectedMeta,
    RejectedText,
}

struct ColdBlockJob {
    meta: BlockMeta,
    block_hash: u64,
    preloaded_text: Option<Box<[u8]>>,
    rows: Option<Vec<usize>>,
}

struct PreparedBlockJob {
    meta: BlockMeta,
    block_hash: u64,
    preloaded_text: Option<Box<[u8]>>,
    shared_raw: Option<(Arc<[u8]>, Range<usize>)>,
    rows: Option<Vec<usize>>,
}

struct TermSlices<'a> {
    inline: [&'a [u8]; 16],
    len: usize,
    overflow: Option<Vec<&'a [u8]>>,
}

impl<'a> TermSlices<'a> {
    fn from_handles(terms: &'a [(PostingPageHandle, PostingEntryRef)]) -> Option<Self> {
        if terms.len() <= 16 {
            let mut inline = [&[][..]; 16];
            for (slot, (handle, entry)) in inline.iter_mut().zip(terms.iter()) {
                *slot = handle.as_page()?.slice(*entry);
            }
            return Some(Self {
                inline,
                len: terms.len(),
                overflow: None,
            });
        }
        let mut vec = Vec::with_capacity(terms.len());
        for (handle, entry) in terms {
            vec.push(handle.as_page()?.slice(*entry));
        }
        Some(Self {
            inline: [&[][..]; 16],
            len: vec.len(),
            overflow: Some(vec),
        })
    }

    #[inline]
    fn as_slice(&self) -> &[&'a [u8]] {
        match &self.overflow {
            Some(vec) => vec.as_slice(),
            None => &self.inline[..self.len],
        }
    }
}

type DedupIdentity = (InstanceName, Stream, Option<Key>, Kind, u16, DedupKey);
type ReplaySegTask = (SegmentId, Arc<SegmentReader>, Vec<BlockMeta>);

impl<'a> ActiveKeySpecs<'a> {
    fn from_keys(keys: &'a HashSet<Key>) -> Self {
        let mut inline: [Option<(&'a Key, BlockBloomProbe)>; STACK_KEY_SPECS] =
            [None; STACK_KEY_SPECS];
        if keys.len() <= STACK_KEY_SPECS {
            let mut len = 0usize;
            for key in keys {
                inline[len] = Some((key, BlockBloomProbe::for_bytes(key.as_ref().as_bytes())));
                len += 1;
            }
            return Self {
                inline,
                len,
                overflow: None,
            };
        }
        let vec: Vec<(&'a Key, BlockBloomProbe)> = keys
            .iter()
            .map(|key| (key, BlockBloomProbe::for_bytes(key.as_ref().as_bytes())))
            .collect();
        let len = vec.len();
        Self {
            inline,
            len,
            overflow: Some(vec),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.overflow.as_ref().map_or(self.len, Vec::len)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn retain(&mut self, mut keep: impl FnMut(&Key) -> bool) {
        if let Some(vec) = self.overflow.as_mut() {
            vec.retain(|&(key, _)| keep(key));
            self.len = vec.len();
            return;
        }
        let mut write = 0usize;
        for read in 0..self.len {
            if let Some((key, probe)) = self.inline[read]
                && keep(key)
            {
                self.inline[write] = Some((key, probe));
                write += 1;
            }
        }
        for slot in &mut self.inline[write..self.len] {
            *slot = None;
        }
        self.len = write;
    }

    fn for_each(&self, mut visit: impl FnMut(&'a Key, BlockBloomProbe)) {
        if let Some(vec) = &self.overflow {
            for &(key, probe) in vec {
                visit(key, probe);
            }
            return;
        }
        for &(key, probe) in self.inline[..self.len].iter().flatten() {
            visit(key, probe);
        }
    }
}

impl OpenSegCursor {
    fn advance(
        &mut self,
        store: &StoreInner,
        before: Option<Cursor>,
    ) -> Result<Option<Cursor>, StorageError> {
        if let Some(block) = self
            .cur_block
            .as_deref()
            .and_then(CachedBlockEntry::as_block)
            && self.cur_row > 0
        {
            self.cur_row -= 1;
            if let Some(cursor) = block.cursor_at(self.cur_row) {
                return Ok(Some(cursor));
            }
        }
        self.cur_block = None;
        while self.next_block_rev > 0 {
            self.next_block_rev -= 1;
            let meta = self.blocks[self.next_block_rev];
            if before.is_some_and(|cursor| meta.earliest_at > cursor.at) {
                continue;
            }
            let entry = store
                .read_block_cached(self.seg_id, &self.reader, &meta)
                .map_err(|error| to_storage_err("read segment block", error))?;
            let Some(cached) = entry.as_block() else {
                continue;
            };
            let end = before.map_or(cached.len(), |cursor| {
                cached.partition_point_cursor_lt(cursor)
            });
            if end > 0 {
                self.cur_row = end - 1;
                let cursor = cached.cursor_at(self.cur_row);
                self.cur_block = Some(entry);
                return Ok(cursor);
            }
        }
        Ok(None)
    }

    fn advance_warm(
        &mut self,
        store: &StoreInner,
        before: Option<Cursor>,
        scanned_blocks: &mut usize,
    ) -> WarmCursorStep {
        if let Some(block) = self
            .cur_block
            .as_deref()
            .and_then(CachedBlockEntry::as_block)
            && self.cur_row > 0
        {
            self.cur_row -= 1;
            if let Some(cursor) = block.cursor_at(self.cur_row) {
                return WarmCursorStep::Next(cursor);
            }
        }
        self.cur_block = None;
        while self.next_block_rev > 0 {
            self.next_block_rev -= 1;
            let meta = self.blocks[self.next_block_rev];
            if before.is_some_and(|cursor| meta.earliest_at > cursor.at) {
                continue;
            }
            *scanned_blocks += 1;
            if *scanned_blocks > INLINE_MAX_BLOCKS {
                return WarmCursorStep::NeedsBlocking;
            }
            let bhash = hash_seg_u32(self.seg_id, meta.block_id);
            let Some(entry) = store.read.blocks.get((self.seg_id, meta.block_id), bhash) else {
                return WarmCursorStep::NeedsBlocking;
            };
            let Some(cached) = entry.as_block() else {
                return WarmCursorStep::NeedsBlocking;
            };
            let end = before.map_or(cached.len(), |cursor| {
                cached.partition_point_cursor_lt(cursor)
            });
            if end > 0 {
                self.cur_row = end - 1;
                let Some(cursor) = cached.cursor_at(self.cur_row) else {
                    return WarmCursorStep::NeedsBlocking;
                };
                self.cur_block = Some(entry);
                return WarmCursorStep::Next(cursor);
            }
        }
        WarmCursorStep::Done
    }

    fn current_ref<'a>(&'a self, payload_buf: &'a mut Vec<u8>) -> Option<StoredEventRef<'a>> {
        self.cur_block
            .as_deref()
            .and_then(CachedBlockEntry::as_block)
            .and_then(|block| block.row_ref(self.cur_row, payload_buf))
    }
}

impl<'a> QueryPlan<'a> {
    pub(super) fn build(query: &'a Query) -> Self {
        let raw_text = query.text.as_deref().filter(|s| !s.is_empty());
        let fts_terms = raw_text.and_then(|text| {
            let terms = QueryTerms::from_needle(text);
            (!terms.as_slice().is_empty()).then_some(terms)
        });
        let short_term = if fts_terms.is_none() {
            raw_text.and_then(short_query_term)
        } else {
            None
        };
        let ascii_chars_mask = raw_text.and_then(ascii_query_mask);
        let ingested_probes =
            build_ingested_window_probes(query.ingested_since, query.ingested_until);
        Self {
            raw_text,
            fts_terms,
            short_term,
            ascii_chars_mask,
            sender_hash: query.sender.map(hash_i64_u64),
            parent_hash: query.parent.map(hash_origin),
            ingested_probes,
        }
    }

    #[inline]
    pub(super) fn fts_terms(&self) -> &[u64] {
        self.fts_terms.as_ref().map_or(&[], QueryTerms::as_slice)
    }
}

impl MatchScratch {
    fn new() -> Self {
        Self {
            extracted: Extracted::default(),
            lower: String::new(),
            matcher: None,
        }
    }

    fn reset_for_query(&mut self) {
        self.extracted.clear();
        self.lower.clear();
        self.matcher = None;
    }

    fn clear_and_trim(&mut self) {
        self.reset_for_query();
        if self.lower.capacity() > SCRATCH_MAX_BYTES {
            self.lower = String::new();
        }
        if self.extracted.text_spans.capacity() > SCRATCH_MAX_ELEMS {
            self.extracted.text_spans = Vec::new();
        }
    }

    fn ensure_matcher(&mut self, needle: &str) -> &TextMatcher {
        let arc: &Arc<TextMatcher> = self
            .matcher
            .get_or_insert_with(|| Arc::new(TextMatcher::new(needle)));
        arc.as_ref()
    }

    fn ensure_matcher_arc(&mut self, needle: &str) -> Arc<TextMatcher> {
        Arc::clone(
            self.matcher
                .get_or_insert_with(|| Arc::new(TextMatcher::new(needle))),
        )
    }
}

impl ScanScratch {
    fn new() -> Self {
        Self {
            match_buf: MatchScratch::new(),
            payload_buf: Vec::new(),
            ids_a: Vec::new(),
            row_buf: Vec::new(),
            decoded_buf: Vec::new(),
            lazy: LazyScratch::new(),
        }
    }

    fn reset_for_query(&mut self) {
        self.match_buf.reset_for_query();
        self.payload_buf.clear();
        self.ids_a.clear();
        self.row_buf.clear();
        self.decoded_buf.clear();
        self.lazy.reset();
    }

    fn clear_and_trim(&mut self) {
        self.match_buf.clear_and_trim();
        self.payload_buf.clear();
        self.ids_a.clear();
        self.row_buf.clear();
        self.decoded_buf.clear();
        self.lazy.clear_and_trim(SCRATCH_MAX_BYTES);
        if self.payload_buf.capacity() > SCRATCH_MAX_BYTES {
            self.payload_buf = Vec::new();
        }
        if self.ids_a.capacity() > SCRATCH_MAX_ELEMS {
            self.ids_a = Vec::new();
        }
        if self.row_buf.capacity() > SCRATCH_MAX_ELEMS {
            self.row_buf = Vec::new();
        }
        if self.decoded_buf.capacity() > SCRATCH_MAX_ELEMS {
            self.decoded_buf = Vec::new();
        }
    }
}

impl QueryScratch {
    fn new() -> Self {
        Self {
            local_hits: Vec::new(),
            remote_hits: Vec::new(),
            overlap_seen: HashSet::with_hasher(FastBuildHasher),
            scan: ScanScratch::new(),
        }
    }

    fn reset_for_query(&mut self) {
        self.local_hits.clear();
        self.remote_hits.clear();
        self.overlap_seen.clear();
        self.scan.reset_for_query();
    }
}

impl QueryScratchGuard {
    fn acquire() -> Self {
        let mut scratch = QUERY_SCRATCH
            .try_with(|cell| cell.borrow_mut().take())
            .ok()
            .flatten()
            .unwrap_or_else(QueryScratch::new);
        scratch.reset_for_query();
        Self { scratch }
    }
}

impl Deref for QueryScratchGuard {
    type Target = QueryScratch;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.scratch
    }
}

impl DerefMut for QueryScratchGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.scratch
    }
}

impl Drop for QueryScratchGuard {
    fn drop(&mut self) {
        let mut scratch = std::mem::replace(&mut self.scratch, QueryScratch::new());
        // Clear SegmentEntry Arcs before returning to TLS so SegmentLeases are never pinned.
        scratch.local_hits.clear();
        scratch.remote_hits.clear();
        scratch.overlap_seen.clear();
        scratch.scan.clear_and_trim();
        if scratch.local_hits.capacity() > SCRATCH_MAX_ELEMS {
            scratch.local_hits = Vec::new();
        }
        if scratch.remote_hits.capacity() > SCRATCH_MAX_ELEMS {
            scratch.remote_hits = Vec::new();
        }
        if scratch.overlap_seen.capacity() > SCRATCH_MAX_ELEMS {
            scratch.overlap_seen = HashSet::with_hasher(FastBuildHasher);
        }
        let _ = QUERY_SCRATCH.try_with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(scratch);
            }
        });
    }
}

impl ScanScratchGuard {
    #[inline]
    fn acquire() -> Self {
        let mut scratch = WORKER_SCAN_SCRATCH
            .try_with(|cell| cell.borrow_mut().take())
            .ok()
            .flatten()
            .unwrap_or_else(ScanScratch::new);
        scratch.reset_for_query();
        Self { scratch }
    }
}

impl Deref for ScanScratchGuard {
    type Target = ScanScratch;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.scratch
    }
}

impl DerefMut for ScanScratchGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.scratch
    }
}

impl Drop for ScanScratchGuard {
    fn drop(&mut self) {
        let mut scratch = std::mem::replace(&mut self.scratch, ScanScratch::new());
        scratch.clear_and_trim();
        let _ = WORKER_SCAN_SCRATCH.try_with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(scratch);
            }
        });
    }
}

impl PayloadBufGuard {
    #[inline]
    fn acquire() -> Self {
        let mut buf = PAYLOAD_SCRATCH
            .try_with(|cell| cell.borrow_mut().take())
            .ok()
            .flatten()
            .unwrap_or_default();
        buf.clear();
        Self { buf }
    }
}

impl Deref for PayloadBufGuard {
    type Target = Vec<u8>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for PayloadBufGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl Drop for PayloadBufGuard {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        if buf.capacity() > SCRATCH_MAX_BYTES {
            buf = Vec::new();
        }
        let _ = PAYLOAD_SCRATCH.try_with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(buf);
            }
        });
    }
}

impl LazyScratchGuard {
    #[inline]
    fn acquire() -> Self {
        let mut scratch = LAZY_SCRATCH
            .try_with(|cell| cell.borrow_mut().take())
            .ok()
            .flatten()
            .unwrap_or_else(LazyScratch::new);
        scratch.reset();
        Self { scratch }
    }
}

impl Deref for LazyScratchGuard {
    type Target = LazyScratch;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.scratch
    }
}

impl DerefMut for LazyScratchGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.scratch
    }
}

impl Drop for LazyScratchGuard {
    fn drop(&mut self) {
        let mut scratch = std::mem::replace(&mut self.scratch, LazyScratch::new());
        scratch.clear_and_trim(SCRATCH_MAX_BYTES);
        let _ = LAZY_SCRATCH.try_with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(scratch);
            }
        });
    }
}

impl PostingPageHandle {
    #[inline]
    fn as_page(&self) -> Option<&DecodedPostingPage> {
        match self {
            Self::Borrowed(hit) => hit.get(),
            Self::Owned(arc) => Some(arc.as_ref()),
        }
    }
}

impl StoreInner {
    fn row_matches_full(
        &self,
        event: &Event,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
    ) -> bool {
        if let Some(source) = &query.source
            && &event.source != source
        {
            return false;
        }
        if let Some(stream) = &query.stream
            && !stream.holds(event)
        {
            return false;
        }
        if let Some(kind) = &query.kind
            && &event.kind != kind
        {
            return false;
        }
        if let Some(since) = query.since
            && event.at < since
        {
            return false;
        }
        if let Some(until) = query.until
            && event.at > until
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && event.ingested_at < since
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && event.ingested_at > until
        {
            return false;
        }
        if let Some(parent) = query.parent
            && event.parent != Some(parent)
        {
            return false;
        }
        if query.sender.is_some() || plan.raw_text.is_some() {
            return self.row_matches_extracted_parts(
                &event.kind,
                event.version,
                event.payload.as_ref(),
                query.sender,
                plan.raw_text,
                &mut scratch.match_buf,
                use_bmh,
            );
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn row_matches_extracted_parts(
        &self,
        kind: &Kind,
        version: u16,
        payload: &[u8],
        wanted_sender: Option<i64>,
        raw_text: Option<&str>,
        scratch: &mut MatchScratch,
        use_bmh: bool,
    ) -> bool {
        let prechecked = if let Some(needle) = raw_text
            && (needle.is_ascii() || std::str::from_utf8(payload).is_ok())
        {
            if !matches_text_fast(payload, needle, scratch, use_bmh) {
                return false;
            }
            true
        } else {
            false
        };
        scratch.extracted.clear();
        let mut matched_shape = false;
        for shape in self.shapes.iter() {
            if shape.kind().matches(kind, version) {
                shape.extract(payload, &mut scratch.extracted);
                matched_shape = true;
                break;
            }
        }
        if let Some(sender) = wanted_sender
            && scratch.extracted.sender != Some(sender)
        {
            return false;
        }
        if let Some(needle) = raw_text {
            if !matched_shape && prechecked {
                return true;
            }
            return text_matches_extracted(payload, matched_shape, needle, scratch, use_bmh);
        }
        true
    }

    #[inline]
    fn cached_row_matches_meta<'a>(
        block: &'a CachedBlock,
        row: usize,
        query: &Query,
        check_bounds: bool,
    ) -> Option<(&'a Kind, u16)> {
        if check_bounds {
            if let Some(since) = query.since
                && block
                    .times()
                    .get(row)
                    .is_none_or(|&t| t < since.as_millis())
            {
                return None;
            }
            if let Some(until) = query.until
                && block
                    .times()
                    .get(row)
                    .is_none_or(|&t| t > until.as_millis())
            {
                return None;
            }
        }
        if let Some(since) = query.ingested_since
            && block
                .ingested_times()
                .get(row)
                .is_none_or(|&t| t < since.as_millis())
        {
            return None;
        }
        if let Some(until) = query.ingested_until
            && block
                .ingested_times()
                .get(row)
                .is_none_or(|&t| t > until.as_millis())
        {
            return None;
        }
        let (kind, version) = block.kind_at(row)?;
        if let Some(wanted_kind) = &query.kind
            && kind != wanted_kind
        {
            return None;
        }
        if let Some(parent) = query.parent
            && block.parent_at(row) != Some(parent)
        {
            return None;
        }
        Some((kind, version))
    }

    #[allow(clippy::too_many_arguments)]
    fn cached_row_matches(
        &self,
        block: &CachedBlock,
        row: usize,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        use_bmh: bool,
        skip_sender_extract: bool,
        check_bounds: bool,
    ) -> bool {
        let Some((kind, version)) = Self::cached_row_matches_meta(block, row, query, check_bounds)
        else {
            return false;
        };
        let check_sender = if skip_sender_extract {
            None
        } else {
            query.sender
        };
        if check_sender.is_none()
            && let Some(needle) = plan.raw_text
            && let Some(text) = block.single_span_text_at(row)
        {
            return matches_text_fast(text, needle, &mut scratch.match_buf, use_bmh);
        }
        if check_sender.is_some() || plan.raw_text.is_some() {
            let Some(payload) = block.payload_ref_into(row, &mut scratch.payload_buf) else {
                return false;
            };
            return self.row_matches_extracted_parts(
                kind,
                version,
                payload,
                check_sender,
                plan.raw_text,
                &mut scratch.match_buf,
                use_bmh,
            );
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn probe_cached_posting_term(
        &self,
        seg_id: SegmentId,
        kind: PostingSectionKind,
        origin: TermOrigin,
        page_idx: usize,
        term: u64,
        borrowed_count: &mut usize,
        row_terms: &mut Vec<(PostingPageHandle, PostingEntryRef)>,
        block_terms: &mut Vec<(PostingPageHandle, PostingEntryRef)>,
        sender_filtered: &mut bool,
    ) -> ProbeCachedOutcome {
        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
        let key = (seg_id, kind as u8, p_u32);
        let hash = hash_seg_kind_page(seg_id, kind as u8, p_u32);
        if *borrowed_count < MAX_BORROWED_POSTING_HITS
            && let Some(hit) = self.read.posting_pages.get_borrowed(key, hash)
        {
            let Some(page) = hit.get() else {
                return ProbeCachedOutcome::Empty;
            };
            let Some(entry) = page.lookup_entry(term) else {
                return ProbeCachedOutcome::Empty;
            };
            if entry.byte_len() == 0 {
                return ProbeCachedOutcome::Empty;
            }
            *borrowed_count += 1;
            let handle = PostingPageHandle::Borrowed(hit);
            if entry.is_row_level {
                row_terms.push((handle, entry));
                if origin == TermOrigin::Sender {
                    *sender_filtered = true;
                }
            } else {
                block_terms.push((handle, entry));
            }
            return ProbeCachedOutcome::Hit;
        }
        if let Some(page) = self.read.posting_pages.get(key, hash) {
            let Some(entry) = page.lookup_entry(term) else {
                return ProbeCachedOutcome::Empty;
            };
            if entry.byte_len() == 0 {
                return ProbeCachedOutcome::Empty;
            }
            let handle = PostingPageHandle::Owned(page);
            if entry.is_row_level {
                row_terms.push((handle, entry));
                if origin == TermOrigin::Sender {
                    *sender_filtered = true;
                }
            } else {
                block_terms.push((handle, entry));
            }
            return ProbeCachedOutcome::Hit;
        }
        ProbeCachedOutcome::Uncached
    }

    fn load_posting_pages_batch(
        self: &Arc<Self>,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        reader_arc_slot: &mut Option<Arc<SegmentReader>>,
        batch: &[(PostingSectionKind, usize)],
        workers: usize,
    ) -> Result<Vec<Option<Arc<DecodedPostingPage>>>, StoreError> {
        if batch.len() <= 1 || workers <= 1 {
            let mut out = Vec::with_capacity(batch.len());
            for &(kind, page_idx) in batch {
                out.push(self.load_posting_page(seg.seg_id, reader, kind, page_idx)?);
            }
            return Ok(out);
        }
        let reader_arc = if let Some(existing) = reader_arc_slot {
            Arc::clone(existing)
        } else {
            let opened = self.open_segment(seg)?;
            *reader_arc_slot = Some(Arc::clone(&opened));
            opened
        };
        let specs: Arc<[(PostingSectionKind, usize)]> = Arc::from(batch);
        let seg_id = seg.seg_id;
        let store = Arc::clone(self);
        let run_workers = workers.min(batch.len());
        let results = segment_pool()
            .run_collect(
                batch.len(),
                run_workers,
                move |idx| -> Result<Option<Arc<DecodedPostingPage>>, StoreError> {
                    let (kind, page_idx) = specs[idx];
                    store.load_posting_page(seg_id, &reader_arc, kind, page_idx)
                },
            )
            .map_err(|_| {
                StoreError::Io(std::io::Error::other("posting page wave worker panicked"))
            })?;
        let mut out = Vec::with_capacity(results.len());
        for res in results {
            out.push(res?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn resolve_segment_matches(
        self: &Arc<Self>,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        reader_arc_slot: &mut Option<Arc<SegmentReader>>,
        query: &Query,
        plan: &QueryPlan<'_>,
        workers: usize,
        scratch: &mut ScanScratch,
    ) -> Result<SegmentMatchStream, StoreError> {
        let stream_bid_range = if let Some(stream) = &query.stream {
            let Some(range) = reader.stream_block_id_range(stream)? else {
                return Ok(SegmentMatchStream::Empty);
            };
            Some(range)
        } else {
            None
        };

        let mut row_terms: Vec<(PostingPageHandle, PostingEntryRef)> = Vec::new();
        let mut block_terms: Vec<(PostingPageHandle, PostingEntryRef)> = Vec::new();
        let mut uncached: Vec<UncachedTerm> = Vec::new();
        let mut borrowed_count = 0usize;
        let mut sender_filtered = false;

        // Phase 1: Zero-I/O cache probe across Parents, Senders, and Fts.
        if let Some(ph) = plan.parent_hash
            && let Some(dir) = reader.posting_dir(PostingSectionKind::Parents)?
        {
            let Some(page_idx) = dir.find_page(ph) else {
                return Ok(SegmentMatchStream::Empty);
            };
            match self.probe_cached_posting_term(
                seg.seg_id,
                PostingSectionKind::Parents,
                TermOrigin::Parent,
                page_idx,
                ph,
                &mut borrowed_count,
                &mut row_terms,
                &mut block_terms,
                &mut sender_filtered,
            ) {
                ProbeCachedOutcome::Hit => {}
                ProbeCachedOutcome::Empty => return Ok(SegmentMatchStream::Empty),
                ProbeCachedOutcome::Uncached => uncached.push(UncachedTerm {
                    kind: PostingSectionKind::Parents,
                    origin: TermOrigin::Parent,
                    page_idx,
                    term: ph,
                    rarity: 0,
                }),
            }
        }

        if let Some(sh) = plan.sender_hash
            && let Some(dir) = reader.posting_dir(PostingSectionKind::Senders)?
        {
            let Some(page_idx) = dir.find_page(sh) else {
                return Ok(SegmentMatchStream::Empty);
            };
            match self.probe_cached_posting_term(
                seg.seg_id,
                PostingSectionKind::Senders,
                TermOrigin::Sender,
                page_idx,
                sh,
                &mut borrowed_count,
                &mut row_terms,
                &mut block_terms,
                &mut sender_filtered,
            ) {
                ProbeCachedOutcome::Hit => {}
                ProbeCachedOutcome::Empty => return Ok(SegmentMatchStream::Empty),
                ProbeCachedOutcome::Uncached => uncached.push(UncachedTerm {
                    kind: PostingSectionKind::Senders,
                    origin: TermOrigin::Sender,
                    page_idx,
                    term: sh,
                    rarity: 1,
                }),
            }
        }

        let short_buf;
        let fts_terms = plan.fts_terms();
        let terms: &[u64] = if !fts_terms.is_empty() {
            fts_terms
        } else if let Some(short_term) = plan.short_term
            && reader.has_short_text()
        {
            short_buf = [short_term];
            &short_buf
        } else {
            &[]
        };
        if !terms.is_empty() {
            if let Some(fts_dir) = reader.posting_dir(PostingSectionKind::Fts)? {
                let uncached_fts_start = uncached.len();
                for &term in terms {
                    let Some(page_idx) = fts_dir.find_page(term) else {
                        return Ok(SegmentMatchStream::Empty);
                    };
                    match self.probe_cached_posting_term(
                        seg.seg_id,
                        PostingSectionKind::Fts,
                        TermOrigin::Fts,
                        page_idx,
                        term,
                        &mut borrowed_count,
                        &mut row_terms,
                        &mut block_terms,
                        &mut sender_filtered,
                    ) {
                        ProbeCachedOutcome::Hit => {}
                        ProbeCachedOutcome::Empty => return Ok(SegmentMatchStream::Empty),
                        ProbeCachedOutcome::Uncached => uncached.push(UncachedTerm {
                            kind: PostingSectionKind::Fts,
                            origin: TermOrigin::Fts,
                            page_idx,
                            term,
                            rarity: 2,
                        }),
                    }
                }
                if uncached.len() - uncached_fts_start > 1
                    && let Some(raw_text) = plan.raw_text
                {
                    let rarities = fts_trigram_rarities(raw_text);
                    for item in &mut uncached[uncached_fts_start..] {
                        if let Some(&(_, rank)) = rarities.iter().find(|&&(t, _)| t == item.term) {
                            item.rarity = 2u32.saturating_add(rank);
                        }
                    }
                }
            } else if reader.has_short_text() {
                return Ok(SegmentMatchStream::Empty);
            }
        }

        let shift = reader.row_bits();
        let row_mask = (1u32 << shift) - 1;
        let mut early_small_docs: Option<Vec<u32>> = None;

        // Phase 2: Pre-check cached terms before issuing any cold posting page pread.
        if !uncached.is_empty() {
            if !row_terms.is_empty() {
                match peek_row_docs_limited(
                    &row_terms,
                    &block_terms,
                    stream_bid_range,
                    shift,
                    ROW_VERIFY_BMH_THRESHOLD,
                ) {
                    PeekDocs::Empty => return Ok(SegmentMatchStream::Empty),
                    PeekDocs::Small(small) => {
                        early_small_docs = Some(small);
                        uncached.clear();
                    }
                    PeekDocs::More => {}
                }
            } else if block_terms.len() >= 2
                && block_terms_are_empty(&block_terms, stream_bid_range)
            {
                return Ok(SegmentMatchStream::Empty);
            }
        }

        // Phase 3: Load uncached posting pages rarest-first, stopping on 0 or <= 4 candidates.
        if !uncached.is_empty() {
            uncached.sort_unstable_by_key(|u| (u.kind as u8, u.page_idx));
            let mut page_groups: Vec<(u32, PostingSectionKind, usize, usize, usize)> = Vec::new();
            let mut i = 0usize;
            while i < uncached.len() {
                let kind = uncached[i].kind;
                let page_idx = uncached[i].page_idx;
                let mut min_rarity = uncached[i].rarity;
                let start = i;
                i += 1;
                while i < uncached.len()
                    && uncached[i].kind == kind
                    && uncached[i].page_idx == page_idx
                {
                    min_rarity = min_rarity.min(uncached[i].rarity);
                    i += 1;
                }
                page_groups.push((min_rarity, kind, page_idx, start, i));
            }
            page_groups.sort_unstable_by_key(|&(rarity, kind, page_idx, _, _)| {
                (rarity, kind as u8, page_idx)
            });

            // Always load the rarest page first to preserve zero-extra-I/O early exits;
            // if > 4 candidates survive, load remaining cold posting pages in parallel waves.
            let mut group_pos = 0usize;
            let wave_stride = workers.clamp(2, 8);
            while group_pos < page_groups.len() {
                let batch_len = if group_pos == 0 || workers <= 1 {
                    1
                } else {
                    (page_groups.len() - group_pos).min(wave_stride)
                };
                let slice = &page_groups[group_pos..group_pos + batch_len];
                let specs: Vec<(PostingSectionKind, usize)> = slice
                    .iter()
                    .map(|&(_, kind, page_idx, _, _)| (kind, page_idx))
                    .collect();
                let loaded =
                    self.load_posting_pages_batch(seg, reader, reader_arc_slot, &specs, workers)?;
                for (page_opt, &(_, _, _, start, end)) in loaded.into_iter().zip(slice.iter()) {
                    let Some(page) = page_opt else {
                        return Ok(SegmentMatchStream::Empty);
                    };
                    for u in &uncached[start..end] {
                        let Some(entry) = page.lookup_entry(u.term) else {
                            return Ok(SegmentMatchStream::Empty);
                        };
                        if entry.byte_len() == 0 {
                            return Ok(SegmentMatchStream::Empty);
                        }
                        let handle = PostingPageHandle::Owned(Arc::clone(&page));
                        if entry.is_row_level {
                            row_terms.push((handle, entry));
                            if u.origin == TermOrigin::Sender {
                                sender_filtered = true;
                            }
                        } else {
                            block_terms.push((handle, entry));
                        }
                    }
                }
                group_pos += batch_len;
                if group_pos < page_groups.len() {
                    if !row_terms.is_empty() {
                        match peek_row_docs_limited(
                            &row_terms,
                            &block_terms,
                            stream_bid_range,
                            shift,
                            ROW_VERIFY_BMH_THRESHOLD,
                        ) {
                            PeekDocs::Empty => return Ok(SegmentMatchStream::Empty),
                            PeekDocs::Small(small) => {
                                early_small_docs = Some(small);
                                break;
                            }
                            PeekDocs::More => {}
                        }
                    } else if block_terms.len() >= 2
                        && block_terms_are_empty(&block_terms, stream_bid_range)
                    {
                        return Ok(SegmentMatchStream::Empty);
                    }
                }
            }
        }

        if let Some(small) = early_small_docs {
            return Ok(SegmentMatchStream::ExactDocsVec {
                docs: small,
                sender_filtered,
            });
        }

        // Phase 4: Optional IngestedIndex gate, otherwise return zero-alloc streaming matches.
        let has_ingested_filter = query.ingested_since.is_some() || query.ingested_until.is_some();
        if has_ingested_filter && let Some(dir) = reader.ingested_dir()? {
            if !row_terms.is_empty() {
                match peek_row_docs_limited(
                    &row_terms,
                    &block_terms,
                    stream_bid_range,
                    shift,
                    INGESTED_INDEX_SKIP_DOCS,
                ) {
                    PeekDocs::Empty => return Ok(SegmentMatchStream::Empty),
                    PeekDocs::Small(small) => {
                        return Ok(SegmentMatchStream::ExactDocsVec {
                            docs: small,
                            sender_filtered,
                        });
                    }
                    PeekDocs::More => {}
                }
            }
            let since_ms = query.ingested_since.map_or(i64::MIN, Timestamp::as_millis);
            let until_ms = query.ingested_until.map_or(i64::MAX, Timestamp::as_millis);
            let first_page = dir.pages.partition_point(|p| p.last_ts < since_ms);
            let end_page = dir.pages.partition_point(|p| p.first_ts <= until_ms);
            let matching_pages = end_page.saturating_sub(first_page);
            if matching_pages == 0 {
                return Ok(SegmentMatchStream::Empty);
            }
            let skip_by_coverage = row_terms.is_empty()
                && query.limit > 0
                && matching_pages.saturating_mul(INGESTED_PAGE_ROWS)
                    > query.limit.saturating_mul(64).max(4_096)
                && matching_pages.saturating_mul(4) > dir.pages.len();
            if !skip_by_coverage {
                let mut ing_docs = Vec::new();
                let mut missed_pages: Vec<(usize, crate::postings::IngestedPageRef)> = Vec::new();
                for page_idx in first_page..end_page {
                    let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
                    let hash = hash_seg_u32(seg.seg_id, p_u32);
                    if let Some(hit) = self
                        .read
                        .ingested_pages
                        .get_borrowed((seg.seg_id, p_u32), hash)
                        && let Some(page) = hit.get()
                    {
                        page.collect_range(
                            query.ingested_since,
                            query.ingested_until,
                            &mut ing_docs,
                        );
                    } else if let Some(&page_ref) = dir.pages.get(page_idx) {
                        missed_pages.push((page_idx, page_ref));
                    }
                }
                if missed_pages.len() == 1 {
                    if let Some(page) =
                        self.load_ingested_page(seg.seg_id, reader, missed_pages[0].0)?
                    {
                        page.collect_range(
                            query.ingested_since,
                            query.ingested_until,
                            &mut ing_docs,
                        );
                    }
                } else if missed_pages.len() > 1 {
                    let page_refs: Vec<crate::postings::IngestedPageRef> =
                        missed_pages.iter().map(|&(_, pref)| pref).collect();
                    let decoded_pages = reader.read_ingested_pages_coalesced(&page_refs)?;
                    for ((page_idx, _), decoded) in missed_pages.into_iter().zip(decoded_pages) {
                        let page = Arc::new(decoded);
                        page.collect_range(
                            query.ingested_since,
                            query.ingested_until,
                            &mut ing_docs,
                        );
                        let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
                        let hash = hash_seg_u32(seg.seg_id, p_u32);
                        let bytes = page.approx_bytes();
                        self.read.ingested_pages.insert_sized(
                            (seg.seg_id, p_u32),
                            hash,
                            page,
                            bytes,
                        );
                    }
                }
                if ing_docs.is_empty() {
                    return Ok(SegmentMatchStream::Empty);
                }
                ing_docs.sort_unstable();
                ing_docs.dedup();
                if let Some((lo_bid, hi_bid)) = stream_bid_range {
                    slice_u32_range_in_place(
                        &mut ing_docs,
                        lo_bid << shift,
                        (hi_bid << shift) | row_mask,
                    );
                }
                if ing_docs.is_empty() {
                    return Ok(SegmentMatchStream::Empty);
                }
                if !row_terms.is_empty() {
                    let Some(row_slices) = TermSlices::from_handles(&row_terms) else {
                        return Ok(SegmentMatchStream::Empty);
                    };
                    let Some(block_slices) = TermSlices::from_handles(&block_terms) else {
                        return Ok(SegmentMatchStream::Empty);
                    };
                    let max_ing = ing_docs[ing_docs.len() - 1];
                    scratch.ids_a.clear();
                    let mut idx = 0usize;
                    let iter = RowWithBlockFilterIter::new(
                        row_slices.as_slice(),
                        block_slices.as_slice(),
                        stream_bid_range,
                        shift,
                    );
                    for doc in iter {
                        if doc > max_ing {
                            break;
                        }
                        idx = gallop_advance(&ing_docs, idx, doc);
                        if idx >= ing_docs.len() {
                            break;
                        }
                        if ing_docs[idx] == doc {
                            scratch.ids_a.push(doc);
                            idx += 1;
                        }
                    }
                    if scratch.ids_a.is_empty() {
                        return Ok(SegmentMatchStream::Empty);
                    }
                    return Ok(SegmentMatchStream::ExactDocsVec {
                        docs: std::mem::take(&mut scratch.ids_a),
                        sender_filtered,
                    });
                }
                if !block_terms.is_empty() {
                    let Some(block_slices) = TermSlices::from_handles(&block_terms) else {
                        return Ok(SegmentMatchStream::Empty);
                    };
                    let (b_lo, b_hi) = stream_bid_range.unwrap_or((0, u32::MAX));
                    let mut block_iter =
                        LeapfrogDeltaIter::new(block_slices.as_slice(), b_lo, b_hi);
                    let mut cur_bid = block_iter.next();
                    ing_docs.retain(|&doc_id| {
                        let bid = doc_id >> shift;
                        while let Some(b) = cur_bid {
                            if b >= bid {
                                return b == bid;
                            }
                            cur_bid = block_iter.seek(bid);
                        }
                        false
                    });
                    if ing_docs.is_empty() {
                        return Ok(SegmentMatchStream::Empty);
                    }
                }
                return Ok(SegmentMatchStream::ExactDocsVec {
                    docs: ing_docs,
                    sender_filtered: false,
                });
            }
        }

        if !row_terms.is_empty() {
            return Ok(SegmentMatchStream::ExactDocsStream {
                row_terms,
                block_terms,
                bid_range: stream_bid_range,
                sender_filtered,
            });
        }
        if !block_terms.is_empty() {
            return Ok(SegmentMatchStream::BlockIdsStream {
                block_terms,
                bid_range: stream_bid_range,
            });
        }
        Ok(SegmentMatchStream::AllBlocks)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn visit_query_segment(
        self: &Arc<Self>,
        seg: &SegmentMeta,
        query: &Query,
        plan: &QueryPlan<'_>,
        limit_hint: usize,
        block_workers: usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Result<bool, StoreError> {
        let seg_hash = hash_seg_id(seg.seg_id);
        let owned_reader;
        let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
        let mut reader_arc_slot: Option<Arc<SegmentReader>> = None;
        let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(BorrowedHit::get)
        {
            r
        } else {
            owned_reader = self.open_segment(seg)?;
            reader_arc_slot = Some(Arc::clone(&owned_reader));
            owned_reader.as_ref()
        };
        if let Some(source) = &query.source
            && !reader.has_source(source)
        {
            return Ok(true);
        }
        let wanted_kind_idx = match &query.kind {
            Some(kind) => match reader.kind_index(kind) {
                Some(idx) => Some(idx),
                None => return Ok(true),
            },
            None => None,
        };
        let workers = block_workers.max(1);
        let matched = self.resolve_segment_matches(
            seg,
            reader,
            &mut reader_arc_slot,
            query,
            plan,
            workers,
            scratch,
        )?;
        let initial_wave = (workers.saturating_mul(2))
            .min(limit_hint.max(2))
            .clamp(2, 24);
        let mut keep_going = true;
        match matched {
            SegmentMatchStream::Empty => {}
            SegmentMatchStream::ExactDocsVec {
                docs,
                sender_filtered,
            } => {
                let use_bmh = docs.len() > ROW_VERIFY_BMH_THRESHOLD;
                keep_going = self.visit_exact_docs_iter(
                    seg,
                    reader,
                    &mut reader_arc_slot,
                    docs.into_iter(),
                    use_bmh,
                    sender_filtered,
                    query,
                    wanted_kind_idx,
                    plan,
                    limit_hint,
                    workers,
                    scratch,
                    sink,
                )?;
            }
            SegmentMatchStream::ExactDocsStream {
                row_terms,
                block_terms,
                bid_range,
                sender_filtered,
            } => {
                if let (Some(row_slices), Some(block_slices)) = (
                    TermSlices::from_handles(&row_terms),
                    TermSlices::from_handles(&block_terms),
                ) {
                    let iter = RowWithBlockFilterIter::new(
                        row_slices.as_slice(),
                        block_slices.as_slice(),
                        bid_range,
                        reader.row_bits(),
                    );
                    keep_going = self.visit_exact_docs_iter(
                        seg,
                        reader,
                        &mut reader_arc_slot,
                        iter,
                        true,
                        sender_filtered,
                        query,
                        wanted_kind_idx,
                        plan,
                        limit_hint,
                        workers,
                        scratch,
                        sink,
                    )?;
                }
            }
            SegmentMatchStream::BlockIdsStream {
                block_terms,
                bid_range,
            } => {
                if let Some(block_slices) = TermSlices::from_handles(&block_terms) {
                    let (b_lo, b_hi) = bid_range.unwrap_or((0, u32::MAX));
                    let mut pending_cold: Vec<ColdBlockJob> = Vec::new();
                    let mut wave_target = initial_wave;
                    let mut remaining = limit_hint;
                    let mut query_arc: Option<Arc<Query>> = None;
                    for bid in LeapfrogDeltaIter::new(block_slices.as_slice(), b_lo, b_hi) {
                        let Some(meta) = reader.block_meta_by_id(bid)? else {
                            continue;
                        };
                        keep_going = self.handle_candidate_block(
                            seg,
                            reader,
                            &mut reader_arc_slot,
                            &meta,
                            query,
                            &mut query_arc,
                            wanted_kind_idx,
                            plan,
                            &mut remaining,
                            workers,
                            &mut pending_cold,
                            &mut wave_target,
                            scratch,
                            sink,
                        )?;
                        if !keep_going {
                            break;
                        }
                    }
                    if keep_going && !pending_cold.is_empty() {
                        keep_going = self.flush_cold_block_wave(
                            seg,
                            reader,
                            &mut reader_arc_slot,
                            &mut pending_cold,
                            false,
                            query,
                            &mut query_arc,
                            wanted_kind_idx,
                            plan,
                            &mut remaining,
                            workers,
                            scratch,
                            sink,
                        )?;
                    }
                }
            }
            SegmentMatchStream::AllBlocks => {
                let mut pending_cold: Vec<ColdBlockJob> = Vec::new();
                let mut wave_target = initial_wave;
                let mut remaining = limit_hint;
                let mut query_arc: Option<Arc<Query>> = None;
                let cb = |meta: &BlockMeta| -> Result<bool, StoreError> {
                    keep_going = self.handle_candidate_block(
                        seg,
                        reader,
                        &mut reader_arc_slot,
                        meta,
                        query,
                        &mut query_arc,
                        wanted_kind_idx,
                        plan,
                        &mut remaining,
                        workers,
                        &mut pending_cold,
                        &mut wave_target,
                        scratch,
                        sink,
                    )?;
                    Ok(keep_going)
                };
                if let Some(sid) = &query.stream {
                    reader.for_each_stream_block(sid, cb)?;
                } else {
                    reader.for_each_all_blocks(cb)?;
                }
                if keep_going && !pending_cold.is_empty() {
                    keep_going = self.flush_cold_block_wave(
                        seg,
                        reader,
                        &mut reader_arc_slot,
                        &mut pending_cold,
                        false,
                        query,
                        &mut query_arc,
                        wanted_kind_idx,
                        plan,
                        &mut remaining,
                        workers,
                        scratch,
                        sink,
                    )?;
                }
            }
        }
        Ok(keep_going)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn visit_exact_docs_iter(
        self: &Arc<Self>,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        reader_arc_slot: &mut Option<Arc<SegmentReader>>,
        mut docs: impl Iterator<Item = u32>,
        use_bmh: bool,
        sender_filtered: bool,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        limit_hint: usize,
        workers: usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Result<bool, StoreError> {
        let mut pending_cold: Vec<ColdBlockJob> = Vec::new();
        let mut pending_rows = 0usize;
        let mut remaining = limit_hint;
        let min_wave_blocks = workers.saturating_mul(2).clamp(4, 24);
        let mut query_arc: Option<Arc<Query>> = None;
        let mut pending_doc = docs.next();
        while let Some(first_doc) = pending_doc {
            let (block_id, first_row) = reader.split_doc_id(first_doc);
            scratch.row_buf.clear();
            scratch.row_buf.push(first_row);
            pending_doc = None;
            for next_doc in docs.by_ref() {
                let (bid, ridx) = reader.split_doc_id(next_doc);
                if bid != block_id {
                    pending_doc = Some(next_doc);
                    break;
                }
                scratch.row_buf.push(ridx);
            }
            let Some(meta) = reader.block_meta_by_id(block_id)? else {
                continue;
            };
            if let Some(source) = &query.source
                && reader
                    .stream_at(meta.stream_idx)
                    .is_none_or(|stream| &stream.source != source)
            {
                continue;
            }
            if !block_matches_bounds(&meta, query, wanted_kind_idx) {
                continue;
            }
            let hash = hash_seg_u32(seg.seg_id, block_id);
            let mut row_indices = std::mem::take(&mut scratch.row_buf);
            let mut preloaded_text: Option<Box<[u8]>> = None;
            if let Some(hit) = self.read.blocks.get_borrowed((seg.seg_id, block_id), hash)
                && let Some(entry) = hit.get()
            {
                match entry {
                    CachedBlockEntry::Block(cached) => {
                        if !pending_cold.is_empty() {
                            pending_rows = 0;
                            let ok = self.flush_cold_block_wave(
                                seg,
                                reader,
                                reader_arc_slot,
                                &mut pending_cold,
                                sender_filtered,
                                query,
                                &mut query_arc,
                                wanted_kind_idx,
                                plan,
                                &mut remaining,
                                workers,
                                scratch,
                                sink,
                            )?;
                            if !ok {
                                scratch.row_buf = row_indices;
                                return Ok(false);
                            }
                        }
                        let mut keep_going = true;
                        for &ridx in &row_indices {
                            if self.cached_row_matches(
                                cached,
                                ridx,
                                query,
                                plan,
                                scratch,
                                use_bmh,
                                sender_filtered,
                                true,
                            ) {
                                remaining = remaining.saturating_sub(1);
                                if !sink.emit_cached(cached, ridx, &mut scratch.payload_buf) {
                                    keep_going = false;
                                    break;
                                }
                            }
                        }
                        scratch.row_buf = row_indices;
                        if !keep_going {
                            return Ok(false);
                        }
                        continue;
                    }
                    CachedBlockEntry::TextOnly { text } => {
                        if let Some(needle) = plan.raw_text {
                            scratch.match_buf.ensure_matcher(needle);
                            if let Some(matcher) = &scratch.match_buf.matcher
                                && !matcher.matches_bytes(text, &mut scratch.match_buf.lower)
                            {
                                scratch.row_buf = row_indices;
                                continue;
                            }
                        }
                        preloaded_text = Some(text.clone());
                    }
                }
            }
            if workers > 1 {
                pending_rows = pending_rows.saturating_add(row_indices.len());
                pending_cold.push(ColdBlockJob {
                    meta,
                    block_hash: hash,
                    preloaded_text,
                    rows: Some(row_indices),
                });
                let row_target = remaining.max(min_wave_blocks);
                if pending_rows >= row_target || pending_cold.len() >= BLOCK_WAVE_MAX_SIZE {
                    pending_rows = 0;
                    let ok = self.flush_cold_block_wave(
                        seg,
                        reader,
                        reader_arc_slot,
                        &mut pending_cold,
                        sender_filtered,
                        query,
                        &mut query_arc,
                        wanted_kind_idx,
                        plan,
                        &mut remaining,
                        workers,
                        scratch,
                        sink,
                    )?;
                    if !ok {
                        return Ok(false);
                    }
                }
            } else {
                let keep_going = self.visit_cold_lazy_block(
                    seg.seg_id,
                    reader,
                    &meta,
                    hash,
                    preloaded_text,
                    None,
                    &mut row_indices,
                    query,
                    wanted_kind_idx,
                    plan,
                    sender_filtered,
                    scratch,
                    sink,
                )?;
                scratch.row_buf = row_indices;
                if !keep_going {
                    return Ok(false);
                }
            }
        }
        if !pending_cold.is_empty() {
            return self.flush_cold_block_wave(
                seg,
                reader,
                reader_arc_slot,
                &mut pending_cold,
                sender_filtered,
                query,
                &mut query_arc,
                wanted_kind_idx,
                plan,
                &mut remaining,
                workers,
                scratch,
                sink,
            );
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_candidate_block(
        self: &Arc<Self>,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        reader_arc_slot: &mut Option<Arc<SegmentReader>>,
        meta: &BlockMeta,
        query: &Query,
        query_arc: &mut Option<Arc<Query>>,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        remaining: &mut usize,
        workers: usize,
        pending_cold: &mut Vec<ColdBlockJob>,
        wave_target: &mut usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Result<bool, StoreError> {
        if let Some(source) = &query.source
            && reader
                .stream_at(meta.stream_idx)
                .is_none_or(|stream| &stream.source != source)
        {
            return Ok(true);
        }
        if !block_matches_bounds(meta, query, wanted_kind_idx) {
            return Ok(true);
        }
        let hash = hash_seg_u32(seg.seg_id, meta.block_id);
        let mut preloaded_text: Option<Box<[u8]>> = None;
        if let Some(hit) = self
            .read
            .blocks
            .get_borrowed((seg.seg_id, meta.block_id), hash)
            && let Some(entry) = hit.get()
        {
            match entry {
                CachedBlockEntry::Block(cached) => {
                    if !pending_cold.is_empty()
                        && !self.flush_cold_block_wave(
                            seg,
                            reader,
                            reader_arc_slot,
                            pending_cold,
                            false,
                            query,
                            query_arc,
                            wanted_kind_idx,
                            plan,
                            remaining,
                            workers,
                            scratch,
                            sink,
                        )?
                    {
                        return Ok(false);
                    }
                    return Ok(self.scan_cached_block(cached, query, plan, scratch, sink));
                }
                CachedBlockEntry::TextOnly { text } => {
                    if let Some(needle) = plan.raw_text {
                        scratch.match_buf.ensure_matcher(needle);
                        if let Some(matcher) = &scratch.match_buf.matcher
                            && !matcher.matches_bytes(text, &mut scratch.match_buf.lower)
                        {
                            return Ok(true);
                        }
                    }
                    preloaded_text = Some(text.clone());
                }
            }
        }
        if workers > 1 {
            pending_cold.push(ColdBlockJob {
                meta: *meta,
                block_hash: hash,
                preloaded_text,
                rows: None,
            });
            if pending_cold.len() >= *wave_target {
                let wave_blocks = pending_cold.len();
                let before_rem = *remaining;
                let ok = self.flush_cold_block_wave(
                    seg,
                    reader,
                    reader_arc_slot,
                    pending_cold,
                    false,
                    query,
                    query_arc,
                    wanted_kind_idx,
                    plan,
                    remaining,
                    workers,
                    scratch,
                    sink,
                )?;
                if !ok {
                    return Ok(false);
                }
                let hits = before_rem.saturating_sub(*remaining);
                *wave_target = if hits > 0 && *remaining < usize::MAX / 2 {
                    let est = (*remaining)
                        .saturating_mul(wave_blocks)
                        .div_ceil(hits)
                        .saturating_add(workers);
                    est.clamp(wave_blocks, BLOCK_WAVE_MAX_SIZE)
                } else {
                    wave_blocks.saturating_mul(2).min(BLOCK_WAVE_MAX_SIZE)
                };
            }
            return Ok(true);
        }
        let mut surviving = std::mem::take(&mut scratch.row_buf);
        surviving.clear();
        surviving.extend(0..meta.event_count as usize);
        let keep_going = self.visit_cold_lazy_block(
            seg.seg_id,
            reader,
            meta,
            hash,
            preloaded_text,
            None,
            &mut surviving,
            query,
            wanted_kind_idx,
            plan,
            false,
            scratch,
            sink,
        )?;
        scratch.row_buf = surviving;
        Ok(keep_going)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn flush_cold_block_wave(
        self: &Arc<Self>,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        reader_arc_slot: &mut Option<Arc<SegmentReader>>,
        jobs: &mut Vec<ColdBlockJob>,
        sender_filtered: bool,
        query: &Query,
        query_arc: &mut Option<Arc<Query>>,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        remaining_cap: &mut usize,
        workers: usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Result<bool, StoreError> {
        if jobs.is_empty() {
            return Ok(true);
        }
        if jobs.len() == 1 || workers <= 1 {
            let drained = std::mem::take(jobs);
            for job in drained {
                let mut surviving = match job.rows {
                    Some(rows) => rows,
                    None => (0..job.meta.event_count as usize).collect(),
                };
                if !self.visit_cold_lazy_block(
                    seg.seg_id,
                    reader,
                    &job.meta,
                    job.block_hash,
                    job.preloaded_text,
                    None,
                    &mut surviving,
                    query,
                    wanted_kind_idx,
                    plan,
                    sender_filtered,
                    scratch,
                    sink,
                )? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }

        let reader_arc = if let Some(existing) = reader_arc_slot {
            Arc::clone(existing)
        } else {
            let opened = self.open_segment(seg)?;
            *reader_arc_slot = Some(Arc::clone(&opened));
            opened
        };
        let q_arc = Arc::clone(query_arc.get_or_insert_with(|| Arc::new(query.clone())));
        let shared_matcher = plan
            .raw_text
            .map(|needle| scratch.match_buf.ensure_matcher_arc(needle));
        let wave_cap = *remaining_cap;

        let mut prepared: Vec<PreparedBlockJob> = jobs
            .drain(..)
            .map(|job| PreparedBlockJob {
                meta: job.meta,
                block_hash: job.block_hash,
                preloaded_text: job.preloaded_text,
                shared_raw: None,
                rows: job.rows,
            })
            .collect();

        let coalesce_gap = if reader.is_local() {
            LOCAL_WAVE_COALESCE_GAP_BYTES
        } else {
            COALESCE_GAP_BYTES
        };

        // Coalesce contiguous runs of <= 256 KiB full-block cold reads into shared pread spans.
        let mut run_start = 0usize;
        while run_start < prepared.len() {
            if prepared[run_start].preloaded_text.is_some()
                || prepared[run_start].meta.block_len > LAZY_SINGLE_READ_MAX_BYTES
            {
                run_start += 1;
                continue;
            }
            let mut run_end = run_start + 1;
            while run_end < prepared.len()
                && prepared[run_end].preloaded_text.is_none()
                && prepared[run_end].meta.block_len <= LAZY_SINGLE_READ_MAX_BYTES
            {
                run_end += 1;
            }
            if run_end - run_start >= 2 {
                let metas: Vec<BlockMeta> = prepared[run_start..run_end]
                    .iter()
                    .map(|p| p.meta)
                    .collect();
                if let Some(spans) =
                    plan_coalesced_spans(&metas, coalesce_gap, COALESCE_MAX_SPAN_BYTES)
                {
                    for span in spans {
                        if span.end_idx - span.start_idx < 2 {
                            continue;
                        }
                        let shared = reader.read_coalesced_blocks_raw(
                            span.file_offset,
                            span.span_len,
                            &metas[span.start_idx..span.end_idx],
                        )?;
                        for offset_idx in span.start_idx..span.end_idx {
                            let meta = metas[offset_idx];
                            if let Some(rel_s) = meta
                                .file_offset
                                .checked_sub(span.file_offset)
                                .and_then(|d| usize::try_from(d).ok())
                                && let Some(rel_e) = rel_s.checked_add(meta.block_len as usize)
                            {
                                prepared[run_start + offset_idx].shared_raw =
                                    Some((Arc::clone(&shared), rel_s..rel_e));
                            }
                        }
                    }
                }
            }
            run_start = run_end;
        }

        let job_count = prepared.len();
        let jobs_arc: Arc<[PreparedBlockJob]> = Arc::from(prepared);
        let store = Arc::clone(self);
        let seg_id = seg.seg_id;
        let run_workers = workers.min(job_count);
        let wave_results = segment_pool()
            .run_collect(
                job_count,
                run_workers,
                move |idx| -> Result<Vec<StoredEvent>, StoreError> {
                    let job = &jobs_arc[idx];
                    let worker_plan = QueryPlan::build(&q_arc);
                    let mut worker_scratch = ScanScratchGuard::acquire();
                    if let Some(matcher) = &shared_matcher {
                        worker_scratch.match_buf.matcher = Some(Arc::clone(matcher));
                    }
                    let mut surviving = match &job.rows {
                        Some(rows) => rows.clone(),
                        None => (0..job.meta.event_count as usize).collect(),
                    };
                    let mut local = Vec::new();
                    let mut worker_sink = OwnedRowSink {
                        out: &mut local,
                        cap: wave_cap,
                    };
                    store.visit_cold_lazy_block(
                        seg_id,
                        &reader_arc,
                        &job.meta,
                        job.block_hash,
                        job.preloaded_text.clone(),
                        job.shared_raw.clone(),
                        &mut surviving,
                        &q_arc,
                        wanted_kind_idx,
                        &worker_plan,
                        sender_filtered,
                        &mut worker_scratch,
                        &mut worker_sink,
                    )?;
                    Ok(local)
                },
            )
            .map_err(|_| {
                StoreError::Io(std::io::Error::other("cold block wave worker panicked"))
            })?;

        for part_res in wave_results {
            let part = part_res?;
            for stored in part {
                *remaining_cap = remaining_cap.saturating_sub(1);
                if !sink.emit_owned(stored) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn prune_cold_lazy_block(
        lazy: &mut LazyBlock<'_, '_>,
        surviving: &mut Vec<usize>,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        shapes_empty: bool,
        match_buf: &mut MatchScratch,
    ) -> Result<PruneOutcome, StoreError> {
        if let Some(kid) = wanted_kind_idx {
            lazy.filter_rows_by_kind(kid, surviving)?;
            if surviving.is_empty() {
                return Ok(PruneOutcome::RejectedMeta);
            }
        }
        if let Some(parent) = query.parent {
            lazy.filter_rows_by_parent(parent, surviving)?;
            if surviving.is_empty() {
                return Ok(PruneOutcome::RejectedMeta);
            }
        }
        if query.since.is_some() || query.until.is_some() {
            lazy.filter_rows_by_time(ColumnKind::Times, query.since, query.until, surviving)?;
            if surviving.is_empty() {
                return Ok(PruneOutcome::RejectedMeta);
            }
        }
        if query.ingested_since.is_some() || query.ingested_until.is_some() {
            lazy.filter_rows_by_time(
                ColumnKind::IngestedTimes,
                query.ingested_since,
                query.ingested_until,
                surviving,
            )?;
            if surviving.is_empty() {
                return Ok(PruneOutcome::RejectedMeta);
            }
        }
        let mut text_verified = false;
        if let Some(needle) = plan.raw_text {
            match_buf.ensure_matcher(needle);
            if let Some(matcher) = &match_buf.matcher {
                let may_match_rest = matcher.is_ascii() && lazy.may_have_unshaped_rest_rows();
                if !may_match_rest && !lazy.text_column_matches(matcher, &mut match_buf.lower)? {
                    return Ok(PruneOutcome::RejectedText);
                }
                text_verified = lazy.filter_rows_by_text_cuts(
                    matcher,
                    matcher.is_ascii(),
                    shapes_empty,
                    surviving,
                    &mut match_buf.lower,
                )?;
                if surviving.is_empty() {
                    return Ok(PruneOutcome::RejectedText);
                }
            }
        }
        Ok(PruneOutcome::Keep { text_verified })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn visit_cold_lazy_block(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        block_hash: u64,
        preloaded_text: Option<Box<[u8]>>,
        shared_raw: Option<(Arc<[u8]>, Range<usize>)>,
        surviving: &mut Vec<usize>,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        skip_sender_extract: bool,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Result<bool, StoreError> {
        if surviving.is_empty() {
            return Ok(true);
        }
        let promote_from_text_only = preloaded_text.is_some();
        let (entry, use_bmh, check_sender, check_text, need_extract) = {
            let mut lazy = if let Some((buf, range)) = shared_raw {
                LazyBlock::open_from_shared_scratch(reader, meta, buf, range, &mut scratch.lazy)?
            } else if let Some(text) = preloaded_text {
                LazyBlock::open_with_preloaded_text_scratch(
                    reader,
                    meta,
                    BlockReadHint::MetadataPrefix,
                    text,
                    &mut scratch.lazy,
                )?
            } else {
                LazyBlock::open_with_scratch(
                    reader,
                    meta,
                    BlockReadHint::FullOrText,
                    &mut scratch.lazy,
                )?
            };
            let text_verified = match Self::prune_cold_lazy_block(
                &mut lazy,
                surviving,
                query,
                wanted_kind_idx,
                plan,
                self.shapes.is_empty(),
                &mut scratch.match_buf,
            )? {
                PruneOutcome::RejectedMeta => return Ok(true),
                PruneOutcome::RejectedText => {
                    if !promote_from_text_only
                        && !lazy.may_have_unshaped_rest_rows()
                        && self.read.blocks.touch_ghost_admission(block_hash)
                        && let Some(text) = lazy.take_text_col()
                    {
                        let entry = Arc::new(CachedBlockEntry::TextOnly { text });
                        let bytes = entry.approx_bytes();
                        self.read.blocks.insert_sized(
                            (seg_id, meta.block_id),
                            block_hash,
                            entry,
                            bytes,
                        );
                    }
                    return Ok(true);
                }
                PruneOutcome::Keep { text_verified } => text_verified,
            };

            let use_bmh = surviving.len() > ROW_VERIFY_BMH_THRESHOLD;
            let check_sender = if skip_sender_extract {
                None
            } else {
                query.sender
            };
            let check_text = if text_verified { None } else { plan.raw_text };
            let need_extract = check_sender.is_some() || check_text.is_some();

            if !promote_from_text_only
                && surviving.len() <= SELECTIVE_BYPASS_MAX
                && !self.read.blocks.touch_ghost_admission(block_hash)
            {
                let mut decoded = std::mem::take(&mut scratch.decoded_buf);
                decoded.clear();
                let res = lazy.decode_selected_rows(surviving, &mut decoded);
                if let Err(err) = res {
                    scratch.decoded_buf = decoded;
                    return Err(StoreError::Segment(err));
                }
                let mut keep_going = true;
                for stored in decoded.drain(..) {
                    if (!need_extract
                        || self.row_matches_extracted_parts(
                            &stored.event.kind,
                            stored.event.version,
                            stored.event.payload.as_ref(),
                            check_sender,
                            check_text,
                            &mut scratch.match_buf,
                            use_bmh,
                        ))
                        && !sink.emit_owned(stored)
                    {
                        keep_going = false;
                        break;
                    }
                }
                scratch.decoded_buf = decoded;
                return Ok(keep_going);
            }

            let entry = Arc::new(CachedBlockEntry::Block(Box::new(lazy.into_cached_block()?)));
            (entry, use_bmh, check_sender, check_text, need_extract)
        };

        let bytes = entry.approx_bytes();
        self.read.blocks.insert_sized(
            (seg_id, meta.block_id),
            block_hash,
            Arc::clone(&entry),
            bytes,
        );
        let Some(cached) = entry.as_block() else {
            return Ok(true);
        };
        if surviving.len() == cached.len() && (!skip_sender_extract || query.sender.is_none()) {
            return Ok(self.scan_cached_block(cached, query, plan, scratch, sink));
        }
        for &ridx in surviving.iter() {
            if need_extract {
                let Some((kind, version)) = cached.kind_at(ridx) else {
                    continue;
                };
                let Some(payload) = cached.payload_ref_into(ridx, &mut scratch.payload_buf) else {
                    continue;
                };
                if !self.row_matches_extracted_parts(
                    kind,
                    version,
                    payload,
                    check_sender,
                    check_text,
                    &mut scratch.match_buf,
                    use_bmh,
                ) {
                    continue;
                }
            }
            if !sink.emit_cached(cached, ridx, &mut scratch.payload_buf) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn scan_cached_block(
        &self,
        block: &CachedBlock,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> bool {
        let times = block.times();
        let lo = query
            .since
            .map_or(0, |since| times.partition_point(|&t| t < since.as_millis()));
        let hi = query.until.map_or(times.len(), |until| {
            times.partition_point(|&t| t <= until.as_millis())
        });
        if lo >= hi {
            return true;
        }
        if let Some(needle) = plan.raw_text {
            scratch.match_buf.ensure_matcher(needle);
            if let Some((is_ascii, needle_len)) = scratch
                .match_buf
                .matcher
                .as_deref()
                .and_then(|m| Some((m.is_ascii(), m.byte_len()?)))
                && !(is_ascii && block.has_unshaped_rest_rows())
            {
                let (slab, offsets, separated) = block.text_scan_slab();
                let end_byte = offsets
                    .get(hi)
                    .map_or(slab.len(), |&off| (off as usize).min(slab.len()));
                let direct_text_ok = (separated || self.shapes.is_empty())
                    && block.has_single_span_rows()
                    && query.sender.is_none();
                let mut row = lo;
                while row < hi {
                    let start_byte = offsets.get(row).map_or(end_byte, |&off| off as usize);
                    if start_byte >= end_byte {
                        break;
                    }
                    let Some(rel) = scratch
                        .match_buf
                        .matcher
                        .as_ref()
                        .and_then(|m| m.find_byte_offset(&slab[start_byte..end_byte]))
                    else {
                        break;
                    };
                    let abs_pos = start_byte + rel;
                    let hit_row = CachedBlock::row_for_offset(offsets, row, hi, abs_pos);
                    let row_end = offsets
                        .get(hit_row + 1)
                        .map_or(end_byte, |&off| off as usize);
                    let row_ok = if direct_text_ok {
                        if abs_pos + needle_len > row_end {
                            row = hit_row + 1;
                            continue;
                        }
                        Self::cached_row_matches_meta(block, hit_row, query, false).is_some()
                    } else {
                        self.cached_row_matches(
                            block, hit_row, query, plan, scratch, true, false, false,
                        )
                    };
                    if row_ok && !sink.emit_cached(block, hit_row, &mut scratch.payload_buf) {
                        return false;
                    }
                    row = hit_row + 1;
                }
                return true;
            }
        }
        let use_bmh = hi - lo > ROW_VERIFY_BMH_THRESHOLD;
        for row in lo..hi {
            if self.cached_row_matches(block, row, query, plan, scratch, use_bmh, false, false)
                && !sink.emit_cached(block, row, &mut scratch.payload_buf)
            {
                return false;
            }
        }
        true
    }

    fn has_cold_segment_wave(&self, entries: &[Arc<SegmentEntry>], workers: usize) -> bool {
        if workers <= 1 || entries.len() < PARALLEL_COLD_SEG_THRESHOLD {
            return false;
        }
        let probe_len = entries.len().min(COLD_SEG_WAVE_SIZE);
        let mut cold_misses = 0usize;
        for entry in &entries[..probe_len] {
            let seg_id = entry.meta.seg_id;
            if self
                .read
                .readers
                .get_borrowed(seg_id, hash_seg_id(seg_id))
                .is_none()
            {
                cold_misses += 1;
                if cold_misses >= PARALLEL_COLD_MISS_THRESHOLD {
                    return true;
                }
            }
        }
        false
    }

    fn run_cold_segment_wave(
        self: &Arc<Self>,
        wave: &[Arc<SegmentEntry>],
        query_arc: &Arc<Query>,
        remaining_limit: usize,
        workers: usize,
    ) -> Result<Vec<Vec<StoredEvent>>, StorageError> {
        let wave_len = wave.len();
        let metas: Arc<[SegmentMeta]> = Arc::from(
            wave.iter()
                .map(|entry| entry.meta.clone())
                .collect::<Vec<_>>(),
        );
        let store = Arc::clone(self);
        let query_ref = Arc::clone(query_arc);
        let run_workers = workers.min(wave_len);
        let block_workers = if wave_len < workers { workers } else { 1 };
        let results = segment_pool()
            .run_collect(
                wave_len,
                run_workers,
                move |idx| -> Result<Vec<StoredEvent>, StoreError> {
                    let worker_plan = QueryPlan::build(&query_ref);
                    let mut worker_scratch = ScanScratchGuard::acquire();
                    let mut local = Vec::new();
                    let mut sink = OwnedRowSink {
                        out: &mut local,
                        cap: remaining_limit,
                    };
                    store.visit_query_segment(
                        &metas[idx],
                        &query_ref,
                        &worker_plan,
                        remaining_limit,
                        block_workers,
                        &mut worker_scratch,
                        &mut sink,
                    )?;
                    Ok(local)
                },
            )
            .map_err(|error| to_storage_err("query segment wave", error))?;
        let mut parts = Vec::with_capacity(wave_len);
        for part_res in results {
            parts.push(part_res.map_err(|error| to_storage_err("query segment", error))?);
        }
        Ok(parts)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_query_entries(
        self: &Arc<Self>,
        entries: &[Arc<SegmentEntry>],
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        hot_min_seq: Option<Sequence>,
        dedup_against_overlap: bool,
        overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
        emitted: &mut usize,
        stopped: &mut bool,
        scratch: &mut ScanScratch,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let workers = crate::pool::effective_threads(12);
        let wave_cap = (workers * 2).clamp(2, COLD_SEG_WAVE_SIZE);
        let mut query_arc: Option<Arc<Query>> = None;
        let mut idx = 0usize;
        while idx < entries.len() {
            if *stopped || *emitted >= limit {
                return Ok(());
            }
            let rest = &entries[idx..];
            if self.has_cold_segment_wave(rest, workers) {
                let wave_len = rest.len().min(wave_cap);
                let q_arc = query_arc.get_or_insert_with(|| Arc::new(query.clone()));
                let remaining = limit.saturating_sub(*emitted);
                let parts =
                    self.run_cold_segment_wave(&rest[..wave_len], q_arc, remaining, workers)?;
                for part in parts {
                    for stored in part {
                        if dedup_against_overlap
                            && !overlap_seen.is_empty()
                            && overlap_seen.contains(&stored.sequence)
                        {
                            continue;
                        }
                        if !dedup_against_overlap
                            && hot_min_seq.is_some_and(|hm| stored.sequence >= hm)
                        {
                            overlap_seen.insert(stored.sequence);
                        }
                        *emitted += 1;
                        if !visit(stored.as_ref()) {
                            *stopped = true;
                            return Ok(());
                        }
                        if *emitted >= limit {
                            return Ok(());
                        }
                    }
                }
                idx += wave_len;
                continue;
            }
            let remaining = limit.saturating_sub(*emitted);
            let mut sink = RefRowSink(|stored: StoredEventRef<'_>| {
                if dedup_against_overlap
                    && !overlap_seen.is_empty()
                    && overlap_seen.contains(&stored.sequence)
                {
                    return true;
                }
                if !dedup_against_overlap && hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    overlap_seen.insert(stored.sequence);
                }
                *emitted += 1;
                if !visit(stored) {
                    *stopped = true;
                    return false;
                }
                *emitted < limit
            });
            self.visit_query_segment(
                &entries[idx].meta,
                query,
                plan,
                remaining,
                workers,
                scratch,
                &mut sink,
            )
            .map_err(|error| to_storage_err("query segment", error))?;
            idx += 1;
        }
        Ok(())
    }

    fn query_segment_slice(
        self: &Arc<Self>,
        hits: &[Arc<SegmentEntry>],
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        scratch: &mut ScanScratch,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), StorageError> {
        if hits.is_empty() || out.len() >= limit {
            return Ok(());
        }
        let workers = crate::pool::effective_threads(12);
        let wave_cap = (workers * 2).clamp(2, COLD_SEG_WAVE_SIZE);
        let mut query_arc: Option<Arc<Query>> = None;
        let mut idx = 0usize;
        while idx < hits.len() {
            if out.len() >= limit {
                break;
            }
            let rest = &hits[idx..];
            if self.has_cold_segment_wave(rest, workers) {
                let wave_len = rest.len().min(wave_cap);
                let q_arc = query_arc.get_or_insert_with(|| Arc::new(query.clone()));
                let remaining = limit.saturating_sub(out.len());
                let parts =
                    self.run_cold_segment_wave(&rest[..wave_len], q_arc, remaining, workers)?;
                for part in parts {
                    let take = limit.saturating_sub(out.len());
                    if take == 0 {
                        break;
                    }
                    if part.len() <= take {
                        out.extend(part);
                    } else {
                        out.extend(part.into_iter().take(take));
                        break;
                    }
                }
                idx += wave_len;
                continue;
            }
            let remaining = limit.saturating_sub(out.len());
            let mut sink = OwnedRowSink { out, cap: limit };
            self.visit_query_segment(
                &hits[idx].meta,
                query,
                plan,
                remaining,
                workers,
                scratch,
                &mut sink,
            )
            .map_err(|error| to_storage_err("query segment", error))?;
            idx += 1;
        }
        Ok(())
    }

    fn visit_after_strict_windows(
        self: &Arc<Self>,
        catalog: &LiveCatalog,
        hot_snap: &HotSnapshot,
        min_wanted: Sequence,
        global_max: Sequence,
        limit: usize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let mut cursor_min = min_wanted;
        let mut remaining = limit;
        let mut span = (remaining as u64).clamp(256, REPLAY_WINDOW_INITIAL_MAX);
        while remaining > 0 && cursor_min <= global_max {
            let window_hi = Sequence::new(
                NonZeroU64::new(
                    cursor_min
                        .get()
                        .saturating_add(span - 1)
                        .min(global_max.get()),
                )
                .unwrap_or(NonZeroU64::MIN),
            );
            let window_rows =
                self.replay_strict_window(catalog, hot_snap, cursor_min, window_hi, remaining)?;
            for stored in &window_rows {
                remaining -= 1;
                if !visit(stored.as_ref()) || remaining == 0 {
                    return Ok(());
                }
            }
            if window_hi >= global_max {
                break;
            }
            cursor_min = window_hi.plus(1);
            if window_rows.is_empty() {
                span = span.saturating_mul(4).min(1 << 24);
            } else {
                span = (remaining as u64).clamp(256, 65_536);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn visit_after_segment_order(
        &self,
        catalog: &LiveCatalog,
        hot_snap: &HotSnapshot,
        min_wanted: Sequence,
        global_max: Sequence,
        limit: usize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let hot_min_seq = hot_snap.min_seq;
        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut emitted = 0usize;
        let mut stopped = false;
        let mut scan_err: Option<StorageError> = None;
        let mut raw_buf = Vec::new();
        let mut payload_buf = Vec::new();
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        let mut tmp: Vec<StoredEvent> = Vec::new();
        let mut cold_batch: Vec<BlockMeta> = Vec::new();

        catalog.for_each_segment_ge_seq(min_wanted.get(), |entry| {
            if stopped || emitted >= limit {
                return false;
            }
            let seg = &entry.meta;
            if seg.min_seq > global_max {
                return true;
            }
            let reader = match self.open_segment(seg) {
                Ok(r) => r,
                Err(error) => {
                    scan_err = Some(to_storage_err("open segment", error));
                    return false;
                }
            };
            let blocks = match reader.blocks_in_sequence_range(min_wanted, global_max) {
                Ok(b) => b,
                Err(error) => {
                    scan_err = Some(to_storage_err("read sequence map", error));
                    return false;
                }
            };
            cold_batch.clear();
            for block in blocks {
                let hash = hash_seg_u32(seg.seg_id, block.block_id);
                if let Some(hit) = self
                    .read
                    .blocks
                    .get_borrowed((seg.seg_id, block.block_id), hash)
                    && let Some(cached) = hit.get().and_then(CachedBlockEntry::as_block)
                {
                    if !cold_batch.is_empty() {
                        if let Err(err) = reader.for_each_block_coalesced(
                            &cold_batch,
                            COALESCE_GAP_BYTES,
                            COALESCE_MAX_SPAN_BYTES,
                            &mut raw_buf,
                            &mut cols,
                            &mut tmp,
                            |meta, decoded| -> Result<bool, SegmentError> {
                                Ok(emit_stream_block_rows(
                                    meta,
                                    decoded,
                                    min_wanted,
                                    global_max,
                                    hot_min_seq,
                                    &mut overlap_seen,
                                    &mut emitted,
                                    limit,
                                    &mut stopped,
                                    visit,
                                ))
                            },
                        ) {
                            scan_err = Some(to_storage_err("read segment block", err));
                            return false;
                        }
                        cold_batch.clear();
                        if stopped || emitted >= limit {
                            return false;
                        }
                    }
                    if !emit_cached_block_seq_range(
                        cached,
                        &block,
                        min_wanted,
                        global_max,
                        hot_min_seq,
                        &mut overlap_seen,
                        &mut emitted,
                        limit,
                        &mut stopped,
                        &mut payload_buf,
                        visit,
                    ) {
                        return false;
                    }
                } else {
                    cold_batch.push(block);
                }
            }
            if !cold_batch.is_empty() {
                if let Err(err) = reader.for_each_block_coalesced(
                    &cold_batch,
                    COALESCE_GAP_BYTES,
                    COALESCE_MAX_SPAN_BYTES,
                    &mut raw_buf,
                    &mut cols,
                    &mut tmp,
                    |meta, decoded| -> Result<bool, SegmentError> {
                        Ok(emit_stream_block_rows(
                            meta,
                            decoded,
                            min_wanted,
                            global_max,
                            hot_min_seq,
                            &mut overlap_seen,
                            &mut emitted,
                            limit,
                            &mut stopped,
                            visit,
                        ))
                    },
                ) {
                    scan_err = Some(to_storage_err("read segment block", err));
                    return false;
                }
                cold_batch.clear();
            }
            !stopped && emitted < limit
        });
        if let Some(err) = scan_err {
            return Err(err);
        }
        if stopped || emitted >= limit {
            return Ok(());
        }
        hot_snap.for_each_entry_from(min_wanted, |sequence, event| {
            if sequence > global_max {
                return false;
            }
            if overlap_seen.contains(&sequence) {
                return true;
            }
            emitted += 1;
            visit(StoredEventRef::from_parts(sequence, event)) && emitted < limit
        });
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn replay_strict_window(
        self: &Arc<Self>,
        catalog: &LiveCatalog,
        hot_snap: &HotSnapshot,
        min_wanted: Sequence,
        window_hi: Sequence,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut seg_tasks: Vec<ReplaySegTask> = Vec::new();
        let mut total_blocks = 0usize;
        let mut scan_err: Option<StorageError> = None;
        catalog.for_each_segment_ge_seq(min_wanted.get(), |entry| {
            let seg = &entry.meta;
            if seg.min_seq > window_hi {
                return true;
            }
            let reader = match self.open_segment(seg) {
                Ok(r) => r,
                Err(error) => {
                    scan_err = Some(to_storage_err("open segment", error));
                    return false;
                }
            };
            let blocks = match reader.blocks_in_sequence_range(min_wanted, window_hi) {
                Ok(b) => b,
                Err(error) => {
                    scan_err = Some(to_storage_err("read sequence map", error));
                    return false;
                }
            };
            if !blocks.is_empty() {
                total_blocks = total_blocks.saturating_add(blocks.len());
                seg_tasks.push((seg.seg_id, reader, blocks));
            }
            true
        });
        if let Some(err) = scan_err {
            return Err(err);
        }

        let workers = crate::pool::effective_threads(16);
        let mut out = Vec::with_capacity(limit.min(65_536));

        if workers <= 1 || seg_tasks.len() < 2 || total_blocks < 8 {
            let mut raw_buf = Vec::new();
            let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
            let mut tmp = Vec::new();
            for (seg_id, reader, blocks) in &seg_tasks {
                collect_strict_segment_blocks(
                    &self.read.blocks,
                    *seg_id,
                    reader,
                    blocks,
                    min_wanted,
                    window_hi,
                    &mut raw_buf,
                    &mut cols,
                    &mut tmp,
                    &mut out,
                )
                .map_err(|error| to_storage_err("read segment block", error))?;
            }
        } else {
            let task_count = seg_tasks.len();
            let run_workers = workers.min(task_count);
            let tasks_arc: Arc<[ReplaySegTask]> = Arc::from(seg_tasks);
            let store = Arc::clone(self);
            let parts = segment_pool()
                .run_collect(
                    task_count,
                    run_workers,
                    move |idx| -> Result<Vec<StoredEvent>, SegmentError> {
                        let (seg_id, reader, blocks) = &tasks_arc[idx];
                        let mut raw_buf = Vec::new();
                        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
                        let mut tmp = Vec::new();
                        let mut part = Vec::with_capacity(limit.min(32_768) / run_workers + 64);
                        collect_strict_segment_blocks(
                            &store.read.blocks,
                            *seg_id,
                            reader,
                            blocks,
                            min_wanted,
                            window_hi,
                            &mut raw_buf,
                            &mut cols,
                            &mut tmp,
                            &mut part,
                        )?;
                        Ok(part)
                    },
                )
                .map_err(|error| to_storage_err("replay strict window", error))?;
            for part_res in parts {
                let part = part_res.map_err(|error| to_storage_err("read segment block", error))?;
                out.extend(part);
            }
        }

        hot_snap.for_each_entry_from(min_wanted, |sequence, event| {
            if sequence <= window_hi {
                out.push(StoredEvent {
                    sequence,
                    event: event.clone(),
                });
            }
            sequence <= window_hi
        });

        out.sort_unstable_by_key(|entry| entry.sequence);
        out.dedup_by_key(|entry| entry.sequence);
        out.truncate(limit);
        Ok(out)
    }

    fn visit_latest_single_segment(
        &self,
        seg: &SegmentMeta,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: usize,
        mut visit: impl FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        if before.is_some_and(|cursor| seg.earliest_at > cursor.at) {
            return Ok(());
        }
        let seg_hash = hash_seg_id(seg.seg_id);
        let owned_reader;
        let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
        let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(|h| h.get()) {
            r
        } else {
            owned_reader = self
                .open_segment(seg)
                .map_err(|error| to_storage_err("open segment", error))?;
            owned_reader.as_ref()
        };

        let mut emitted = 0usize;
        let mut payload_buf = PayloadBufGuard::acquire();
        reader
            .for_each_stream_block_rev(stream, |block| -> Result<bool, StoreError> {
                if before.is_some_and(|cursor| block.earliest_at > cursor.at) {
                    return Ok(true);
                }
                let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                let owned_block;
                let block_hit = self
                    .read
                    .blocks
                    .get_borrowed((seg.seg_id, block.block_id), bhash);
                let cached: &CachedBlock = if let Some(b) = block_hit
                    .as_ref()
                    .and_then(|h| h.get())
                    .and_then(CachedBlockEntry::as_block)
                {
                    b
                } else {
                    owned_block = self.read_block_cached(seg.seg_id, reader, block)?;
                    let Some(b) = owned_block.as_block() else {
                        return Ok(true);
                    };
                    b
                };
                let end = before.map_or(cached.len(), |cursor| {
                    cached.partition_point_cursor_lt(cursor)
                });
                let take_count = (limit - emitted).min(end);
                for row in (end - take_count..end).rev() {
                    if let Some(stored) = cached.row_ref(row, &mut payload_buf) {
                        emitted += 1;
                        if !visit(stored) || emitted >= limit {
                            return Ok(false);
                        }
                    }
                }
                Ok(emitted < limit)
            })
            .map_err(|error| to_storage_err("read stream blocks", error))?;
        Ok(())
    }

    fn open_latest_seg_cursor(
        &self,
        seg: &SegmentMeta,
        stream: &StreamId,
        before: Option<Cursor>,
    ) -> Result<Option<(OpenSegCursor, Cursor)>, StorageError> {
        let reader = self
            .open_segment(seg)
            .map_err(|error| to_storage_err("open segment", error))?;
        let blocks = reader
            .blocks_for_stream(stream)
            .map_err(|error| to_storage_err("read stream blocks", error))?;
        if blocks.is_empty() {
            return Ok(None);
        }
        let next_block_rev = blocks.len();
        let mut cursor = OpenSegCursor {
            seg_id: seg.seg_id,
            reader,
            blocks,
            next_block_rev,
            cur_block: None,
            cur_row: 0,
        };
        let Some(first_cursor) = cursor.advance(self, before)? else {
            return Ok(None);
        };
        Ok(Some((cursor, first_cursor)))
    }
    fn read_after(
        self: &Arc<Self>,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let min_wanted = position.map_or(Sequence::FIRST, |seq| seq.plus(1));
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let global_max = match (catalog.max_seq(), hot_snap.max_seq) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return Ok(Vec::new()),
        };
        if min_wanted > global_max {
            return Ok(Vec::new());
        }
        let remaining_span = global_max
            .get()
            .saturating_sub(min_wanted.get())
            .saturating_add(1);
        let cap = limit.get();
        let limit_u64 = u64::try_from(cap).unwrap_or(u64::MAX);
        if order == ReplayOrder::SegmentOrder
            && limit_u64 >= remaining_span
            && remaining_span <= 1_000_000
        {
            return self.replay_strict_window(&catalog, &hot_snap, min_wanted, global_max, cap);
        }
        let mut out = Vec::with_capacity(cap.min(65_536));
        let mut cursor_min = min_wanted;
        let mut remaining = cap;
        let mut span = (remaining as u64).clamp(256, REPLAY_WINDOW_INITIAL_MAX);
        while remaining > 0 && cursor_min <= global_max {
            let window_hi = Sequence::new(
                NonZeroU64::new(
                    cursor_min
                        .get()
                        .saturating_add(span - 1)
                        .min(global_max.get()),
                )
                .unwrap_or(NonZeroU64::MIN),
            );
            let window_rows =
                self.replay_strict_window(&catalog, &hot_snap, cursor_min, window_hi, remaining)?;
            let count = window_rows.len();
            if out.is_empty() && count == remaining {
                return Ok(window_rows);
            }
            remaining = remaining.saturating_sub(count);
            out.extend(window_rows);
            if window_hi >= global_max {
                break;
            }
            cursor_min = window_hi.plus(1);
            if count == 0 {
                span = span.saturating_mul(4).min(1 << 24);
            } else {
                span = (remaining as u64).clamp(256, 65_536);
            }
        }
        Ok(out)
    }

    fn visit_after(
        self: &Arc<Self>,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let min_wanted = position.map_or(Sequence::FIRST, |seq| seq.plus(1));
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let global_max = match (catalog.max_seq(), hot_snap.max_seq) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return Ok(()),
        };
        if min_wanted > global_max {
            return Ok(());
        }
        let remaining_span = global_max
            .get()
            .saturating_sub(min_wanted.get())
            .saturating_add(1);
        let limit_u64 = u64::try_from(limit.get()).unwrap_or(u64::MAX);
        if order == ReplayOrder::SegmentOrder && limit_u64 >= remaining_span {
            return self.visit_after_segment_order(
                &catalog,
                &hot_snap,
                min_wanted,
                global_max,
                limit.get(),
                visit,
            );
        }
        self.visit_after_strict_windows(
            &catalog,
            &hot_snap,
            min_wanted,
            global_max,
            limit.get(),
            visit,
        )
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut found = Vec::with_capacity(limit.get().min(1_024));
        self.visit_latest(stream, before, limit, &mut |stored| {
            found.push(stored.to_owned());
            true
        })?;
        Ok(found)
    }

    #[allow(clippy::too_many_lines)]
    fn visit_latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let cap = limit.get();
        let bucket = stream_bucket(stream);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        catalog
            .ensure_bucket_hydrated(bucket, &self.manifest)
            .map_err(|error| to_storage_err("hydrate segment filters", error))?;
        if hot_snap.is_empty()
            && let Some(only) = catalog.single_bucket_segment(bucket)
        {
            if !only.may_contain_source(&stream.source) {
                return Ok(());
            }
            return self.visit_latest_single_segment(&only.meta, stream, before, cap, visit);
        }

        let hot_rows = collect_hot_latest_rows(&hot_snap, stream, before, cap);
        let mut hot_pos = 0usize;

        let mut unopened: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.for_each_bucket_segment(bucket, |entry| {
            if entry.may_contain_source(&stream.source)
                && before.is_none_or(|b| entry.meta.earliest_at <= b.at)
            {
                unopened.push(Arc::clone(entry));
            }
            true
        });
        unopened.sort_unstable_by(|a, b| {
            b.meta
                .latest_at
                .cmp(&a.meta.latest_at)
                .then_with(|| b.meta.max_seq.cmp(&a.meta.max_seq))
        });

        let mut heap: BinaryHeap<LatestHeapItem> = BinaryHeap::new();
        if let Some(&(first_hot, _)) = hot_rows.first() {
            heap.push(LatestHeapItem {
                cursor: first_hot,
                source: LatestSource::Hot,
            });
        }

        let mut open_segs: Vec<OpenSegCursor> = Vec::new();
        let mut next_unopened = 0usize;
        let mut emitted = 0usize;
        let mut last_emitted_seq: Option<Sequence> = None;
        let mut payload_buf = Vec::new();

        loop {
            while next_unopened < unopened.len() {
                let should_open = match heap.peek() {
                    None => true,
                    Some(top) => unopened[next_unopened].meta.latest_at >= top.cursor.at,
                };
                if !should_open {
                    break;
                }
                let entry = &unopened[next_unopened];
                next_unopened += 1;
                if let Some((seg_cursor, first_cursor)) =
                    self.open_latest_seg_cursor(&entry.meta, stream, before)?
                {
                    let seg_slot = open_segs.len();
                    open_segs.push(seg_cursor);
                    heap.push(LatestHeapItem {
                        cursor: first_cursor,
                        source: LatestSource::Segment(seg_slot),
                    });
                }
            }

            let Some(top) = heap.pop() else {
                break;
            };
            let is_dup = last_emitted_seq == Some(top.cursor.sequence);
            match top.source {
                LatestSource::Hot => {
                    if !is_dup {
                        let (_, loc) = hot_rows[hot_pos];
                        let event = hot_event_at(&hot_snap, loc);
                        last_emitted_seq = Some(top.cursor.sequence);
                        emitted += 1;
                        if !visit(StoredEventRef::from_parts(top.cursor.sequence, event))
                            || emitted >= cap
                        {
                            return Ok(());
                        }
                    }
                    hot_pos += 1;
                    if let Some(&(next_cursor, _)) = hot_rows.get(hot_pos) {
                        heap.push(LatestHeapItem {
                            cursor: next_cursor,
                            source: LatestSource::Hot,
                        });
                    }
                }
                LatestSource::Segment(seg_slot) => {
                    if !is_dup
                        && let Some(stored) = open_segs[seg_slot].current_ref(&mut payload_buf)
                    {
                        last_emitted_seq = Some(top.cursor.sequence);
                        emitted += 1;
                        if !visit(stored) || emitted >= cap {
                            return Ok(());
                        }
                    }
                    if let Some(next_cursor) = open_segs[seg_slot].advance(self, before)? {
                        heap.push(LatestHeapItem {
                            cursor: next_cursor,
                            source: LatestSource::Segment(seg_slot),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        let mut found = Vec::new();
        self.visit_find(stream, key, &mut |stored| {
            found.push(stored.to_owned());
            true
        })?;
        if found.len() > 1 {
            found.sort_by_key(|entry| entry.sequence);
            found.dedup_by_key(|entry| entry.sequence);
        }
        Ok(found)
    }

    #[allow(clippy::too_many_lines)]
    fn visit_find(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let key_bytes = key.as_ref().as_bytes();
        let probe = BlockBloomProbe::for_bytes(key_bytes);
        let bucket = stream_bucket(stream);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        catalog
            .ensure_bucket_hydrated(bucket, &self.manifest)
            .map_err(|error| to_storage_err("hydrate segment filters", error))?;
        let hot_min_seq = hot_snap.min_seq;
        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut matched_rows: Vec<usize> = Vec::new();
        let mut decoded_buf: Vec<StoredEvent> = Vec::new();
        let mut payload_buf = PayloadBufGuard::acquire();
        let mut lazy_scratch = LazyScratchGuard::acquire();
        let mut keep_going = true;
        let mut seg_err: Option<StorageError> = None;

        catalog.for_each_bucket_segment(bucket, |entry| {
            if !keep_going {
                return false;
            }
            if !entry.may_contain_source(&stream.source) || !entry.may_contain_key(key_bytes) {
                return true;
            }
            let seg = &entry.meta;
            let seg_hash = hash_seg_id(seg.seg_id);
            let owned_reader;
            let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
            let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(|h| h.get())
            {
                r
            } else {
                owned_reader = match self.open_segment(seg) {
                    Ok(r) => r,
                    Err(error) => {
                        seg_err = Some(to_storage_err("open segment", error));
                        return false;
                    }
                };
                owned_reader.as_ref()
            };
            let seg_has_overlays = reader.has_overlays();
            let mut found_in_seg = false;
            if let Err(error) = reader.for_each_stream_page(
                stream,
                |page_idx, start_slot, blocks| -> Result<bool, StoreError> {
                    if reader.page_key_filters_all_empty(page_idx) {
                        return Ok(true);
                    }
                    let mut mask = if reader.page_has_key_filters(page_idx) {
                        let p_u32 = u32::try_from(page_idx).unwrap_or(0);
                        let kf_hash = hash_seg_u32(seg.seg_id, p_u32);
                        let kf_key = (seg.seg_id, p_u32);
                        let owned_kf;
                        let kf_hit = self.read.key_filters.get_borrowed(kf_key, kf_hash);
                        let kf_page: &KeyFilterPage = if let Some(f) =
                            kf_hit.as_ref().and_then(|h| h.get())
                        {
                            f
                        } else {
                            owned_kf = self.load_key_filter_page(seg.seg_id, reader, page_idx)?;
                            owned_kf.as_ref()
                        };
                        kf_page.probe_page_mask(
                            key_bytes,
                            probe,
                            start_slot,
                            start_slot + blocks.len(),
                        )
                    } else {
                        full_slot_mask(blocks.len())
                    };
                    while mask != 0 {
                        let offset = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        let block = &blocks[offset];
                        let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                        let mut preloaded_text: Option<Box<[u8]>> = None;
                        if let Some(bhit) = self
                            .read
                            .blocks
                            .get_borrowed((seg.seg_id, block.block_id), bhash)
                            && let Some(entry) = bhit.get()
                        {
                            match entry {
                                CachedBlockEntry::Block(cached) => {
                                    keep_going = cached.visit_key(
                                        key,
                                        probe.hash,
                                        &mut payload_buf,
                                        |stored| {
                                            found_in_seg = true;
                                            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                                                overlap_seen.insert(stored.sequence);
                                            }
                                            visit(stored)
                                        },
                                    );
                                    if !keep_going || (found_in_seg && !seg_has_overlays) {
                                        return Ok(false);
                                    }
                                    continue;
                                }
                                CachedBlockEntry::TextOnly { text } => {
                                    preloaded_text = Some(text.clone());
                                }
                            }
                        }
                        let mut lazy = if let Some(text) = preloaded_text {
                            LazyBlock::open_with_preloaded_text_scratch(
                                reader,
                                block,
                                BlockReadHint::MetadataPrefix,
                                text,
                                &mut lazy_scratch,
                            )?
                        } else {
                            LazyBlock::open_with_scratch(
                                reader,
                                block,
                                BlockReadHint::MetadataPrefix,
                                &mut lazy_scratch,
                            )?
                        };
                        lazy.scan_key_rows(key, &mut matched_rows)?;
                        if matched_rows.is_empty() {
                            continue;
                        }
                        if matched_rows.len() <= SELECTIVE_BYPASS_MAX
                            && !self.read.blocks.touch_ghost_admission(bhash)
                        {
                            decoded_buf.clear();
                            lazy.decode_selected_rows(&matched_rows, &mut decoded_buf)?;
                            for stored in decoded_buf.drain(..) {
                                found_in_seg = true;
                                if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                                    overlap_seen.insert(stored.sequence);
                                }
                                if !visit(stored.as_ref()) {
                                    keep_going = false;
                                    break;
                                }
                            }
                            if !keep_going || (found_in_seg && !seg_has_overlays) {
                                return Ok(false);
                            }
                            continue;
                        }
                        let entry =
                            Arc::new(CachedBlockEntry::Block(Box::new(lazy.into_cached_block()?)));
                        let bytes = entry.approx_bytes();
                        self.read.blocks.insert_sized(
                            (seg.seg_id, block.block_id),
                            bhash,
                            Arc::clone(&entry),
                            bytes,
                        );
                        if let Some(cached) = entry.as_block() {
                            for &ridx in &matched_rows {
                                if let Some(stored) = cached.row_ref(ridx, &mut payload_buf) {
                                    found_in_seg = true;
                                    if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                                        overlap_seen.insert(stored.sequence);
                                    }
                                    if !visit(stored) {
                                        keep_going = false;
                                        break;
                                    }
                                }
                            }
                        }
                        if !keep_going || (found_in_seg && !seg_has_overlays) {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            ) {
                seg_err = Some(to_storage_err("find key in segment", error));
                return false;
            }
            keep_going
        });
        if let Some(err) = seg_err {
            return Err(err);
        }
        if keep_going {
            hot_snap.for_each_stream_key(stream, key, |sequence, event| {
                if !overlap_seen.contains(&sequence) {
                    return visit(StoredEventRef::from_parts(sequence, event));
                }
                true
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let mut found: HashMap<Key, StoredEvent> = HashMap::with_capacity(keys.len());
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();

        hot_snap.for_each_stream_keys(stream, keys, |sequence, event| {
            insert_if_newer_entry(&mut found, sequence, event);
            true
        });

        let mut active_specs = ActiveKeySpecs::from_keys(keys);

        let bucket = stream_bucket(stream);
        catalog
            .ensure_bucket_hydrated(bucket, &self.manifest)
            .map_err(|error| to_storage_err("hydrate segment filters", error))?;
        let mut segs: Vec<Arc<SegmentEntry>> = Vec::new();
        catalog.for_each_bucket_segment(bucket, |entry| {
            if entry.may_contain_source(&stream.source) {
                segs.push(Arc::clone(entry));
            }
            true
        });
        sort_entries_newest_first(&mut segs);

        let mut page_key_masks: Vec<(&Key, u64, u128)> = Vec::with_capacity(active_specs.len());
        let mut matched_keys: Vec<(&Key, u64)> = Vec::with_capacity(active_specs.len());
        let mut min_seqs: Vec<Option<Sequence>> = Vec::with_capacity(active_specs.len());
        let mut key_row_pairs: Vec<(usize, usize)> = Vec::new();
        let mut winning_rows: Vec<usize> = Vec::new();
        let mut decoded_buf: Vec<StoredEvent> = Vec::new();
        let mut lazy_scratch = LazyScratchGuard::acquire();

        for entry in segs {
            let seg = &entry.meta;
            active_specs.retain(|key| {
                found
                    .get(key)
                    .is_none_or(|existing| existing.sequence < seg.max_seq)
            });
            if active_specs.is_empty() {
                break;
            }
            let mut any_key_in_seg = false;
            active_specs.for_each(|key, _| {
                if entry.may_contain_key(key.as_ref().as_bytes()) {
                    any_key_in_seg = true;
                }
            });
            if !any_key_in_seg {
                continue;
            }
            let seg_hash = hash_seg_id(seg.seg_id);
            let owned_reader;
            let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash);
            let reader: &SegmentReader = if let Some(r) = reader_hit.as_ref().and_then(|h| h.get())
            {
                r
            } else {
                owned_reader = self
                    .open_segment(seg)
                    .map_err(|error| to_storage_err("open segment", error))?;
                owned_reader.as_ref()
            };
            reader
                .for_each_stream_page_rev(
                    stream,
                    |page_idx, start_slot, blocks| -> Result<bool, StoreError> {
                        if reader.page_key_filters_all_empty(page_idx) {
                            return Ok(true);
                        }
                        page_key_masks.clear();
                        let mut page_any_mask = 0u128;
                        let slot_end = start_slot + blocks.len();
                        if reader.page_has_key_filters(page_idx) {
                            let p_u32 = u32::try_from(page_idx).unwrap_or(0);
                            let kf_hash = hash_seg_u32(seg.seg_id, p_u32);
                            let owned_kf;
                            let kf_hit = self
                                .read
                                .key_filters
                                .get_borrowed((seg.seg_id, p_u32), kf_hash);
                            let kf_page: &KeyFilterPage =
                                if let Some(f) = kf_hit.as_ref().and_then(|h| h.get()) {
                                    f
                                } else {
                                    owned_kf =
                                        self.load_key_filter_page(seg.seg_id, reader, page_idx)?;
                                    owned_kf.as_ref()
                                };
                            active_specs.for_each(|key, probe| {
                                let m = kf_page.probe_page_mask(
                                    key.as_ref().as_bytes(),
                                    probe,
                                    start_slot,
                                    slot_end,
                                );
                                if m != 0 {
                                    page_any_mask |= m;
                                    page_key_masks.push((key, probe.hash, m));
                                }
                            });
                        } else {
                            let all_mask = full_slot_mask(blocks.len());
                            if all_mask != 0 {
                                active_specs.for_each(|key, probe| {
                                    page_any_mask |= all_mask;
                                    page_key_masks.push((key, probe.hash, all_mask));
                                });
                            }
                        }
                        while page_any_mask != 0 {
                            let offset = 127 - (page_any_mask.leading_zeros() as usize);
                            let bit = 1u128 << offset;
                            page_any_mask &= !bit;
                            let block = &blocks[offset];
                            matched_keys.clear();
                            min_seqs.clear();
                            for &(key, hash, kmask) in &page_key_masks {
                                if (kmask & bit) == 0 {
                                    continue;
                                }
                                let existing_seq = found.get(key).map(|e| e.sequence);
                                if existing_seq.is_some_and(|s| s >= block.max_seq) {
                                    continue;
                                }
                                matched_keys.push((key, hash));
                                min_seqs.push(existing_seq);
                            }
                            if matched_keys.is_empty() {
                                continue;
                            }
                            let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                            let mut preloaded_text: Option<Box<[u8]>> = None;
                            if let Some(bhit) = self
                                .read
                                .blocks
                                .get_borrowed((seg.seg_id, block.block_id), bhash)
                                && let Some(entry) = bhit.get()
                            {
                                match entry {
                                    CachedBlockEntry::Block(cached) => {
                                        for &(key, hash) in &matched_keys {
                                            cached.newest_for_key(key, hash, &mut found);
                                        }
                                        continue;
                                    }
                                    CachedBlockEntry::TextOnly { text } => {
                                        preloaded_text = Some(text.clone());
                                    }
                                }
                            }
                            let mut lazy = if let Some(text) = preloaded_text {
                                LazyBlock::open_with_preloaded_text_scratch(
                                    reader,
                                    block,
                                    BlockReadHint::MetadataPrefix,
                                    text,
                                    &mut lazy_scratch,
                                )?
                            } else {
                                LazyBlock::open_with_scratch(
                                    reader,
                                    block,
                                    BlockReadHint::MetadataPrefix,
                                    &mut lazy_scratch,
                                )?
                            };
                            lazy.scan_multi_key_rows(&matched_keys, &mut key_row_pairs)?;
                            if key_row_pairs.is_empty() {
                                continue;
                            }
                            if key_row_pairs.len() == 1 && min_seqs[key_row_pairs[0].1].is_none() {
                                winning_rows.clear();
                                winning_rows.push(key_row_pairs[0].0);
                            } else {
                                lazy.select_newest_key_rows(
                                    &key_row_pairs,
                                    &min_seqs,
                                    &mut winning_rows,
                                )?;
                                if winning_rows.is_empty() {
                                    continue;
                                }
                            }
                            if winning_rows.len() <= SELECTIVE_BYPASS_MAX
                                && !self.read.blocks.touch_ghost_admission(bhash)
                            {
                                decoded_buf.clear();
                                lazy.decode_selected_rows(&winning_rows, &mut decoded_buf)?;
                                for stored in decoded_buf.drain(..) {
                                    insert_if_newer(&mut found, stored);
                                }
                            } else {
                                let entry = Arc::new(CachedBlockEntry::Block(Box::new(
                                    lazy.into_cached_block()?,
                                )));
                                let bytes = entry.approx_bytes();
                                self.read.blocks.insert_sized(
                                    (seg.seg_id, block.block_id),
                                    bhash,
                                    Arc::clone(&entry),
                                    bytes,
                                );
                                if let Some(cached) = entry.as_block() {
                                    for &(key, hash) in &matched_keys {
                                        cached.newest_for_key(key, hash, &mut found);
                                    }
                                }
                            }
                        }
                        Ok(true)
                    },
                )
                .map_err(|error| to_storage_err("read stream blocks", error))?;
        }
        Ok(found)
    }

    fn visit_hot_page_query(
        &self,
        page: &HotPage,
        query: &Query,
        plan: &QueryPlan<'_>,
        overlap_seen: &HashSet<Sequence, FastBuildHasher>,
        scratch: &mut ScanScratch,
        mut on_match: impl FnMut(Sequence, &Event) -> bool,
    ) -> bool {
        if let Some(needle) = plan.raw_text {
            if let Some(idx) = page.text_index() {
                scratch.match_buf.ensure_matcher(needle);
                if let Some(needle_len) = scratch
                    .match_buf
                    .matcher
                    .as_deref()
                    .and_then(TextMatcher::byte_len)
                {
                    let events = page.events();
                    let total_rows = events.len();
                    let end_byte = idx.slab.len();
                    let mut row = 0usize;
                    while row < total_rows {
                        let start_byte = idx.offsets.get(row).map_or(end_byte, |&off| off as usize);
                        if start_byte >= end_byte {
                            break;
                        }
                        let Some(rel) = scratch
                            .match_buf
                            .matcher
                            .as_ref()
                            .and_then(|m| m.find_byte_offset(&idx.slab[start_byte..end_byte]))
                        else {
                            break;
                        };
                        let abs_pos = start_byte + rel;
                        let hit_row =
                            CachedBlock::row_for_offset(&idx.offsets, row, total_rows, abs_pos);
                        let row_end = idx
                            .offsets
                            .get(hit_row + 1)
                            .map_or(end_byte, |&off| off as usize);
                        if abs_pos + needle_len <= row_end {
                            let seq = page.first_seq.plus(hit_row as u64);
                            if !overlap_seen.contains(&seq) {
                                let event = &events[hit_row];
                                if self.row_matches_full(event, query, plan, scratch, true)
                                    && !on_match(seq, event)
                                {
                                    return false;
                                }
                            }
                        }
                        row = hit_row + 1;
                    }
                    return true;
                }
            }
            let use_bmh = page.len() > ROW_VERIFY_BMH_THRESHOLD;
            for (offset, event) in page.events().iter().enumerate() {
                let seq = page.first_seq.plus(offset as u64);
                if !overlap_seen.contains(&seq)
                    && self.row_matches_full(event, query, plan, scratch, use_bmh)
                    && !on_match(seq, event)
                {
                    return false;
                }
            }
            return true;
        }
        for (offset, event) in page.events().iter().enumerate() {
            let seq = page.first_seq.plus(offset as u64);
            if !overlap_seen.contains(&seq)
                && self.row_matches_full(event, query, plan, scratch, false)
                && !on_match(seq, event)
            {
                return false;
            }
        }
        true
    }

    fn visit_hot_query(
        &self,
        hot_snap: &HotState,
        query: &Query,
        plan: &QueryPlan<'_>,
        overlap_seen: &HashSet<Sequence, FastBuildHasher>,
        scratch: &mut ScanScratch,
        mut on_match: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &hot_snap.pages {
            if !page.may_match_query(query) {
                continue;
            }
            if !self.visit_hot_page_query(page, query, plan, overlap_seen, scratch, &mut on_match) {
                return;
            }
        }
        for chunk in &hot_snap.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                let seq = chunk.first_seq.plus(offset as u64);
                if !overlap_seen.contains(&seq)
                    && self.row_matches_full(event, query, plan, scratch, false)
                    && !on_match(seq, event)
                {
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_hot_query_warm(
        &self,
        hot_snap: &HotState,
        query: &Query,
        plan: &QueryPlan<'_>,
        limit: usize,
        overlap_seen: &HashSet<Sequence, FastBuildHasher>,
        scanned_blocks: &mut usize,
        emitted: &mut usize,
        stopped: &mut bool,
        scratch: &mut ScanScratch,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> WarmVisit {
        for page in &hot_snap.pages {
            if !page.may_match_query(query) {
                continue;
            }
            *scanned_blocks += 1;
            if *scanned_blocks > INLINE_MAX_BLOCKS {
                return WarmVisit::NeedsBlocking;
            }
            let keep_going =
                self.visit_hot_page_query(page, query, plan, overlap_seen, scratch, |seq, ev| {
                    *emitted += 1;
                    if !visit(StoredEventRef::from_parts(seq, ev)) {
                        *stopped = true;
                        return false;
                    }
                    *emitted < limit
                });
            if !keep_going || *stopped || *emitted >= limit {
                return WarmVisit::Complete;
            }
        }
        for chunk in &hot_snap.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                let sequence = chunk.first_seq.plus(offset as u64);
                if overlap_seen.contains(&sequence) {
                    continue;
                }
                if self.row_matches_full(event, query, plan, scratch, false) {
                    *emitted += 1;
                    if !visit(StoredEventRef::from_parts(sequence, event)) || *emitted >= limit {
                        return WarmVisit::Complete;
                    }
                }
            }
        }
        WarmVisit::Complete
    }

    #[allow(clippy::too_many_lines)]
    fn query(self: &Arc<Self>, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        if let (Some(source), Some(stream)) = (&query.source, &query.stream)
            && &stream.source != source
        {
            return Ok(Vec::new());
        }
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        let plan = QueryPlan::build(query);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let mut scratch_guard = QueryScratchGuard::acquire();
        let scratch = &mut *scratch_guard;
        catalog
            .select_segments(
                query,
                &plan,
                &self.manifest,
                &mut scratch.local_hits,
                &mut scratch.remote_hits,
            )
            .map_err(|error| to_storage_err("select query segments", error))?;

        let mut out = Vec::new();
        self.query_segment_slice(
            &scratch.local_hits,
            query,
            &plan,
            limit,
            &mut scratch.scan,
            &mut out,
        )?;

        if !hot_snap.is_empty() && out.len() < limit {
            if let Some(hot_min) = hot_snap.min_seq {
                for stored in &out {
                    if stored.sequence >= hot_min {
                        scratch.overlap_seen.insert(stored.sequence);
                    }
                }
            }
            self.visit_hot_query(
                &hot_snap,
                query,
                &plan,
                &scratch.overlap_seen,
                &mut scratch.scan,
                |sequence, event| {
                    out.push(StoredEvent {
                        sequence,
                        event: event.clone(),
                    });
                    out.len() < limit
                },
            );
        }

        if out.len() > 1 {
            out.sort_unstable_by_key(|entry| entry.sequence);
            out.dedup_by_key(|entry| entry.sequence);
        }

        if !scratch.remote_hits.is_empty() && out.len() < limit {
            let mut remote_out = Vec::new();
            let remaining = limit - out.len();
            let overlap_possible = hot_snap.min_seq.is_some()
                && scratch
                    .remote_hits
                    .first()
                    .is_some_and(|e| Some(e.meta.max_seq) >= hot_snap.min_seq);
            let remote_limit = if overlap_possible { limit } else { remaining };
            self.query_segment_slice(
                &scratch.remote_hits,
                query,
                &plan,
                remote_limit,
                &mut scratch.scan,
                &mut remote_out,
            )?;
            out.extend(remote_out);
            if out.len() > 1 {
                out.sort_unstable_by_key(|entry| entry.sequence);
                out.dedup_by_key(|entry| entry.sequence);
            }
        }

        out.truncate(limit);
        Ok(out)
    }

    fn visit_query(
        self: &Arc<Self>,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        if let (Some(source), Some(stream)) = (&query.source, &query.stream)
            && &stream.source != source
        {
            return Ok(());
        }
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        let plan = QueryPlan::build(query);
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let mut scratch_guard = QueryScratchGuard::acquire();
        let scratch = &mut *scratch_guard;
        catalog
            .select_segments(
                query,
                &plan,
                &self.manifest,
                &mut scratch.local_hits,
                &mut scratch.remote_hits,
            )
            .map_err(|error| to_storage_err("select query segments", error))?;

        let mut emitted = 0usize;
        let mut stopped = false;

        self.visit_query_entries(
            &scratch.local_hits,
            query,
            &plan,
            limit,
            hot_snap.min_seq,
            false,
            &mut scratch.overlap_seen,
            &mut emitted,
            &mut stopped,
            &mut scratch.scan,
            visit,
        )?;
        if stopped || emitted >= limit {
            return Ok(());
        }
        if !hot_snap.is_empty() {
            let remote_max = scratch.remote_hits.first().map(|e| e.meta.max_seq);
            let mut remote_seen: Vec<Sequence> = Vec::new();
            self.visit_hot_query(
                &hot_snap,
                query,
                &plan,
                &scratch.overlap_seen,
                &mut scratch.scan,
                |sequence, event| {
                    if remote_max.is_some_and(|rm| rm >= sequence) {
                        remote_seen.push(sequence);
                    }
                    emitted += 1;
                    if !visit(StoredEventRef::from_parts(sequence, event)) {
                        stopped = true;
                        return false;
                    }
                    emitted < limit
                },
            );
            for seq in remote_seen {
                scratch.overlap_seen.insert(seq);
            }
        }
        self.visit_query_entries(
            &scratch.remote_hits,
            query,
            &plan,
            limit,
            hot_snap.min_seq,
            true,
            &mut scratch.overlap_seen,
            &mut emitted,
            &mut stopped,
            &mut scratch.scan,
            visit,
        )
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        let hot_snap = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load();
        let mut set = HashSet::new();
        let mut seg_err: Option<StorageError> = None;
        catalog.for_each_segment(|entry| {
            let reader = match self.open_segment(&entry.meta) {
                Ok(r) => r,
                Err(error) => {
                    seg_err = Some(to_storage_err("open segment", error));
                    return false;
                }
            };
            for stream in reader.streams() {
                set.insert(stream.clone());
            }
            true
        });
        if let Some(err) = seg_err {
            return Err(err);
        }
        hot_snap.for_each_entry(|_, event| {
            set.insert(StreamId::of(event));
            true
        });
        let mut list: Vec<StreamId> = set.into_iter().collect();
        list.sort();
        Ok(list)
    }

    fn health(&self) -> StoreHealth {
        let sealed_segments = self.read.catalog.load().total_segments();
        let (waiting_logs, unsealed_events) = {
            let hot = self.write.hot.load();
            let waiting = hot.wals.len().saturating_sub(1);
            let count = hot.total_events;
            (waiting, count)
        };
        let errors = self.health_errors.lock();
        StoreHealth {
            sealed_segments,
            waiting_logs,
            unsealed_events,
            last_seal_error: errors.last_seal.clone(),
            last_merge_error: errors.last_merge.clone(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_segment_matches_warm(
        &self,
        seg: &SegmentMeta,
        reader: &SegmentReader,
        query: &Query,
        plan: &QueryPlan<'_>,
        scratch: &mut ScanScratch,
    ) -> Option<SegmentMatchStream> {
        let stream_bid_range = if let Some(stream) = &query.stream {
            match reader.stream_block_id_range_cached(stream) {
                CachedLookup::Hit(range) => Some(range),
                CachedLookup::Absent => return Some(SegmentMatchStream::Empty),
                CachedLookup::Unloaded => return None,
            }
        } else {
            None
        };

        let mut row_terms: Vec<(PostingPageHandle, PostingEntryRef)> = Vec::new();
        let mut block_terms: Vec<(PostingPageHandle, PostingEntryRef)> = Vec::new();
        let mut borrowed_count = 0usize;
        let mut sender_filtered = false;

        if let Some(ph) = plan.parent_hash {
            match reader.posting_dir_cached(PostingSectionKind::Parents) {
                CachedLookup::Hit(dir) => {
                    let Some(page_idx) = dir.find_page(ph) else {
                        return Some(SegmentMatchStream::Empty);
                    };
                    match self.probe_cached_posting_term(
                        seg.seg_id,
                        PostingSectionKind::Parents,
                        TermOrigin::Parent,
                        page_idx,
                        ph,
                        &mut borrowed_count,
                        &mut row_terms,
                        &mut block_terms,
                        &mut sender_filtered,
                    ) {
                        ProbeCachedOutcome::Hit => {}
                        ProbeCachedOutcome::Empty => return Some(SegmentMatchStream::Empty),
                        ProbeCachedOutcome::Uncached => return None,
                    }
                }
                CachedLookup::Absent => {}
                CachedLookup::Unloaded => return None,
            }
        }

        if let Some(sh) = plan.sender_hash {
            match reader.posting_dir_cached(PostingSectionKind::Senders) {
                CachedLookup::Hit(dir) => {
                    let Some(page_idx) = dir.find_page(sh) else {
                        return Some(SegmentMatchStream::Empty);
                    };
                    match self.probe_cached_posting_term(
                        seg.seg_id,
                        PostingSectionKind::Senders,
                        TermOrigin::Sender,
                        page_idx,
                        sh,
                        &mut borrowed_count,
                        &mut row_terms,
                        &mut block_terms,
                        &mut sender_filtered,
                    ) {
                        ProbeCachedOutcome::Hit => {}
                        ProbeCachedOutcome::Empty => return Some(SegmentMatchStream::Empty),
                        ProbeCachedOutcome::Uncached => return None,
                    }
                }
                CachedLookup::Absent => {}
                CachedLookup::Unloaded => return None,
            }
        }

        let short_buf;
        let fts_terms = plan.fts_terms();
        let terms: &[u64] = if !fts_terms.is_empty() {
            fts_terms
        } else if let Some(short_term) = plan.short_term
            && reader.has_short_text()
        {
            short_buf = [short_term];
            &short_buf
        } else {
            &[]
        };
        if !terms.is_empty() {
            match reader.posting_dir_cached(PostingSectionKind::Fts) {
                CachedLookup::Hit(fts_dir) => {
                    for &term in terms {
                        let Some(page_idx) = fts_dir.find_page(term) else {
                            return Some(SegmentMatchStream::Empty);
                        };
                        match self.probe_cached_posting_term(
                            seg.seg_id,
                            PostingSectionKind::Fts,
                            TermOrigin::Fts,
                            page_idx,
                            term,
                            &mut borrowed_count,
                            &mut row_terms,
                            &mut block_terms,
                            &mut sender_filtered,
                        ) {
                            ProbeCachedOutcome::Hit => {}
                            ProbeCachedOutcome::Empty => return Some(SegmentMatchStream::Empty),
                            ProbeCachedOutcome::Uncached => return None,
                        }
                    }
                }
                CachedLookup::Absent => {
                    if reader.has_short_text() {
                        return Some(SegmentMatchStream::Empty);
                    }
                }
                CachedLookup::Unloaded => return None,
            }
        }

        let shift = reader.row_bits();
        let row_mask = (1u32 << shift) - 1;
        let has_ingested_filter = query.ingested_since.is_some() || query.ingested_until.is_some();
        if has_ingested_filter {
            match reader.ingested_dir_cached() {
                CachedLookup::Hit(dir) => {
                    if !row_terms.is_empty() {
                        match peek_row_docs_limited(
                            &row_terms,
                            &block_terms,
                            stream_bid_range,
                            shift,
                            INGESTED_INDEX_SKIP_DOCS,
                        ) {
                            PeekDocs::Empty => return Some(SegmentMatchStream::Empty),
                            PeekDocs::Small(small) => {
                                return Some(SegmentMatchStream::ExactDocsVec {
                                    docs: small,
                                    sender_filtered,
                                });
                            }
                            PeekDocs::More => {}
                        }
                    }
                    let since_ms = query.ingested_since.map_or(i64::MIN, Timestamp::as_millis);
                    let until_ms = query.ingested_until.map_or(i64::MAX, Timestamp::as_millis);
                    let first_page = dir.pages.partition_point(|p| p.last_ts < since_ms);
                    let end_page = dir.pages.partition_point(|p| p.first_ts <= until_ms);
                    let matching_pages = end_page.saturating_sub(first_page);
                    if matching_pages == 0 {
                        return Some(SegmentMatchStream::Empty);
                    }
                    let skip_by_coverage = row_terms.is_empty()
                        && query.limit > 0
                        && matching_pages.saturating_mul(INGESTED_PAGE_ROWS)
                            > query.limit.saturating_mul(64).max(4_096)
                        && matching_pages.saturating_mul(4) > dir.pages.len();
                    if !skip_by_coverage {
                        let mut ing_docs = Vec::new();
                        for page_idx in first_page..end_page {
                            let p_u32 = u32::try_from(page_idx).unwrap_or(u32::MAX);
                            let hash = hash_seg_u32(seg.seg_id, p_u32);
                            let hit = self
                                .read
                                .ingested_pages
                                .get_borrowed((seg.seg_id, p_u32), hash)?;
                            let page = hit.get()?;
                            page.collect_range(
                                query.ingested_since,
                                query.ingested_until,
                                &mut ing_docs,
                            );
                        }
                        if ing_docs.is_empty() {
                            return Some(SegmentMatchStream::Empty);
                        }
                        ing_docs.sort_unstable();
                        ing_docs.dedup();
                        if let Some((lo_bid, hi_bid)) = stream_bid_range {
                            slice_u32_range_in_place(
                                &mut ing_docs,
                                lo_bid << shift,
                                (hi_bid << shift) | row_mask,
                            );
                        }
                        if ing_docs.is_empty() {
                            return Some(SegmentMatchStream::Empty);
                        }
                        if !row_terms.is_empty() {
                            let Some(row_slices) = TermSlices::from_handles(&row_terms) else {
                                return Some(SegmentMatchStream::Empty);
                            };
                            let Some(block_slices) = TermSlices::from_handles(&block_terms) else {
                                return Some(SegmentMatchStream::Empty);
                            };
                            let max_ing = ing_docs[ing_docs.len() - 1];
                            scratch.ids_a.clear();
                            let mut idx = 0usize;
                            let iter = RowWithBlockFilterIter::new(
                                row_slices.as_slice(),
                                block_slices.as_slice(),
                                stream_bid_range,
                                shift,
                            );
                            for doc in iter {
                                if doc > max_ing {
                                    break;
                                }
                                idx = gallop_advance(&ing_docs, idx, doc);
                                if idx >= ing_docs.len() {
                                    break;
                                }
                                if ing_docs[idx] == doc {
                                    scratch.ids_a.push(doc);
                                    idx += 1;
                                }
                            }
                            if scratch.ids_a.is_empty() {
                                return Some(SegmentMatchStream::Empty);
                            }
                            return Some(SegmentMatchStream::ExactDocsVec {
                                docs: std::mem::take(&mut scratch.ids_a),
                                sender_filtered,
                            });
                        }
                        if !block_terms.is_empty() {
                            let Some(block_slices) = TermSlices::from_handles(&block_terms) else {
                                return Some(SegmentMatchStream::Empty);
                            };
                            let (b_lo, b_hi) = stream_bid_range.unwrap_or((0, u32::MAX));
                            let mut block_iter =
                                LeapfrogDeltaIter::new(block_slices.as_slice(), b_lo, b_hi);
                            let mut cur_bid = block_iter.next();
                            ing_docs.retain(|&doc_id| {
                                let bid = doc_id >> shift;
                                while let Some(b) = cur_bid {
                                    if b >= bid {
                                        return b == bid;
                                    }
                                    cur_bid = block_iter.seek(bid);
                                }
                                false
                            });
                            if ing_docs.is_empty() {
                                return Some(SegmentMatchStream::Empty);
                            }
                        }
                        return Some(SegmentMatchStream::ExactDocsVec {
                            docs: ing_docs,
                            sender_filtered: false,
                        });
                    }
                }
                CachedLookup::Absent => {}
                CachedLookup::Unloaded => return None,
            }
        }

        if !row_terms.is_empty() {
            return Some(SegmentMatchStream::ExactDocsStream {
                row_terms,
                block_terms,
                bid_range: stream_bid_range,
                sender_filtered,
            });
        }
        if !block_terms.is_empty() {
            return Some(SegmentMatchStream::BlockIdsStream {
                block_terms,
                bid_range: stream_bid_range,
            });
        }
        Some(SegmentMatchStream::AllBlocks)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_warm_candidate_block(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        scanned_blocks: &mut usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Option<bool> {
        if let Some(source) = &query.source
            && reader
                .stream_at(meta.stream_idx)
                .is_none_or(|stream| &stream.source != source)
        {
            return Some(true);
        }
        if !block_matches_bounds(meta, query, wanted_kind_idx) {
            return Some(true);
        }
        *scanned_blocks += 1;
        if *scanned_blocks > INLINE_MAX_BLOCKS {
            return None;
        }
        let hash = hash_seg_u32(seg_id, meta.block_id);
        let hit = self
            .read
            .blocks
            .get_borrowed((seg_id, meta.block_id), hash)?;
        let entry = hit.get()?;
        match entry {
            CachedBlockEntry::Block(cached) => {
                Some(self.scan_cached_block(cached, query, plan, scratch, sink))
            }
            CachedBlockEntry::TextOnly { text } => {
                if let Some(needle) = plan.raw_text {
                    scratch.match_buf.ensure_matcher(needle);
                    if let Some(matcher) = &scratch.match_buf.matcher
                        && !matcher.matches_bytes(text, &mut scratch.match_buf.lower)
                    {
                        return Some(true);
                    }
                }
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_warm_exact_docs_iter(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        mut docs: impl Iterator<Item = u32>,
        use_bmh: bool,
        sender_filtered: bool,
        query: &Query,
        wanted_kind_idx: Option<u16>,
        plan: &QueryPlan<'_>,
        scanned_blocks: &mut usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Option<bool> {
        let mut pending_doc = docs.next();
        while let Some(first_doc) = pending_doc {
            let (block_id, first_row) = reader.split_doc_id(first_doc);
            scratch.row_buf.clear();
            scratch.row_buf.push(first_row);
            pending_doc = None;
            for next_doc in docs.by_ref() {
                let (bid, ridx) = reader.split_doc_id(next_doc);
                if bid != block_id {
                    pending_doc = Some(next_doc);
                    break;
                }
                scratch.row_buf.push(ridx);
            }
            let meta = match reader.block_meta_by_id_cached(block_id) {
                CachedLookup::Hit(m) => m,
                CachedLookup::Absent => continue,
                CachedLookup::Unloaded => return None,
            };
            if let Some(source) = &query.source
                && reader
                    .stream_at(meta.stream_idx)
                    .is_none_or(|stream| &stream.source != source)
            {
                continue;
            }
            if !block_matches_bounds(&meta, query, wanted_kind_idx) {
                continue;
            }
            *scanned_blocks += 1;
            if *scanned_blocks > INLINE_MAX_BLOCKS {
                return None;
            }
            let hash = hash_seg_u32(seg_id, block_id);
            let row_indices = std::mem::take(&mut scratch.row_buf);
            let Some(hit) = self.read.blocks.get_borrowed((seg_id, block_id), hash) else {
                scratch.row_buf = row_indices;
                return None;
            };
            let Some(entry) = hit.get() else {
                scratch.row_buf = row_indices;
                return None;
            };
            match entry {
                CachedBlockEntry::Block(cached) => {
                    let mut keep_going = true;
                    for &ridx in &row_indices {
                        if self.cached_row_matches(
                            cached,
                            ridx,
                            query,
                            plan,
                            scratch,
                            use_bmh,
                            sender_filtered,
                            true,
                        ) && !sink.emit_cached(cached, ridx, &mut scratch.payload_buf)
                        {
                            keep_going = false;
                            break;
                        }
                    }
                    scratch.row_buf = row_indices;
                    if !keep_going {
                        return Some(false);
                    }
                }
                CachedBlockEntry::TextOnly { text } => {
                    let rejected =
                        if let Some(needle) = plan.raw_text {
                            scratch.match_buf.ensure_matcher(needle);
                            scratch.match_buf.matcher.as_ref().is_some_and(|m| {
                                !m.matches_bytes(text, &mut scratch.match_buf.lower)
                            })
                        } else {
                            false
                        };
                    scratch.row_buf = row_indices;
                    if !rejected {
                        return None;
                    }
                }
            }
        }
        Some(true)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn visit_query_segment_warm(
        &self,
        seg: &SegmentMeta,
        query: &Query,
        plan: &QueryPlan<'_>,
        scanned_blocks: &mut usize,
        scratch: &mut ScanScratch,
        sink: &mut impl RowSink,
    ) -> Option<bool> {
        let seg_hash = hash_seg_id(seg.seg_id);
        let reader_hit = self.read.readers.get_borrowed(seg.seg_id, seg_hash)?;
        let reader = reader_hit.get()?;
        if let Some(source) = &query.source
            && !reader.has_source(source)
        {
            return Some(true);
        }
        let wanted_kind_idx = match &query.kind {
            Some(kind) => match reader.kind_index(kind) {
                Some(idx) => Some(idx),
                None => return Some(true),
            },
            None => None,
        };
        let matched = self.resolve_segment_matches_warm(seg, reader, query, plan, scratch)?;
        match matched {
            SegmentMatchStream::Empty => Some(true),
            SegmentMatchStream::ExactDocsVec {
                docs,
                sender_filtered,
            } => {
                let use_bmh = docs.len() > ROW_VERIFY_BMH_THRESHOLD;
                self.visit_warm_exact_docs_iter(
                    seg.seg_id,
                    reader,
                    docs.into_iter(),
                    use_bmh,
                    sender_filtered,
                    query,
                    wanted_kind_idx,
                    plan,
                    scanned_blocks,
                    scratch,
                    sink,
                )
            }
            SegmentMatchStream::ExactDocsStream {
                row_terms,
                block_terms,
                bid_range,
                sender_filtered,
            } => {
                let (Some(row_slices), Some(block_slices)) = (
                    TermSlices::from_handles(&row_terms),
                    TermSlices::from_handles(&block_terms),
                ) else {
                    return Some(true);
                };
                let iter = RowWithBlockFilterIter::new(
                    row_slices.as_slice(),
                    block_slices.as_slice(),
                    bid_range,
                    reader.row_bits(),
                );
                self.visit_warm_exact_docs_iter(
                    seg.seg_id,
                    reader,
                    iter,
                    true,
                    sender_filtered,
                    query,
                    wanted_kind_idx,
                    plan,
                    scanned_blocks,
                    scratch,
                    sink,
                )
            }
            SegmentMatchStream::BlockIdsStream {
                block_terms,
                bid_range,
            } => {
                let Some(block_slices) = TermSlices::from_handles(&block_terms) else {
                    return Some(true);
                };
                let (b_lo, b_hi) = bid_range.unwrap_or((0, u32::MAX));
                for bid in LeapfrogDeltaIter::new(block_slices.as_slice(), b_lo, b_hi) {
                    let meta = match reader.block_meta_by_id_cached(bid) {
                        CachedLookup::Hit(m) => m,
                        CachedLookup::Absent => continue,
                        CachedLookup::Unloaded => return None,
                    };
                    if !self.visit_warm_candidate_block(
                        seg.seg_id,
                        reader,
                        &meta,
                        query,
                        wanted_kind_idx,
                        plan,
                        scanned_blocks,
                        scratch,
                        sink,
                    )? {
                        return Some(false);
                    }
                }
                Some(true)
            }
            SegmentMatchStream::AllBlocks => {
                let mut cb = |meta: &BlockMeta| -> Option<bool> {
                    self.visit_warm_candidate_block(
                        seg.seg_id,
                        reader,
                        meta,
                        query,
                        wanted_kind_idx,
                        plan,
                        scanned_blocks,
                        scratch,
                        sink,
                    )
                };
                if let Some(sid) = &query.stream {
                    reader.for_each_stream_block_cached(sid, &mut cb)
                } else {
                    reader.for_each_all_blocks_cached(&mut cb)
                }
            }
        }
    }

    fn try_visit_query_warm(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> WarmVisit {
        if query.limit == 0 || query.limit > INLINE_MAX_LIMIT {
            return WarmVisit::NeedsBlocking;
        }
        if let (Some(source), Some(stream)) = (&query.source, &query.stream)
            && &stream.source != source
        {
            return WarmVisit::Complete;
        }
        let Some(hot_snap) = self.try_capture_hot_snapshot_warm(INLINE_MAX_HOT_EVENTS) else {
            return WarmVisit::NeedsBlocking;
        };
        let limit = query.limit;
        let plan = QueryPlan::build(query);
        let catalog = self.read.catalog.load();
        let mut scratch_guard = QueryScratchGuard::acquire();
        let scratch = &mut *scratch_guard;
        if !catalog.try_select_segments_warm(
            query,
            &plan,
            INLINE_MAX_SEGMENTS,
            &mut scratch.local_hits,
            &mut scratch.remote_hits,
        ) {
            return WarmVisit::NeedsBlocking;
        }

        let hot_min_seq = hot_snap.min_seq;
        let mut scanned_blocks = 0usize;
        let mut emitted = 0usize;
        let mut stopped = false;

        for entry in &scratch.local_hits {
            if stopped || emitted >= limit {
                break;
            }
            let mut sink = RefRowSink(|stored: StoredEventRef<'_>| {
                if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    scratch.overlap_seen.insert(stored.sequence);
                }
                emitted += 1;
                if !visit(stored) {
                    stopped = true;
                    return false;
                }
                emitted < limit
            });
            let Some(keep_going) = self.visit_query_segment_warm(
                &entry.meta,
                query,
                &plan,
                &mut scanned_blocks,
                &mut scratch.scan,
                &mut sink,
            ) else {
                return WarmVisit::NeedsBlocking;
            };
            if !keep_going {
                break;
            }
        }

        if !stopped && emitted < limit && !hot_snap.is_empty() {
            return self.visit_hot_query_warm(
                &hot_snap,
                query,
                &plan,
                limit,
                &scratch.overlap_seen,
                &mut scanned_blocks,
                &mut emitted,
                &mut stopped,
                &mut scratch.scan,
                visit,
            );
        }
        WarmVisit::Complete
    }

    #[allow(clippy::too_many_lines)]
    fn try_visit_latest_warm(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> WarmVisit {
        let cap = limit.get();
        if cap > INLINE_MAX_LIMIT {
            return WarmVisit::NeedsBlocking;
        }
        let bucket = stream_bucket(stream);
        let Some(hot_snap) = self.try_capture_hot_snapshot_warm(INLINE_MAX_HOT_EVENTS) else {
            return WarmVisit::NeedsBlocking;
        };
        let catalog = self.read.catalog.load();
        if !catalog.is_bucket_hydrated(bucket) {
            return WarmVisit::NeedsBlocking;
        }
        if hot_snap.is_empty()
            && let Some(only) = catalog.single_bucket_segment(bucket)
        {
            if !only.may_contain_source(&stream.source)
                || before.is_some_and(|cursor| only.meta.earliest_at > cursor.at)
            {
                return WarmVisit::Complete;
            }
            let seg = &only.meta;
            let Some(reader_hit) = self
                .read
                .readers
                .get_borrowed(seg.seg_id, hash_seg_id(seg.seg_id))
            else {
                return WarmVisit::NeedsBlocking;
            };
            let Some(reader) = reader_hit.get() else {
                return WarmVisit::NeedsBlocking;
            };
            let mut emitted = 0usize;
            let mut scanned_blocks = 0usize;
            let mut payload_buf = PayloadBufGuard::acquire();
            let done = reader.for_each_stream_block_rev_cached(stream, |block| {
                if before.is_some_and(|cursor| block.earliest_at > cursor.at) {
                    return Some(true);
                }
                scanned_blocks += 1;
                if scanned_blocks > INLINE_MAX_BLOCKS {
                    return None;
                }
                let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                let bhit = self
                    .read
                    .blocks
                    .get_borrowed((seg.seg_id, block.block_id), bhash)?;
                let cached = bhit.get().and_then(CachedBlockEntry::as_block)?;
                let end = before.map_or(cached.len(), |cursor| {
                    cached.partition_point_cursor_lt(cursor)
                });
                let take_count = (cap - emitted).min(end);
                for row in (end - take_count..end).rev() {
                    if let Some(stored) = cached.row_ref(row, &mut payload_buf) {
                        emitted += 1;
                        if !visit(stored) || emitted >= cap {
                            return Some(false);
                        }
                    }
                }
                Some(emitted < cap)
            });
            return if done.is_some() {
                WarmVisit::Complete
            } else {
                WarmVisit::NeedsBlocking
            };
        }

        let hot_rows = collect_hot_latest_rows(&hot_snap, stream, before, cap);
        let mut hot_pos = 0usize;

        let mut unopened: Vec<Arc<SegmentEntry>> = Vec::new();
        let mut exceeded = false;
        catalog.for_each_bucket_segment(bucket, |entry| {
            if entry.may_contain_source(&stream.source)
                && before.is_none_or(|b| entry.meta.earliest_at <= b.at)
            {
                if unopened.len() >= INLINE_MAX_SEGMENTS {
                    exceeded = true;
                    return false;
                }
                unopened.push(Arc::clone(entry));
            }
            true
        });
        if exceeded {
            return WarmVisit::NeedsBlocking;
        }
        unopened.sort_unstable_by(|a, b| {
            b.meta
                .latest_at
                .cmp(&a.meta.latest_at)
                .then_with(|| b.meta.max_seq.cmp(&a.meta.max_seq))
        });

        let mut heap: BinaryHeap<LatestHeapItem> = BinaryHeap::new();
        if let Some(&(first_hot, _)) = hot_rows.first() {
            heap.push(LatestHeapItem {
                cursor: first_hot,
                source: LatestSource::Hot,
            });
        }

        let mut open_segs: Vec<OpenSegCursor> = Vec::new();
        let mut next_unopened = 0usize;
        let mut scanned_blocks = 0usize;
        let mut emitted = 0usize;
        let mut last_emitted_seq: Option<Sequence> = None;
        let mut payload_buf = PayloadBufGuard::acquire();

        loop {
            while next_unopened < unopened.len() {
                let should_open = match heap.peek() {
                    None => true,
                    Some(top) => unopened[next_unopened].meta.latest_at >= top.cursor.at,
                };
                if !should_open {
                    break;
                }
                let seg = &unopened[next_unopened].meta;
                next_unopened += 1;
                let Some(reader) = self.read.readers.get(seg.seg_id, hash_seg_id(seg.seg_id))
                else {
                    return WarmVisit::NeedsBlocking;
                };
                let mut blocks = Vec::new();
                if reader
                    .for_each_stream_block_cached(stream, |meta| {
                        blocks.push(*meta);
                        Some(true)
                    })
                    .is_none()
                {
                    return WarmVisit::NeedsBlocking;
                }
                if blocks.is_empty() {
                    continue;
                }
                let next_block_rev = blocks.len();
                let mut cursor = OpenSegCursor {
                    seg_id: seg.seg_id,
                    reader,
                    blocks,
                    next_block_rev,
                    cur_block: None,
                    cur_row: 0,
                };
                match cursor.advance_warm(self, before, &mut scanned_blocks) {
                    WarmCursorStep::Next(first_cursor) => {
                        let seg_slot = open_segs.len();
                        open_segs.push(cursor);
                        heap.push(LatestHeapItem {
                            cursor: first_cursor,
                            source: LatestSource::Segment(seg_slot),
                        });
                    }
                    WarmCursorStep::Done => {}
                    WarmCursorStep::NeedsBlocking => return WarmVisit::NeedsBlocking,
                }
            }

            let Some(top) = heap.pop() else {
                break;
            };
            let is_dup = last_emitted_seq == Some(top.cursor.sequence);
            match top.source {
                LatestSource::Hot => {
                    if !is_dup {
                        let (_, loc) = hot_rows[hot_pos];
                        let event = hot_event_at(&hot_snap, loc);
                        last_emitted_seq = Some(top.cursor.sequence);
                        emitted += 1;
                        if !visit(StoredEventRef::from_parts(top.cursor.sequence, event))
                            || emitted >= cap
                        {
                            return WarmVisit::Complete;
                        }
                    }
                    hot_pos += 1;
                    if let Some(&(next_cursor, _)) = hot_rows.get(hot_pos) {
                        heap.push(LatestHeapItem {
                            cursor: next_cursor,
                            source: LatestSource::Hot,
                        });
                    }
                }
                LatestSource::Segment(seg_slot) => {
                    if !is_dup
                        && let Some(stored) = open_segs[seg_slot].current_ref(&mut payload_buf)
                    {
                        last_emitted_seq = Some(top.cursor.sequence);
                        emitted += 1;
                        if !visit(stored) || emitted >= cap {
                            return WarmVisit::Complete;
                        }
                    }
                    match open_segs[seg_slot].advance_warm(self, before, &mut scanned_blocks) {
                        WarmCursorStep::Next(next_cursor) => {
                            heap.push(LatestHeapItem {
                                cursor: next_cursor,
                                source: LatestSource::Segment(seg_slot),
                            });
                        }
                        WarmCursorStep::Done => {}
                        WarmCursorStep::NeedsBlocking => return WarmVisit::NeedsBlocking,
                    }
                }
            }
        }
        WarmVisit::Complete
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_find_segment_warm(
        &self,
        seg: &SegmentMeta,
        stream: &StreamId,
        key: &Key,
        probe: BlockBloomProbe,
        hot_min_seq: Option<Sequence>,
        overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
        scanned_blocks: &mut usize,
        payload_buf: &mut Vec<u8>,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Option<bool> {
        let reader_hit = self
            .read
            .readers
            .get_borrowed(seg.seg_id, hash_seg_id(seg.seg_id))?;
        let reader = reader_hit.get()?;
        let key_bytes = key.as_ref().as_bytes();
        let seg_has_overlays = reader.has_overlays();
        let mut found_in_seg = false;
        let mut caller_continue = true;
        let done = reader.for_each_stream_page_cached(stream, |page_idx, start_slot, blocks| {
            if reader.page_key_filters_all_empty(page_idx) {
                return Some(true);
            }
            let mut mask = if reader.page_has_key_filters(page_idx) {
                let p_u32 = u32::try_from(page_idx).unwrap_or(0);
                let kf_hash = hash_seg_u32(seg.seg_id, p_u32);
                let kf_hit = self
                    .read
                    .key_filters
                    .get_borrowed((seg.seg_id, p_u32), kf_hash)?;
                let kf_page = kf_hit.get()?;
                kf_page.probe_page_mask(key_bytes, probe, start_slot, start_slot + blocks.len())
            } else {
                full_slot_mask(blocks.len())
            };
            while mask != 0 {
                let offset = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let block = &blocks[offset];
                *scanned_blocks += 1;
                if *scanned_blocks > INLINE_MAX_BLOCKS {
                    return None;
                }
                let bhash = hash_seg_u32(seg.seg_id, block.block_id);
                let bhit = self
                    .read
                    .blocks
                    .get_borrowed((seg.seg_id, block.block_id), bhash)?;
                let cached = bhit.get().and_then(CachedBlockEntry::as_block)?;
                let keep_going = cached.visit_key(key, probe.hash, payload_buf, |stored| {
                    found_in_seg = true;
                    if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                        overlap_seen.insert(stored.sequence);
                    }
                    visit(stored)
                });
                if !keep_going {
                    caller_continue = false;
                    return Some(false);
                }
                if found_in_seg && !seg_has_overlays {
                    return Some(false);
                }
            }
            Some(true)
        });
        done.map(|_| caller_continue)
    }

    fn try_visit_find_warm(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> WarmVisit {
        let key_bytes = key.as_ref().as_bytes();
        let probe = BlockBloomProbe::for_bytes(key_bytes);
        let bucket = stream_bucket(stream);
        let Some(hot_snap) = self.try_capture_hot_snapshot_warm(INLINE_MAX_HOT_EVENTS) else {
            return WarmVisit::NeedsBlocking;
        };
        let catalog = self.read.catalog.load();
        if !catalog.is_bucket_hydrated(bucket) {
            return WarmVisit::NeedsBlocking;
        }

        let hot_min_seq = hot_snap.min_seq;
        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut payload_buf = PayloadBufGuard::acquire();
        let mut seg_count = 0usize;
        let mut scanned_blocks = 0usize;
        let mut keep_going = true;
        let mut needs_blocking = false;

        catalog.for_each_bucket_segment(bucket, |entry| {
            if !keep_going {
                return false;
            }
            if !entry.may_contain_source(&stream.source) || !entry.may_contain_key(key_bytes) {
                return true;
            }
            seg_count += 1;
            if seg_count > INLINE_MAX_SEGMENTS {
                needs_blocking = true;
                return false;
            }
            if let Some(cont) = self.visit_find_segment_warm(
                &entry.meta,
                stream,
                key,
                probe,
                hot_min_seq,
                &mut overlap_seen,
                &mut scanned_blocks,
                &mut payload_buf,
                visit,
            ) {
                keep_going = cont;
                cont
            } else {
                needs_blocking = true;
                false
            }
        });

        if needs_blocking {
            return WarmVisit::NeedsBlocking;
        }
        if keep_going {
            hot_snap.for_each_stream_key(stream, key, |sequence, event| {
                if !overlap_seen.contains(&sequence) {
                    return visit(StoredEventRef::from_parts(sequence, event));
                }
                true
            });
        }
        WarmVisit::Complete
    }

    fn try_streams_warm(&self) -> Option<Vec<StreamId>> {
        let hot_snap = self.try_capture_hot_snapshot_warm(INLINE_MAX_HOT_EVENTS)?;
        let catalog = self.read.catalog.load();
        if catalog.total_segments() > INLINE_MAX_SEGMENTS {
            return None;
        }
        let mut set = HashSet::new();
        let mut missed = false;
        catalog.for_each_segment(|entry| {
            let seg_id = entry.meta.seg_id;
            if let Some(hit) = self.read.readers.get_borrowed(seg_id, hash_seg_id(seg_id))
                && let Some(reader) = hit.get()
            {
                for stream in reader.streams() {
                    set.insert(stream.clone());
                }
                true
            } else {
                missed = true;
                false
            }
        });
        if missed {
            return None;
        }
        hot_snap.for_each_entry(|_, event| {
            set.insert(StreamId::of(event));
            true
        });
        let mut list: Vec<StreamId> = set.into_iter().collect();
        list.sort();
        Some(list)
    }
}

impl JournalReader for Store {
    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.inner.load_last_seq())
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.read_after(position, limit, order)
    }

    fn visit_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.inner.visit_after(position, limit, order, visit)
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.latest(stream, before, limit)
    }

    fn visit_latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.inner.visit_latest(stream, before, limit, visit)
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.find(stream, key)
    }

    fn visit_find(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.inner.visit_find(stream, key, visit)
    }

    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        self.inner.newest_of(stream, keys)
    }

    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.query(query)
    }

    fn visit_query(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.inner.visit_query(query, visit)
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        self.inner.streams()
    }

    fn health(&self) -> StoreHealth {
        self.inner.health()
    }

    fn try_visit_query_warm(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        Ok(self.inner.try_visit_query_warm(query, visit))
    }

    fn try_visit_latest_warm(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        Ok(self
            .inner
            .try_visit_latest_warm(stream, before, limit, visit))
    }

    fn try_visit_find_warm(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        Ok(self.inner.try_visit_find_warm(stream, key, visit))
    }

    fn try_streams_warm(&self) -> Result<Option<Vec<StreamId>>, StorageError> {
        Ok(self.inner.try_streams_warm())
    }
}

#[inline]
const fn full_slot_mask(len: usize) -> u128 {
    if len >= 128 {
        u128::MAX
    } else if len == 0 {
        0
    } else {
        (1u128 << len) - 1
    }
}

fn peek_row_docs_limited(
    row_terms: &[(PostingPageHandle, PostingEntryRef)],
    block_terms: &[(PostingPageHandle, PostingEntryRef)],
    bid_range: Option<(u32, u32)>,
    shift: u8,
    max_small: usize,
) -> PeekDocs {
    let Some(row_slices) = TermSlices::from_handles(row_terms) else {
        return PeekDocs::Empty;
    };
    let Some(block_slices) = TermSlices::from_handles(block_terms) else {
        return PeekDocs::Empty;
    };
    let iter = RowWithBlockFilterIter::new(
        row_slices.as_slice(),
        block_slices.as_slice(),
        bid_range,
        shift,
    );
    let mut small = [0u32; INGESTED_INDEX_SKIP_DOCS];
    let cap = max_small.min(small.len());
    let mut count = 0usize;
    for doc in iter {
        if count >= cap {
            return PeekDocs::More;
        }
        small[count] = doc;
        count += 1;
    }
    if count == 0 {
        PeekDocs::Empty
    } else {
        PeekDocs::Small(small[..count].to_vec())
    }
}

fn block_terms_are_empty(
    block_terms: &[(PostingPageHandle, PostingEntryRef)],
    bid_range: Option<(u32, u32)>,
) -> bool {
    let Some(block_slices) = TermSlices::from_handles(block_terms) else {
        return true;
    };
    let (b_lo, b_hi) = bid_range.unwrap_or((0, u32::MAX));
    LeapfrogDeltaIter::new(block_slices.as_slice(), b_lo, b_hi)
        .next()
        .is_none()
}

fn build_ingested_window_probes(
    since: Option<Timestamp>,
    until: Option<Timestamp>,
) -> IngestedWindowProbes {
    let (Some(s), Some(u)) = (since, until) else {
        return IngestedWindowProbes::None;
    };
    if s > u {
        return IngestedWindowProbes::None;
    }
    let fine_lo = s.as_millis() >> INGESTED_SHIFT_FINE;
    let fine_hi = u.as_millis() >> INGESTED_SHIFT_FINE;
    let coarse_lo = s.as_millis() >> INGESTED_SHIFT_COARSE;
    let coarse_hi = u.as_millis() >> INGESTED_SHIFT_COARSE;
    if fine_hi >= fine_lo && fine_hi.abs_diff(fine_lo) < 8 {
        let mut fine = [0u64; 8];
        let fine_len = usize::try_from(fine_hi.abs_diff(fine_lo) + 1).unwrap_or(0);
        for (i, slot) in fine.iter_mut().take(fine_len).enumerate() {
            let b = fine_lo.wrapping_add(i64::try_from(i).unwrap_or(0));
            *slot = ingested_fine_hash(Timestamp::from_millis(b << INGESTED_SHIFT_FINE));
        }
        let mut coarse = [0u64; 8];
        let coarse_span = coarse_hi.abs_diff(coarse_lo);
        let coarse_len = if coarse_hi >= coarse_lo && coarse_span < 8 {
            let len = usize::try_from(coarse_span + 1).unwrap_or(0);
            for (i, slot) in coarse.iter_mut().take(len).enumerate() {
                let b = coarse_lo.wrapping_add(i64::try_from(i).unwrap_or(0));
                *slot = ingested_coarse_hash(Timestamp::from_millis(b << INGESTED_SHIFT_COARSE));
            }
            len
        } else {
            0
        };
        return IngestedWindowProbes::FineOrCoarse {
            fine,
            fine_len,
            coarse,
            coarse_len,
        };
    }
    if coarse_hi >= coarse_lo && coarse_hi.abs_diff(coarse_lo) < 8 {
        let mut coarse = [0u64; 8];
        let coarse_len = usize::try_from(coarse_hi.abs_diff(coarse_lo) + 1).unwrap_or(0);
        for (i, slot) in coarse.iter_mut().take(coarse_len).enumerate() {
            let b = coarse_lo.wrapping_add(i64::try_from(i).unwrap_or(0));
            *slot = ingested_coarse_hash(Timestamp::from_millis(b << INGESTED_SHIFT_COARSE));
        }
        return IngestedWindowProbes::CoarseOnly { coarse, coarse_len };
    }
    IngestedWindowProbes::None
}

fn slice_u32_range_in_place(list: &mut Vec<u32>, min_val: u32, max_val: u32) {
    let lo = list.partition_point(|&v| v < min_val);
    let hi = list.partition_point(|&v| v <= max_val);
    if lo >= hi {
        list.clear();
        return;
    }
    if hi < list.len() {
        list.truncate(hi);
    }
    if lo > 0 {
        list.drain(..lo);
    }
}

fn matches_text_fast(
    payload: &[u8],
    needle: &str,
    scratch: &mut MatchScratch,
    use_bmh: bool,
) -> bool {
    if !use_bmh {
        return quick_text_contains_ci(payload, needle, &mut scratch.lower);
    }
    if scratch.matcher.is_none() {
        scratch.matcher = Some(Arc::new(TextMatcher::new(needle)));
    }
    if let Some(matcher) = &scratch.matcher {
        return matcher.matches_bytes(payload, &mut scratch.lower);
    }
    false
}

fn text_matches_extracted(
    payload: &[u8],
    matched_shape: bool,
    needle: &str,
    scratch: &mut MatchScratch,
    use_bmh: bool,
) -> bool {
    if !matched_shape {
        return matches_text_fast(payload, needle, scratch, use_bmh);
    }
    if use_bmh && scratch.matcher.is_none() {
        scratch.matcher = Some(Arc::new(TextMatcher::new(needle)));
    }
    let spans = std::mem::take(&mut scratch.extracted.text_spans);
    let found = spans.iter().any(|span| {
        payload.get(span.clone()).is_some_and(|slice| {
            if use_bmh && let Some(matcher) = &scratch.matcher {
                matcher.matches_bytes(slice, &mut scratch.lower)
            } else {
                quick_text_contains_ci(slice, needle, &mut scratch.lower)
            }
        })
    });
    scratch.extracted.text_spans = spans;
    found
}

pub(super) fn fold_duplicates(events: Vec<StoredEvent>) -> Vec<StoredEvent> {
    if !events.iter().any(|stored| stored.event.dedup_key.is_some()) {
        return events;
    }
    let mut kept = Vec::with_capacity(events.len());
    let mut winners: HashMap<DedupIdentity, StoredEvent> = HashMap::new();
    for stored in events {
        let Some(dedup_key) = stored.event.dedup_key else {
            kept.push(stored);
            continue;
        };
        let id = (
            stored.event.source.clone(),
            stored.event.stream.clone(),
            stored.event.key.clone(),
            stored.event.kind.clone(),
            stored.event.version,
            dedup_key,
        );
        match winners.get(&id) {
            Some(existing) if dedup_rank(existing) <= dedup_rank(&stored) => {}
            _ => {
                winners.insert(id, stored);
            }
        }
    }
    kept.extend(winners.into_values());
    kept
}

fn dedup_rank(stored: &StoredEvent) -> (Timestamp, Option<([u8; 16], u64)>, Sequence) {
    let origin_rank = stored
        .event
        .origin
        .map(|origin| (*origin.node.as_bytes(), origin.sequence.get()));
    (stored.event.at, origin_rank, stored.sequence)
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_block_rows(
    meta: &BlockMeta,
    decoded: &[StoredEvent],
    min_wanted: Sequence,
    global_max: Sequence,
    hot_min_seq: Option<Sequence>,
    overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
    emitted: &mut usize,
    limit: usize,
    stopped: &mut bool,
    visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
) -> bool {
    if meta.seq_sorted {
        let start = decoded.partition_point(|e| e.sequence < min_wanted);
        for stored in &decoded[start..] {
            if stored.sequence > global_max {
                break;
            }
            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                overlap_seen.insert(stored.sequence);
            }
            *emitted += 1;
            if !visit(stored.as_ref()) {
                *stopped = true;
                return false;
            }
            if *emitted >= limit {
                return false;
            }
        }
    } else {
        for stored in decoded {
            if stored.sequence < min_wanted || stored.sequence > global_max {
                continue;
            }
            if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                overlap_seen.insert(stored.sequence);
            }
            *emitted += 1;
            if !visit(stored.as_ref()) {
                *stopped = true;
                return false;
            }
            if *emitted >= limit {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn emit_cached_block_seq_range(
    cached: &CachedBlock,
    meta: &BlockMeta,
    min_wanted: Sequence,
    global_max: Sequence,
    hot_min_seq: Option<Sequence>,
    overlap_seen: &mut HashSet<Sequence, FastBuildHasher>,
    emitted: &mut usize,
    limit: usize,
    stopped: &mut bool,
    payload_buf: &mut Vec<u8>,
    visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
) -> bool {
    let seqs = cached.sequences();
    let min_raw = min_wanted.get();
    let max_raw = global_max.get();
    if meta.seq_sorted {
        let start = seqs.partition_point(|&s| s < min_raw);
        for (row, &s) in seqs.iter().enumerate().skip(start) {
            if s > max_raw {
                break;
            }
            if let Some(stored) = cached.row_ref(row, payload_buf) {
                if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    overlap_seen.insert(stored.sequence);
                }
                *emitted += 1;
                if !visit(stored) {
                    *stopped = true;
                    return false;
                }
                if *emitted >= limit {
                    return false;
                }
            }
        }
    } else {
        for (row, &s) in seqs.iter().enumerate() {
            if s < min_raw || s > max_raw {
                continue;
            }
            if let Some(stored) = cached.row_ref(row, payload_buf) {
                if hot_min_seq.is_some_and(|hm| stored.sequence >= hm) {
                    overlap_seen.insert(stored.sequence);
                }
                *emitted += 1;
                if !visit(stored) {
                    *stopped = true;
                    return false;
                }
                if *emitted >= limit {
                    return false;
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn collect_strict_segment_blocks(
    blocks_cache: &ShardedArcCache<(SegmentId, u32), CachedBlockEntry>,
    seg_id: SegmentId,
    reader: &SegmentReader,
    blocks: &[BlockMeta],
    min_wanted: Sequence,
    window_hi: Sequence,
    raw_buf: &mut Vec<u8>,
    cols: &mut [Vec<u8>; COLUMN_COUNT],
    tmp: &mut Vec<StoredEvent>,
    out: &mut Vec<StoredEvent>,
) -> Result<(), SegmentError> {
    let min_raw = min_wanted.get();
    let hi_raw = window_hi.get();
    let mut cold_batch: Vec<BlockMeta> = Vec::new();
    for block in blocks {
        let hash = hash_seg_u32(seg_id, block.block_id);
        if let Some(hit) = blocks_cache.get_borrowed((seg_id, block.block_id), hash)
            && let Some(cached) = hit.get().and_then(CachedBlockEntry::as_block)
        {
            if !cold_batch.is_empty() {
                reader.for_each_block_coalesced(
                    &cold_batch,
                    COALESCE_GAP_BYTES,
                    COALESCE_MAX_SPAN_BYTES,
                    raw_buf,
                    cols,
                    tmp,
                    |meta, decoded| -> Result<bool, SegmentError> {
                        append_seq_window(meta, decoded, min_wanted, window_hi, out);
                        Ok(true)
                    },
                )?;
                cold_batch.clear();
            }
            let seqs = cached.sequences();
            if block.seq_sorted {
                let start = seqs.partition_point(|&s| s < min_raw);
                for (row, &s) in seqs.iter().enumerate().skip(start) {
                    if s > hi_raw {
                        break;
                    }
                    if let Some(stored) = cached.materialize_row(row) {
                        out.push(stored);
                    }
                }
            } else {
                for (row, &s) in seqs.iter().enumerate() {
                    if s >= min_raw
                        && s <= hi_raw
                        && let Some(stored) = cached.materialize_row(row)
                    {
                        out.push(stored);
                    }
                }
            }
        } else {
            cold_batch.push(*block);
        }
    }
    if !cold_batch.is_empty() {
        reader.for_each_block_coalesced(
            &cold_batch,
            COALESCE_GAP_BYTES,
            COALESCE_MAX_SPAN_BYTES,
            raw_buf,
            cols,
            tmp,
            |meta, decoded| -> Result<bool, SegmentError> {
                append_seq_window(meta, decoded, min_wanted, window_hi, out);
                Ok(true)
            },
        )?;
    }
    Ok(())
}

fn append_seq_window(
    meta: &BlockMeta,
    decoded: &mut Vec<StoredEvent>,
    min_wanted: Sequence,
    window_hi: Sequence,
    out: &mut Vec<StoredEvent>,
) {
    if meta.seq_sorted {
        let start = decoded.partition_point(|e| e.sequence < min_wanted);
        let end = decoded[start..].partition_point(|e| e.sequence <= window_hi) + start;
        out.extend(decoded.drain(start..end));
    } else {
        for stored in decoded.drain(..) {
            if stored.sequence >= min_wanted && stored.sequence <= window_hi {
                out.push(stored);
            }
        }
    }
}

fn block_matches_bounds(meta: &BlockMeta, query: &Query, wanted_kind_idx: Option<u16>) -> bool {
    if let Some(kind_idx) = wanted_kind_idx
        && !meta.may_contain_kind(kind_idx)
    {
        return false;
    }
    if let Some(since) = query.since
        && meta.latest_at < since
    {
        return false;
    }
    if let Some(until) = query.until
        && meta.earliest_at > until
    {
        return false;
    }
    if let Some(since) = query.ingested_since
        && meta.latest_ingested_at < since
    {
        return false;
    }
    if let Some(until) = query.ingested_until
        && meta.earliest_ingested_at > until
    {
        return false;
    }
    if query.parent.is_some() && !meta.has_parents {
        return false;
    }
    true
}

fn insert_if_newer(found: &mut HashMap<Key, StoredEvent>, stored: StoredEvent) {
    let Some(key) = stored.event.key.as_ref() else {
        return;
    };
    if let Some(existing) = found.get(key)
        && existing.sequence >= stored.sequence
    {
        return;
    }
    found.insert(key.clone(), stored);
}

fn collect_hot_latest_rows(
    hot_snap: &HotState,
    stream: &StreamId,
    before: Option<Cursor>,
    cap: usize,
) -> Vec<(Cursor, HotRowLoc)> {
    let mut hot_rows: Vec<(Cursor, HotRowLoc)> = Vec::new();
    for (page_idx, page) in hot_snap.pages.iter().enumerate() {
        if !page.may_match_stream(stream) || before.is_some_and(|b| page.min_at > b.at) {
            continue;
        }
        for (row_idx, event) in page.events().iter().enumerate() {
            if stream.holds(event) {
                let cursor = Cursor {
                    at: event.at,
                    sequence: page.first_seq.plus(row_idx as u64),
                };
                if before.is_none_or(|b| cursor < b) {
                    hot_rows.push((cursor, HotRowLoc::Page { page_idx, row_idx }));
                }
            }
        }
    }
    for (chunk_idx, chunk) in hot_snap.tail.chunks.iter().enumerate() {
        for (row_idx, event) in chunk.events().iter().enumerate() {
            if stream.holds(event) {
                let cursor = Cursor {
                    at: event.at,
                    sequence: chunk.first_seq.plus(row_idx as u64),
                };
                if before.is_none_or(|b| cursor < b) {
                    hot_rows.push((cursor, HotRowLoc::Tail { chunk_idx, row_idx }));
                }
            }
        }
    }
    if hot_rows.len() > 1 {
        hot_rows.sort_unstable_by_key(|&(cursor, _)| Reverse(cursor));
    }
    hot_rows.truncate(cap);
    hot_rows
}

#[inline]
fn hot_event_at(hot_snap: &HotState, loc: HotRowLoc) -> &Event {
    match loc {
        HotRowLoc::Page { page_idx, row_idx } => &hot_snap.pages[page_idx].events()[row_idx],
        HotRowLoc::Tail { chunk_idx, row_idx } => {
            &hot_snap.tail.chunks[chunk_idx].events()[row_idx]
        }
    }
}

fn insert_if_newer_entry(found: &mut HashMap<Key, StoredEvent>, sequence: Sequence, event: &Event) {
    let Some(key) = event.key.as_ref() else {
        return;
    };
    if let Some(existing) = found.get(key)
        && existing.sequence >= sequence
    {
        return;
    }
    found.insert(
        key.clone(),
        StoredEvent {
            sequence,
            event: event.clone(),
        },
    );
}
