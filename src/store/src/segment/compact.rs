//! Streaming wave compaction, zero-decode block passthrough, and streaming index merge.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use kernel::{CodecId, Key, NodeId, Sequence, StoredEvent, StreamId, Timestamp, time_bucket_start};

use crate::index::{
    BlockBloomProbe, Bloom2048, Bloom4096, FastBuildHasher, Fuse8, canonical_fts_to_filter_hash,
    canonical_sender_to_filter_hash, decode_uvarint, unorder_u64_to_i64, zigzag_decode,
};
use crate::pool::segment_pool;
use crate::postings::{
    DecodedIngestedPage, DecodedPostingPage, DeltaIds, FTS_PROMOTE_ROW_MAX, INGESTED_PAGE_ROWS,
    IngestedDirBuilder, IngestedPageMeta, MINI_GROUP_BITS, MULTIGRAN_BUDGET_DEN,
    MULTIGRAN_BUDGET_NUM, MULTIGRAN_MIN_BLOCKS, POSTING_PAGE_KEYS, PostingDirBuilder,
    PostingGranularity, PostingPageMeta, RawCompactPostingPage, RawPostingPageBuilder,
    UNIVERSAL_DF_DEN, UNIVERSAL_DF_NUM, build_raw_ingested_page, compress_raw_ingested_pages_batch,
    compress_raw_posting_pages_batch, count_delta_u32_fast, decode_ingested_page,
    decode_posting_page, delta_uvarint_byte_len, ordered_i64_to_u64, ordered_u64_to_i64,
    zstd_train_dict,
};
use crate::retention::RetentionTimeBasis;

#[cfg(test)]
use super::format::SegmentSummary;
use super::format::{
    BlockKeyFilter, BlockMeta, COLUMN_COUNT, ColumnDesc, ColumnKind, DICT_COL_MAX_BYTES,
    FLAG_CONSTANT_KIND, FLAG_DELTA_ORIGINS, FLAG_SPARSE_EMPTY, FLAG_TIMES_GCD1000,
    FLAG_TIMES_UNSIGNED_DELTA, FLAG_ZSTD_SEG_DICT, FTS_ROW_LEVEL_MAX, FUSE8_FTS_MIN_KEYS,
    FUSE8_PARENT_MIN_KEYS, FUSE8_SENDER_MIN_KEYS, L1_L2_PREUNION_MAX_NODES,
    MAX_COMPACT_BLOCK_HEADER_BYTES, PARALLEL_BLOCK_WAVE, PASSTHROUGH_CHUNK_BLOCKS,
    ParsedBlockHeader, PostingSectionKind, RAW_CODEC, ReaderOverlaysMap, SCRATCH_TRIM_BYTES,
    SEGMENT_MAGIC, STREAM_MERGE_PAGE_BATCH, SectionRef, SegmentError, TOPK_SUMMARY_SENDERS,
    TRAILER_INDEX_FLAGS_MASK, TopKTracker, WAVE_RAW_BYTES_CAP, ZSTD_CODEC, ZSTD_MIN_BYTES,
    decode_sparse_parents, encode_sparse_parents, expected_trailer_flags,
    finalize_compact_block_in_place, temp_path_for_boot,
};
use super::reader::{KeyFilterPageCache, SegmentReader};
use super::writer::{
    BlockRows, BuiltBlock, DictSnapshot, HashedWriter, IngestedBloomBuilder, OwnedBlockSource,
    OwnedWriteOptions, PassthroughKindInfo, SegmentBounds, SegmentIndexAcc, SliceSlot,
    SortedIngestedBuckets, SortedPostingBuckets, StagedSegment, StreamedIndexes,
    StreamedIngestedSection, TempPathGuard, WorkSpanSpec, active_mini_groups,
    build_block_mini_group_counts, build_block_wave, build_overlays_section, build_single_block_tl,
    compute_row_bits, empty_bounds, finish_segment_file_staged, pack_column_into, pool_err,
    sort_block_postings_soa, sort_canonical_sender_postings_soa, sort_fts_postings_multigran,
    sort_ingested_soa, sort_row_postings_soa, trim_msd_sort_scratch, trim_vec,
    write_fresh_indexes_streaming,
};

const PARALLEL_MERGE_MIN_PAGES: usize = 16;
const SPLIT_SAMPLE_MAX_PER_DIR: usize = 512;
const COMPACTION_DICT_MAX_SAMPLE_BYTES: usize = 512 << 10;
const COMPACTION_DICT_REST_BUDGET_BYTES: usize = (COMPACTION_DICT_MAX_SAMPLE_BYTES * 4) / 5;
const COMPACTION_DICT_TEXT_BUDGET_BYTES: usize =
    COMPACTION_DICT_MAX_SAMPLE_BYTES - COMPACTION_DICT_REST_BUDGET_BYTES;
const COMPACTION_DICT_MAX_SINGLE_SAMPLE: usize = 4 << 10;
const COMPACTION_DICT_MAX_SAMPLED_BLOCKS: usize = 384;
const COMPACTION_DICT_MIN_BLOCKS: u64 = 32;
const COMPACTION_DICT_MIN_BYTES: usize = 16 << 10;
const COMPACTION_DICT_MAX_BYTES: usize = 48 << 10;
const SHARED_COMPACTION_DICT_MAX_AVG_EVENTS: u64 = 128;

thread_local! {
    static COMPACT_DEC_SCRATCH: RefCell<CompactDecodeScratch> = RefCell::new(CompactDecodeScratch::new());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassthroughMode {
    Disabled,
    Full,
    TextUpgrade,
}

pub(crate) struct CompactInput {
    pub reader: Arc<SegmentReader>,
    pub stream_indices: Option<Arc<[u32]>>,
    pub passthrough: PassthroughMode,
    /// Optional `(basis, target_epoch, epoch_ms)` epoch filter (`ts.div_euclid(epoch_ms) == target_epoch`).
    pub time_epoch_filter: Option<(RetentionTimeBasis, i64, i64)>,
}

pub(crate) struct SharedCompactionDict {
    pub(crate) raw_dict: Vec<u8>,
    pub(crate) encoder: Arc<zstd::dict::EncoderDictionary<'static>>,
}

struct ReaderDictRemap {
    kind_map: Box<[u16]>,
    kind_identity: bool,
    node_map: Box<[u16]>,
    node_identity: bool,
}

struct CompactDecodeScratch {
    raw_buf: Vec<u8>,
    cols: [Vec<u8>; COLUMN_COUNT],
    events: Vec<StoredEvent>,
    sort_keys: Vec<SliceSlot>,
    col_buf: Vec<u8>,
    zstd_scratch: Vec<u8>,
    frame_buf: Vec<u8>,
}

#[derive(Clone)]
struct PassthroughState {
    inputs: Arc<[CompactInput]>,
    remaps: Arc<[Vec<Option<u32>>]>,
    pt_new_bids: Arc<[Vec<u32>]>,
    has_passthrough: Arc<[bool]>,
    block_mgs: Arc<[u8]>,
    allow_mg: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StreamSpan {
    Passthrough {
        range: Range<usize>,
        base_block_id: u32,
    },
    Decode {
        range: Range<usize>,
        base_block_id: u32,
    },
}

enum WaveTask {
    PurePassthroughChunk {
        stream_idx: u32,
        base_block_id: u32,
        is_whole_stream_single_block: bool,
        is_stream_end: bool,
        blocks: Vec<(usize, BlockMeta)>,
    },
    StreamTask {
        stream_idx: u32,
        is_single_block_stream: bool,
        spans: Vec<StreamSpan>,
        blocks: Vec<(usize, BlockMeta)>,
    },
}

struct PassthroughBlockOutput {
    reader_idx: usize,
    orig_meta: BlockMeta,
    meta: BlockMeta,
    key_filter: BlockKeyFilter,
    raw_bytes: Vec<u8>,
    remapped_kinds: Option<(u64, Vec<u16>)>,
    kind_counts: Option<Vec<(u16, u32)>>,
    hour_counts: Option<Vec<(i64, u32)>>,
}

enum WaveBlockOutput {
    Passthrough(Box<PassthroughBlockOutput>),
    Built(Box<BuiltBlock>),
}

struct WaveTaskResult {
    stream_idx: u32,
    may_have_passthrough: bool,
    is_stream_end: bool,
    outputs: Vec<WaveBlockOutput>,
}

struct CompactOverlayTracker {
    reader_overlays: Vec<Option<ReaderOverlaysMap>>,
    cur_passthrough: Vec<(usize, BlockMeta, BlockKeyFilter)>,
    cur_fresh_keys: Vec<Key>,
    cur_has_passthrough: bool,
    cur_has_built: bool,
}

struct FreshPostingCursor<'a> {
    buckets: &'a SortedPostingBuckets,
    bucket_idx: usize,
    entry_idx: usize,
    hi_excl: Option<u64>,
}

struct PassthroughPostingCursor<'a> {
    path: &'a Path,
    reader: &'a SegmentReader,
    kind: PostingSectionKind,
    pages: &'a [PostingPageMeta],
    page_idx: usize,
    page_end: usize,
    inline: Option<&'a [u8]>,
    chunk_buf: Vec<u8>,
    chunk_base_rel: u32,
    chunk_page_end: usize,
    page: Option<DecodedPostingPage>,
    entry_idx: usize,
    hi_excl: Option<u64>,
    remap: &'a [Option<u32>],
    pt_new_bids: &'a [u32],
}

struct FreshIngestedCursor {
    buckets: SortedIngestedBuckets,
    bucket_idx: usize,
    row_idx: usize,
}

struct PassthroughIngestedCursor<'a> {
    path: &'a Path,
    reader: &'a SegmentReader,
    pages: &'a [IngestedPageMeta],
    page_idx: usize,
    inline: Option<&'a [u8]>,
    chunk_buf: Vec<u8>,
    chunk_base_rel: u32,
    chunk_page_end: usize,
    page: Option<DecodedIngestedPage>,
    row_idx: usize,
    remap: &'a [Option<u32>],
    row_bits: u8,
    row_mask: u32,
    current: Option<(i64, u32)>,
}

struct MergeRun {
    granularity: PostingGranularity,
    ids: Vec<u32>,
}

#[derive(Default)]
struct MergeRunsScratch {
    cursors: Vec<usize>,
    heap: BinaryHeap<Reverse<(u32, u32)>>,
}

#[derive(Clone, Copy)]
enum PostingBloomKind {
    None,
    Fts4096,
    Sender2048,
    Parent2048,
}

enum LocalPostingBloom {
    None,
    Fts4096(Box<Bloom4096>),
    Sender2048(Box<Bloom2048>),
    Parent2048(Box<Bloom2048>),
}

impl LocalPostingBloom {
    fn new(kind: PostingBloomKind) -> Self {
        match kind {
            PostingBloomKind::None => Self::None,
            PostingBloomKind::Fts4096 => Self::Fts4096(Box::default()),
            PostingBloomKind::Sender2048 => Self::Sender2048(Box::default()),
            PostingBloomKind::Parent2048 => Self::Parent2048(Box::default()),
        }
    }

    #[inline]
    fn insert(&mut self, key: u64) {
        match self {
            Self::None => {}
            Self::Fts4096(b) => b.insert_bit_u64(canonical_fts_to_filter_hash(key)),
            Self::Sender2048(b) => b.insert_u64(canonical_sender_to_filter_hash(key)),
            Self::Parent2048(b) => b.insert_u64(key),
        }
    }

    fn merge_into(self, dst: &mut PostingBloomTarget<'_>) {
        match (self, dst) {
            (Self::Fts4096(src), PostingBloomTarget::Fts4096(target)) => target.merge_or(&src),
            (Self::Sender2048(src), PostingBloomTarget::Sender2048(target))
            | (Self::Parent2048(src), PostingBloomTarget::Parent2048(target)) => {
                target.merge_or(&src);
            }
            _ => {}
        }
    }
}

enum PostingBloomTarget<'a> {
    None,
    Fts4096(&'a mut Bloom4096),
    Sender2048(&'a mut Bloom2048),
    Parent2048(&'a mut Bloom2048),
}

impl PostingBloomTarget<'_> {
    const fn kind(&self) -> PostingBloomKind {
        match self {
            Self::None => PostingBloomKind::None,
            Self::Fts4096(_) => PostingBloomKind::Fts4096,
            Self::Sender2048(_) => PostingBloomKind::Sender2048,
            Self::Parent2048(_) => PostingBloomKind::Parent2048,
        }
    }

    #[inline]
    fn insert(&mut self, key: u64) {
        match self {
            Self::None => {}
            Self::Fts4096(b) => b.insert_bit_u64(canonical_fts_to_filter_hash(key)),
            Self::Sender2048(b) => b.insert_u64(canonical_sender_to_filter_hash(key)),
            Self::Parent2048(b) => b.insert_u64(key),
        }
    }
}

struct RangeMergeOutput {
    encoded_pages: Vec<(u64, PostingPageMeta, Vec<u8>)>,
    keys: Vec<u64>,
    bloom: LocalPostingBloom,
    sender_topk: Option<TopKTracker<i64, TOPK_SUMMARY_SENDERS>>,
    sender_topk_valid: bool,
}

type SenderTopKSummary = (Box<[(i64, u64)]>, u64);

struct StreamedMergedPosting {
    section: SectionRef,
    dir: Vec<u8>,
    fuse: Option<Fuse8>,
    sender_topk: Option<SenderTopKSummary>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CompactionStats {
    pub(super) passthrough_blocks: u32,
    pub(super) decoded_blocks: u32,
}

#[cfg(test)]
type CompactInnerStagedOut = (StagedSegment, CompactionStats);

#[cfg(not(test))]
type CompactInnerStagedOut = StagedSegment;

impl CompactDecodeScratch {
    fn new() -> Self {
        Self {
            raw_buf: Vec::new(),
            cols: std::array::from_fn(|_| Vec::new()),
            events: Vec::new(),
            sort_keys: Vec::new(),
            col_buf: Vec::new(),
            zstd_scratch: Vec::new(),
            frame_buf: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.raw_buf.clear();
        for col in &mut self.cols {
            col.clear();
        }
        self.events.clear();
        self.sort_keys.clear();
        self.col_buf.clear();
        self.frame_buf.clear();
    }

    fn trim(&mut self) {
        trim_vec(&mut self.raw_buf);
        for col in &mut self.cols {
            trim_vec(col);
        }
        if self.events.capacity() * std::mem::size_of::<StoredEvent>() > SCRATCH_TRIM_BYTES {
            self.events = Vec::new();
        }
        if self.sort_keys.capacity() * std::mem::size_of::<SliceSlot>() > SCRATCH_TRIM_BYTES {
            self.sort_keys = Vec::new();
        }
        trim_vec(&mut self.col_buf);
        trim_vec(&mut self.zstd_scratch);
        trim_vec(&mut self.frame_buf);
    }
}

impl CompactOverlayTracker {
    fn new(num_inputs: usize) -> Self {
        Self {
            reader_overlays: (0..num_inputs).map(|_| None).collect(),
            cur_passthrough: Vec::new(),
            cur_fresh_keys: Vec::new(),
            cur_has_passthrough: false,
            cur_has_built: false,
        }
    }

    fn ensure_reader_overlays(
        &mut self,
        r_idx: usize,
        reader: &SegmentReader,
    ) -> Result<(), SegmentError> {
        if self.reader_overlays[r_idx].is_none() {
            self.reader_overlays[r_idx] = Some(reader.read_all_overlays()?);
        }
        Ok(())
    }

    fn reset_stream(&mut self) {
        self.cur_passthrough.clear();
        self.cur_fresh_keys.clear();
        self.cur_has_passthrough = false;
        self.cur_has_built = false;
    }
}

impl<'a> FreshPostingCursor<'a> {
    fn new_range(buckets: &'a SortedPostingBuckets, lo: u64, hi_excl: Option<u64>) -> Self {
        match buckets {
            SortedPostingBuckets::Single(b) => {
                let entry_idx = if lo == 0 {
                    0
                } else {
                    b.keys.partition_point(|&k| k < lo)
                };
                Self {
                    buckets,
                    bucket_idx: 0,
                    entry_idx,
                    hi_excl,
                }
            }
            SortedPostingBuckets::Partitioned(arr) => {
                if lo == 0 {
                    let mut cursor = Self {
                        buckets,
                        bucket_idx: 0,
                        entry_idx: 0,
                        hi_excl,
                    };
                    cursor.skip_empty_buckets();
                    return cursor;
                }
                // Non-empty buckets are strictly ascending across both MSB-partitioned
                // (FTS/Senders/Parents) and range-partitioned (SeqMap) layouts.
                let mut bucket_idx = 256usize;
                let mut entry_idx = 0usize;
                for (b, bucket) in arr.iter().enumerate() {
                    if let Some(&last_k) = bucket.keys.last()
                        && last_k >= lo
                    {
                        bucket_idx = b;
                        entry_idx = bucket.keys.partition_point(|&k| k < lo);
                        break;
                    }
                }
                let mut cursor = Self {
                    buckets,
                    bucket_idx,
                    entry_idx,
                    hi_excl,
                };
                cursor.skip_empty_buckets();
                cursor
            }
        }
    }

    fn skip_empty_buckets(&mut self) {
        if let SortedPostingBuckets::Partitioned(arr) = self.buckets {
            while self.bucket_idx < 256 && self.entry_idx >= arr[self.bucket_idx].keys.len() {
                self.bucket_idx += 1;
                self.entry_idx = 0;
            }
        }
    }

    fn current(&self) -> Option<(u64, PostingGranularity, &[u8])> {
        let (key, granularity, bytes) = match self.buckets {
            SortedPostingBuckets::Single(b) => {
                let &key = b.keys.get(self.entry_idx)?;
                (
                    key,
                    b.granularities[self.entry_idx],
                    b.entry_bytes(self.entry_idx),
                )
            }
            SortedPostingBuckets::Partitioned(arr) => {
                if self.bucket_idx >= 256 {
                    return None;
                }
                let b = &arr[self.bucket_idx];
                let &key = b.keys.get(self.entry_idx)?;
                (
                    key,
                    b.granularities[self.entry_idx],
                    b.entry_bytes(self.entry_idx),
                )
            }
        };
        if self.hi_excl.is_some_and(|hi| key >= hi) {
            return None;
        }
        Some((key, granularity, bytes))
    }

    fn advance(&mut self) {
        self.entry_idx += 1;
        self.skip_empty_buckets();
    }
}

impl<'a> PassthroughPostingCursor<'a> {
    #[allow(clippy::too_many_arguments)]
    fn open_range(
        path: &'a Path,
        reader: &'a SegmentReader,
        kind: PostingSectionKind,
        remap: &'a [Option<u32>],
        pt_new_bids: &'a [u32],
        lo: u64,
        hi_excl: Option<u64>,
    ) -> Result<Option<Self>, SegmentError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(None);
        };
        if dir.pages.is_empty() {
            return Ok(None);
        }
        let start_page = if lo == 0 { 0 } else { dir.first_page_ge(lo) };
        let page_end = match hi_excl {
            Some(hi) => dir
                .first_keys
                .partition_point(|&fk| fk < hi)
                .min(dir.pages.len()),
            None => dir.pages.len(),
        };
        if start_page >= page_end {
            return Ok(None);
        }
        let inline = reader.posting_inline_bytes(kind);
        let mut cursor = Self {
            path,
            reader,
            kind,
            pages: &dir.pages,
            page_idx: start_page,
            page_end,
            inline,
            chunk_buf: Vec::new(),
            chunk_base_rel: 0,
            chunk_page_end: start_page,
            page: None,
            entry_idx: 0,
            hi_excl,
            remap,
            pt_new_bids,
        };
        loop {
            cursor.load_next_nonempty_page()?;
            let Some(page) = &cursor.page else {
                return Ok(None);
            };
            if lo > 0 {
                let idx = page.first_idx_ge(lo);
                if idx >= page.len() {
                    continue;
                }
                cursor.entry_idx = idx;
            }
            if cursor.current_key().is_none() {
                cursor.page = None;
                return Ok(None);
            }
            return Ok(Some(cursor));
        }
    }

    fn load_next_nonempty_page(&mut self) -> Result<(), SegmentError> {
        self.page = None;
        self.entry_idx = 0;
        while self.page_idx < self.page_end {
            let page_ref = self.pages[self.page_idx];
            let decoded = if let Some(inline) = self.inline {
                let start = page_ref.rel_offset as usize;
                let end = start
                    .checked_add(page_ref.packed_len() as usize)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.to_path_buf(),
                        reason: "posting page exceeds section",
                    })?;
                let packed = inline
                    .get(start..end)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.to_path_buf(),
                        reason: "posting page exceeds section",
                    })?;
                decode_posting_page(packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.to_path_buf(),
                    reason: "corrupt posting page",
                })?
            } else {
                if self.page_idx >= self.chunk_page_end {
                    let loaded = self.reader.read_posting_pages_chunk(
                        self.kind,
                        &self.pages[self.page_idx..self.page_end],
                        &mut self.chunk_buf,
                    )?;
                    if loaded == 0 {
                        return Ok(());
                    }
                    self.chunk_base_rel = page_ref.rel_offset;
                    self.chunk_page_end = self.page_idx + loaded;
                }
                let start = (page_ref.rel_offset - self.chunk_base_rel) as usize;
                let end = start + page_ref.packed_len() as usize;
                let packed =
                    self.chunk_buf
                        .get(start..end)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: self.path.to_path_buf(),
                            reason: "posting page exceeds prefetched chunk",
                        })?;
                decode_posting_page(packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.to_path_buf(),
                    reason: "corrupt posting page",
                })?
            };
            self.page_idx += 1;
            if decoded.len() > 0 {
                if let Some(hi) = self.hi_excl
                    && decoded.entry(0).is_some_and(|e| e.key >= hi)
                {
                    self.page_idx = self.page_end;
                    return Ok(());
                }
                self.page = Some(decoded);
                return Ok(());
            }
        }
        Ok(())
    }

    fn current_key(&self) -> Option<u64> {
        let page = self.page.as_ref()?;
        let key = page.entry(self.entry_idx)?.key;
        if self.hi_excl.is_some_and(|hi| key >= hi) {
            return None;
        }
        Some(key)
    }

    fn remap_current_into(
        &self,
        row_bits: u8,
        row_mask: u32,
        out: &mut Vec<u32>,
    ) -> Option<PostingGranularity> {
        out.clear();
        let entry = self.page.as_ref()?.entry(self.entry_idx)?;
        match entry.granularity {
            PostingGranularity::Row => {
                DeltaIds::new(entry.bytes).decode_into(out);
                out.retain_mut(|doc| {
                    let old_bid = (*doc >> row_bits) as usize;
                    if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                        *doc = (new_bid << row_bits) | (*doc & row_mask);
                        true
                    } else {
                        false
                    }
                });
                Some(PostingGranularity::Row)
            }
            PostingGranularity::Block => {
                DeltaIds::new(entry.bytes).decode_into(out);
                out.retain_mut(|bid| {
                    if let Some(Some(new_bid)) = self.remap.get(*bid as usize) {
                        *bid = *new_bid;
                        true
                    } else {
                        false
                    }
                });
                Some(PostingGranularity::Block)
            }
            PostingGranularity::MiniGroup16 => {
                DeltaIds::new(entry.bytes).decode_into(out);
                out.retain_mut(|gid| {
                    let old_bid = (*gid >> MINI_GROUP_BITS) as usize;
                    if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                        *gid = (new_bid << MINI_GROUP_BITS) | (*gid & 0xf);
                        true
                    } else {
                        false
                    }
                });
                Some(PostingGranularity::MiniGroup16)
            }
            PostingGranularity::Universal => {
                out.extend_from_slice(self.pt_new_bids);
                Some(PostingGranularity::Block)
            }
        }
    }

    fn advance(&mut self) -> Result<(), SegmentError> {
        self.entry_idx += 1;
        if let Some(page) = &self.page
            && self.entry_idx < page.len()
        {
            if self
                .hi_excl
                .is_some_and(|hi| page.entry(self.entry_idx).is_some_and(|e| e.key >= hi))
            {
                self.page = None;
                self.page_idx = self.page_end;
            }
            return Ok(());
        }
        self.load_next_nonempty_page()
    }
}

impl FreshIngestedCursor {
    fn new(buckets: SortedIngestedBuckets) -> Self {
        let mut cursor = Self {
            buckets,
            bucket_idx: 0,
            row_idx: 0,
        };
        cursor.skip_empty_buckets();
        cursor
    }

    fn skip_empty_buckets(&mut self) {
        if let SortedIngestedBuckets::Partitioned(ref arr) = self.buckets {
            while self.bucket_idx < 256 && self.row_idx >= arr[self.bucket_idx].times_u.len() {
                self.bucket_idx += 1;
                self.row_idx = 0;
            }
        }
    }

    fn current(&self) -> Option<(i64, u32)> {
        match &self.buckets {
            SortedIngestedBuckets::Single(b) => {
                let &ts_u = b.times_u.get(self.row_idx)?;
                Some((ordered_u64_to_i64(ts_u), b.docs[self.row_idx]))
            }
            SortedIngestedBuckets::Partitioned(arr) => {
                if self.bucket_idx >= 256 {
                    return None;
                }
                let b = &arr[self.bucket_idx];
                let &ts_u = b.times_u.get(self.row_idx)?;
                Some((ordered_u64_to_i64(ts_u), b.docs[self.row_idx]))
            }
        }
    }

    fn advance(&mut self) {
        self.row_idx += 1;
        self.skip_empty_buckets();
    }

    fn drain_strictly_before(
        &mut self,
        limit_ts: Option<i64>,
        mut emit: impl FnMut(i64, u32) -> Result<(), SegmentError>,
    ) -> Result<(), SegmentError> {
        let limit_u = limit_ts.map(ordered_i64_to_u64);
        match &self.buckets {
            SortedIngestedBuckets::Single(b) => {
                let len = b.times_u.len();
                let mut i = self.row_idx;
                while i < len {
                    let ts_u = b.times_u[i];
                    if limit_u.is_some_and(|lim| ts_u >= lim) {
                        break;
                    }
                    emit(ordered_u64_to_i64(ts_u), b.docs[i])?;
                    i += 1;
                }
                self.row_idx = i;
            }
            SortedIngestedBuckets::Partitioned(arr) => {
                while self.bucket_idx < 256 {
                    let b = &arr[self.bucket_idx];
                    let len = b.times_u.len();
                    let mut i = self.row_idx;
                    while i < len {
                        let ts_u = b.times_u[i];
                        if limit_u.is_some_and(|lim| ts_u >= lim) {
                            self.row_idx = i;
                            return Ok(());
                        }
                        emit(ordered_u64_to_i64(ts_u), b.docs[i])?;
                        i += 1;
                    }
                    self.bucket_idx += 1;
                    self.row_idx = 0;
                    while self.bucket_idx < 256 && arr[self.bucket_idx].times_u.is_empty() {
                        self.bucket_idx += 1;
                    }
                }
            }
        }
        Ok(())
    }
}

impl<'a> PassthroughIngestedCursor<'a> {
    fn open(
        path: &'a Path,
        reader: &'a SegmentReader,
        remap: &'a [Option<u32>],
        row_bits: u8,
    ) -> Result<Option<Self>, SegmentError> {
        let Some(dir) = reader.ingested_dir()? else {
            return Ok(None);
        };
        if dir.pages.is_empty() {
            return Ok(None);
        }
        let inline = reader.ingested_inline_bytes();
        let mut cursor = Self {
            path,
            reader,
            pages: &dir.pages,
            page_idx: 0,
            inline,
            chunk_buf: Vec::new(),
            chunk_base_rel: 0,
            chunk_page_end: 0,
            page: None,
            row_idx: 0,
            remap,
            row_bits,
            row_mask: (1u32 << row_bits) - 1,
            current: None,
        };
        cursor.advance()?;
        Ok(cursor.current.is_some().then_some(cursor))
    }

    fn load_next_nonempty_page(&mut self) -> Result<(), SegmentError> {
        self.page = None;
        self.row_idx = 0;
        while self.page_idx < self.pages.len() {
            let page_ref = self.pages[self.page_idx];
            let decoded = if let Some(inline) = self.inline {
                let start = page_ref.rel_offset as usize;
                let end = start
                    .checked_add(page_ref.packed_len() as usize)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.to_path_buf(),
                        reason: "ingested page exceeds section",
                    })?;
                let packed = inline
                    .get(start..end)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.to_path_buf(),
                        reason: "ingested page exceeds section",
                    })?;
                decode_ingested_page(packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.to_path_buf(),
                    reason: "corrupt ingested page",
                })?
            } else {
                if self.page_idx >= self.chunk_page_end {
                    let loaded = self.reader.read_ingested_pages_chunk(
                        &self.pages[self.page_idx..],
                        &mut self.chunk_buf,
                    )?;
                    if loaded == 0 {
                        return Ok(());
                    }
                    self.chunk_base_rel = page_ref.rel_offset;
                    self.chunk_page_end = self.page_idx + loaded;
                }
                let start = (page_ref.rel_offset - self.chunk_base_rel) as usize;
                let end = start + page_ref.packed_len() as usize;
                let packed =
                    self.chunk_buf
                        .get(start..end)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: self.path.to_path_buf(),
                            reason: "ingested page exceeds prefetched chunk",
                        })?;
                decode_ingested_page(packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.to_path_buf(),
                    reason: "corrupt ingested page",
                })?
            };
            self.page_idx += 1;
            if decoded.len() > 0 {
                self.page = Some(decoded);
                return Ok(());
            }
        }
        Ok(())
    }

    fn advance(&mut self) -> Result<(), SegmentError> {
        self.current = None;
        loop {
            if let Some(page) = &self.page {
                let times = page.times();
                let docs = page.doc_ids();
                while self.row_idx < times.len() {
                    let ts_ms = times[self.row_idx];
                    let old_doc = docs[self.row_idx];
                    self.row_idx += 1;
                    let old_bid = (old_doc >> self.row_bits) as usize;
                    if let Some(&Some(new_bid)) = self.remap.get(old_bid) {
                        let new_doc = (new_bid << self.row_bits) | (old_doc & self.row_mask);
                        self.current = Some((ts_ms, new_doc));
                        return Ok(());
                    }
                }
            }
            self.load_next_nonempty_page()?;
            if self.page.is_none() {
                return Ok(());
            }
        }
    }

    /// Bulk-drains all remaining remapped rows with timestamps strictly less than `limit_ts`
    /// directly via slice iteration, then positions `self.current` at the first surviving row
    /// with timestamp `>= limit_ts` (or `None` at EOF).
    fn drain_strictly_before(
        &mut self,
        limit_ts: Option<i64>,
        mut emit: impl FnMut(i64, u32) -> Result<(), SegmentError>,
    ) -> Result<(), SegmentError> {
        loop {
            if let Some(page) = &self.page {
                let times = page.times();
                let docs = page.doc_ids();
                let len = times.len();
                if self.row_idx < len {
                    let page_last_ts = times[len - 1];
                    if limit_ts.is_none_or(|lim| page_last_ts < lim) {
                        for (&ts_ms, &old_doc) in
                            times[self.row_idx..].iter().zip(&docs[self.row_idx..])
                        {
                            let old_bid = (old_doc >> self.row_bits) as usize;
                            if let Some(&Some(new_bid)) = self.remap.get(old_bid) {
                                let new_doc =
                                    (new_bid << self.row_bits) | (old_doc & self.row_mask);
                                emit(ts_ms, new_doc)?;
                            }
                        }
                        self.row_idx = len;
                    } else if let Some(lim) = limit_ts {
                        let mut i = self.row_idx;
                        while i < len && times[i] < lim {
                            let old_doc = docs[i];
                            let old_bid = (old_doc >> self.row_bits) as usize;
                            if let Some(&Some(new_bid)) = self.remap.get(old_bid) {
                                let new_doc =
                                    (new_bid << self.row_bits) | (old_doc & self.row_mask);
                                emit(times[i], new_doc)?;
                            }
                            i += 1;
                        }
                        self.row_idx = i;
                        if self.row_idx < len {
                            return self.advance();
                        }
                    }
                }
            }
            self.page = None;
            self.row_idx = 0;
            if self.page_idx >= self.pages.len() {
                self.current = None;
                return Ok(());
            }
            if limit_ts.is_some_and(|lim| self.pages[self.page_idx].first_ts >= lim) {
                return self.advance();
            }
            self.load_next_nonempty_page()?;
            if self.page.is_none() {
                self.current = None;
                return Ok(());
            }
        }
    }
}

fn push_next_input_stream(
    heap: &mut BinaryHeap<Reverse<(StreamId, usize, usize)>>,
    inputs: &[CompactInput],
    r_idx: usize,
    pos: usize,
) {
    let input = &inputs[r_idx];
    let sid_opt = match &input.stream_indices {
        Some(indices) => indices
            .get(pos)
            .and_then(|&sidx| input.reader.stream_at(sidx)),
        None => u32::try_from(pos)
            .ok()
            .and_then(|sidx| input.reader.stream_at(sidx)),
    };
    if let Some(sid) = sid_opt {
        heap.push(Reverse((sid, r_idx, pos)));
    }
}

fn pop_next_input_stream_group(
    heap: &mut BinaryHeap<Reverse<(StreamId, usize, usize)>>,
    inputs: &[CompactInput],
) -> Option<(StreamId, Vec<usize>)> {
    let Reverse((cur_stream, _, _)) = heap.peek().cloned()?;
    let mut sources = Vec::new();
    while let Some(Reverse((sid, r_idx, s_pos))) = heap.peek().cloned() {
        if sid != cur_stream {
            break;
        }
        let _ = heap.pop();
        sources.push(r_idx);
        push_next_input_stream(heap, inputs, r_idx, s_pos + 1);
    }
    Some((cur_stream, sources))
}

#[inline]
fn block_strictly_before(a: &BlockMeta, b: &BlockMeta) -> bool {
    a.latest_at < b.earliest_at || (a.latest_at == b.earliest_at && a.max_seq < b.min_seq)
}

fn preunion_compaction_dicts(
    path: &Path,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
) -> Result<(bool, Vec<ReaderDictRemap>), SegmentError> {
    let primary_idx = inputs
        .iter()
        .enumerate()
        .max_by_key(|(_, input)| (input.reader.block_count(), input.reader.event_count()))
        .map_or(0, |(idx, _)| idx);

    for kind in inputs[primary_idx].reader.kinds() {
        let _ = acc.dicts.intern_kind(kind, path)?;
    }
    for (idx, input) in inputs.iter().enumerate() {
        if idx == primary_idx {
            continue;
        }
        for kind in input.reader.kinds() {
            let _ = acc.dicts.intern_kind(kind, path)?;
        }
    }

    let is_bucket_filtered = inputs.iter().any(|input| input.stream_indices.is_some());
    let preunion_nodes = if is_bucket_filtered {
        let mut unique_nodes: HashSet<NodeId, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut within_cap = true;
        for input in inputs {
            for &node in input.reader.nodes() {
                unique_nodes.insert(node);
                if unique_nodes.len() > L1_L2_PREUNION_MAX_NODES {
                    within_cap = false;
                    break;
                }
            }
            if !within_cap {
                break;
            }
        }
        within_cap
    } else {
        true
    };

    if preunion_nodes {
        for &node in inputs[primary_idx].reader.nodes() {
            let _ = acc.dicts.intern_node(node, path)?;
        }
        for (idx, input) in inputs.iter().enumerate() {
            if idx == primary_idx {
                continue;
            }
            for &node in input.reader.nodes() {
                let _ = acc.dicts.intern_node(node, path)?;
            }
        }
    }

    let remaps: Vec<ReaderDictRemap> = inputs
        .iter()
        .map(|input| {
            if !preunion_nodes {
                return ReaderDictRemap {
                    kind_map: Box::default(),
                    kind_identity: false,
                    node_map: Box::default(),
                    node_identity: false,
                };
            }
            let r_kinds = input.reader.kinds();
            let mut kind_map = Vec::with_capacity(r_kinds.len());
            let mut kind_identity = true;
            for (old_idx, kind) in r_kinds.iter().enumerate() {
                let new_id = acc.dicts.kind_ids.get(kind).copied().unwrap_or(0);
                if usize::from(new_id) != old_idx {
                    kind_identity = false;
                }
                kind_map.push(new_id);
            }
            let r_nodes = input.reader.nodes();
            let mut node_map = Vec::with_capacity(r_nodes.len());
            let mut node_identity = true;
            for (old_idx, node) in r_nodes.iter().enumerate() {
                let new_id = acc.dicts.node_ids.get(node).copied().unwrap_or(0);
                if usize::from(new_id) != old_idx {
                    node_identity = false;
                }
                node_map.push(new_id);
            }
            ReaderDictRemap {
                kind_map: kind_map.into_boxed_slice(),
                kind_identity,
                node_map: node_map.into_boxed_slice(),
                node_identity,
            }
        })
        .collect();
    Ok((preunion_nodes, remaps))
}

#[derive(Clone, Copy)]
struct PlanSpan {
    start: usize,
    end: usize,
    is_passthrough: bool,
    events: usize,
    out_blocks: usize,
}

#[derive(Clone, Copy)]
struct MergePairCandidate {
    rank: (u8, usize, usize, usize),
    start_idx: usize,
    end_idx: usize,
    merged_events: usize,
}

fn build_initial_plan_spans(
    blocks: &[(usize, BlockMeta)],
    eligible: &[bool],
    block_cap: usize,
) -> (Vec<PlanSpan>, usize) {
    let mut plan: Vec<PlanSpan> = Vec::with_capacity(blocks.len());
    let mut total_events = 0usize;
    for (idx, &(_, meta)) in blocks.iter().enumerate() {
        let ev = meta.event_count as usize;
        total_events += ev;
        if !eligible[idx] {
            if let Some(last) = plan.last_mut()
                && !last.is_passthrough
            {
                last.end = idx + 1;
                last.events += ev;
                last.out_blocks = last.events.div_ceil(block_cap);
            } else {
                plan.push(PlanSpan {
                    start: idx,
                    end: idx + 1,
                    is_passthrough: false,
                    events: ev,
                    out_blocks: ev.div_ceil(block_cap),
                });
            }
        } else if ev == block_cap {
            if let Some(last) = plan.last_mut()
                && last.is_passthrough
                && last.events == last.out_blocks * block_cap
            {
                last.end = idx + 1;
                last.events += ev;
                last.out_blocks += 1;
            } else {
                plan.push(PlanSpan {
                    start: idx,
                    end: idx + 1,
                    is_passthrough: true,
                    events: ev,
                    out_blocks: 1,
                });
            }
        } else {
            plan.push(PlanSpan {
                start: idx,
                end: idx + 1,
                is_passthrough: true,
                events: ev,
                out_blocks: 1,
            });
        }
    }
    (plan, total_events)
}

fn coalesce_fractional_spans(plan: &mut Vec<PlanSpan>, block_cap: usize, exact_blocks: usize) {
    let mut planned_blocks: usize = plan.iter().map(|s| s.out_blocks).sum();
    let mut frac_indices: Vec<usize> = Vec::new();

    // Greedy lowest-cost fractional-span coalescer: merge the lowest-cost adjacent pair of
    // fractional spans (preferring pairs whose remainders sum <= block_cap so a block is saved
    // immediately) until total output blocks strictly equals `exact_blocks` (zero extra blocks).
    while planned_blocks > exact_blocks {
        frac_indices.clear();
        for (idx, span) in plan.iter().enumerate() {
            if span.events % block_cap != 0 {
                frac_indices.push(idx);
            }
        }
        if frac_indices.len() < 2 {
            break;
        }
        let mut best: Option<MergePairCandidate> = None;
        for pair in frac_indices.windows(2) {
            let a = pair[0];
            let b = pair[1];
            let rem_a = plan[a].events % block_cap;
            let rem_b = plan[b].events % block_cap;
            let saves_now = rem_a + rem_b <= block_cap;
            let intervening_pt: usize = plan[a + 1..b]
                .iter()
                .filter(|s| s.is_passthrough)
                .map(|s| s.end - s.start)
                .sum();
            let converted_pt: usize = plan[a..=b]
                .iter()
                .filter(|s| s.is_passthrough)
                .map(|s| s.end - s.start)
                .sum();
            let merged_events: usize = plan[a..=b].iter().map(|s| s.events).sum();
            let cand = MergePairCandidate {
                rank: (
                    u8::from(!saves_now),
                    intervening_pt,
                    converted_pt,
                    merged_events,
                ),
                start_idx: a,
                end_idx: b,
                merged_events,
            };
            if best.is_none_or(|cur| cand.rank < cur.rank) {
                best = Some(cand);
            }
        }
        let Some(cand) = best else {
            break;
        };
        let old_blocks: usize = plan[cand.start_idx..=cand.end_idx]
            .iter()
            .map(|s| s.out_blocks)
            .sum();
        let new_blocks = cand.merged_events.div_ceil(block_cap);
        let merged = PlanSpan {
            start: plan[cand.start_idx].start,
            end: plan[cand.end_idx].end,
            is_passthrough: false,
            events: cand.merged_events,
            out_blocks: new_blocks,
        };
        plan.splice(cand.start_idx..=cand.end_idx, std::iter::once(merged));
        planned_blocks = planned_blocks - old_blocks + new_blocks;
    }
}

fn plan_stream_passthrough_spans(
    blocks: &[(usize, BlockMeta)],
    reader_eligible: &[bool],
    last_passthrough_old_bid: &[Option<u32>],
    block_cap: usize,
    stream_base_block_id: u32,
) -> (Vec<StreamSpan>, usize) {
    let block_cap_u32 = u32::try_from(block_cap).unwrap_or(u32::MAX);
    let mut local_last = last_passthrough_old_bid.to_vec();
    let mut eligible = vec![false; blocks.len()];
    let mut prefix_max: Option<(Timestamp, Sequence)> = None;

    for (idx, &(r_idx, meta)) in blocks.iter().enumerate() {
        let overlaps_prefix = prefix_max.is_some_and(|(max_at, max_seq)| {
            !(max_at < meta.earliest_at || (max_at == meta.earliest_at && max_seq < meta.min_seq))
        });
        prefix_max = Some(prefix_max.map_or((meta.latest_at, meta.max_seq), |prev| {
            prev.max((meta.latest_at, meta.max_seq))
        }));
        if !reader_eligible[r_idx]
            || local_last[r_idx].is_some_and(|prev| meta.block_id <= prev)
            || meta.event_count == 0
            || meta.event_count > block_cap_u32
            || overlaps_prefix
            || (idx + 1 < blocks.len() && !block_strictly_before(&meta, &blocks[idx + 1].1))
        {
            continue;
        }
        local_last[r_idx] = Some(meta.block_id);
        eligible[idx] = true;
    }

    let (mut plan, total_events) = build_initial_plan_spans(blocks, &eligible, block_cap);
    let exact_blocks = total_events.div_ceil(block_cap);
    coalesce_fractional_spans(&mut plan, block_cap, exact_blocks);

    let mut coalesced: Vec<PlanSpan> = Vec::with_capacity(plan.len());
    for span in plan {
        if let Some(last) = coalesced.last_mut()
            && last.is_passthrough == span.is_passthrough
        {
            last.end = span.end;
            last.events += span.events;
            last.out_blocks = if last.is_passthrough {
                last.end - last.start
            } else {
                last.events.div_ceil(block_cap)
            };
        } else {
            coalesced.push(span);
        }
    }

    let mut spans: Vec<StreamSpan> = Vec::with_capacity(coalesced.len());
    let mut cursor_bid = stream_base_block_id;
    let mut total_out_blocks = 0usize;
    for span in coalesced {
        let out_blocks = span.out_blocks;
        if span.is_passthrough {
            spans.push(StreamSpan::Passthrough {
                range: span.start..span.end,
                base_block_id: cursor_bid,
            });
        } else {
            spans.push(StreamSpan::Decode {
                range: span.start..span.end,
                base_block_id: cursor_bid,
            });
        }
        cursor_bid = cursor_bid.saturating_add(u32::try_from(out_blocks).unwrap_or(u32::MAX));
        total_out_blocks += out_blocks;
    }
    debug_assert_eq!(total_out_blocks, exact_blocks);
    (spans, total_out_blocks)
}

fn remap_kinds_column(
    path: &Path,
    col_buf: &mut [u8],
    event_count: usize,
    constant_kind: bool,
    kind_map: &[u16],
) -> Result<(u64, u64, Vec<u16>), SegmentError> {
    let mut kind_mask = 0u64;
    let mut low_kind_mask = 0u64;
    let mut high_kind_ids = Vec::new();
    if constant_kind {
        if col_buf.len() != 4 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed constant kind column during remap",
            });
        }
        let old_kid = u16::from_be_bytes([col_buf[0], col_buf[1]]);
        let &new_kid = kind_map
            .get(usize::from(old_kid))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "kind id out of range during remap",
            })?;
        col_buf[0..2].copy_from_slice(&new_kid.to_be_bytes());
        kind_mask |= 1u64 << (new_kid % 64);
        if new_kid < 64 {
            low_kind_mask |= 1u64 << new_kid;
        } else {
            high_kind_ids.push(new_kid);
        }
        return Ok((kind_mask, low_kind_mask, high_kind_ids));
    }
    if col_buf.len() != event_count.saturating_mul(4) {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed dense kind column during remap",
        });
    }
    for chunk in col_buf.chunks_exact_mut(4) {
        let old_kid = u16::from_be_bytes([chunk[0], chunk[1]]);
        let &new_kid = kind_map
            .get(usize::from(old_kid))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "kind id out of range during remap",
            })?;
        chunk[0..2].copy_from_slice(&new_kid.to_be_bytes());
        kind_mask |= 1u64 << (new_kid % 64);
        if new_kid < 64 {
            low_kind_mask |= 1u64 << new_kid;
        } else {
            high_kind_ids.push(new_kid);
        }
    }
    if high_kind_ids.len() > 1 {
        high_kind_ids.sort_unstable();
        high_kind_ids.dedup();
    }
    Ok((kind_mask, low_kind_mask, high_kind_ids))
}

fn remap_origins_column(
    path: &Path,
    col_buf: &mut [u8],
    event_count: usize,
    delta_origins: bool,
    node_map: &[u16],
) -> Result<bool, SegmentError> {
    if delta_origins {
        if col_buf.len() < 2 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed delta origins column during remap",
            });
        }
        let old_nid = u16::from_be_bytes([col_buf[0], col_buf[1]]);
        let &new_nid = node_map
            .get(usize::from(old_nid))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "origin node id out of range during remap",
            })?;
        if new_nid != old_nid {
            col_buf[0..2].copy_from_slice(&new_nid.to_be_bytes());
            return Ok(true);
        }
        return Ok(false);
    }
    let mut at = 0usize;
    let mut changed = false;
    for _ in 0..event_count {
        let &tag = col_buf.get(at).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "truncated origins column during remap",
        })?;
        at += 1;
        if tag == 1 {
            if at + 2 > col_buf.len() {
                return Err(SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "truncated origin node id during remap",
                });
            }
            let old_nid = u16::from_be_bytes([col_buf[at], col_buf[at + 1]]);
            let &new_nid =
                node_map
                    .get(usize::from(old_nid))
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: path.to_path_buf(),
                        reason: "origin node id out of range during remap",
                    })?;
            if new_nid != old_nid {
                col_buf[at..at + 2].copy_from_slice(&new_nid.to_be_bytes());
                changed = true;
            }
            at += 2;
            let _ = decode_uvarint(col_buf, &mut at).ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed origin sequence during remap",
            })?;
        } else if tag != 0 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "invalid origin tag during remap",
            });
        }
    }
    if at != col_buf.len() {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "trailing bytes in origins column during remap",
        });
    }
    Ok(changed)
}

struct RewrittenPassthroughBlock {
    meta: BlockMeta,
    raw_bytes: Vec<u8>,
    remapped_kinds: Option<(u64, Vec<u16>)>,
    kind_counts: Option<Vec<(u16, u32)>>,
    hour_counts: Option<Vec<(i64, u32)>>,
}

type PassthroughAggCounts = (Option<Vec<(u16, u32)>>, Option<Vec<(i64, u32)>>);

pub(super) fn decode_passthrough_kind_counts(
    col_buf: &[u8],
    event_count: u32,
    flags: u16,
    kind_map: &[u16],
) -> Option<Vec<(u16, u32)>> {
    if flags & FLAG_CONSTANT_KIND != 0 {
        if col_buf.len() != 4 {
            return None;
        }
        let old_kid = u16::from_be_bytes([col_buf[0], col_buf[1]]) as usize;
        return kind_map
            .get(old_kid)
            .copied()
            .map(|mapped| vec![(mapped, event_count)]);
    }
    let expected_len = usize::try_from(event_count).ok()?.checked_mul(4)?;
    if col_buf.len() != expected_len {
        return None;
    }
    let mut counts: Vec<(u16, u32)> = Vec::new();
    for chunk in col_buf.chunks_exact(4) {
        let old_kid = u16::from_be_bytes([chunk[0], chunk[1]]) as usize;
        let &mapped = kind_map.get(old_kid)?;
        if let Some((_, c)) = counts.iter_mut().find(|(k, _)| *k == mapped) {
            *c = c.saturating_add(1);
        } else {
            counts.push((mapped, 1));
        }
    }
    Some(counts)
}

pub(super) fn decode_passthrough_hour_counts(
    col_buf: &[u8],
    event_count: u32,
    earliest_at: Timestamp,
    flags: u16,
) -> Option<Vec<(i64, u32)>> {
    let is_const = (flags & FLAG_SPARSE_EMPTY) != 0;
    let unsigned = (flags & FLAG_TIMES_UNSIGNED_DELTA) != 0;
    let gcd1000 = (flags & FLAG_TIMES_GCD1000) != 0;
    if is_const || (!unsigned && gcd1000) {
        return None;
    }
    let n = usize::try_from(event_count).ok()?;
    let mut counts: Vec<(i64, u32)> = Vec::new();
    let mut prev = earliest_at.as_millis();
    let mut at = 0usize;
    for _ in 0..n {
        let raw_v = decode_uvarint(col_buf, &mut at)?;
        let ts = if unsigned {
            let scaled = if gcd1000 {
                raw_v.checked_mul(1_000)?
            } else {
                raw_v
            };
            let delta = i64::try_from(scaled).ok()?;
            prev.checked_add(delta)?
        } else {
            prev.wrapping_add(zigzag_decode(raw_v))
        };
        prev = ts;
        let h = time_bucket_start(Timestamp::from_millis(ts), 3_600_000);
        if let Some((_, c)) = counts.iter_mut().find(|(b, _)| *b == h) {
            *c = c.saturating_add(1);
        } else {
            counts.push((h, 1));
        }
    }
    (at == col_buf.len()).then_some(counts)
}

fn extract_passthrough_agg_counts(
    orig_meta: &BlockMeta,
    descs: &[ColumnDesc; COLUMN_COUNT],
    body: &[u8],
    reader: &SegmentReader,
    remap: &ReaderDictRemap,
    col_buf: &mut Vec<u8>,
) -> PassthroughAggCounts {
    let kind_counts = if orig_meta.kind_mask.is_power_of_two() && reader.kinds().len() <= 64 {
        let old_kid = orig_meta.kind_mask.trailing_zeros() as usize;
        remap
            .kind_map
            .get(old_kid)
            .copied()
            .map(|mapped| vec![(mapped, orig_meta.event_count)])
    } else {
        let desc = descs[ColumnKind::Kinds as usize];
        if reader
            .unpack_single_column_from_body(desc, body, col_buf)
            .is_ok()
        {
            decode_passthrough_kind_counts(
                col_buf,
                orig_meta.event_count,
                desc.flags,
                &remap.kind_map,
            )
        } else {
            None
        }
    };

    let lo_h = time_bucket_start(orig_meta.earliest_at, 3_600_000);
    let hi_h = time_bucket_start(orig_meta.latest_at, 3_600_000);
    let hour_counts = if lo_h == hi_h {
        Some(vec![(lo_h, orig_meta.event_count)])
    } else {
        let desc = descs[ColumnKind::Times as usize];
        let is_const = (desc.flags & FLAG_SPARSE_EMPTY) != 0;
        let unsigned = (desc.flags & FLAG_TIMES_UNSIGNED_DELTA) != 0;
        let gcd1000 = (desc.flags & FLAG_TIMES_GCD1000) != 0;
        if is_const || (!unsigned && gcd1000) {
            None
        } else if reader
            .unpack_single_column_from_body(desc, body, col_buf)
            .is_ok()
        {
            decode_passthrough_hour_counts(
                col_buf,
                orig_meta.event_count,
                orig_meta.earliest_at,
                desc.flags,
            )
        } else {
            None
        }
    };

    (kind_counts, hour_counts)
}

type ScannedKeyBlock = (usize, BlockMeta, Vec<(usize, Key)>);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn rewrite_passthrough_block(
    path: &Path,
    orig_meta: &BlockMeta,
    new_bid: u32,
    stream_idx: u32,
    hdr: &ParsedBlockHeader,
    raw_buf: &[u8],
    reader: &SegmentReader,
    remap: &ReaderDictRemap,
    mode: PassthroughMode,
    opts: &OwnedWriteOptions,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
    col_buf: &mut Vec<u8>,
    zstd_scratch: &mut Vec<u8>,
    frame_buf: &mut Vec<u8>,
) -> Result<RewrittenPassthroughBlock, SegmentError> {
    let descs = &hdr.descs;
    let body = &raw_buf[hdr.header_len..];
    let (kind_counts, hour_counts) =
        extract_passthrough_agg_counts(orig_meta, descs, body, reader, remap, col_buf);

    let rewrite_kinds = !remap.kind_identity;
    let orig_desc = descs[ColumnKind::Origins as usize];
    let origins_empty = orig_desc.flags & FLAG_SPARSE_EMPTY != 0 && orig_desc.raw_len == 0;
    let rewrite_origins = !remap.node_identity && !origins_empty;
    let parents_desc = descs[ColumnKind::Parents as usize];
    let parents_empty = parents_desc.flags & FLAG_SPARSE_EMPTY != 0 && parents_desc.raw_len == 0;
    let rewrite_parents = !remap.node_identity && orig_meta.has_parents && !parents_empty;
    let text_desc = descs[ColumnKind::Text as usize];
    let rest_desc = descs[ColumnKind::Rest as usize];
    let min_dict_len = u32::try_from(ZSTD_MIN_BYTES).unwrap_or(64);
    let max_dict_len = u32::try_from(DICT_COL_MAX_BYTES).unwrap_or(256 << 10);
    let rewrite_text = (mode == PassthroughMode::TextUpgrade && text_desc.raw_len > 0)
        || (text_desc.flags & FLAG_ZSTD_SEG_DICT != 0)
        || (seg_dict.is_some()
            && text_desc.raw_len >= min_dict_len
            && text_desc.raw_len <= max_dict_len
            && (text_desc.codec == ZSTD_CODEC || text_desc.codec == RAW_CODEC));
    let rewrite_rest = (rest_desc.flags & FLAG_ZSTD_SEG_DICT != 0)
        || (seg_dict.is_some()
            && rest_desc.raw_len >= min_dict_len
            && rest_desc.raw_len <= max_dict_len);

    if reader.has_compact_blocks()
        && !rewrite_kinds
        && !rewrite_origins
        && !rewrite_parents
        && !rewrite_text
        && !rewrite_rest
    {
        let updated_meta = BlockMeta {
            block_id: new_bid,
            stream_idx,
            file_offset: 0,
            ..*orig_meta
        };
        return Ok(RewrittenPassthroughBlock {
            meta: updated_meta,
            raw_bytes: raw_buf.to_vec(),
            remapped_kinds: None,
            kind_counts,
            hour_counts,
        });
    }

    frame_buf.clear();
    frame_buf.resize(MAX_COMPACT_BLOCK_HEADER_BYTES, 0);

    let mut new_kind_mask = orig_meta.kind_mask;
    let mut remapped_kinds: Option<(u64, Vec<u16>)> = None;
    let mut out_descs = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: FLAG_SPARSE_EMPTY,
        crc32c: 0,
    }; COLUMN_COUNT];
    let mut known_crc_mask = 0u16;
    let input_has_per_col_crcs = hdr.whole_block_crc.is_none();

    for (idx, &desc) in descs.iter().enumerate() {
        let rel_offset =
            u32::try_from(frame_buf.len() - MAX_COMPACT_BLOCK_HEADER_BYTES).unwrap_or(u32::MAX);
        let packed_start = frame_buf.len();

        let copy_raw =
            |out: &mut Vec<u8>, known_mask: &mut u16| -> Result<ColumnDesc, SegmentError> {
                if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                    *known_mask |= 1u16 << idx;
                    return Ok(ColumnDesc {
                        rel_offset,
                        packed_len: 0,
                        raw_len: 0,
                        codec: desc.codec,
                        flags: desc.flags,
                        crc32c: 0,
                    });
                }
                let start = desc.rel_offset as usize;
                let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: path.to_path_buf(),
                        reason: "column slice out of bounds during rewrite",
                    }
                })?;
                let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "column slice out of bounds during rewrite",
                })?;
                out.extend_from_slice(packed);
                if input_has_per_col_crcs {
                    *known_mask |= 1u16 << idx;
                }
                Ok(ColumnDesc { rel_offset, ..desc })
            };

        out_descs[idx] = if idx == ColumnKind::Kinds as usize && rewrite_kinds {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let constant_kind = desc.flags & FLAG_CONSTANT_KIND != 0;
            let (km, low_km, high_ids) = remap_kinds_column(
                path,
                col_buf,
                orig_meta.event_count as usize,
                constant_kind,
                &remap.kind_map,
            )?;
            new_kind_mask = km;
            remapped_kinds = Some((low_km, high_ids));
            let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
            let codec = if constant_kind || col_buf.is_empty() {
                frame_buf.extend_from_slice(col_buf);
                RAW_CODEC
            } else {
                pack_column_into(col_buf, false, None, opts, zstd_scratch, frame_buf).0
            };
            let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
            ColumnDesc {
                rel_offset,
                packed_len,
                raw_len,
                codec,
                flags: desc.flags,
                crc32c: 0,
            }
        } else if idx == ColumnKind::Origins as usize && rewrite_origins {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let delta_origins = desc.flags & FLAG_DELTA_ORIGINS != 0;
            let changed = remap_origins_column(
                path,
                col_buf,
                orig_meta.event_count as usize,
                delta_origins,
                &remap.node_map,
            )?;
            if changed {
                let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
                let codec = pack_column_into(col_buf, false, None, opts, zstd_scratch, frame_buf).0;
                let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
                ColumnDesc {
                    rel_offset,
                    packed_len,
                    raw_len,
                    codec,
                    flags: desc.flags,
                    crc32c: 0,
                }
            } else {
                copy_raw(frame_buf, &mut known_crc_mask)?
            }
        } else if idx == ColumnKind::Parents as usize && rewrite_parents {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let mut items =
                decode_sparse_parents(col_buf).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "malformed sparse parents during remap",
                })?;
            let mut changed = false;
            for (_, nid, _) in &mut items {
                let &mapped_node =
                    remap
                        .node_map
                        .get(usize::from(*nid))
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.to_path_buf(),
                            reason: "parent node id out of range during remap",
                        })?;
                if mapped_node != *nid {
                    *nid = mapped_node;
                    changed = true;
                }
            }
            if changed {
                let reencoded = encode_sparse_parents(&items);
                let raw_len = u32::try_from(reencoded.len()).unwrap_or(u32::MAX);
                let codec =
                    pack_column_into(&reencoded, false, None, opts, zstd_scratch, frame_buf).0;
                let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
                ColumnDesc {
                    rel_offset,
                    packed_len,
                    raw_len,
                    codec,
                    flags: desc.flags,
                    crc32c: 0,
                }
            } else {
                copy_raw(frame_buf, &mut known_crc_mask)?
            }
        } else if idx == ColumnKind::Text as usize && rewrite_text {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
            let (codec, used_dict) =
                pack_column_into(col_buf, true, seg_dict, opts, zstd_scratch, frame_buf);
            let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
            let mut flags = desc.flags & !FLAG_ZSTD_SEG_DICT;
            if used_dict {
                flags |= FLAG_ZSTD_SEG_DICT;
            }
            ColumnDesc {
                rel_offset,
                packed_len,
                raw_len,
                codec,
                flags,
                crc32c: 0,
            }
        } else if idx == ColumnKind::Rest as usize && rewrite_rest {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
            let (codec, used_dict) =
                pack_column_into(col_buf, false, seg_dict, opts, zstd_scratch, frame_buf);
            let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
            let mut flags = desc.flags & !FLAG_ZSTD_SEG_DICT;
            if used_dict {
                flags |= FLAG_ZSTD_SEG_DICT;
            }
            ColumnDesc {
                rel_offset,
                packed_len,
                raw_len,
                codec,
                flags,
                crc32c: 0,
            }
        } else {
            copy_raw(frame_buf, &mut known_crc_mask)?
        };
    }

    let start = finalize_compact_block_in_place(&mut out_descs, known_crc_mask, frame_buf);
    let updated_meta = BlockMeta {
        block_id: new_bid,
        stream_idx,
        file_offset: 0,
        block_len: u32::try_from(frame_buf.len() - start).unwrap_or(u32::MAX),
        kind_mask: new_kind_mask,
        ..*orig_meta
    };
    Ok(RewrittenPassthroughBlock {
        meta: updated_meta,
        raw_bytes: frame_buf[start..].to_vec(),
        remapped_kinds,
        kind_counts,
        hour_counts,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_wave_results(
    results: Vec<WaveTaskResult>,
    inputs: &[CompactInput],
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &mut SegmentBounds,
    remaps: &mut [Vec<Option<u32>>],
    has_passthrough: &mut [bool],
    tracker: &mut CompactOverlayTracker,
    #[cfg(test)] stats: &mut CompactionStats,
) -> Result<(), SegmentError> {
    for res in results {
        let track_fresh = res.may_have_passthrough;
        for item in res.outputs {
            match item {
                WaveBlockOutput::Passthrough(pt) => {
                    let PassthroughBlockOutput {
                        reader_idx,
                        orig_meta,
                        meta,
                        key_filter,
                        raw_bytes,
                        remapped_kinds,
                        kind_counts,
                        hour_counts,
                    } = *pt;
                    let file_offset = out.cursor;
                    out.write_all(&raw_bytes)?;
                    if let Some(slot) = remaps[reader_idx].get_mut(orig_meta.block_id as usize) {
                        *slot = Some(meta.block_id);
                    }
                    has_passthrough[reader_idx] = true;
                    tracker
                        .cur_passthrough
                        .push((reader_idx, orig_meta, key_filter.clone()));
                    tracker.cur_has_passthrough = true;
                    let kind_info = match remapped_kinds {
                        Some((low_mask, high_ids)) => {
                            PassthroughKindInfo::Remapped(low_mask, high_ids)
                        }
                        None => {
                            PassthroughKindInfo::Identity(inputs[reader_idx].reader.kinds().len())
                        }
                    };
                    acc.record_passthrough(
                        meta,
                        key_filter,
                        file_offset,
                        bounds,
                        inputs[reader_idx].reader.ascii_chars(),
                        kind_info,
                        kind_counts.as_deref(),
                        hour_counts.as_deref(),
                    );
                    #[cfg(test)]
                    {
                        stats.passthrough_blocks = stats.passthrough_blocks.saturating_add(1);
                    }
                }
                WaveBlockOutput::Built(built) => {
                    let built = *built;
                    let file_offset = out.cursor;
                    out.write_all(&built.bytes)?;
                    tracker.cur_has_built = true;
                    let sink = track_fresh.then_some(&mut tracker.cur_fresh_keys);
                    acc.record_built(built, file_offset, bounds, sink);
                    #[cfg(test)]
                    {
                        stats.decoded_blocks = stats.decoded_blocks.saturating_add(1);
                    }
                }
            }
        }
        if res.is_stream_end {
            finalize_stream_overlays(res.stream_idx, inputs, acc, tracker)?;
            tracker.reset_stream();
        }
    }
    Ok(())
}

fn block_may_have_deleted(reader: &SegmentReader, meta: &BlockMeta) -> bool {
    reader.kinds().iter().enumerate().any(|(idx, kind)| {
        u16::try_from(idx).is_ok_and(|kid| meta.may_contain_kind(kid) && kind.is_tombstone())
    })
}

fn finalize_single_reader_overlays(
    stream_idx: u32,
    p_r_idx: usize,
    old_sid: u32,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
    tracker: &mut CompactOverlayTracker,
) -> Result<(), SegmentError> {
    let reader = &inputs[p_r_idx].reader;
    tracker.ensure_reader_overlays(p_r_idx, reader)?;
    let existing_entries = tracker.reader_overlays[p_r_idx]
        .as_ref()
        .and_then(|map| map.get(&old_sid))
        .map_or(&[][..], Vec::as_slice);
    if !tracker.cur_has_built {
        acc.record_passthrough_stream_overlays(stream_idx, existing_entries);
        return Ok(());
    }

    let existing_keys: HashSet<&Key, FastBuildHasher> =
        existing_entries.iter().map(|(k, _)| k).collect();
    acc.seed_active_stream_overlays(stream_idx, existing_entries);

    let mut probed: HashSet<Key, FastBuildHasher> = HashSet::with_hasher(FastBuildHasher);
    for key in &tracker.cur_fresh_keys {
        if existing_keys.contains(key) || !probed.insert(key.clone()) {
            continue;
        }
        let probe = BlockBloomProbe::for_bytes(key.as_bytes());
        let blocked2 = reader.has_blocked_bloom2();
        for (r_idx, orig_meta, key_filter) in &tracker.cur_passthrough {
            if *r_idx != p_r_idx || !key_filter.may_contain(key.as_bytes(), probe, blocked2) {
                continue;
            }
            let Some(&(_, cur_entry)) = acc.active_stream_overlays.get(key) else {
                continue;
            };
            if let Some((hits, opt_entry)) =
                reader.block_key_overlay_info(orig_meta, key, cur_entry.latest_seq)?
            {
                acc.merge_overlay_hit(key, hits, opt_entry);
            }
        }
    }
    Ok(())
}

fn finalize_stream_overlays(
    stream_idx: u32,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
    tracker: &mut CompactOverlayTracker,
) -> Result<(), SegmentError> {
    if !tracker.cur_has_passthrough {
        return Ok(());
    }

    let mut distinct_readers: Vec<(usize, u32)> = Vec::new();
    let mut keyed_readers: Vec<(usize, u32)> = Vec::new();
    for (r_idx, orig_meta, key_filter) in &tracker.cur_passthrough {
        let pair = (*r_idx, orig_meta.stream_idx);
        if !distinct_readers.iter().any(|&(r, _)| r == *r_idx) {
            distinct_readers.push(pair);
        }
        if !key_filter.is_empty() && !keyed_readers.iter().any(|&(r, _)| r == *r_idx) {
            keyed_readers.push(pair);
        }
    }

    if distinct_readers.len() == 1 {
        let (p_r_idx, old_sid) = distinct_readers[0];
        return finalize_single_reader_overlays(stream_idx, p_r_idx, old_sid, inputs, acc, tracker);
    }

    if keyed_readers.is_empty() {
        return Ok(());
    }
    if keyed_readers.len() == 1 {
        let (p_r_idx, old_sid) = keyed_readers[0];
        return finalize_single_reader_overlays(stream_idx, p_r_idx, old_sid, inputs, acc, tracker);
    }

    // Multiple passthrough readers contributed keyed blocks to the same stream: scan only `Keys`
    // (and `Sequences`/`Times`/`Kinds` on duplicate or deleted keys) so cross-reader singletons
    // (`count = 1 + 1 = 2`) are always emitted into `overlays`.
    if acc.active_overlay_stream != Some(stream_idx) {
        acc.flush_active_stream_overlays();
        acc.active_overlay_stream = Some(stream_idx);
    }

    let mut total_counts: HashMap<Key, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(acc.active_stream_overlays.len(), FastBuildHasher);
    for (key, &(count, _)) in &acc.active_stream_overlays {
        total_counts.insert(key.clone(), count);
    }

    let mut scanned_blocks: Vec<ScannedKeyBlock> = Vec::new();
    for (r_idx, orig_meta, key_filter) in &tracker.cur_passthrough {
        if key_filter.is_empty() {
            continue;
        }
        let mut rows = Vec::new();
        inputs[*r_idx]
            .reader
            .scan_block_all_keys(orig_meta, &mut rows)?;
        if rows.is_empty() {
            continue;
        }
        for (_, key) in &rows {
            let entry = total_counts.entry(key.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        scanned_blocks.push((*r_idx, *orig_meta, rows));
    }

    let mut target_rows: Vec<(usize, Key)> = Vec::new();
    for (r_idx, orig_meta, rows) in scanned_blocks {
        let reader = &inputs[r_idx].reader;
        let may_have_deleted = block_may_have_deleted(reader, &orig_meta);
        target_rows.clear();
        for (row, key) in rows {
            if may_have_deleted || total_counts.get(&key).copied().unwrap_or(0) > 1 {
                target_rows.push((row, key));
            }
        }
        if target_rows.is_empty() {
            continue;
        }
        reader.resolve_block_key_overlays(
            &orig_meta,
            &target_rows,
            may_have_deleted,
            |key, entry| {
                if let Some((prev_count, prev_entry)) = acc.active_stream_overlays.get_mut(key) {
                    *prev_count = prev_count.saturating_add(1);
                    if entry.latest_seq >= prev_entry.latest_seq {
                        *prev_entry = entry;
                    }
                } else {
                    acc.active_stream_overlays.insert(key.clone(), (1, entry));
                }
            },
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_wave_task(
    path: &Path,
    task: &WaveTask,
    inputs: &[CompactInput],
    dict_remaps: &[ReaderDictRemap],
    kf_caches: &[KeyFilterPageCache],
    block_cap: usize,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
    target_text_codec_id: Option<CodecId>,
) -> Result<WaveTaskResult, SegmentError> {
    COMPACT_DEC_SCRATCH.with(|cell| {
        let mut dec = cell.borrow_mut();
        dec.clear();
        let res = match task {
            WaveTask::PurePassthroughChunk {
                stream_idx,
                base_block_id,
                is_whole_stream_single_block,
                is_stream_end,
                blocks,
            } => execute_pure_passthrough_chunk(
                path,
                *stream_idx,
                *base_block_id,
                *is_whole_stream_single_block,
                *is_stream_end,
                blocks,
                inputs,
                dict_remaps,
                kf_caches,
                row_bits,
                snap,
                opts,
                seg_dict,
                target_text_codec_id,
                &mut dec,
            ),
            WaveTask::StreamTask {
                stream_idx,
                is_single_block_stream,
                spans,
                blocks,
            } => execute_compact_stream_task(
                path,
                *stream_idx,
                *is_single_block_stream,
                spans,
                blocks,
                inputs,
                dict_remaps,
                kf_caches,
                block_cap,
                row_bits,
                snap,
                opts,
                seg_dict,
                target_text_codec_id,
                &mut dec,
            ),
        };
        dec.trim();
        res
    })
}

#[inline]
fn text_codec_passes_gate(descs: &[ColumnDesc; COLUMN_COUNT], target: Option<CodecId>) -> bool {
    let codec = descs[ColumnKind::Text as usize].codec;
    match target {
        Some(target_id) => codec == target_id || codec == RAW_CODEC || codec == ZSTD_CODEC,
        None => codec == RAW_CODEC || codec == ZSTD_CODEC,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_pure_passthrough_chunk(
    path: &Path,
    stream_idx: u32,
    base_block_id: u32,
    is_whole_stream_single_block: bool,
    is_stream_end: bool,
    blocks: &[(usize, BlockMeta)],
    inputs: &[CompactInput],
    dict_remaps: &[ReaderDictRemap],
    kf_caches: &[KeyFilterPageCache],
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
    target_text_codec_id: Option<CodecId>,
    dec: &mut CompactDecodeScratch,
) -> Result<WaveTaskResult, SegmentError> {
    let mut outputs = Vec::with_capacity(blocks.len());
    for (offset, &(reader_idx, meta)) in blocks.iter().enumerate() {
        let new_bid = base_block_id + u32::try_from(offset).unwrap_or(u32::MAX);
        let reader = &inputs[reader_idx].reader;
        let mode = inputs[reader_idx].passthrough;
        let hdr = reader.read_raw_block_parsed_into(&meta, &mut dec.raw_buf)?;
        let can_pass = mode == PassthroughMode::TextUpgrade
            || text_codec_passes_gate(&hdr.descs, target_text_codec_id);
        if can_pass {
            let key_filter =
                reader.read_key_filter_cached(&kf_caches[reader_idx], meta.block_id)?;
            let rewritten = rewrite_passthrough_block(
                path,
                &meta,
                new_bid,
                stream_idx,
                &hdr,
                &dec.raw_buf,
                reader,
                &dict_remaps[reader_idx],
                mode,
                opts,
                seg_dict,
                &mut dec.col_buf,
                &mut dec.zstd_scratch,
                &mut dec.frame_buf,
            )?;
            outputs.push(WaveBlockOutput::Passthrough(Box::new(
                PassthroughBlockOutput {
                    reader_idx,
                    orig_meta: meta,
                    meta: rewritten.meta,
                    key_filter,
                    raw_bytes: rewritten.raw_bytes,
                    remapped_kinds: rewritten.remapped_kinds,
                    kind_counts: rewritten.kind_counts,
                    hour_counts: rewritten.hour_counts,
                },
            )));
        } else {
            dec.events.clear();
            reader.decode_block_from_raw_buf(
                &meta,
                &hdr,
                &dec.raw_buf,
                &mut dec.cols,
                &mut dec.events,
            )?;
            let built = build_single_block_tl(
                path,
                new_bid,
                stream_idx,
                is_whole_stream_single_block,
                BlockRows::Slice(&dec.events),
                row_bits,
                snap,
                opts,
                seg_dict,
            )?;
            outputs.push(WaveBlockOutput::Built(Box::new(built)));
        }
    }
    Ok(WaveTaskResult {
        stream_idx,
        may_have_passthrough: true,
        is_stream_end,
        outputs,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_compact_stream_task(
    path: &Path,
    stream_idx: u32,
    is_single_block_stream: bool,
    spans: &[StreamSpan],
    blocks: &[(usize, BlockMeta)],
    inputs: &[CompactInput],
    dict_remaps: &[ReaderDictRemap],
    kf_caches: &[KeyFilterPageCache],
    block_cap: usize,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
    target_text_codec_id: Option<CodecId>,
    dec: &mut CompactDecodeScratch,
) -> Result<WaveTaskResult, SegmentError> {
    let mut outputs = Vec::new();
    let mut any_passthrough = false;

    for span in spans {
        match span {
            StreamSpan::Passthrough {
                range,
                base_block_id,
            } => {
                for (offset, &(r_idx, meta)) in blocks[range.clone()].iter().enumerate() {
                    let reader = &inputs[r_idx].reader;
                    let mode = inputs[r_idx].passthrough;
                    let new_bid = base_block_id + u32::try_from(offset).unwrap_or(u32::MAX);
                    let hdr = reader.read_raw_block_parsed_into(&meta, &mut dec.raw_buf)?;
                    let can_pass = mode == PassthroughMode::TextUpgrade
                        || text_codec_passes_gate(&hdr.descs, target_text_codec_id);
                    if can_pass {
                        let key_filter =
                            reader.read_key_filter_cached(&kf_caches[r_idx], meta.block_id)?;
                        let rewritten = rewrite_passthrough_block(
                            path,
                            &meta,
                            new_bid,
                            stream_idx,
                            &hdr,
                            &dec.raw_buf,
                            reader,
                            &dict_remaps[r_idx],
                            mode,
                            opts,
                            seg_dict,
                            &mut dec.col_buf,
                            &mut dec.zstd_scratch,
                            &mut dec.frame_buf,
                        )?;
                        outputs.push(WaveBlockOutput::Passthrough(Box::new(
                            PassthroughBlockOutput {
                                reader_idx: r_idx,
                                orig_meta: meta,
                                meta: rewritten.meta,
                                key_filter,
                                raw_bytes: rewritten.raw_bytes,
                                remapped_kinds: rewritten.remapped_kinds,
                                kind_counts: rewritten.kind_counts,
                                hour_counts: rewritten.hour_counts,
                            },
                        )));
                        any_passthrough = true;
                    } else {
                        // Decode just this single block in-place so subsequent span base_block_ids
                        // remain exact.
                        dec.events.clear();
                        reader.decode_block_from_raw_buf(
                            &meta,
                            &hdr,
                            &dec.raw_buf,
                            &mut dec.cols,
                            &mut dec.events,
                        )?;
                        let built = build_single_block_tl(
                            path,
                            new_bid,
                            stream_idx,
                            is_single_block_stream,
                            BlockRows::Slice(&dec.events),
                            row_bits,
                            snap,
                            opts,
                            seg_dict,
                        )?;
                        outputs.push(WaveBlockOutput::Built(Box::new(built)));
                    }
                }
            }
            StreamSpan::Decode {
                range,
                base_block_id,
            } => {
                let span_blocks = &blocks[range.clone()];
                if span_blocks.is_empty() {
                    continue;
                }
                dec.events.clear();
                let disjoint = span_blocks
                    .windows(2)
                    .all(|w| block_strictly_before(&w[0].1, &w[1].1));
                for &(r_idx, meta) in span_blocks {
                    inputs[r_idx].reader.read_block_into_with_scratch(
                        &meta,
                        &mut dec.raw_buf,
                        &mut dec.cols,
                        &mut dec.events,
                    )?;
                }
                if disjoint {
                    for (chunk_idx, chunk) in dec.events.chunks(block_cap).enumerate() {
                        let bid = base_block_id + u32::try_from(chunk_idx).unwrap_or(u32::MAX);
                        let built = build_single_block_tl(
                            path,
                            bid,
                            stream_idx,
                            is_single_block_stream,
                            BlockRows::Slice(chunk),
                            row_bits,
                            snap,
                            opts,
                            seg_dict,
                        )?;
                        outputs.push(WaveBlockOutput::Built(Box::new(built)));
                    }
                } else {
                    dec.sort_keys.clear();
                    dec.sort_keys.reserve(dec.events.len());
                    for (idx, stored) in dec.events.iter().enumerate() {
                        dec.sort_keys.push(SliceSlot {
                            at_ms: stored.event.at.as_millis(),
                            seq: stored.sequence.get(),
                            idx: u32::try_from(idx).unwrap_or(u32::MAX),
                        });
                    }
                    dec.sort_keys
                        .sort_unstable_by_key(|s| (s.at_ms, s.seq, s.idx));
                    for (chunk_idx, slot_chunk) in dec.sort_keys.chunks(block_cap).enumerate() {
                        let bid = base_block_id + u32::try_from(chunk_idx).unwrap_or(u32::MAX);
                        let built = build_single_block_tl(
                            path,
                            bid,
                            stream_idx,
                            is_single_block_stream,
                            BlockRows::IndexedSlice {
                                events: &dec.events,
                                slots: slot_chunk,
                            },
                            row_bits,
                            snap,
                            opts,
                            seg_dict,
                        )?;
                        outputs.push(WaveBlockOutput::Built(Box::new(built)));
                    }
                }
            }
        }
    }

    Ok(WaveTaskResult {
        stream_idx,
        may_have_passthrough: any_passthrough,
        is_stream_end: true,
        outputs,
    })
}

#[allow(clippy::too_many_arguments)]
fn flush_compact_wave(
    path: &Path,
    wave: &mut Vec<WaveTask>,
    inputs: &Arc<[CompactInput]>,
    dict_remaps: &Arc<[ReaderDictRemap]>,
    kf_caches: &Arc<[KeyFilterPageCache]>,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &mut SegmentBounds,
    remaps: &mut [Vec<Option<u32>>],
    has_passthrough: &mut [bool],
    tracker: &mut CompactOverlayTracker,
    block_cap: usize,
    row_bits: u8,
    snap: &Arc<DictSnapshot>,
    opts: &Arc<OwnedWriteOptions>,
    seg_dict: Option<&Arc<zstd::dict::EncoderDictionary<'static>>>,
    inner_workers: usize,
    #[cfg(test)] stats: &mut CompactionStats,
) -> Result<(), SegmentError> {
    if wave.is_empty() {
        return Ok(());
    }
    let target_text_codec_id = opts.target_text_codec_id();
    let results: Vec<WaveTaskResult> = if inner_workers <= 1 || wave.len() <= 1 {
        let mut seq_results = Vec::with_capacity(wave.len());
        for task in wave.iter() {
            seq_results.push(execute_wave_task(
                path,
                task,
                inputs,
                dict_remaps,
                kf_caches,
                block_cap,
                row_bits,
                snap,
                opts,
                seg_dict.map(Arc::as_ref),
                target_text_codec_id,
            )?);
        }
        seq_results
    } else {
        let tasks: Arc<[WaveTask]> = Arc::from(std::mem::take(wave));
        let path_arc: Arc<Path> = Arc::from(path);
        let inputs_ref = Arc::clone(inputs);
        let dict_remaps_ref = Arc::clone(dict_remaps);
        let kf_ref = Arc::clone(kf_caches);
        let snap_ref = Arc::clone(snap);
        let opts_ref = Arc::clone(opts);
        let dict_ref = seg_dict.cloned();
        let task_count = tasks.len();
        let raw_results = segment_pool()
            .run_collect(task_count, inner_workers, move |idx| {
                execute_wave_task(
                    &path_arc,
                    &tasks[idx],
                    &inputs_ref,
                    &dict_remaps_ref,
                    &kf_ref,
                    block_cap,
                    row_bits,
                    &snap_ref,
                    &opts_ref,
                    dict_ref.as_deref(),
                    target_text_codec_id,
                )
            })
            .map_err(|_| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "segment compaction worker panicked",
            })?;
        let mut unpacked = Vec::with_capacity(raw_results.len());
        for res in raw_results {
            unpacked.push(res?);
        }
        unpacked
    };
    wave.clear();
    apply_wave_results(
        results,
        inputs,
        out,
        acc,
        bounds,
        remaps,
        has_passthrough,
        tracker,
        #[cfg(test)]
        stats,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_decoded_stream_immediate(
    path: &Path,
    stream_idx: u32,
    events: Vec<StoredEvent>,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &mut SegmentBounds,
    block_cap: usize,
    row_bits: u8,
    max_blocks: usize,
    snap: &Arc<DictSnapshot>,
    opts: &Arc<OwnedWriteOptions>,
    seg_dict: Option<&Arc<zstd::dict::EncoderDictionary<'static>>>,
    inner_workers: usize,
    #[cfg(test)] stats: &mut CompactionStats,
) -> Result<(), SegmentError> {
    let num_blocks = events.len().div_ceil(block_cap);
    if acc.blocks.len() + num_blocks > max_blocks {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "block id exceeds doc_id capacity",
        });
    }
    let is_single_block_stream = events.len() <= block_cap;
    let base_block = acc.blocks.len();
    let mut specs = Vec::with_capacity(num_blocks);
    let mut offset = 0usize;
    while offset < events.len() {
        let end = (offset + block_cap).min(events.len());
        let bid = u32::try_from(base_block + specs.len()).unwrap_or(u32::MAX);
        specs.push(WorkSpanSpec {
            block_id: bid,
            stream_idx,
            is_single_block_stream,
            start: offset,
            end,
        });
        offset = end;
    }
    let source = Arc::new(OwnedBlockSource::Slice(Arc::from(events)));
    for wave in specs.chunks(PARALLEL_BLOCK_WAVE) {
        let built_wave = build_block_wave(
            path,
            &source,
            wave,
            row_bits,
            snap,
            opts,
            seg_dict,
            inner_workers,
        )?;
        for built in built_wave {
            let file_offset = out.cursor;
            out.write_all(&built.bytes)?;
            acc.record_built(built, file_offset, bounds, None);
            #[cfg(test)]
            {
                stats.decoded_blocks = stats.decoded_blocks.saturating_add(1);
            }
        }
    }
    Ok(())
}

#[inline]
fn block_matches_epoch_filter(
    meta: &BlockMeta,
    epoch_filter: Option<(RetentionTimeBasis, i64, i64)>,
) -> bool {
    let Some((basis, target_epoch, epoch_ms)) = epoch_filter else {
        return true;
    };
    let (b_lo, b_hi) = basis.block_time_bounds(meta);
    b_hi.div_euclid(epoch_ms) >= target_epoch && b_lo.div_euclid(epoch_ms) <= target_epoch
}

fn for_each_input_block(
    input: &CompactInput,
    mut visit: impl FnMut(&BlockMeta) -> Result<bool, SegmentError>,
) -> Result<(), SegmentError> {
    let reader = &input.reader;
    let epoch_filter = input.time_epoch_filter;
    match &input.stream_indices {
        None => reader.for_each_all_blocks::<SegmentError>(|meta| {
            if !block_matches_epoch_filter(meta, epoch_filter) {
                return Ok(true);
            }
            visit(meta)
        }),
        Some(indices) => {
            for &sidx in indices.iter() {
                let mut keep_going = true;
                reader.for_each_stream_idx_block::<SegmentError>(sidx, |meta| {
                    if !block_matches_epoch_filter(meta, epoch_filter) {
                        return Ok(true);
                    }
                    keep_going = visit(meta)?;
                    Ok(keep_going)
                })?;
                if !keep_going {
                    break;
                }
            }
            Ok(())
        }
    }
}

fn count_compaction_input_blocks(inputs: &[CompactInput]) -> Option<(u64, u64, Vec<usize>)> {
    let mut total_blocks = 0u64;
    let mut total_events = 0u64;
    let mut input_block_counts = Vec::with_capacity(inputs.len());
    for input in inputs {
        if input.stream_indices.is_none() && input.time_epoch_filter.is_none() {
            let b = u64::from(input.reader.block_count());
            total_blocks = total_blocks.saturating_add(b);
            total_events = total_events.saturating_add(input.reader.event_count());
            input_block_counts.push(usize::try_from(b).unwrap_or(usize::MAX));
        } else {
            let mut b = 0u64;
            let mut e = 0u64;
            for_each_input_block(input, |meta| {
                b = b.saturating_add(1);
                e = e.saturating_add(u64::from(meta.event_count));
                Ok(true)
            })
            .ok()?;
            total_blocks = total_blocks.saturating_add(b);
            total_events = total_events.saturating_add(e);
            input_block_counts.push(usize::try_from(b).unwrap_or(usize::MAX));
        }
    }
    Some((total_blocks, total_events, input_block_counts))
}

struct DictSampleState {
    sample_buf: Vec<u8>,
    sample_sizes: Vec<usize>,
    raw_buf: Vec<u8>,
    col_buf: Vec<u8>,
    rest_sampled_bytes: usize,
    text_sampled_bytes: usize,
    sampled_blocks: u64,
    sampled_eligible_raw: u64,
}

#[allow(clippy::too_many_arguments)]
fn sample_block_for_dict(
    reader: &SegmentReader,
    meta: &BlockMeta,
    text_uses_zstd: bool,
    min_col_len: u32,
    max_col_len: u32,
    rest_budget: usize,
    text_budget: usize,
    max_sample_bytes: usize,
    max_single_sample: usize,
    st: &mut DictSampleState,
) {
    let Ok(hdr) = reader.read_raw_block_parsed_into(meta, &mut st.raw_buf) else {
        return;
    };
    let Some(body) = st.raw_buf.get(hdr.header_len..) else {
        return;
    };
    st.sampled_blocks += 1;
    let rest_desc = hdr.descs[ColumnKind::Rest as usize];
    let text_desc = hdr.descs[ColumnKind::Text as usize];

    if rest_desc.raw_len >= min_col_len && rest_desc.raw_len <= max_col_len {
        st.sampled_eligible_raw = st
            .sampled_eligible_raw
            .saturating_add(u64::from(rest_desc.raw_len));
    }
    if text_uses_zstd && text_desc.raw_len >= min_col_len && text_desc.raw_len <= max_col_len {
        st.sampled_eligible_raw = st
            .sampled_eligible_raw
            .saturating_add(u64::from(text_desc.raw_len));
    }

    if rest_desc.raw_len >= min_col_len
        && st.rest_sampled_bytes < rest_budget
        && st.sample_buf.len() < max_sample_bytes
        && reader
            .unpack_single_column_from_body(rest_desc, body, &mut st.col_buf)
            .is_ok()
    {
        let avail = rest_budget
            .saturating_sub(st.rest_sampled_bytes)
            .min(max_sample_bytes.saturating_sub(st.sample_buf.len()));
        let len = st.col_buf.len().min(max_single_sample).min(avail);
        if len >= 32 {
            st.sample_buf.extend_from_slice(&st.col_buf[..len]);
            st.sample_sizes.push(len);
            st.rest_sampled_bytes += len;
        }
    }

    let text_cap = if rest_desc.raw_len >= min_col_len {
        text_budget.saturating_sub(st.text_sampled_bytes)
    } else {
        max_sample_bytes.saturating_sub(st.sample_buf.len())
    };
    if text_uses_zstd
        && text_desc.raw_len >= min_col_len
        && text_cap >= 32
        && st.sample_buf.len() < max_sample_bytes
        && reader
            .unpack_single_column_from_body(text_desc, body, &mut st.col_buf)
            .is_ok()
    {
        let avail = text_cap.min(max_sample_bytes.saturating_sub(st.sample_buf.len()));
        let len = st.col_buf.len().min(max_single_sample).min(avail);
        if len >= 32 {
            st.sample_buf.extend_from_slice(&st.col_buf[..len]);
            st.sample_sizes.push(len);
            st.text_sampled_bytes += len;
        }
    }
}

fn maybe_train_compaction_dict(
    inputs: &[CompactInput],
    opts: &OwnedWriteOptions,
) -> Option<(Vec<u8>, Arc<zstd::dict::EncoderDictionary<'static>>)> {
    if opts.zstd_level < 3 {
        return None;
    }
    let (total_blocks, _total_events, input_block_counts) = count_compaction_input_blocks(inputs)?;
    if total_blocks < COMPACTION_DICT_MIN_BLOCKS {
        return None;
    }

    let text_uses_zstd = opts
        .target_text_codec_id()
        .is_none_or(|id| id == ZSTD_CODEC);
    let min_col_len = u32::try_from(ZSTD_MIN_BYTES).unwrap_or(64);
    let max_col_len = u32::try_from(DICT_COL_MAX_BYTES).unwrap_or(256 << 10);

    let mut st = DictSampleState {
        sample_buf: Vec::with_capacity(COMPACTION_DICT_MAX_SAMPLE_BYTES.min(256 << 10)),
        sample_sizes: Vec::with_capacity(COMPACTION_DICT_MAX_SAMPLED_BLOCKS),
        raw_buf: Vec::new(),
        col_buf: Vec::new(),
        rest_sampled_bytes: 0,
        text_sampled_bytes: 0,
        sampled_blocks: 0,
        sampled_eligible_raw: 0,
    };

    let total_blocks_usize = usize::try_from(total_blocks).unwrap_or(usize::MAX).max(1);
    for (input, &bcount) in inputs.iter().zip(&input_block_counts) {
        if bcount == 0 {
            continue;
        }
        let reader = &input.reader;
        let per_input_budget = bcount
            .saturating_mul(COMPACTION_DICT_MAX_SAMPLED_BLOCKS)
            .div_ceil(total_blocks_usize)
            .max(1);
        let step = (bcount / per_input_budget).max(1);
        let mut seen = 0usize;
        let _ = for_each_input_block(input, |meta| {
            let take_this = seen.is_multiple_of(step);
            seen += 1;
            if !take_this {
                return Ok(true);
            }
            if st.sampled_blocks >= COMPACTION_DICT_MAX_SAMPLED_BLOCKS as u64
                || st.sample_buf.len() >= COMPACTION_DICT_MAX_SAMPLE_BYTES
            {
                return Ok(false);
            }
            sample_block_for_dict(
                reader,
                meta,
                text_uses_zstd,
                min_col_len,
                max_col_len,
                COMPACTION_DICT_REST_BUDGET_BYTES,
                COMPACTION_DICT_TEXT_BUDGET_BYTES,
                COMPACTION_DICT_MAX_SAMPLE_BYTES,
                COMPACTION_DICT_MAX_SINGLE_SAMPLE,
                &mut st,
            );
            Ok(
                st.sampled_blocks < COMPACTION_DICT_MAX_SAMPLED_BLOCKS as u64
                    && st.sample_buf.len() < COMPACTION_DICT_MAX_SAMPLE_BYTES,
            )
        });
        if st.sampled_blocks >= COMPACTION_DICT_MAX_SAMPLED_BLOCKS as u64
            || st.sample_buf.len() >= COMPACTION_DICT_MAX_SAMPLE_BYTES
        {
            break;
        }
    }

    if st.sampled_blocks == 0 || st.sample_sizes.len() < 8 {
        return None;
    }
    let est_raw = usize::try_from(
        (u128::from(st.sampled_eligible_raw) * u128::from(total_blocks))
            / u128::from(st.sampled_blocks),
    )
    .unwrap_or(usize::MAX);
    let dict_size = (est_raw / 64).clamp(COMPACTION_DICT_MIN_BYTES, COMPACTION_DICT_MAX_BYTES);
    let raw_dict = zstd_train_dict(&st.sample_buf, &st.sample_sizes, dict_size)?;
    let enc = Arc::new(zstd::dict::EncoderDictionary::copy(
        &raw_dict,
        opts.zstd_level,
    ));
    Some((raw_dict, enc))
}

pub(crate) fn train_shared_compaction_dict(
    readers: &[Arc<SegmentReader>],
    opts: &OwnedWriteOptions,
) -> Option<Arc<SharedCompactionDict>> {
    if opts.zstd_level < 3 || readers.is_empty() {
        return None;
    }
    let inputs: Vec<CompactInput> = readers
        .iter()
        .map(|reader| CompactInput {
            reader: Arc::clone(reader),
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        })
        .collect();
    let (raw_dict, encoder) = maybe_train_compaction_dict(&inputs, opts)?;
    Some(Arc::new(SharedCompactionDict { raw_dict, encoder }))
}

fn resolve_compaction_dict(
    inputs: &[CompactInput],
    opts: &OwnedWriteOptions,
    shared_dict: Option<&Arc<SharedCompactionDict>>,
    acc: &mut SegmentIndexAcc,
) -> Option<Arc<zstd::dict::EncoderDictionary<'static>>> {
    if let Some(shared) = shared_dict {
        let (total_blocks, total_events, _) = count_compaction_input_blocks(inputs)?;
        if total_blocks >= COMPACTION_DICT_MIN_BLOCKS
            && total_events / total_blocks.max(1) < SHARED_COMPACTION_DICT_MAX_AVG_EVENTS
        {
            acc.rest_dict_raw = Some(shared.raw_dict.clone());
            return Some(Arc::clone(&shared.encoder));
        }
        return None;
    }
    let (raw_dict, enc_dict) = maybe_train_compaction_dict(inputs, opts)?;
    acc.rest_dict_raw = Some(raw_dict);
    Some(enc_dict)
}

pub(crate) fn compact_segments_streaming_staged(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<StagedSegment>, SegmentError> {
    compact_segments_streaming_staged_with_dict(path, inputs, opts, inner_workers, None, dedup_fold)
}

pub(crate) fn compact_segments_streaming_staged_with_dict(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    shared_dict: Option<&Arc<SharedCompactionDict>>,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<StagedSegment>, SegmentError> {
    #[cfg(test)]
    {
        Ok(compact_segments_inner_staged(
            path,
            inputs,
            opts,
            inner_workers,
            shared_dict,
            dedup_fold,
        )?
        .map(|(staged, _)| staged))
    }
    #[cfg(not(test))]
    {
        compact_segments_inner_staged(path, inputs, opts, inner_workers, shared_dict, dedup_fold)
    }
}

#[cfg(test)]
pub(super) fn compact_segments_inner(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<(SegmentSummary, CompactionStats)>, SegmentError> {
    match compact_segments_inner_staged(path, inputs, opts, inner_workers, None, dedup_fold)? {
        Some((staged, stats)) => Ok(Some((staged.publish()?, stats))),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_lines)]
fn compact_segments_inner_staged(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    shared_dict: Option<&Arc<SharedCompactionDict>>,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<CompactInnerStagedOut>, SegmentError> {
    if inputs.is_empty() {
        return Ok(None);
    }
    let mut heap: BinaryHeap<Reverse<(StreamId, usize, usize)>> = BinaryHeap::new();
    for idx in 0..inputs.len() {
        push_next_input_stream(&mut heap, inputs, idx, 0);
    }
    if heap.is_empty() {
        return Ok(None);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let block_cap = opts.block_events.clamp(1, u16::MAX as usize);
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);
    let seg_dict = resolve_compaction_dict(inputs, opts, shared_dict, &mut acc);
    let (nodes_preunioned, dict_remaps_vec) = preunion_compaction_dicts(path, inputs, &mut acc)?;
    let dict_remaps: Arc<[ReaderDictRemap]> = Arc::from(dict_remaps_vec);
    let expected_flags = expected_trailer_flags(opts.index);

    let any_time_filtered = inputs.iter().any(|input| input.time_epoch_filter.is_some());
    let reader_eligible: Vec<bool> = inputs
        .iter()
        .map(|input| {
            nodes_preunioned
                && input.time_epoch_filter.is_none()
                && input.passthrough != PassthroughMode::Disabled
                && input.reader.row_bits() == row_bits
                && (input.reader.trailer_flags() & TRAILER_INDEX_FLAGS_MASK)
                    == (expected_flags & TRAILER_INDEX_FLAGS_MASK)
                && input.reader.has_seq_and_ingested()
        })
        .collect();

    let kf_caches: Arc<[KeyFilterPageCache]> = Arc::from(
        inputs
            .iter()
            .enumerate()
            .map(|(idx, input)| {
                if reader_eligible[idx] {
                    (0..input.reader.page_count())
                        .map(|_| OnceLock::new())
                        .collect()
                } else {
                    Vec::new()
                }
            })
            .collect::<Vec<_>>(),
    );

    let mut remaps: Vec<Vec<Option<u32>>> = inputs
        .iter()
        .enumerate()
        .map(|(idx, input)| {
            if reader_eligible[idx] {
                vec![None; input.reader.block_count() as usize]
            } else {
                Vec::new()
            }
        })
        .collect();
    let mut has_passthrough = vec![false; inputs.len()];
    let mut last_passthrough_old_bid: Vec<Option<u32>> = vec![None; inputs.len()];
    let mut tracker = CompactOverlayTracker::new(inputs.len());
    #[cfg(test)]
    let mut stats = CompactionStats::default();

    let tmp_path = temp_path_for_boot(path, opts.boot_gen);
    let tmp_guard = TempPathGuard::new(tmp_path.clone());
    let mut out = HashedWriter::create(&tmp_path)?;
    out.write_all(SEGMENT_MAGIC)?;
    let mut bounds = empty_bounds();
    let mut snap = Arc::new(acc.dicts.snapshot());
    let mut wave: Vec<WaveTask> = Vec::new();
    let mut wave_blocks = 0usize;
    let mut wave_raw_bytes = 0usize;
    let mut next_block_id = 0usize;
    let mut coord_raw_buf = Vec::new();
    let mut coord_cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
    let mut coord_events: Vec<StoredEvent> = Vec::new();

    while let Some((cur_stream, sources)) = pop_next_input_stream_group(&mut heap, inputs) {
        let mut blocks: Vec<(usize, BlockMeta)> = Vec::new();
        let mut any_dedups = false;
        for r_idx in sources {
            let reader = &inputs[r_idx].reader;
            let epoch_filter = inputs[r_idx].time_epoch_filter;
            reader.for_each_stream_block(&cur_stream, |meta| {
                if let Some((basis, target_epoch, epoch_ms)) = epoch_filter {
                    let (b_lo, b_hi) = basis.block_time_bounds(meta);
                    if b_hi.div_euclid(epoch_ms) < target_epoch
                        || b_lo.div_euclid(epoch_ms) > target_epoch
                    {
                        return Ok::<bool, SegmentError>(true);
                    }
                }
                if meta.has_dedups {
                    any_dedups = true;
                }
                blocks.push((r_idx, *meta));
                Ok::<bool, SegmentError>(true)
            })?;
        }
        if blocks.is_empty() {
            continue;
        }

        if any_dedups || !nodes_preunioned || any_time_filtered {
            flush_compact_wave(
                path,
                &mut wave,
                inputs,
                &dict_remaps,
                &kf_caches,
                &mut out,
                &mut acc,
                &mut bounds,
                &mut remaps,
                &mut has_passthrough,
                &mut tracker,
                block_cap,
                row_bits,
                &snap,
                opts,
                seg_dict.as_ref(),
                inner_workers,
                #[cfg(test)]
                &mut stats,
            )?;
            wave_blocks = 0;
            wave_raw_bytes = 0;

            coord_events.clear();
            for &(r_idx, meta) in &blocks {
                let start_len = coord_events.len();
                inputs[r_idx].reader.read_block_into_with_scratch(
                    &meta,
                    &mut coord_raw_buf,
                    &mut coord_cols,
                    &mut coord_events,
                )?;
                if let Some((basis, target_epoch, epoch_ms)) = inputs[r_idx].time_epoch_filter {
                    retain_tail(&mut coord_events, start_len, |stored| {
                        let ts = basis.event_time_ms(&stored.event);
                        ts.div_euclid(epoch_ms) == target_epoch
                    });
                }
            }
            if coord_events.is_empty() {
                continue;
            }
            let mut merged = if any_dedups {
                dedup_fold(std::mem::take(&mut coord_events))
            } else {
                std::mem::take(&mut coord_events)
            };
            if merged.is_empty() {
                continue;
            }
            merged.sort_by(|a, b| {
                a.event
                    .at
                    .cmp(&b.event.at)
                    .then_with(|| a.sequence.cmp(&b.sequence))
            });
            let stream_idx = acc.dicts.intern_stream(cur_stream);
            if !nodes_preunioned {
                let prev_nodes = acc.dicts.nodes.len();
                acc.dicts.intern_event_nodes(&merged, path)?;
                if acc.dicts.nodes.len() != prev_nodes {
                    snap = Arc::new(acc.dicts.snapshot());
                }
            }
            encode_decoded_stream_immediate(
                path,
                stream_idx,
                merged,
                &mut out,
                &mut acc,
                &mut bounds,
                block_cap,
                row_bits,
                max_blocks,
                &snap,
                opts,
                seg_dict.as_ref(),
                inner_workers,
                #[cfg(test)]
                &mut stats,
            )?;
            next_block_id = acc.blocks.len();
            continue;
        }

        blocks.sort_by_key(|&(_, m)| (m.earliest_at, m.min_seq));
        let total_events: usize = blocks.iter().map(|&(_, m)| m.event_count as usize).sum();
        if total_events == 0 {
            continue;
        }
        let stream_idx = acc.dicts.intern_stream(cur_stream);
        let stream_base_block_id = u32::try_from(next_block_id).unwrap_or(u32::MAX);
        let (spans, stream_out_blocks) = plan_stream_passthrough_spans(
            &blocks,
            &reader_eligible,
            &last_passthrough_old_bid,
            block_cap,
            stream_base_block_id,
        );
        if next_block_id + stream_out_blocks > max_blocks {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block id exceeds doc_id capacity",
            });
        }
        for span in &spans {
            if let StreamSpan::Passthrough { range, .. } = span {
                for &(r_idx, meta) in &blocks[range.clone()] {
                    last_passthrough_old_bid[r_idx] = Some(meta.block_id);
                }
            }
        }

        let is_pure_passthrough = spans.len() == 1
            && matches!(&spans[0], StreamSpan::Passthrough { range, .. } if range.start == 0 && range.end == blocks.len());
        if is_pure_passthrough {
            let is_whole_stream_single_block = blocks.len() == 1;
            let total_chunks = blocks.len().div_ceil(PASSTHROUGH_CHUNK_BLOCKS);
            for (c_idx, chunk) in blocks.chunks(PASSTHROUGH_CHUNK_BLOCKS).enumerate() {
                let chunk_blocks: Vec<(usize, BlockMeta)> = chunk.to_vec();
                let chunk_raw: usize = chunk_blocks
                    .iter()
                    .map(|&(_, m)| m.block_len as usize)
                    .sum();
                let base_block_id = u32::try_from(next_block_id).unwrap_or(u32::MAX);
                next_block_id += chunk_blocks.len();
                wave_blocks += chunk_blocks.len();
                wave_raw_bytes += chunk_raw;
                wave.push(WaveTask::PurePassthroughChunk {
                    stream_idx,
                    base_block_id,
                    is_whole_stream_single_block,
                    is_stream_end: c_idx + 1 == total_chunks,
                    blocks: chunk_blocks,
                });
                if inner_workers <= 1
                    || wave_blocks >= PARALLEL_BLOCK_WAVE
                    || wave_raw_bytes >= WAVE_RAW_BYTES_CAP
                {
                    flush_compact_wave(
                        path,
                        &mut wave,
                        inputs,
                        &dict_remaps,
                        &kf_caches,
                        &mut out,
                        &mut acc,
                        &mut bounds,
                        &mut remaps,
                        &mut has_passthrough,
                        &mut tracker,
                        block_cap,
                        row_bits,
                        &snap,
                        opts,
                        seg_dict.as_ref(),
                        inner_workers,
                        #[cfg(test)]
                        &mut stats,
                    )?;
                    wave_blocks = 0;
                    wave_raw_bytes = 0;
                }
            }
        } else {
            next_block_id += stream_out_blocks;
            let stream_raw: usize = spans
                .iter()
                .filter_map(|span| match span {
                    StreamSpan::Passthrough { range, .. } => Some(range),
                    StreamSpan::Decode { .. } => None,
                })
                .flat_map(|range| blocks[range.clone()].iter())
                .map(|&(_, m)| m.block_len as usize)
                .sum();
            let is_single_block_stream = stream_out_blocks == 1;
            wave_blocks += stream_out_blocks;
            wave_raw_bytes += stream_raw;
            wave.push(WaveTask::StreamTask {
                stream_idx,
                is_single_block_stream,
                spans,
                blocks,
            });
            if inner_workers <= 1
                || wave_blocks >= PARALLEL_BLOCK_WAVE
                || wave_raw_bytes >= WAVE_RAW_BYTES_CAP
            {
                flush_compact_wave(
                    path,
                    &mut wave,
                    inputs,
                    &dict_remaps,
                    &kf_caches,
                    &mut out,
                    &mut acc,
                    &mut bounds,
                    &mut remaps,
                    &mut has_passthrough,
                    &mut tracker,
                    block_cap,
                    row_bits,
                    &snap,
                    opts,
                    seg_dict.as_ref(),
                    inner_workers,
                    #[cfg(test)]
                    &mut stats,
                )?;
                wave_blocks = 0;
                wave_raw_bytes = 0;
            }
        }
    }

    if !wave.is_empty() {
        flush_compact_wave(
            path,
            &mut wave,
            inputs,
            &dict_remaps,
            &kf_caches,
            &mut out,
            &mut acc,
            &mut bounds,
            &mut remaps,
            &mut has_passthrough,
            &mut tracker,
            block_cap,
            row_bits,
            &snap,
            opts,
            seg_dict.as_ref(),
            inner_workers,
            #[cfg(test)]
            &mut stats,
        )?;
    }

    if acc.blocks.is_empty() {
        drop(out);
        return Ok(None);
    }

    let any_passthrough = has_passthrough.iter().any(|&v| v);
    let indexes = if any_passthrough {
        let pt_new_bids: Vec<Vec<u32>> = remaps
            .iter()
            .map(|remap| {
                let mut bids: Vec<u32> = remap.iter().flatten().copied().collect();
                bids.sort_unstable();
                bids.dedup();
                bids
            })
            .collect();
        let (block_mgs, allow_mg) = build_block_mini_group_counts(&acc.blocks, row_bits);
        let pt = PassthroughState {
            inputs: Arc::clone(inputs),
            remaps: Arc::from(remaps),
            pt_new_bids: Arc::from(pt_new_bids),
            has_passthrough: Arc::from(has_passthrough),
            block_mgs,
            allow_mg,
        };
        write_passthrough_indexes_streaming(path, &mut out, &mut acc, opts, inner_workers, &pt)?
    } else {
        write_fresh_indexes_streaming(path, &mut out, &mut acc, opts, inner_workers)?
    };
    let (file, summary) = finish_segment_file_staged(out, &acc, &bounds, opts, indexes)?;
    trim_msd_sort_scratch();
    let staged = StagedSegment::new(
        file,
        tmp_path,
        path.to_path_buf(),
        tmp_guard,
        opts.sync_file,
        opts.sync_parent_dir,
        summary,
    );
    #[cfg(test)]
    {
        Ok(Some((staged, stats)))
    }
    #[cfg(not(test))]
    {
        Ok(Some(staged))
    }
}

fn retain_tail<T>(vec: &mut Vec<T>, start: usize, mut keep: impl FnMut(&T) -> bool) {
    let mut write = start;
    for read in start..vec.len() {
        if keep(&vec[read]) {
            if write != read {
                vec.swap(write, read);
            }
            write += 1;
        }
    }
    vec.truncate(write);
}

fn merge_two_sorted_u32_runs(left: &[u32], right: &[u32], out: &mut Vec<u32>) {
    if left.is_empty() {
        out.extend_from_slice(right);
        return;
    }
    if right.is_empty() {
        out.extend_from_slice(left);
        return;
    }
    out.reserve(left.len() + right.len());
    if left[left.len() - 1] < right[0] {
        out.extend_from_slice(left);
        out.extend_from_slice(right);
        return;
    }
    if right[right.len() - 1] < left[0] {
        out.extend_from_slice(right);
        out.extend_from_slice(left);
        return;
    }
    let (mut li, mut ri) = (0usize, 0usize);
    let mut last = u32::MAX;
    while li < left.len() && ri < right.len() {
        let pick = if left[li] <= right[ri] {
            let val = left[li];
            li += 1;
            val
        } else {
            let val = right[ri];
            ri += 1;
            val
        };
        if out.is_empty() || pick != last {
            out.push(pick);
            last = pick;
        }
    }
    for &val in &left[li..] {
        if out.is_empty() || val != last {
            out.push(val);
            last = val;
        }
    }
    for &val in &right[ri..] {
        if out.is_empty() || val != last {
            out.push(val);
            last = val;
        }
    }
}

fn try_merge_disjoint_u32_runs(runs: &[MergeRun], out: &mut Vec<u32>) -> bool {
    if runs.len() > 16 {
        return false;
    }
    let mut order = [(0u32, 0usize); 16];
    let mut non_empty = 0usize;
    for (idx, run) in runs.iter().enumerate() {
        if let Some(&first) = run.ids.first() {
            order[non_empty] = (first, idx);
            non_empty += 1;
        }
    }
    if non_empty == 0 {
        return true;
    }
    if non_empty == 1 {
        out.extend_from_slice(&runs[order[0].1].ids);
        return true;
    }
    for i in 1..non_empty {
        let item = order[i];
        let mut j = i;
        while j > 0 && order[j - 1].0 > item.0 {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = item;
    }
    let disjoint = order[..non_empty].windows(2).all(|w| {
        let prev = &runs[w[0].1].ids;
        let next = &runs[w[1].1].ids;
        prev[prev.len() - 1] < next[0]
    });
    if !disjoint {
        return false;
    }
    let total: usize = order[..non_empty]
        .iter()
        .map(|&(_, idx)| runs[idx].ids.len())
        .sum();
    out.reserve(total);
    for &(_, idx) in &order[..non_empty] {
        out.extend_from_slice(&runs[idx].ids);
    }
    true
}

fn merge_sorted_u32_runs(runs: &[MergeRun], scratch: &mut MergeRunsScratch, out: &mut Vec<u32>) {
    out.clear();
    if runs.is_empty() {
        return;
    }
    if runs.len() == 1 {
        out.extend_from_slice(&runs[0].ids);
        return;
    }
    if runs.len() == 2 {
        merge_two_sorted_u32_runs(&runs[0].ids, &runs[1].ids, out);
        return;
    }
    if try_merge_disjoint_u32_runs(runs, out) {
        return;
    }

    let total: usize = runs.iter().map(|r| r.ids.len()).sum();
    out.reserve(total);
    if runs.len() <= 4 {
        let mut cursors = [0usize; 4];
        let mut last = u32::MAX;
        loop {
            let mut best_val = u32::MAX;
            let mut found = false;
            for (idx, run) in runs.iter().enumerate() {
                if let Some(&val) = run.ids.get(cursors[idx])
                    && (!found || val < best_val)
                {
                    best_val = val;
                    found = true;
                }
            }
            if !found {
                break;
            }
            for (idx, run) in runs.iter().enumerate() {
                while run.ids.get(cursors[idx]) == Some(&best_val) {
                    cursors[idx] += 1;
                }
            }
            if out.is_empty() || best_val != last {
                out.push(best_val);
                last = best_val;
            }
        }
        return;
    }

    scratch.cursors.clear();
    scratch.cursors.resize(runs.len(), 0);
    scratch.heap.clear();
    for (idx, run) in runs.iter().enumerate() {
        if let Some(&first) = run.ids.first() {
            scratch
                .heap
                .push(Reverse((first, u32::try_from(idx).unwrap_or(u32::MAX))));
            scratch.cursors[idx] = 1;
        }
    }
    let mut last = u32::MAX;
    while let Some(Reverse((val, run_idx_u32))) = scratch.heap.pop() {
        if out.is_empty() || val != last {
            out.push(val);
            last = val;
        }
        let run_idx = run_idx_u32 as usize;
        let pos = scratch.cursors[run_idx];
        if let Some(&next_val) = runs[run_idx].ids.get(pos) {
            scratch.cursors[run_idx] = pos + 1;
            scratch.heap.push(Reverse((next_val, run_idx_u32)));
        }
    }
}

fn demote_ids_shifted(src: &[u32], shift: u8, out: &mut Vec<u32>) {
    out.clear();
    for &id in src {
        let shifted = id >> shift;
        if out.last() != Some(&shifted) {
            out.push(shifted);
        }
    }
}

#[inline]
const fn is_universal_df(block_df: usize, out_total_blocks: usize) -> bool {
    out_total_blocks >= MULTIGRAN_MIN_BLOCKS
        && block_df.saturating_mul(UNIVERSAL_DF_DEN)
            >= out_total_blocks.saturating_mul(UNIVERSAL_DF_NUM)
}

#[inline]
const fn multigran_budget_allows(
    saved_raw: usize,
    seen_fts_raw: usize,
    spent_raw: usize,
    extra_cost: usize,
) -> bool {
    let saved_budget = saved_raw.saturating_mul(MULTIGRAN_BUDGET_NUM) / MULTIGRAN_BUDGET_DEN;
    let bounded_cap = seen_fts_raw / 50;
    let budget = if saved_budget > bounded_cap {
        saved_budget
    } else {
        bounded_cap
    };
    spent_raw.saturating_add(extra_cost) <= budget
}

#[inline]
fn try_multigran_budget_spend(
    candidate_ids: &[u32],
    block_ids: &[u32],
    saved_universal_raw: usize,
    seen_fts_raw: usize,
    spent_promoted_raw: &mut usize,
) -> bool {
    let block_bytes = delta_uvarint_byte_len(block_ids);
    let cand_bytes = delta_uvarint_byte_len(candidate_ids);
    let cost = cand_bytes.saturating_sub(block_bytes).max(1);
    if multigran_budget_allows(saved_universal_raw, seen_fts_raw, *spent_promoted_raw, cost) {
        *spent_promoted_raw += cost;
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_mg_or_block_term(
    min_key: u64,
    out_total_blocks: usize,
    block_mgs: &[u8],
    allow_mg: bool,
    mg_ids: &[u32],
    block_ids: &[u32],
    saved_universal_raw: &mut usize,
    seen_fts_raw: &mut usize,
    spent_promoted_raw: &mut usize,
    page_builder: &mut RawPostingPageBuilder,
    bloom_sink: &mut impl FnMut(u64),
) {
    let block_bytes = delta_uvarint_byte_len(block_ids);
    *seen_fts_raw = seen_fts_raw.saturating_add(block_bytes);
    if is_universal_df(block_ids.len(), out_total_blocks) {
        *saved_universal_raw = saved_universal_raw.saturating_add(block_bytes);
        page_builder.push_ids(min_key, PostingGranularity::Universal, &[]);
    } else if allow_mg
        && out_total_blocks >= MULTIGRAN_MIN_BLOCKS
        && mg_ids.len() < active_mini_groups(block_ids, block_mgs) / 2
        && try_multigran_budget_spend(
            mg_ids,
            block_ids,
            *saved_universal_raw,
            *seen_fts_raw,
            spent_promoted_raw,
        )
    {
        page_builder.push_ids(min_key, PostingGranularity::MiniGroup16, mg_ids);
    } else {
        page_builder.push_ids(min_key, PostingGranularity::Block, block_ids);
    }
    bloom_sink(min_key);
}

#[allow(clippy::too_many_arguments)]
fn emit_merged_all_row_term(
    min_key: u64,
    row_bits: u8,
    out_total_blocks: usize,
    block_mgs: &[u8],
    allow_mg: bool,
    active_runs: &mut [MergeRun],
    merge_scratch: &mut MergeRunsScratch,
    merged_ids: &mut Vec<u32>,
    block_scratch: &mut Vec<u32>,
    saved_universal_raw: &mut usize,
    seen_fts_raw: &mut usize,
    spent_promoted_raw: &mut usize,
    page_builder: &mut RawPostingPageBuilder,
    bloom_sink: &mut impl FnMut(u64),
) {
    if active_runs.len() == 1
        && active_runs[0].ids.len() <= FTS_ROW_LEVEL_MAX
        && !is_universal_df(active_runs[0].ids.len(), out_total_blocks)
    {
        *seen_fts_raw = seen_fts_raw.saturating_add(delta_uvarint_byte_len(&active_runs[0].ids));
        page_builder.push_ids(min_key, PostingGranularity::Row, &active_runs[0].ids);
        bloom_sink(min_key);
        return;
    }
    merge_sorted_u32_runs(active_runs, merge_scratch, merged_ids);
    if merged_ids.len() <= FTS_ROW_LEVEL_MAX && !is_universal_df(merged_ids.len(), out_total_blocks)
    {
        *seen_fts_raw = seen_fts_raw.saturating_add(delta_uvarint_byte_len(merged_ids));
        page_builder.push_ids(min_key, PostingGranularity::Row, merged_ids);
        bloom_sink(min_key);
        return;
    }
    demote_ids_shifted(merged_ids, row_bits, block_scratch);
    let block_bytes = delta_uvarint_byte_len(block_scratch);
    if is_universal_df(block_scratch.len(), out_total_blocks) {
        *saved_universal_raw = saved_universal_raw.saturating_add(block_bytes);
        *seen_fts_raw = seen_fts_raw.saturating_add(block_bytes);
        page_builder.push_ids(min_key, PostingGranularity::Universal, &[]);
        bloom_sink(min_key);
        return;
    }
    let unconditional_row = merged_ids.len() <= FTS_ROW_LEVEL_MAX
        || (merged_ids.len() <= FTS_PROMOTE_ROW_MAX
            && merged_ids.len() <= block_scratch.len().saturating_mul(2));
    if unconditional_row {
        *seen_fts_raw = seen_fts_raw.saturating_add(delta_uvarint_byte_len(merged_ids));
        page_builder.push_ids(min_key, PostingGranularity::Row, merged_ids);
        bloom_sink(min_key);
        return;
    }
    let promoted_row = merged_ids.len() <= FTS_PROMOTE_ROW_MAX
        && out_total_blocks >= MULTIGRAN_MIN_BLOCKS
        && try_multigran_budget_spend(
            merged_ids,
            block_scratch,
            *saved_universal_raw,
            seen_fts_raw.saturating_add(block_bytes),
            spent_promoted_raw,
        );
    if promoted_row {
        *seen_fts_raw = seen_fts_raw.saturating_add(block_bytes);
        page_builder.push_ids(min_key, PostingGranularity::Row, merged_ids);
        bloom_sink(min_key);
        return;
    }
    if allow_mg && row_bits > MINI_GROUP_BITS {
        let mini_shift = row_bits - MINI_GROUP_BITS;
        for id in merged_ids.iter_mut() {
            *id >>= mini_shift;
        }
        merged_ids.dedup();
        emit_mg_or_block_term(
            min_key,
            out_total_blocks,
            block_mgs,
            allow_mg,
            merged_ids,
            block_scratch,
            saved_universal_raw,
            seen_fts_raw,
            spent_promoted_raw,
            page_builder,
            bloom_sink,
        );
        return;
    }
    *seen_fts_raw = seen_fts_raw.saturating_add(block_bytes);
    page_builder.push_ids(min_key, PostingGranularity::Block, block_scratch);
    bloom_sink(min_key);
}

#[allow(clippy::too_many_arguments)]
fn emit_merged_adaptive_term(
    min_key: u64,
    row_bits: u8,
    out_total_blocks: usize,
    block_mgs: &[u8],
    allow_mg: bool,
    active_runs: &mut [MergeRun],
    merge_scratch: &mut MergeRunsScratch,
    merged_ids: &mut Vec<u32>,
    block_scratch: &mut Vec<u32>,
    saved_universal_raw: &mut usize,
    seen_fts_raw: &mut usize,
    spent_promoted_raw: &mut usize,
    page_builder: &mut RawPostingPageBuilder,
    bloom_sink: &mut impl FnMut(u64),
) {
    if active_runs
        .iter()
        .all(|r| r.granularity == PostingGranularity::Row)
    {
        emit_merged_all_row_term(
            min_key,
            row_bits,
            out_total_blocks,
            block_mgs,
            allow_mg,
            active_runs,
            merge_scratch,
            merged_ids,
            block_scratch,
            saved_universal_raw,
            seen_fts_raw,
            spent_promoted_raw,
            page_builder,
            bloom_sink,
        );
        return;
    }

    let all_mg_or_row = active_runs.iter().all(|r| {
        matches!(
            r.granularity,
            PostingGranularity::Row | PostingGranularity::MiniGroup16
        )
    });
    if allow_mg && all_mg_or_row && row_bits > MINI_GROUP_BITS {
        let mini_shift = row_bits - MINI_GROUP_BITS;
        for run in active_runs.iter_mut() {
            if run.granularity == PostingGranularity::Row {
                for id in &mut run.ids {
                    *id >>= mini_shift;
                }
                run.ids.dedup();
                run.granularity = PostingGranularity::MiniGroup16;
            }
        }
        merge_sorted_u32_runs(active_runs, merge_scratch, merged_ids);
        demote_ids_shifted(merged_ids, MINI_GROUP_BITS, block_scratch);
        emit_mg_or_block_term(
            min_key,
            out_total_blocks,
            block_mgs,
            allow_mg,
            merged_ids,
            block_scratch,
            saved_universal_raw,
            seen_fts_raw,
            spent_promoted_raw,
            page_builder,
            bloom_sink,
        );
        return;
    }

    for run in active_runs.iter_mut() {
        let shift = match run.granularity {
            PostingGranularity::Row => Some(row_bits),
            PostingGranularity::MiniGroup16 => Some(MINI_GROUP_BITS),
            PostingGranularity::Block | PostingGranularity::Universal => None,
        };
        if let Some(s) = shift {
            for id in &mut run.ids {
                *id >>= s;
            }
            run.ids.dedup();
            run.granularity = PostingGranularity::Block;
        }
    }
    merge_sorted_u32_runs(active_runs, merge_scratch, merged_ids);
    let block_bytes = delta_uvarint_byte_len(merged_ids);
    *seen_fts_raw = seen_fts_raw.saturating_add(block_bytes);
    if is_universal_df(merged_ids.len(), out_total_blocks) {
        *saved_universal_raw = saved_universal_raw.saturating_add(block_bytes);
        page_builder.push_ids(min_key, PostingGranularity::Universal, &[]);
    } else {
        page_builder.push_ids(min_key, PostingGranularity::Block, merged_ids);
    }
    bloom_sink(min_key);
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn merge_posting_range_core(
    path: &Path,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    out_total_blocks: usize,
    fresh: Option<&SortedPostingBuckets>,
    passthrough: &PassthroughState,
    lo: u64,
    hi_excl: Option<u64>,
    zstd_level: i32,
    compress_workers: usize,
    mut key_sink: impl FnMut(u64, PostingGranularity, u64),
    mut emit_batch: impl FnMut(Vec<(u64, PostingPageMeta, Vec<u8>)>) -> Result<(), SegmentError>,
) -> Result<(), SegmentError> {
    let row_mask = (1u32 << row_bits) - 1;
    let mut fresh_cursor = fresh.map(|b| FreshPostingCursor::new_range(b, lo, hi_excl));
    let mut pt_cursors: Vec<PassthroughPostingCursor<'_>> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        if let Some(cursor) = PassthroughPostingCursor::open_range(
            path,
            &input.reader,
            kind,
            &passthrough.remaps[r_idx],
            &passthrough.pt_new_bids[r_idx],
            lo,
            hi_excl,
        )? {
            pt_cursors.push(cursor);
        }
    }

    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    if let Some(fc) = &fresh_cursor
        && let Some((key, _, _)) = fc.current()
    {
        heap.push(Reverse((key, 0)));
    }
    for (idx, cursor) in pt_cursors.iter().enumerate() {
        if let Some(key) = cursor.current_key() {
            heap.push(Reverse((key, idx + 1)));
        }
    }
    if heap.is_empty() {
        return Ok(());
    }

    let mut page_builder = RawPostingPageBuilder::new();
    let mut pending_raw_pages: Vec<RawCompactPostingPage> =
        Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);
    let mut popped_sources: Vec<usize> = Vec::with_capacity(pt_cursors.len() + 1);
    let mut active_runs: Vec<MergeRun> = Vec::new();
    let mut spare_bufs: Vec<Vec<u32>> = Vec::new();
    let mut merge_scratch = MergeRunsScratch::default();
    let mut merged_ids: Vec<u32> = Vec::new();
    let mut block_scratch: Vec<u32> = Vec::new();
    let mut saved_universal_raw = 0usize;
    let mut seen_fts_raw = 0usize;
    let mut spent_promoted_raw = 0usize;

    while let Some(&Reverse((min_key, _))) = heap.peek() {
        popped_sources.clear();
        while let Some(&Reverse((k, src))) = heap.peek() {
            if k != min_key {
                break;
            }
            let _ = heap.pop();
            popped_sources.push(src);
        }

        let has_fresh = popped_sources.contains(&0);
        let fresh_passthrough_ok = has_fresh
            && popped_sources.len() == 1
            && fresh_cursor
                .as_ref()
                .and_then(FreshPostingCursor::current)
                .is_some_and(|(_, granularity, bytes)| {
                    !adaptive
                        || (granularity == PostingGranularity::Row
                            && bytes.len() <= FTS_ROW_LEVEL_MAX
                            && !is_universal_df(bytes.len(), out_total_blocks))
                });
        if fresh_passthrough_ok {
            if let Some(fc) = &mut fresh_cursor {
                if let Some((key, granularity, bytes)) = fc.current() {
                    if adaptive {
                        seen_fts_raw = seen_fts_raw.saturating_add(bytes.len());
                    }
                    page_builder.push_raw_bytes(key, granularity, bytes);
                    let doc_count = if kind == PostingSectionKind::Senders
                        && granularity == PostingGranularity::Row
                    {
                        count_delta_u32_fast(bytes)
                    } else {
                        0
                    };
                    key_sink(key, granularity, doc_count);
                }
                fc.advance();
                if let Some((next_k, _, _)) = fc.current() {
                    heap.push(Reverse((next_k, 0)));
                }
            }
        } else {
            for run in active_runs.drain(..) {
                spare_bufs.push(run.ids);
            }
            for &src in &popped_sources {
                if src == 0 {
                    continue;
                }
                let pt = &mut pt_cursors[src - 1];
                let mut buf = spare_bufs.pop().unwrap_or_default();
                if let Some(granularity) = pt.remap_current_into(row_bits, row_mask, &mut buf)
                    && !buf.is_empty()
                {
                    active_runs.push(MergeRun {
                        granularity,
                        ids: buf,
                    });
                } else {
                    spare_bufs.push(buf);
                }
                pt.advance()?;
                if let Some(next_k) = pt.current_key() {
                    heap.push(Reverse((next_k, src)));
                }
            }

            if has_fresh && let Some(fc) = &mut fresh_cursor {
                if !adaptive && active_runs.is_empty() {
                    if let Some((key, granularity, bytes)) = fc.current() {
                        page_builder.push_raw_bytes(key, granularity, bytes);
                        let doc_count = if kind == PostingSectionKind::Senders
                            && granularity == PostingGranularity::Row
                        {
                            count_delta_u32_fast(bytes)
                        } else {
                            0
                        };
                        key_sink(key, granularity, doc_count);
                    }
                    fc.advance();
                    if let Some((next_k, _, _)) = fc.current() {
                        heap.push(Reverse((next_k, 0)));
                    }
                    if page_builder.len() >= POSTING_PAGE_KEYS {
                        if let Some(raw) = page_builder.finish_raw_page() {
                            pending_raw_pages.push(raw);
                        }
                        if pending_raw_pages.len() >= STREAM_MERGE_PAGE_BATCH {
                            let batch = compress_raw_posting_pages_batch(
                                std::mem::take(&mut pending_raw_pages),
                                zstd_level,
                                compress_workers,
                            )
                            .map_err(|err| pool_err(path, err))?;
                            emit_batch(batch)?;
                        }
                    }
                    continue;
                }
                if let Some((_, granularity, bytes)) = fc.current() {
                    let mut buf = spare_bufs.pop().unwrap_or_default();
                    buf.clear();
                    DeltaIds::new(bytes).decode_into(&mut buf);
                    if buf.is_empty() {
                        spare_bufs.push(buf);
                    } else {
                        active_runs.push(MergeRun {
                            granularity,
                            ids: buf,
                        });
                    }
                }
                fc.advance();
                if let Some((next_k, _, _)) = fc.current() {
                    heap.push(Reverse((next_k, 0)));
                }
            }

            if active_runs.is_empty() {
                continue;
            }
            if adaptive {
                let mut fts_sink = |k| key_sink(k, PostingGranularity::Block, 0);
                emit_merged_adaptive_term(
                    min_key,
                    row_bits,
                    out_total_blocks,
                    &passthrough.block_mgs,
                    passthrough.allow_mg,
                    &mut active_runs,
                    &mut merge_scratch,
                    &mut merged_ids,
                    &mut block_scratch,
                    &mut saved_universal_raw,
                    &mut seen_fts_raw,
                    &mut spent_promoted_raw,
                    &mut page_builder,
                    &mut fts_sink,
                );
            } else if active_runs.len() == 1 {
                let run = &active_runs[0];
                page_builder.push_ids(min_key, run.granularity, &run.ids);
                key_sink(min_key, run.granularity, run.ids.len() as u64);
            } else {
                let all_row = active_runs
                    .iter()
                    .all(|r| r.granularity == PostingGranularity::Row);
                let out_granularity = if all_row {
                    PostingGranularity::Row
                } else {
                    for run in &mut active_runs {
                        if run.granularity == PostingGranularity::Row {
                            for id in &mut run.ids {
                                *id >>= row_bits;
                            }
                            run.ids.dedup();
                            run.granularity = PostingGranularity::Block;
                        }
                    }
                    PostingGranularity::Block
                };
                merge_sorted_u32_runs(&active_runs, &mut merge_scratch, &mut merged_ids);
                page_builder.push_ids(min_key, out_granularity, &merged_ids);
                key_sink(min_key, out_granularity, merged_ids.len() as u64);
            }
        }

        if page_builder.len() >= POSTING_PAGE_KEYS {
            if let Some(raw) = page_builder.finish_raw_page() {
                pending_raw_pages.push(raw);
            }
            if pending_raw_pages.len() >= STREAM_MERGE_PAGE_BATCH {
                let batch = compress_raw_posting_pages_batch(
                    std::mem::take(&mut pending_raw_pages),
                    zstd_level,
                    compress_workers,
                )
                .map_err(|err| pool_err(path, err))?;
                emit_batch(batch)?;
            }
        }
    }

    if !page_builder.is_empty()
        && let Some(raw) = page_builder.finish_raw_page()
    {
        pending_raw_pages.push(raw);
    }
    if !pending_raw_pages.is_empty() {
        let batch =
            compress_raw_posting_pages_batch(pending_raw_pages, zstd_level, compress_workers)
                .map_err(|err| pool_err(path, err))?;
        emit_batch(batch)?;
    }
    Ok(())
}

fn sample_posting_key_ranges(
    kind: PostingSectionKind,
    fresh: Option<&SortedPostingBuckets>,
    passthrough: &PassthroughState,
    inner_workers: usize,
) -> Result<Vec<(u64, Option<u64>)>, SegmentError> {
    let mut total_pages = match fresh {
        None => 0,
        Some(SortedPostingBuckets::Single(b)) => b.keys.len().div_ceil(POSTING_PAGE_KEYS),
        Some(SortedPostingBuckets::Partitioned(arr)) => arr
            .iter()
            .map(|b| b.keys.len())
            .sum::<usize>()
            .div_ceil(POSTING_PAGE_KEYS),
    };
    let mut samples: Vec<u64> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        let Some(dir) = input.reader.posting_dir(kind)? else {
            continue;
        };
        total_pages += dir.pages.len();
        if dir.first_keys.len() <= SPLIT_SAMPLE_MAX_PER_DIR {
            samples.extend_from_slice(&dir.first_keys);
        } else {
            let len = dir.first_keys.len();
            for i in 0..SPLIT_SAMPLE_MAX_PER_DIR {
                samples.push(dir.first_keys[i * len / SPLIT_SAMPLE_MAX_PER_DIR]);
            }
        }
    }
    if inner_workers <= 1 || total_pages < PARALLEL_MERGE_MIN_PAGES {
        return Ok(Vec::new());
    }
    match fresh {
        None => {}
        Some(SortedPostingBuckets::Single(b)) => {
            if !b.keys.is_empty() {
                let take = b.keys.len().min(64);
                for i in 0..take {
                    samples.push(b.keys[i * b.keys.len() / take]);
                }
            }
        }
        Some(SortedPostingBuckets::Partitioned(arr)) => {
            for b in arr.iter() {
                if let Some(&first) = b.keys.first() {
                    samples.push(first);
                    if b.keys.len() > POSTING_PAGE_KEYS * 4 {
                        let extra = (b.keys.len() / (POSTING_PAGE_KEYS * 4)).min(16);
                        for i in 1..extra {
                            samples.push(b.keys[i * b.keys.len() / extra]);
                        }
                    }
                }
            }
        }
    }

    samples.sort_unstable();
    samples.dedup();
    let target_ranges = (inner_workers * 4).min(samples.len());
    if target_ranges <= 1 {
        return Ok(Vec::new());
    }
    let mut splits = Vec::with_capacity(target_ranges - 1);
    for i in 1..target_ranges {
        let key = samples[i * samples.len() / target_ranges];
        if key > 0 {
            splits.push(key);
        }
    }
    splits.dedup();
    if splits.is_empty() {
        return Ok(Vec::new());
    }

    let mut ranges = Vec::with_capacity(splits.len() + 1);
    let mut prev = 0u64;
    for split in splits {
        ranges.push((prev, Some(split)));
        prev = split;
    }
    ranges.push((prev, None));
    Ok(ranges)
}

#[inline]
const fn posting_filter_key_fn(kind: PostingSectionKind) -> fn(u64) -> u64 {
    match kind {
        PostingSectionKind::Fts => canonical_fts_to_filter_hash,
        PostingSectionKind::Senders => canonical_sender_to_filter_hash,
        PostingSectionKind::Parents | PostingSectionKind::SeqMap => |k| k,
    }
}

type ParallelMergeResult = (Option<Fuse8>, Option<SenderTopKSummary>);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn stream_merged_posting_ranges_parallel(
    path: &Path,
    out: &mut HashedWriter,
    sec: &mut super::writer::StreamingSection,
    dir_builder: &mut PostingDirBuilder,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    out_total_blocks: usize,
    fresh: Option<&SortedPostingBuckets>,
    passthrough: &PassthroughState,
    ranges: &[(u64, Option<u64>)],
    zstd_level: i32,
    inner_workers: usize,
    min_fuse_keys: Option<usize>,
    bloom_target: &mut PostingBloomTarget<'_>,
) -> Result<ParallelMergeResult, SegmentError> {
    let path_arc: Arc<Path> = Arc::from(path);
    let bloom_kind = bloom_target.kind();
    let collect_keys = min_fuse_keys.is_some();
    let track_sender_topk = kind == PostingSectionKind::Senders;
    let mut key_chunks: Vec<Vec<u64>> = Vec::with_capacity(ranges.len());
    let mut total_keys = 0usize;
    let mut global_sender_topk =
        track_sender_topk.then(TopKTracker::<i64, TOPK_SUMMARY_SENDERS>::new);
    let mut sender_topk_valid = track_sender_topk;

    for range_chunk in ranges.chunks(inner_workers) {
        let chunk_ranges: Arc<[(u64, Option<u64>)]> = Arc::from(range_chunk);
        let chunk_len = chunk_ranges.len();
        let workers = chunk_len.min(inner_workers);
        let path_ref = Arc::clone(&path_arc);
        let pt_ref = passthrough.clone();
        let fresh_ref = fresh.cloned();

        let results = segment_pool()
            .run_collect(chunk_len, workers, move |idx| {
                let (lo, hi_excl) = chunk_ranges[idx];
                let mut encoded_pages = Vec::new();
                let mut keys = Vec::new();
                let mut local_bloom = LocalPostingBloom::new(bloom_kind);
                let mut local_topk =
                    track_sender_topk.then(TopKTracker::<i64, TOPK_SUMMARY_SENDERS>::new);
                let mut local_topk_valid = track_sender_topk;
                merge_posting_range_core(
                    &path_ref,
                    kind,
                    adaptive,
                    row_bits,
                    out_total_blocks,
                    fresh_ref.as_ref(),
                    &pt_ref,
                    lo,
                    hi_excl,
                    zstd_level,
                    1,
                    |k, gran, doc_count| {
                        local_bloom.insert(k);
                        if collect_keys {
                            keys.push(k);
                        }
                        if let Some(tracker) = local_topk.as_mut() {
                            if gran == PostingGranularity::Row {
                                tracker.push(unorder_u64_to_i64(k), doc_count);
                            } else {
                                local_topk_valid = false;
                            }
                        }
                    },
                    |batch| {
                        encoded_pages.extend(batch);
                        Ok(())
                    },
                )?;
                Ok::<RangeMergeOutput, SegmentError>(RangeMergeOutput {
                    encoded_pages,
                    keys,
                    bloom: local_bloom,
                    sender_topk: local_topk,
                    sender_topk_valid: local_topk_valid,
                })
            })
            .map_err(|err| pool_err(path, err))?;

        for res in results {
            let range_out = res?;
            for (first_key, meta, packed) in range_out.encoded_pages {
                out.write_section_chunk(sec, &packed)?;
                dir_builder
                    .push_page(first_key, meta, packed.len())
                    .map_err(|_| SegmentError::Corrupt {
                        path: path.to_path_buf(),
                        reason: "index section exceeds 4 GiB u32 limit",
                    })?;
            }
            range_out.bloom.merge_into(bloom_target);
            if collect_keys && !range_out.keys.is_empty() {
                total_keys += range_out.keys.len();
                key_chunks.push(range_out.keys);
            }
            if track_sender_topk {
                if !range_out.sender_topk_valid {
                    sender_topk_valid = false;
                } else if let (Some(dst), Some(src)) =
                    (global_sender_topk.as_mut(), range_out.sender_topk)
                {
                    dst.merge(src);
                }
            }
        }
    }

    let filter_fn = posting_filter_key_fn(kind);
    let fuse = min_fuse_keys
        .filter(|&min_k| total_keys > min_k)
        .and_then(|_| {
            let slices: Vec<&[u64]> = key_chunks.iter().map(Vec::as_slice).collect();
            Fuse8::build_unique_slices_mapped(&slices, filter_fn)
        });
    let sender_topk = if sender_topk_valid {
        global_sender_topk.map(TopKTracker::finish)
    } else {
        None
    };
    Ok((fuse, sender_topk))
}

#[allow(clippy::too_many_arguments)]
fn stream_merged_posting_section(
    path: &Path,
    out: &mut HashedWriter,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    out_total_blocks: usize,
    fresh: Option<&SortedPostingBuckets>,
    passthrough: &PassthroughState,
    zstd_level: i32,
    inner_workers: usize,
    min_fuse_keys: Option<usize>,
    mut bloom_target: PostingBloomTarget<'_>,
) -> Result<StreamedMergedPosting, SegmentError> {
    let mut sec = out.begin_section();
    let mut dir_builder = PostingDirBuilder::default();
    let ranges = sample_posting_key_ranges(kind, fresh, passthrough, inner_workers)?;

    let (fuse, sender_topk) = if ranges.len() <= 1 {
        let collect_keys = min_fuse_keys.is_some();
        let track_sender_topk = kind == PostingSectionKind::Senders;
        let mut keys = Vec::new();
        let mut tracker = track_sender_topk.then(TopKTracker::<i64, TOPK_SUMMARY_SENDERS>::new);
        let mut topk_valid = track_sender_topk;
        merge_posting_range_core(
            path,
            kind,
            adaptive,
            row_bits,
            out_total_blocks,
            fresh,
            passthrough,
            0,
            None,
            zstd_level,
            inner_workers,
            |k, gran, doc_count| {
                bloom_target.insert(k);
                if collect_keys {
                    keys.push(k);
                }
                if let Some(t) = tracker.as_mut() {
                    if gran == PostingGranularity::Row {
                        t.push(unorder_u64_to_i64(k), doc_count);
                    } else {
                        topk_valid = false;
                    }
                }
            },
            |batch| {
                for (first_key, meta, packed) in batch {
                    out.write_section_chunk(&mut sec, &packed)?;
                    dir_builder
                        .push_page(first_key, meta, packed.len())
                        .map_err(|_| SegmentError::Corrupt {
                            path: path.to_path_buf(),
                            reason: "index section exceeds 4 GiB u32 limit",
                        })?;
                }
                Ok(())
            },
        )?;
        let filter_fn = posting_filter_key_fn(kind);
        let fuse = min_fuse_keys
            .filter(|&min_k| keys.len() > min_k)
            .and_then(|_| Fuse8::build_unique_slices_mapped(&[&keys], filter_fn));
        let topk = if topk_valid {
            tracker.map(TopKTracker::finish)
        } else {
            None
        };
        (fuse, topk)
    } else {
        stream_merged_posting_ranges_parallel(
            path,
            out,
            &mut sec,
            &mut dir_builder,
            kind,
            adaptive,
            row_bits,
            out_total_blocks,
            fresh,
            passthrough,
            &ranges,
            zstd_level,
            inner_workers,
            min_fuse_keys,
            &mut bloom_target,
        )?
    };
    Ok(StreamedMergedPosting {
        section: HashedWriter::finish_section(sec),
        dir: dir_builder.finish(),
        fuse,
        sender_topk,
    })
}

#[allow(clippy::too_many_lines)]
fn stream_merged_ingested_section(
    path: &Path,
    out: &mut HashedWriter,
    row_bits: u8,
    fresh: Option<SortedIngestedBuckets>,
    passthrough: &PassthroughState,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<StreamedIngestedSection, SegmentError> {
    let mut sec = out.begin_section();
    let mut fresh_cursor = fresh.map(FreshIngestedCursor::new);
    let mut pt_cursors: Vec<PassthroughIngestedCursor<'_>> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        if let Some(cursor) = PassthroughIngestedCursor::open(
            path,
            &input.reader,
            &passthrough.remaps[r_idx],
            row_bits,
        )? {
            pt_cursors.push(cursor);
        }
    }

    let mut heap: BinaryHeap<Reverse<(i64, u32, usize)>> = BinaryHeap::new();
    if let Some(fc) = &fresh_cursor
        && let Some((ts, doc)) = fc.current()
    {
        heap.push(Reverse((ts, doc, 0)));
    }
    for (idx, cursor) in pt_cursors.iter().enumerate() {
        if let Some((ts, doc)) = cursor.current {
            heap.push(Reverse((ts, doc, idx + 1)));
        }
    }
    if heap.is_empty() {
        return Ok(StreamedIngestedSection {
            section: HashedWriter::finish_section(sec),
            dir: Vec::new(),
            bloom: None,
            has_fine: false,
            has_coarse: false,
        });
    }

    let mut bloom_builder = IngestedBloomBuilder::default();
    let mut dir_builder = IngestedDirBuilder::default();
    let mut page_rows: Vec<(i64, u32)> = Vec::with_capacity(INGESTED_PAGE_ROWS);
    let mut pending_raw: Vec<(i64, i64, Vec<u8>)> = Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);

    let mut push_row = |ts: i64, doc: u32| -> Result<(), SegmentError> {
        bloom_builder.push_sorted(ts);
        page_rows.push((ts, doc));
        if page_rows.len() >= INGESTED_PAGE_ROWS {
            if let Some(raw) = build_raw_ingested_page(&page_rows) {
                pending_raw.push(raw);
            }
            page_rows.clear();
            if pending_raw.len() >= STREAM_MERGE_PAGE_BATCH {
                let batch = compress_raw_ingested_pages_batch(
                    std::mem::take(&mut pending_raw),
                    zstd_level,
                    inner_workers,
                )
                .map_err(|err| pool_err(path, err))?;
                for (meta, packed) in batch {
                    out.write_section_chunk(&mut sec, &packed)?;
                    dir_builder.push_page(meta, packed.len()).map_err(|_| {
                        SegmentError::Corrupt {
                            path: path.to_path_buf(),
                            reason: "index section exceeds 4 GiB u32 limit",
                        }
                    })?;
                }
            }
        }
        Ok(())
    };

    while let Some(Reverse((ts, doc, src))) = heap.pop() {
        push_row(ts, doc)?;
        let next_other_ts = heap.peek().map(|&Reverse((t, _, _))| t);
        if src == 0 {
            if let Some(fc) = &mut fresh_cursor {
                fc.advance();
                fc.drain_strictly_before(next_other_ts, &mut push_row)?;
                if let Some((next_ts, next_doc)) = fc.current() {
                    heap.push(Reverse((next_ts, next_doc, 0)));
                }
            }
        } else {
            let pt = &mut pt_cursors[src - 1];
            pt.drain_strictly_before(next_other_ts, &mut push_row)?;
            if let Some((next_ts, next_doc)) = pt.current {
                heap.push(Reverse((next_ts, next_doc, src)));
            }
        }
    }

    if !page_rows.is_empty()
        && let Some(raw) = build_raw_ingested_page(&page_rows)
    {
        pending_raw.push(raw);
    }
    if !pending_raw.is_empty() {
        let batch = compress_raw_ingested_pages_batch(pending_raw, zstd_level, inner_workers)
            .map_err(|err| pool_err(path, err))?;
        for (meta, packed) in batch {
            out.write_section_chunk(&mut sec, &packed)?;
            dir_builder
                .push_page(meta, packed.len())
                .map_err(|_| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "index section exceeds 4 GiB u32 limit",
                })?;
        }
    }
    let (bloom, has_fine, has_coarse) = bloom_builder.finish();
    Ok(StreamedIngestedSection {
        section: HashedWriter::finish_section(sec),
        dir: dir_builder.finish(),
        bloom,
        has_fine,
        has_coarse,
    })
}

/// Processes, streams directly to `out`, and frees each passthrough-merged index section one at a
/// time in exact file order (`overlays -> fts -> senders -> parents -> seq_map -> ingested`).
#[allow(clippy::too_many_lines)]
fn write_passthrough_indexes_streaming(
    path: &Path,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
    pt: &PassthroughState,
) -> Result<StreamedIndexes, SegmentError> {
    let zstd_level = opts.zstd_level;
    let row_bits = acc.row_bits;
    let out_total_blocks = acc.blocks.len();

    acc.flush_active_stream_overlays();
    let overlays_bytes = build_overlays_section(&acc.finished_overlays, zstd_level);
    acc.finished_overlays = Vec::new();
    let overlays = out.write_section(&overlays_bytes)?;
    drop(overlays_bytes);

    acc.fts_bloom = Bloom4096::default();
    acc.sender_bloom = Bloom2048::default();
    acc.parent_bloom = Bloom2048::default();

    let (fts, fts_dir, fts_fuse) = if opts.index.fts_enabled {
        let fts_sorted = sort_fts_postings_multigran(
            path,
            &mut acc.fts_row_pairs,
            &mut acc.fts_mg_pairs,
            &mut acc.fts_heavy_pairs,
            row_bits,
            None,
            Arc::clone(&pt.block_mgs),
            pt.allow_mg,
            inner_workers,
        )?;
        let merged = stream_merged_posting_section(
            path,
            out,
            PostingSectionKind::Fts,
            true,
            row_bits,
            out_total_blocks,
            fts_sorted.as_ref(),
            pt,
            zstd_level,
            inner_workers,
            Some(FUSE8_FTS_MIN_KEYS),
            PostingBloomTarget::Fts4096(&mut acc.fts_bloom),
        )?;
        (merged.section, merged.dir, merged.fuse)
    } else {
        (out.write_section(&[])?, Vec::new(), None)
    };

    let (senders, senders_dir, sender_fuse, has_sender_topk, top_senders, sender_tail_max) =
        if opts.index.sender_enabled {
            let (sender_sorted, _) =
                sort_canonical_sender_postings_soa(path, &mut acc.sender_pairs, inner_workers)?;
            let merged = stream_merged_posting_section(
                path,
                out,
                PostingSectionKind::Senders,
                false,
                row_bits,
                out_total_blocks,
                sender_sorted.as_ref(),
                pt,
                zstd_level,
                inner_workers,
                Some(FUSE8_SENDER_MIN_KEYS),
                PostingBloomTarget::Sender2048(&mut acc.sender_bloom),
            )?;
            let (has_topk, top, tail_max) = match merged.sender_topk {
                Some((top, tail_max)) => (true, top, tail_max),
                None => (false, Box::default(), 0),
            };
            (
                merged.section,
                merged.dir,
                merged.fuse,
                has_topk,
                top,
                tail_max,
            )
        } else {
            (
                out.write_section(&[])?,
                Vec::new(),
                None,
                false,
                Box::default(),
                0,
            )
        };

    let (parents, parents_dir, parent_fuse) = if acc.has_parents {
        let parent_sorted = sort_row_postings_soa(path, &mut acc.parent_pairs, inner_workers)?;
        let merged = stream_merged_posting_section(
            path,
            out,
            PostingSectionKind::Parents,
            false,
            row_bits,
            out_total_blocks,
            parent_sorted.as_ref(),
            pt,
            zstd_level,
            inner_workers,
            Some(FUSE8_PARENT_MIN_KEYS),
            PostingBloomTarget::Parent2048(&mut acc.parent_bloom),
        )?;
        (merged.section, merged.dir, merged.fuse)
    } else {
        (out.write_section(&[])?, Vec::new(), None)
    };

    let seq_sorted = sort_block_postings_soa(path, &mut acc.seq_pairs, inner_workers)?;
    let seq_merged = stream_merged_posting_section(
        path,
        out,
        PostingSectionKind::SeqMap,
        false,
        row_bits,
        out_total_blocks,
        seq_sorted.as_ref(),
        pt,
        zstd_level,
        inner_workers,
        None,
        PostingBloomTarget::None,
    )?;
    let (seq_map, seq_map_dir) = (seq_merged.section, seq_merged.dir);
    drop(seq_sorted);

    let ing_sorted = sort_ingested_soa(path, &mut acc.ingested_rows, inner_workers)?;
    let ingested = stream_merged_ingested_section(
        path,
        out,
        row_bits,
        ing_sorted,
        pt,
        zstd_level,
        inner_workers,
    )?;

    Ok(StreamedIndexes {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index: ingested.section,
        fts_dir,
        senders_dir,
        parents_dir,
        seq_map_dir,
        ingested_dir: ingested.dir,
        ingested_bloom: ingested.bloom,
        has_ingested_fine: ingested.has_fine,
        has_ingested_coarse: ingested.has_coarse,
        fts_fuse,
        sender_fuse,
        parent_fuse,
        has_sender_topk,
        top_senders,
        sender_tail_max,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroU64;

    use kernel::{Sequence, Timestamp};

    use super::*;

    fn mk_meta(
        block_id: u32,
        event_count: u32,
        earliest_at: i64,
        latest_at: i64,
        min_seq: u64,
        max_seq: u64,
    ) -> BlockMeta {
        BlockMeta {
            block_id,
            stream_idx: 0,
            file_offset: 0,
            block_len: 128,
            event_count,
            min_seq: Sequence::new(NonZeroU64::new(min_seq).unwrap()),
            max_seq: Sequence::new(NonZeroU64::new(max_seq).unwrap()),
            earliest_at: Timestamp::from_millis(earliest_at),
            latest_at: Timestamp::from_millis(latest_at),
            earliest_ingested_at: Timestamp::from_millis(earliest_at),
            latest_ingested_at: Timestamp::from_millis(latest_at),
            kind_mask: 1,
            has_parents: false,
            has_dedups: false,
            seq_sorted: true,
        }
    }

    fn mk_disjoint_blocks(spec: &[(usize, u32, u32)]) -> Vec<(usize, BlockMeta)> {
        let mut t = 1_000i64;
        let mut seq = 1u64;
        spec.iter()
            .map(|&(reader_idx, block_id, event_count)| {
                let earliest = t;
                let latest = t + i64::from(event_count);
                let min_s = seq;
                let max_s = seq + u64::from(event_count);
                t = latest + 10;
                seq = max_s + 10;
                (
                    reader_idx,
                    mk_meta(block_id, event_count, earliest, latest, min_s, max_s),
                )
            })
            .collect()
    }

    fn count_passthrough_blocks(spans: &[StreamSpan]) -> usize {
        spans
            .iter()
            .filter_map(|s| match s {
                StreamSpan::Passthrough { range, .. } => Some(range.len()),
                StreamSpan::Decode { .. } => None,
            })
            .sum()
    }

    fn verify_plan_invariants(
        blocks: &[(usize, BlockMeta)],
        spans: &[StreamSpan],
        block_cap: usize,
    ) {
        let total_events: usize = blocks.iter().map(|&(_, m)| m.event_count as usize).sum();
        let exact_blocks = total_events.div_ceil(block_cap);
        let mut covered = 0usize;
        let mut expected_bid = 0u32;
        let mut out_blocks = 0usize;
        for span in spans {
            match span {
                StreamSpan::Passthrough {
                    range,
                    base_block_id,
                } => {
                    assert_eq!(range.start, covered);
                    assert_eq!(*base_block_id, expected_bid);
                    let cnt = range.len();
                    covered = range.end;
                    expected_bid += u32::try_from(cnt).unwrap();
                    out_blocks += cnt;
                }
                StreamSpan::Decode {
                    range,
                    base_block_id,
                } => {
                    assert_eq!(range.start, covered);
                    assert_eq!(*base_block_id, expected_bid);
                    let ev: usize = blocks[range.clone()]
                        .iter()
                        .map(|&(_, m)| m.event_count as usize)
                        .sum();
                    let cnt = ev.div_ceil(block_cap);
                    covered = range.end;
                    expected_bid += u32::try_from(cnt).unwrap();
                    out_blocks += cnt;
                }
            }
        }
        assert_eq!(covered, blocks.len());
        assert_eq!(out_blocks, exact_blocks);
    }

    #[test]
    fn span_planner_enforces_zero_extra_blocks_across_multiway_partials() {
        let cap = 16usize;

        // Interior partial with r1 + r2 > cap -> 100% passthrough, 0 extra blocks.
        let blocks = mk_disjoint_blocks(&[
            (0, 0, 16),
            (0, 1, 16),
            (0, 2, 10),
            (1, 0, 16),
            (1, 1, 16),
            (1, 2, 12),
        ]);
        let (spans, out) =
            plan_stream_passthrough_spans(&blocks, &[true, true], &[None, None], cap, 0);
        verify_plan_invariants(&blocks, &spans, cap);
        assert_eq!(out, 6);
        assert_eq!(count_passthrough_blocks(&spans), 6);

        // Four-way merge with excess = 1 (remainders 10, 6, 12, 10; 10+6 <= 16 saves 1 block).
        let blocks_4w_ex1 = mk_disjoint_blocks(&[
            (0, 0, 16),
            (0, 1, 16),
            (0, 2, 10),
            (1, 0, 16),
            (1, 1, 6),
            (2, 0, 16),
            (2, 1, 16),
            (2, 2, 12),
            (3, 0, 16),
            (3, 1, 16),
            (3, 2, 10),
        ]);
        let (spans_ex1, _) =
            plan_stream_passthrough_spans(&blocks_4w_ex1, &[true; 4], &[None; 4], cap, 0);
        verify_plan_invariants(&blocks_4w_ex1, &spans_ex1, cap);
        assert!(count_passthrough_blocks(&spans_ex1) >= 8);

        // Four-way merge with excess = 2 (remainders 5, 5, 5, 5 -> coalesces pairs cheaply).
        let blocks_4w_ex2 = mk_disjoint_blocks(&[
            (0, 0, 16),
            (0, 1, 16),
            (0, 2, 5),
            (1, 0, 16),
            (1, 1, 5),
            (2, 0, 16),
            (2, 1, 16),
            (2, 2, 5),
            (3, 0, 16),
            (3, 1, 5),
        ]);
        let (spans_ex2, _) =
            plan_stream_passthrough_spans(&blocks_4w_ex2, &[true; 4], &[None; 4], cap, 0);
        verify_plan_invariants(&blocks_4w_ex2, &spans_ex2, cap);
        assert!(count_passthrough_blocks(&spans_ex2) >= 4);

        // Three fractional spans where no adjacent pair sums <= cap (10, 10, 10 -> 2-step merge).
        let blocks_two_step = mk_disjoint_blocks(&[
            (0, 0, 16),
            (0, 1, 10),
            (1, 0, 16),
            (1, 1, 10),
            (2, 0, 16),
            (2, 1, 10),
        ]);
        let (spans_two_step, out_two_step) =
            plan_stream_passthrough_spans(&blocks_two_step, &[true; 3], &[None; 3], cap, 0);
        verify_plan_invariants(&blocks_two_step, &spans_two_step, cap);
        assert_eq!(out_two_step, 5);
        assert_eq!(count_passthrough_blocks(&spans_two_step), 1);
    }

    #[test]
    fn span_planner_handles_adjacent_partials_and_interior_overlaps() {
        let cap = 16usize;

        // Adjacent partials followed by full blocks -> partials coalesce into 1 Decode, fulls pass through.
        let blocks_adj =
            mk_disjoint_blocks(&[(0, 0, 6), (1, 0, 6), (2, 0, 16), (2, 1, 16), (2, 2, 16)]);
        let (spans_adj, out_adj) =
            plan_stream_passthrough_spans(&blocks_adj, &[true; 3], &[None; 3], cap, 0);
        verify_plan_invariants(&blocks_adj, &spans_adj, cap);
        assert_eq!(out_adj, 4);
        assert_eq!(count_passthrough_blocks(&spans_adj), 3);

        // Interior overlapping blocks -> prefix AND suffix full blocks both pass through.
        let blocks_overlap = vec![
            (0, mk_meta(0, 16, 100, 115, 1, 16)),
            (0, mk_meta(1, 16, 200, 215, 17, 32)),
            (0, mk_meta(2, 16, 300, 315, 33, 48)),
            (0, mk_meta(3, 8, 400, 420, 49, 56)),
            (1, mk_meta(0, 8, 410, 430, 57, 64)),
            (1, mk_meta(1, 16, 500, 515, 65, 80)),
            (1, mk_meta(2, 16, 600, 615, 81, 96)),
            (1, mk_meta(3, 16, 700, 715, 97, 112)),
        ];
        let (spans_ov, out_ov) =
            plan_stream_passthrough_spans(&blocks_overlap, &[true, true], &[None, None], cap, 0);
        verify_plan_invariants(&blocks_overlap, &spans_ov, cap);
        assert_eq!(out_ov, 7);
        assert_eq!(count_passthrough_blocks(&spans_ov), 6);
    }

    #[test]
    fn span_planner_rejects_passthrough_inside_non_adjacent_enclosing_block() {
        let cap = 16usize;

        // Wide block [100..500] encloses both [200..250] and [300..350]. Even though
        // [300..350] is strictly between its immediate neighbors [200..250] and [600..650],
        // the running prefix max (500) overlaps it, so only [600..650] may pass through.
        let blocks = vec![
            (0, mk_meta(0, 16, 100, 500, 1, 16)),
            (1, mk_meta(0, 16, 200, 250, 17, 32)),
            (2, mk_meta(0, 16, 300, 350, 33, 48)),
            (3, mk_meta(0, 16, 600, 650, 49, 64)),
        ];
        let (spans, out) = plan_stream_passthrough_spans(&blocks, &[true; 4], &[None; 4], cap, 0);
        verify_plan_invariants(&blocks, &spans, cap);
        assert_eq!(out, 4);
        assert_eq!(
            spans,
            vec![
                StreamSpan::Decode {
                    range: 0..3,
                    base_block_id: 0,
                },
                StreamSpan::Passthrough {
                    range: 3..4,
                    base_block_id: 3,
                },
            ]
        );

        // Same-timestamp sequence tie against a non-adjacent earlier block also blocks passthrough.
        let tied = vec![
            (0, mk_meta(0, 16, 100, 300, 1, 50)),
            (1, mk_meta(0, 16, 150, 200, 10, 25)),
            (2, mk_meta(0, 16, 300, 350, 40, 60)),
            (3, mk_meta(0, 16, 400, 450, 61, 76)),
        ];
        let (tied_spans, tied_out) =
            plan_stream_passthrough_spans(&tied, &[true; 4], &[None; 4], cap, 0);
        verify_plan_invariants(&tied, &tied_spans, cap);
        assert_eq!(tied_out, 4);
        assert_eq!(
            tied_spans,
            vec![
                StreamSpan::Decode {
                    range: 0..3,
                    base_block_id: 0,
                },
                StreamSpan::Passthrough {
                    range: 3..4,
                    base_block_id: 3,
                },
            ]
        );
    }

    #[test]
    fn merge_sorted_u32_runs_matches_btreeset_across_run_counts_and_patterns() {
        let mut scratch = MergeRunsScratch::default();
        let mut out = Vec::new();

        let check =
            |runs_data: Vec<Vec<u32>>, scratch: &mut MergeRunsScratch, out: &mut Vec<u32>| {
                let expected: Vec<u32> = runs_data
                    .iter()
                    .flat_map(|r| r.iter().copied())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let runs: Vec<MergeRun> = runs_data
                    .into_iter()
                    .map(|ids| MergeRun {
                        granularity: PostingGranularity::Row,
                        ids,
                    })
                    .collect();
                merge_sorted_u32_runs(&runs, scratch, out);
                assert_eq!(out.as_slice(), expected.as_slice());
            };

        for k in [0usize, 1, 2, 3, 4, 5, 8, 16, 20] {
            // Disjoint in-order.
            let disjoint_in: Vec<Vec<u32>> = (0..k)
                .map(|r| {
                    let base = u32::try_from(r * 100).unwrap();
                    (0..15u32).map(|i| base + i * 3).collect()
                })
                .collect();
            check(disjoint_in, &mut scratch, &mut out);

            // Disjoint out-of-order.
            let disjoint_rev: Vec<Vec<u32>> = (0..k)
                .rev()
                .map(|r| {
                    let base = u32::try_from(r * 100 + 5).unwrap();
                    (0..12u32).map(|i| base + i * 2).collect()
                })
                .collect();
            check(disjoint_rev, &mut scratch, &mut out);

            // Boundary-touching duplicates (run i ends with same value run i+1 starts with).
            let touching: Vec<Vec<u32>> = (0..k)
                .map(|r| {
                    let base = u32::try_from(r * 10).unwrap();
                    (0..=10u32).map(|i| base + i).collect()
                })
                .collect();
            check(touching, &mut scratch, &mut out);

            // Heavy overlapping duplicates + empty runs mixed in.
            let heavy: Vec<Vec<u32>> = (0..k)
                .map(|r| {
                    if r % 5 == 4 {
                        Vec::new()
                    } else {
                        let step = u32::try_from((r % 4) + 1).unwrap();
                        (0..40u32).map(|i| i * step).collect()
                    }
                })
                .collect();
            check(heavy, &mut scratch, &mut out);
        }
    }

    #[test]
    fn fresh_posting_cursor_range_partitions_range_bucketed_and_msb_buckets_exactly() {
        use crate::postings::BucketEncoded;

        // Build a range-bucketed (SeqMap-style) partitioned layout where keys live in a narrow
        // high-prefix range (all sharing MSB byte 0x00) spread across non-contiguous buckets.
        let mut range_buckets: [BucketEncoded; 256] =
            std::array::from_fn(|_| BucketEncoded::default());
        let mut expected = Vec::new();
        for b in (0..256usize).step_by(3) {
            for j in 0..5u64 {
                let key = 1_000_000 + (b as u64) * 100 + j * 7;
                let id = u32::try_from(b * 10 + usize::try_from(j).unwrap()).unwrap();
                range_buckets[b].push_delta_ids(key, PostingGranularity::Block, &[id]);
                expected.push((key, id));
            }
        }
        let sorted = SortedPostingBuckets::Partitioned(Arc::new(range_buckets));

        let splits = [1_000_000u64, 1_005_007, 1_012_300, 1_020_000, 1_025_000];
        let mut ranges: Vec<(u64, Option<u64>)> = Vec::new();
        let mut prev = 0u64;
        for &s in &splits {
            ranges.push((prev, Some(s)));
            prev = s;
        }
        ranges.push((prev, None));

        let mut collected = Vec::new();
        for (lo, hi) in ranges {
            let mut cur = FreshPostingCursor::new_range(&sorted, lo, hi);
            while let Some((k, gran, bytes)) = cur.current() {
                assert_eq!(gran, PostingGranularity::Block);
                assert!(k >= lo);
                if let Some(h) = hi {
                    assert!(k < h);
                }
                let mut ids = Vec::new();
                DeltaIds::new(bytes).decode_into(&mut ids);
                assert_eq!(ids.len(), 1);
                collected.push((k, ids[0]));
                cur.advance();
            }
        }
        assert_eq!(collected, expected);
    }
}
