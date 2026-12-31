//! Wire format constants, metadata types, filters, and section codecs for `ENOBLK` v2 segments.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::num::NonZeroU64;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::{
    CodecError, CodecId, FileHash, InstanceName, Key, Kind, NodeId, Sequence, Stream, StreamId,
    Timestamp,
};

use crate::index::{
    BlockBloomProbe, Bloom256, Bloom2048, Bloom4096, FastBuildHasher, Fuse8, decode_uvarint,
    encode_uvarint, shortlex_cmp, shortlex_contains, zigzag_decode, zigzag_encode,
};
use crate::postings::{zstd_compress_tl, zstd_decompress_tl};

pub const SEGMENT_MAGIC: &[u8; 8] = b"ENOBLK\0\x02";
pub(super) const MAX_COLUMN_RAW_BYTES: usize = 1 << 28;
pub(super) const MAX_POSTING_PAGE_BYTES: usize = 64 << 20;
pub const COLUMN_COUNT: usize = 11;
pub const BLOCK_HEADER_BYTES: usize = COLUMN_COUNT * 20;
pub(super) const MAX_COMPACT_BLOCK_HEADER_BYTES: usize = 256;
pub(super) const COMPACT_HEADER_WHOLE_BLOCK_CRC: u16 = 1 << 15;
pub(super) const COMPACT_HEADER_PRESENT_MASK: u16 = (1 << COLUMN_COUNT) - 1;
pub const TRAILER_BYTES: usize = 32;

pub(crate) const SEQUENCE_STRIDE: u64 = 4_096;
pub(super) const PAGE_BLOCKS: usize = 128;
pub(super) const ZSTD_MIN_BYTES: usize = 64;
pub(super) const DICT_COL_MAX_BYTES: usize = 256 << 10;
pub(super) const RAW_CODEC: CodecId = CodecId(0);
pub(super) const ZSTD_CODEC: CodecId = CodecId(1);
pub(super) const FLAG_SPARSE_EMPTY: u16 = 1 << 0;
pub(super) const FLAG_CONSTANT_KIND: u16 = 1 << 1;
pub(super) const FLAG_DELTA_ORIGINS: u16 = 1 << 2;
pub(super) const FLAG_UNIT_STRIDE_SEQ: u16 = 1 << 3;
pub(super) const FLAG_TIMES_UNSIGNED_DELTA: u16 = 1 << 4;
pub(super) const FLAG_TIMES_GCD1000: u16 = 1 << 5;
pub(super) const FLAG_CUTS_SINGLE_SPAN_TRANSPOSED: u16 = 1 << 6;
pub(super) const FLAG_ZSTD_SEG_DICT: u16 = 1 << 7;
pub(super) const FLAG_CUTS_NO_UNSHAPED_REST: u16 = 1 << 8;
pub(super) const META_FLAG_HAS_PARENTS: u8 = 1 << 0;
pub(super) const META_FLAG_SEQ_SORTED: u8 = 1 << 1;
pub(super) const META_FLAG_HAS_DEDUPS: u8 = 1 << 2;
pub(super) const RAW_FLAG_KIND_CONSTANT: u16 = 1 << 0;
pub(super) const RAW_FLAG_ORIGINS_DELTA: u16 = 1 << 1;
pub(super) const RAW_FLAG_HAS_PARENTS: u16 = 1 << 2;
pub(super) const RAW_FLAG_HAS_DEDUPS: u16 = 1 << 3;
pub(super) const RAW_FLAG_UNIT_STRIDE_SEQ: u16 = 1 << 4;
pub(super) const RAW_FLAG_TIMES_UNSIGNED_DELTA: u16 = 1 << 5;
pub(super) const RAW_FLAG_TIMES_GCD1000: u16 = 1 << 6;
pub(super) const RAW_FLAG_INGESTED_UNSIGNED_DELTA: u16 = 1 << 7;
pub(super) const RAW_FLAG_INGESTED_GCD1000: u16 = 1 << 8;
pub(super) const RAW_FLAG_CUTS_SINGLE_SPAN_TRANSPOSED: u16 = 1 << 9;
pub(super) const RAW_FLAG_CUTS_NO_UNSHAPED_REST: u16 = 1 << 10;
pub(super) const FTS_ROW_LEVEL_MAX: usize = 64;
pub(super) const SLAB_PAYLOAD_MAX: usize = 4_096;
pub(super) const TAIL_READ_BYTES: u64 = 64 << 10;
pub(super) const SPECULATIVE_DIR_READ_BYTES: usize = 16 << 10;
pub(crate) const LAZY_SINGLE_READ_MAX_BYTES: u32 = 256 << 10;
pub(super) const LAZY_METADATA_PREFIX_BYTES: u32 = 16 << 10;
pub(crate) const COALESCE_GAP_BYTES: u64 = 16 << 10;
pub(crate) const COALESCE_MAX_SPAN_BYTES: u64 = 4 << 20;
pub(super) const WRITE_BUF_BYTES: usize = 256 << 10;
pub(super) const PARALLEL_BLOCK_WAVE: usize = 512;
pub(super) const SCRATCH_TRIM_BYTES: usize = 256 << 10;
pub(super) const RADIX_PARALLEL_MIN_LEN: usize = 4_096;
pub(super) const L1_L2_PREUNION_MAX_NODES: usize = 4_096;
pub(super) const PASSTHROUGH_CHUNK_BLOCKS: usize = 64;
pub(super) const WAVE_RAW_BYTES_CAP: usize = 32 << 20;
pub(super) const STREAM_MERGE_PAGE_BATCH: usize = 64;
pub(super) const LABEL_EXACT_MAX: usize = 64;
pub(super) const LABEL_MODE_EXACT: u8 = 0;
pub(super) const LABEL_MODE_BLOOM: u8 = 1;
pub(super) const LABEL_MODE_UNKNOWN: u8 = 2;
pub(super) const FLAG_KIND_SOURCE_FILTER: u8 = 1 << 6;
pub(super) const FLAG_FUSE8_EXT: u8 = 1 << 7;
pub(super) const SEGMENT_FILTER_V2_TAG: u8 = 0x30;
const V2_FLAG_HAS_PARENTS: u16 = 1 << 0;
const V2_FLAG_HAS_FTS: u16 = 1 << 1;
const V2_FLAG_HAS_SENDERS: u16 = 1 << 2;
const V2_FLAG_INGESTED_BLOOM: u16 = 1 << 3;
const V2_FLAG_INGESTED_FINE: u16 = 1 << 4;
const V2_FLAG_INGESTED_COARSE: u16 = 1 << 5;
const V2_SHIFT_FTS_MODE: u32 = 6;
const V2_SHIFT_SENDERS_MODE: u32 = 8;
const V2_SHIFT_PARENTS_MODE: u32 = 10;
const V2_FLAG_KIND_SOURCE: u16 = 1 << 12;
const V2_FLAG_STREAMS: u16 = 1 << 13;
const V2_FLAG_SHORT_TEXT: u16 = 1 << 14;
const V2_FLAG_KEY_RANGE: u16 = 1 << 15;
const TERM_MODE_NONE: u16 = 0;
const TERM_MODE_BLOOM: u16 = 1;
const TERM_MODE_FUSE: u16 = 2;
pub(super) const FUSE8_SUB_FTS: u8 = 1 << 0;
pub(super) const FUSE8_SUB_SENDERS: u8 = 1 << 1;
pub(super) const FUSE8_SUB_PARENTS: u8 = 1 << 2;
pub(super) const FUSE8_SUB_SHORT_TEXT: u8 = 1 << 3;
pub(super) const FUSE8_SUB_KEY_RANGE: u8 = 1 << 4;
pub(super) const TRAILER_FLAG_SHORT_TEXT: u32 = 1 << 2;
pub(super) const TRAILER_FLAG_COMPRESSED_META: u32 = 1 << 3;
pub(super) const TRAILER_FLAG_ADAPTIVE_KEY_FILTERS: u32 = 1 << 4;
pub(super) const TRAILER_FLAG_DETACHED_FILTER: u32 = 1 << 5;
pub(super) const TRAILER_FLAG_BLOCKED_BLOOM2: u32 = 1 << 6;
pub(super) const TRAILER_FLAG_AGG_SUMMARY: u32 = 1 << 7;
pub(super) const TRAILER_FLAG_REST_DICT: u32 = 1 << 8;
pub(super) const TRAILER_FLAG_COMPACT_BLOCKS: u32 = 1 << 9;
pub(super) const TRAILER_FLAG_COLUMNAR_META: u32 = 1 << 10;
pub(super) const TRAILER_FLAG_CANONICAL_POSTING_KEYS: u32 = 1 << 11;
pub(super) const TRAILER_FLAG_TOPK_SUMMARY: u32 = 1 << 12;
pub(super) const TOPK_SUMMARY_STREAMS: usize = 64;
pub(super) const TOPK_SUMMARY_SENDERS: usize = 128;
const TOPK_SUMMARY_FLAG_STREAMS: u8 = 1 << 0;
const TOPK_SUMMARY_FLAG_SENDERS: u8 = 1 << 1;
pub(super) const MAX_AGG_HOUR_BUCKETS: usize = 4_096;
pub(super) const TRAILER_INDEX_FLAGS_MASK: u32 = (1 << 0)
    | (1 << 1)
    | TRAILER_FLAG_SHORT_TEXT
    | TRAILER_FLAG_BLOCKED_BLOOM2
    | TRAILER_FLAG_CANONICAL_POSTING_KEYS;
pub(super) const HOT_INDEX_DIR_SLOTS: usize = 5;
pub(super) const HOT_INDEX_DIR_INGESTED: usize = 4;
pub(super) const KEY_RANGE_MAX_BYTES: usize = 64;
pub(super) const KEY_RANGE_MODE_EMPTY: u8 = 0;
pub(super) const KEY_RANGE_MODE_SHORTLEX: u8 = 1;
pub(super) const KEY_FILTER_TAG_EMPTY: u8 = 0;
pub(super) const KEY_FILTER_TAG_RANGE: u8 = 1;
pub(super) const KEY_FILTER_TAG_BLOOM: u8 = 2;
pub(super) const KEY_FILTER_TAG_SINGLE: u8 = 3;
pub(super) const SHORT_TERM_EPOCH_SLOTS: usize = 2_048;
pub(super) const SHORT_TERM_EPOCH_MAX_UNIQUE: usize = 1_024;
pub(super) const FUSE8_FTS_MIN_KEYS: usize = 900;
pub(super) const FUSE8_SENDER_MIN_KEYS: usize = 150;
pub(super) const FUSE8_PARENT_MIN_KEYS: usize = 150;

/// Errors returned when reading, writing, or compacting a segment file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    #[error("segment io failed")]
    Io(#[from] io::Error),
    #[error("segment {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: &'static str },
    #[error("codec failed during segment operation: {0}")]
    Codec(#[from] CodecError),
}

/// Logical columns stored inside each columnar segment block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ColumnKind {
    Sequences = 0,
    Kinds = 1,
    Times = 2,
    IngestedTimes = 3,
    Keys = 4,
    Origins = 5,
    Parents = 6,
    DedupKeys = 7,
    Cuts = 8,
    Text = 9,
    Rest = 10,
}

/// Per-segment inverted-index feature toggles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexConfig {
    pub fts_enabled: bool,
    pub sender_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnDesc {
    pub rel_offset: u32,
    pub packed_len: u32,
    pub raw_len: u32,
    pub codec: CodecId,
    pub flags: u16,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParsedBlockHeader {
    pub(super) descs: [ColumnDesc; COLUMN_COUNT],
    pub(super) header_len: usize,
    pub(super) whole_block_crc: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionRef {
    pub offset: u64,
    pub len: u32,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexPageRef {
    pub first_stream: u32,
    pub last_stream: u32,
    pub first_block: u32,
    pub last_block: u32,
    pub section: SectionRef,
    pub key_filters: SectionRef,
}

/// Byte-range and summary metadata for a single columnar block in a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockMeta {
    pub block_id: u32,
    pub stream_idx: u32,
    pub file_offset: u64,
    pub block_len: u32,
    pub event_count: u32,
    pub min_seq: Sequence,
    pub max_seq: Sequence,
    pub earliest_at: Timestamp,
    pub latest_at: Timestamp,
    pub earliest_ingested_at: Timestamp,
    pub latest_ingested_at: Timestamp,
    pub kind_mask: u64,
    pub has_parents: bool,
    pub seq_sorted: bool,
    pub has_dedups: bool,
}

/// Latest key version or tombstone marker materialized in a segment overlay table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayEntry {
    pub latest_seq: Sequence,
    pub latest_at: Timestamp,
    pub deleted: bool,
}

/// Compact exact-or-bloom membership summary for segment kind and source labels.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LabelFilter<T> {
    Unknown,
    Exact(Box<[T]>),
    Bloom(Bloom256),
}

/// Segment-wide key presence and shortlex min/max summary for pruning key lookups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SegmentKeyRange {
    #[default]
    Unknown,
    Empty,
    ShortlexRange {
        min: Box<[u8]>,
        max: Box<[u8]>,
    },
}

/// Adaptive per-block key membership summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockKeyFilter {
    Empty,
    ShortlexRange { min: Box<[u8]>, max: Box<[u8]> },
    Bloom(Box<Bloom4096>),
}

/// Mutually exclusive 4096-bit bloom or `Fuse8` membership filter for segment FTS terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TermFilter4096 {
    #[default]
    None,
    Bloom(Box<Bloom4096>),
    Fuse(Fuse8),
}

/// Mutually exclusive 2048-bit bloom or `Fuse8` membership filter for segment senders or parents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TermFilter2048 {
    #[default]
    None,
    Bloom(Box<Bloom2048>),
    Fuse(Fuse8),
}

/// Segment-level bloom, fuse8, and label filters used to prune reads without opening blocks.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SegmentFilter {
    pub has_parents: bool,
    pub has_fts: bool,
    pub has_senders: bool,
    pub has_ingested_fine: bool,
    pub has_ingested_coarse: bool,
    pub fts: TermFilter4096,
    pub senders: TermFilter2048,
    pub parents: TermFilter2048,
    pub ingested_bloom: Option<Box<Bloom4096>>,
    pub kinds: LabelFilter<Kind>,
    pub sources: LabelFilter<InstanceName>,
    pub streams: LabelFilter<Stream>,
    pub has_short_text: bool,
    pub ascii_chars: [u64; 2],
    pub key_range: SegmentKeyRange,
}

#[derive(Default)]
struct Fuse8Ext {
    fts_fuse: Option<Fuse8>,
    sender_fuse: Option<Fuse8>,
    parent_fuse: Option<Fuse8>,
    has_short_text: bool,
    ascii_chars: [u64; 2],
    key_range: SegmentKeyRange,
}

/// Summary bounds, digest, and encoded filters produced when writing or compacting a segment.
#[derive(Debug, Clone)]
pub struct SegmentSummary {
    pub event_count: u64,
    pub block_count: u32,
    pub min_seq: Sequence,
    pub max_seq: Sequence,
    pub earliest_at: Timestamp,
    pub latest_at: Timestamp,
    pub earliest_ingested_at: Timestamp,
    pub latest_ingested_at: Timestamp,
    pub size_bytes: u64,
    pub sha256: [u8; 32],
    pub filter: SegmentFilter,
    pub filter_blob: Vec<u8>,
    pub referenced_file_hashes: Vec<FileHash>,
}

#[derive(Debug, Clone)]
pub(super) struct Directory {
    pub(super) event_count: u64,
    pub(super) block_count: u32,
    pub(super) row_bits: u8,
    pub(super) trailer_flags: u32,
    pub(super) min_seq: Sequence,
    pub(super) max_seq: Sequence,
    pub(super) earliest_at: Timestamp,
    pub(super) latest_at: Timestamp,
    pub(super) earliest_ingested_at: Timestamp,
    pub(super) latest_ingested_at: Timestamp,
    pub(super) filter_span: (u64, u32),
    pub(super) filter_crc32c: u32,
    pub(super) has_short_text: bool,
    pub(super) ascii_chars: [u64; 2],
    pub(super) pages: Vec<IndexPageRef>,
    pub(super) dicts: SectionRef,
    pub(super) overlays: SectionRef,
    pub(super) fts: SectionRef,
    pub(super) senders: SectionRef,
    pub(super) parents: SectionRef,
    pub(super) seq_map: SectionRef,
    pub(super) ingested_index: SectionRef,
    pub(super) index_dirs: SectionRef,
    pub(super) rest_dict: SectionRef,
    pub(super) kind_counts: Box<[u64]>,
    pub(super) hour_counts: Box<[(i64, u64)]>,
    pub(super) has_stream_topk: bool,
    pub(super) top_streams: Box<[(u32, u64)]>,
    pub(super) stream_tail_max: u64,
    pub(super) has_sender_topk: bool,
    pub(super) top_senders: Box<[(i64, u64)]>,
    pub(super) sender_tail_max: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TopKHeapItem<K: Ord + Copy> {
    count: u64,
    key: K,
}

impl<K: Ord + Copy> Ord for TopKHeapItem<K> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap keeps the worst retained entry (smallest count, largest key) at peek().
        other
            .count
            .cmp(&self.count)
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl<K: Ord + Copy> PartialOrd for TopKHeapItem<K> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Exact streaming tracker retaining the top `LIMIT` `(key, count)` pairs ordered by
/// `count DESC, key ASC` plus the exact maximum count excluded from the retained top set.
#[derive(Debug, Clone)]
pub(super) struct TopKTracker<K: Ord + Copy, const LIMIT: usize> {
    heap: BinaryHeap<TopKHeapItem<K>>,
    tail_max: u64,
}

impl<K: Ord + Copy, const LIMIT: usize> TopKTracker<K, LIMIT> {
    pub(super) fn new() -> Self {
        Self {
            heap: BinaryHeap::with_capacity(LIMIT),
            tail_max: 0,
        }
    }

    #[inline]
    pub(super) fn push(&mut self, key: K, count: u64) {
        if count == 0 {
            return;
        }
        if LIMIT == 0 {
            self.tail_max = self.tail_max.max(count);
            return;
        }
        let cand = TopKHeapItem { count, key };
        if self.heap.len() < LIMIT {
            self.heap.push(cand);
        } else if let Some(&worst) = self.heap.peek() {
            if cand < worst {
                if let Some(evicted) = self.heap.pop() {
                    self.tail_max = self.tail_max.max(evicted.count);
                }
                self.heap.push(cand);
            } else {
                self.tail_max = self.tail_max.max(count);
            }
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.tail_max = self.tail_max.max(other.tail_max);
        for item in other.heap {
            self.push(item.key, item.count);
        }
    }

    pub(super) fn finish(self) -> (Box<[(K, u64)]>, u64) {
        let mut items: Vec<(K, u64)> = self
            .heap
            .into_iter()
            .map(|item| (item.key, item.count))
            .collect();
        items.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        (items.into_boxed_slice(), self.tail_max)
    }
}

#[derive(Debug)]
pub(super) struct HotIndexDirs {
    raw: Box<[u8]>,
    spans: [(usize, usize); HOT_INDEX_DIR_SLOTS],
}

impl HotIndexDirs {
    pub(super) fn empty() -> Self {
        Self {
            raw: Box::default(),
            spans: [(0, 0); HOT_INDEX_DIR_SLOTS],
        }
    }

    #[inline]
    pub(super) fn slice(&self, slot: usize) -> &[u8] {
        let (start, end) = self.spans[slot];
        &self.raw[start..end]
    }

    #[inline]
    pub(super) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.raw.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SourceIndices {
    U16(Box<[u16]>),
    U32(Box<[u32]>),
}

impl SourceIndices {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::U16(indices) => indices.len(),
            Self::U32(indices) => indices.len(),
        }
    }

    #[cfg(test)]
    #[inline]
    fn is_empty(&self) -> bool {
        match self {
            Self::U16(indices) => indices.is_empty(),
            Self::U32(indices) => indices.is_empty(),
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<usize> {
        match self {
            Self::U16(indices) => indices.get(idx).map(|&v| usize::from(v)),
            Self::U32(indices) => indices.get(idx).and_then(|&v| usize::try_from(v).ok()),
        }
    }

    #[inline]
    fn partition_point(&self, mut pred: impl FnMut(usize) -> bool) -> usize {
        match self {
            Self::U16(indices) => indices.partition_point(|&v| pred(usize::from(v))),
            Self::U32(indices) => {
                indices.partition_point(|&v| usize::try_from(v).is_ok_and(&mut pred))
            }
        }
    }

    #[inline]
    fn approx_bytes(&self) -> usize {
        match self {
            Self::U16(indices) => indices.len() * std::mem::size_of::<u16>(),
            Self::U32(indices) => indices.len() * std::mem::size_of::<u32>(),
        }
    }
}

/// Flat arena representation of a segment's sorted stream dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamTable {
    sources: Box<[InstanceName]>,
    source_indices: SourceIndices,
    stream_offsets: Box<[u32]>,
    stream_names: Box<str>,
}

impl StreamTable {
    pub(super) fn from_stream_ids(streams: &[StreamId]) -> Option<Self> {
        enum SourceIndexVec {
            U16(Vec<u16>),
            U32(Vec<u32>),
        }

        if streams.is_empty() {
            return Some(Self {
                sources: Box::default(),
                source_indices: SourceIndices::U16(Box::default()),
                stream_offsets: Box::from([0u32]),
                stream_names: Box::from(""),
            });
        }
        let mut sources: Vec<InstanceName> = Vec::new();
        let mut source_indices = SourceIndexVec::U16(Vec::with_capacity(streams.len()));
        let mut stream_offsets: Vec<u32> = Vec::with_capacity(streams.len() + 1);
        stream_offsets.push(0);
        let total_name_bytes: usize = streams.iter().map(|s| s.stream.as_ref().len()).sum();
        let mut stream_names = String::with_capacity(total_name_bytes);
        for sid in streams {
            let src_idx = if sources.last() == Some(&sid.source) {
                sources.len() - 1
            } else {
                let idx = sources.len();
                sources.push(sid.source.clone());
                idx
            };
            match &mut source_indices {
                SourceIndexVec::U16(u16s) => {
                    if let Ok(src_u16) = u16::try_from(src_idx) {
                        u16s.push(src_u16);
                    } else {
                        let mut u32s = Vec::with_capacity(streams.len());
                        u32s.extend(u16s.iter().copied().map(u32::from));
                        u32s.push(u32::try_from(src_idx).ok()?);
                        source_indices = SourceIndexVec::U32(u32s);
                    }
                }
                SourceIndexVec::U32(u32s) => {
                    u32s.push(u32::try_from(src_idx).ok()?);
                }
            }
            stream_names.push_str(sid.stream.as_ref());
            stream_offsets.push(u32::try_from(stream_names.len()).ok()?);
        }
        let source_indices = match source_indices {
            SourceIndexVec::U16(u16s) => SourceIndices::U16(u16s.into_boxed_slice()),
            SourceIndexVec::U32(u32s) => SourceIndices::U32(u32s.into_boxed_slice()),
        };
        Some(Self {
            sources: sources.into_boxed_slice(),
            source_indices,
            stream_offsets: stream_offsets.into_boxed_slice(),
            stream_names: stream_names.into_boxed_str(),
        })
    }

    #[cfg(test)]
    #[inline]
    pub(super) const fn uses_u32_source_indices(&self) -> bool {
        matches!(self.source_indices, SourceIndices::U32(_))
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.source_indices.len()
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.source_indices.is_empty()
    }

    #[inline]
    pub(crate) fn get_parts(&self, idx: usize) -> Option<(&InstanceName, &str)> {
        let src_idx = self.source_indices.get(idx)?;
        let source = self.sources.get(src_idx)?;
        let start = *self.stream_offsets.get(idx)? as usize;
        let end = *self.stream_offsets.get(idx + 1)? as usize;
        let stream = self.stream_names.get(start..end)?;
        Some((source, stream))
    }

    #[inline]
    pub(crate) fn get_owned(&self, idx: usize) -> Option<StreamId> {
        let (source, stream_str) = self.get_parts(idx)?;
        let stream = Stream::try_from(stream_str).ok()?;
        Some(StreamId {
            source: source.clone(),
            stream,
        })
    }

    pub(crate) fn binary_search(&self, sid: &StreamId) -> Result<usize, usize> {
        let target_src = sid.source.as_ref();
        let target_stream = sid.stream.as_ref();
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let Some((src, stream)) = self.get_parts(mid) else {
                return Err(lo);
            };
            match src
                .as_ref()
                .cmp(target_src)
                .then_with(|| stream.cmp(target_stream))
            {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Ok(mid),
            }
        }
        Err(lo)
    }

    #[inline]
    pub(crate) fn sources(&self) -> &[InstanceName] {
        &self.sources
    }

    #[inline]
    pub(crate) fn has_source(&self, source: &InstanceName) -> bool {
        self.sources.binary_search(source).is_ok()
    }

    /// Returns the contiguous stream-index range `[start, end)` belonging to `source`.
    pub(crate) fn source_stream_range(&self, source: &InstanceName) -> Range<usize> {
        let Ok(target_src_idx) = self.sources.binary_search(source) else {
            return 0..0;
        };
        let start = self
            .source_indices
            .partition_point(|idx| idx < target_src_idx);
        let end = self
            .source_indices
            .partition_point(|idx| idx <= target_src_idx);
        start..end
    }

    pub(crate) fn prefix_range(&self, source: &InstanceName, prefix: &str) -> Range<usize> {
        let target_src = source.as_ref();
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let Some((src, stream)) = self.get_parts(mid) else {
                break;
            };
            let lt = src.as_ref() < target_src || (src.as_ref() == target_src && stream < prefix);
            if lt {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut end = lo;
        while let Some((src, stream)) = self.get_parts(end) {
            if src != source || !stream.starts_with(prefix) {
                break;
            }
            end += 1;
        }
        lo..end
    }

    pub(crate) fn iter_parts(&self) -> impl Iterator<Item = (&InstanceName, &str)> {
        (0..self.len()).filter_map(|idx| self.get_parts(idx))
    }

    pub(crate) fn to_vec(&self) -> Vec<StreamId> {
        let mut out = Vec::with_capacity(self.len());
        for idx in 0..self.len() {
            if let Some(sid) = self.get_owned(idx) {
                out.push(sid);
            }
        }
        out
    }

    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.sources.len() * std::mem::size_of::<InstanceName>()
            + self.sources.iter().map(|s| s.as_ref().len()).sum::<usize>()
            + self.source_indices.approx_bytes()
            + self.stream_offsets.len() * std::mem::size_of::<u32>()
            + self.stream_names.len()
    }
}

#[derive(Debug, Clone)]
pub(super) struct Dictionaries {
    pub(super) streams: StreamTable,
    pub(super) kinds: Arc<[Kind]>,
    pub(super) nodes: Box<[NodeId]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PostingSectionKind {
    Fts = 0,
    Senders = 1,
    Parents = 2,
    SeqMap = 3,
}

pub(super) type ReaderOverlaysMap = HashMap<u32, Vec<(Key, OverlayEntry)>, FastBuildHasher>;

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            fts_enabled: true,
            sender_enabled: true,
        }
    }
}

impl BlockMeta {
    #[inline]
    pub const fn may_contain_kind(&self, kind_idx: u16) -> bool {
        (self.kind_mask & (1u64 << (kind_idx % 64))) != 0
    }
}

impl<T: PartialEq + AsRef<str>> LabelFilter<T> {
    #[inline]
    pub fn might_contain(&self, needle: &T) -> bool {
        match self {
            Self::Unknown => true,
            Self::Exact(items) => items.iter().any(|item| item == needle),
            Self::Bloom(bloom) => bloom.might_contain_bytes(needle.as_ref().as_bytes()),
        }
    }
}

impl SegmentKeyRange {
    /// Returns `false` only when `key_bytes` is provably absent from the segment.
    #[inline]
    pub fn may_contain(&self, key_bytes: &[u8]) -> bool {
        match self {
            Self::Unknown => true,
            Self::Empty => false,
            Self::ShortlexRange { min, max } => shortlex_contains(key_bytes, min, max),
        }
    }
}

impl BlockKeyFilter {
    #[inline]
    pub(crate) const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    pub(crate) fn may_contain(
        &self,
        key_bytes: &[u8],
        probe: BlockBloomProbe,
        blocked_bloom2: bool,
    ) -> bool {
        match self {
            Self::Empty => false,
            Self::ShortlexRange { min, max } => shortlex_contains(key_bytes, min, max),
            Self::Bloom(bloom) => {
                if blocked_bloom2 {
                    bloom.matches_probe_blocked2(probe)
                } else {
                    bloom.matches_probe(probe)
                }
            }
        }
    }
}

impl TermFilter4096 {
    #[inline]
    pub const fn as_bloom(&self) -> Option<&Bloom4096> {
        match self {
            Self::Bloom(b) => Some(b),
            Self::None | Self::Fuse(_) => None,
        }
    }

    #[inline]
    pub const fn as_fuse(&self) -> Option<&Fuse8> {
        match self {
            Self::Fuse(f) => Some(f),
            Self::None | Self::Bloom(_) => None,
        }
    }

    #[inline]
    pub(crate) fn encoded_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Bloom(_) => Bloom4096::BYTE_LEN,
            Self::Fuse(f) => f.encoded_len(),
        }
    }

    #[inline]
    const fn mode_bits(&self) -> u16 {
        match self {
            Self::None => TERM_MODE_NONE,
            Self::Bloom(_) => TERM_MODE_BLOOM,
            Self::Fuse(_) => TERM_MODE_FUSE,
        }
    }
}

impl TermFilter2048 {
    #[inline]
    pub const fn as_bloom(&self) -> Option<&Bloom2048> {
        match self {
            Self::Bloom(b) => Some(b),
            Self::None | Self::Fuse(_) => None,
        }
    }

    #[inline]
    pub const fn as_fuse(&self) -> Option<&Fuse8> {
        match self {
            Self::Fuse(f) => Some(f),
            Self::None | Self::Bloom(_) => None,
        }
    }

    #[inline]
    pub(crate) fn encoded_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Bloom(_) => 256,
            Self::Fuse(f) => f.encoded_len(),
        }
    }

    #[inline]
    const fn mode_bits(&self) -> u16 {
        match self {
            Self::None => TERM_MODE_NONE,
            Self::Bloom(_) => TERM_MODE_BLOOM,
            Self::Fuse(_) => TERM_MODE_FUSE,
        }
    }
}

#[derive(Clone, Copy)]
enum StreamsEncodeMode {
    Omit,
    Native,
    Bloom256,
}

impl SegmentFilter {
    pub fn encode(&self) -> Vec<u8> {
        let has_labels = !matches!(self.kinds, LabelFilter::Unknown)
            || !matches!(self.sources, LabelFilter::Unknown);
        let encode_key_range = match &self.key_range {
            SegmentKeyRange::Unknown => false,
            SegmentKeyRange::Empty => true,
            SegmentKeyRange::ShortlexRange { min, max } => is_valid_key_range(min, max),
        };
        let key_range_bytes = match &self.key_range {
            SegmentKeyRange::Empty => 1,
            SegmentKeyRange::ShortlexRange { min, max } if encode_key_range => {
                3 + min.len() + max.len()
            }
            _ => 0,
        };
        let ingested_bytes = if self.ingested_bloom.is_some() {
            Bloom4096::BYTE_LEN
        } else {
            0
        };
        let labels_bytes = if has_labels {
            encoded_label_filter_len(&self.kinds) + encoded_label_filter_len(&self.sources)
        } else {
            0
        };
        let short_text_bytes = if self.has_short_text { 16 } else { 0 };
        let fts_fuse_bytes = self.fts.as_fuse().map_or(0, Fuse8::encoded_len);
        let sender_fuse_bytes = self.senders.as_fuse().map_or(0, Fuse8::encoded_len);
        let parent_fuse_bytes = self.parents.as_fuse().map_or(0, Fuse8::encoded_len);
        let has_v1_ext = self.fts.as_fuse().is_some()
            || self.senders.as_fuse().is_some()
            || self.parents.as_fuse().is_some()
            || self.has_short_text
            || encode_key_range;

        let v1_len = 1
            + Bloom4096::BYTE_LEN
            + 256 * 2
            + ingested_bytes
            + labels_bytes
            + if has_v1_ext {
                1 + fts_fuse_bytes
                    + sender_fuse_bytes
                    + parent_fuse_bytes
                    + short_text_bytes
                    + key_range_bytes
            } else {
                0
            };

        let v2_base_len = 3
            + self.fts.encoded_len()
            + self.senders.encoded_len()
            + self.parents.encoded_len()
            + ingested_bytes
            + labels_bytes
            + short_text_bytes
            + key_range_bytes;

        let streams_mode = if matches!(self.streams, LabelFilter::Unknown) {
            StreamsEncodeMode::Omit
        } else {
            let native_len = encoded_label_filter_len(&self.streams);
            if v2_base_len + native_len <= v1_len {
                StreamsEncodeMode::Native
            } else if v2_base_len + 33 <= v1_len {
                StreamsEncodeMode::Bloom256
            } else {
                StreamsEncodeMode::Omit
            }
        };

        if v2_base_len <= v1_len {
            let streams_len = match streams_mode {
                StreamsEncodeMode::Omit => 0,
                StreamsEncodeMode::Native => encoded_label_filter_len(&self.streams),
                StreamsEncodeMode::Bloom256 => 33,
            };
            return self.encode_v2(
                has_labels,
                encode_key_range,
                streams_mode,
                v2_base_len + streams_len,
            );
        }
        self.encode_v1(has_labels, encode_key_range, has_v1_ext, v1_len)
    }

    fn encode_v2(
        &self,
        has_labels: bool,
        encode_key_range: bool,
        streams_mode: StreamsEncodeMode,
        cap: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(cap);
        out.push(SEGMENT_FILTER_V2_TAG);
        let mut flags = 0u16;
        if self.has_parents {
            flags |= V2_FLAG_HAS_PARENTS;
        }
        if self.has_fts {
            flags |= V2_FLAG_HAS_FTS;
        }
        if self.has_senders {
            flags |= V2_FLAG_HAS_SENDERS;
        }
        if self.ingested_bloom.is_some() {
            flags |= V2_FLAG_INGESTED_BLOOM;
            if self.has_ingested_fine {
                flags |= V2_FLAG_INGESTED_FINE;
            }
            if self.has_ingested_coarse {
                flags |= V2_FLAG_INGESTED_COARSE;
            }
        }
        flags |= self.fts.mode_bits() << V2_SHIFT_FTS_MODE;
        flags |= self.senders.mode_bits() << V2_SHIFT_SENDERS_MODE;
        flags |= self.parents.mode_bits() << V2_SHIFT_PARENTS_MODE;
        if has_labels {
            flags |= V2_FLAG_KIND_SOURCE;
        }
        if !matches!(streams_mode, StreamsEncodeMode::Omit) {
            flags |= V2_FLAG_STREAMS;
        }
        if self.has_short_text {
            flags |= V2_FLAG_SHORT_TEXT;
        }
        if encode_key_range {
            flags |= V2_FLAG_KEY_RANGE;
        }
        out.extend_from_slice(&flags.to_le_bytes());

        match &self.fts {
            TermFilter4096::None => {}
            TermFilter4096::Bloom(bloom) => bloom.encode_into(&mut out),
            TermFilter4096::Fuse(fuse) => fuse.encode_into(&mut out),
        }
        match &self.senders {
            TermFilter2048::None => {}
            TermFilter2048::Bloom(bloom) => out.extend_from_slice(bloom.as_bytes()),
            TermFilter2048::Fuse(fuse) => fuse.encode_into(&mut out),
        }
        match &self.parents {
            TermFilter2048::None => {}
            TermFilter2048::Bloom(bloom) => out.extend_from_slice(bloom.as_bytes()),
            TermFilter2048::Fuse(fuse) => fuse.encode_into(&mut out),
        }
        if let Some(bloom) = &self.ingested_bloom {
            bloom.encode_into(&mut out);
        }
        if has_labels {
            encode_label_filter(&self.kinds, &mut out);
            encode_label_filter(&self.sources, &mut out);
        }
        match streams_mode {
            StreamsEncodeMode::Omit => {}
            StreamsEncodeMode::Native => encode_label_filter(&self.streams, &mut out),
            StreamsEncodeMode::Bloom256 => encode_label_filter_as_bloom(&self.streams, &mut out),
        }
        if self.has_short_text {
            out.extend_from_slice(&self.ascii_chars[0].to_le_bytes());
            out.extend_from_slice(&self.ascii_chars[1].to_le_bytes());
        }
        if encode_key_range {
            encode_key_range_payload(&self.key_range, &mut out);
        }
        out
    }

    fn encode_v1(
        &self,
        has_labels: bool,
        encode_key_range: bool,
        has_fuse: bool,
        cap: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(cap);
        let mut flags = 0u8;
        if self.has_parents {
            flags |= 1 << 0;
        }
        if self.has_fts {
            flags |= 1 << 1;
        }
        if self.has_senders {
            flags |= 1 << 2;
        }
        if self.ingested_bloom.is_some() {
            flags |= 1 << 3;
            if self.has_ingested_fine {
                flags |= 1 << 4;
            }
            if self.has_ingested_coarse {
                flags |= 1 << 5;
            }
        }
        if has_labels {
            flags |= FLAG_KIND_SOURCE_FILTER;
        }
        if has_fuse {
            flags |= FLAG_FUSE8_EXT;
        }
        out.push(flags);
        if let Some(bloom) = self.fts.as_bloom() {
            bloom.encode_into(&mut out);
        } else {
            out.resize(out.len() + Bloom4096::BYTE_LEN, 0);
        }
        if let Some(bloom) = self.senders.as_bloom() {
            out.extend_from_slice(bloom.as_bytes());
        } else {
            out.resize(out.len() + 256, 0);
        }
        if let Some(bloom) = self.parents.as_bloom() {
            out.extend_from_slice(bloom.as_bytes());
        } else {
            out.resize(out.len() + 256, 0);
        }
        if let Some(bloom) = &self.ingested_bloom {
            bloom.encode_into(&mut out);
        }
        if has_labels {
            encode_label_filter(&self.kinds, &mut out);
            encode_label_filter(&self.sources, &mut out);
        }
        if has_fuse {
            self.encode_fuse8_ext(encode_key_range, &mut out);
        }
        out
    }

    fn encode_fuse8_ext(&self, encode_key_range: bool, out: &mut Vec<u8>) {
        let mut sub_flags = 0u8;
        if self.fts.as_fuse().is_some() {
            sub_flags |= FUSE8_SUB_FTS;
        }
        if self.senders.as_fuse().is_some() {
            sub_flags |= FUSE8_SUB_SENDERS;
        }
        if self.parents.as_fuse().is_some() {
            sub_flags |= FUSE8_SUB_PARENTS;
        }
        if self.has_short_text {
            sub_flags |= FUSE8_SUB_SHORT_TEXT;
        }
        if encode_key_range {
            sub_flags |= FUSE8_SUB_KEY_RANGE;
        }
        out.push(sub_flags);
        if let Some(fuse) = self.fts.as_fuse() {
            fuse.encode_into(out);
        }
        if let Some(fuse) = self.senders.as_fuse() {
            fuse.encode_into(out);
        }
        if let Some(fuse) = self.parents.as_fuse() {
            fuse.encode_into(out);
        }
        if self.has_short_text {
            out.extend_from_slice(&self.ascii_chars[0].to_le_bytes());
            out.extend_from_slice(&self.ascii_chars[1].to_le_bytes());
        }
        if encode_key_range {
            encode_key_range_payload(&self.key_range, out);
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &first = bytes.first()?;
        if first == SEGMENT_FILTER_V2_TAG {
            return Self::decode_v2(bytes);
        }
        Self::decode_v1(bytes)
    }

    fn decode_v2(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 3 {
            return None;
        }
        let flags = u16::from_le_bytes([bytes[1], bytes[2]]);
        let has_parents = flags & V2_FLAG_HAS_PARENTS != 0;
        let has_fts = flags & V2_FLAG_HAS_FTS != 0;
        let has_senders = flags & V2_FLAG_HAS_SENDERS != 0;
        let has_ingested_bloom = flags & V2_FLAG_INGESTED_BLOOM != 0;
        let has_ingested_fine = flags & V2_FLAG_INGESTED_FINE != 0;
        let has_ingested_coarse = flags & V2_FLAG_INGESTED_COARSE != 0;
        if !has_ingested_bloom && (has_ingested_fine || has_ingested_coarse) {
            return None;
        }
        let mut at = 3usize;
        let fts = match (flags >> V2_SHIFT_FTS_MODE) & 3 {
            TERM_MODE_NONE => TermFilter4096::None,
            TERM_MODE_BLOOM => {
                let slice = take(bytes, &mut at, Bloom4096::BYTE_LEN)?;
                TermFilter4096::Bloom(Box::new(Bloom4096::decode_slice(slice)?))
            }
            TERM_MODE_FUSE => {
                let (fuse, used) = Fuse8::decode_slice(&bytes[at..])?;
                at += used;
                TermFilter4096::Fuse(fuse)
            }
            _ => return None,
        };
        let senders = decode_term2048(bytes, &mut at, (flags >> V2_SHIFT_SENDERS_MODE) & 3)?;
        let parents = decode_term2048(bytes, &mut at, (flags >> V2_SHIFT_PARENTS_MODE) & 3)?;
        let ingested_bloom = if has_ingested_bloom {
            let slice = take(bytes, &mut at, Bloom4096::BYTE_LEN)?;
            Some(Box::new(Bloom4096::decode_slice(slice)?))
        } else {
            None
        };
        let (kinds, sources) = if flags & V2_FLAG_KIND_SOURCE != 0 {
            let kinds = decode_label_filter(bytes, &mut at, |s| Kind::try_from(s))?;
            let sources = decode_label_filter(bytes, &mut at, |s| InstanceName::try_from(s))?;
            (kinds, sources)
        } else {
            (LabelFilter::Unknown, LabelFilter::Unknown)
        };
        let streams = if flags & V2_FLAG_STREAMS != 0 {
            decode_label_filter(bytes, &mut at, |s| Stream::try_from(s))?
        } else {
            LabelFilter::Unknown
        };
        let (has_short_text, ascii_chars) = if flags & V2_FLAG_SHORT_TEXT != 0 {
            let lo = u64::from_le_bytes(take(bytes, &mut at, 8)?.try_into().ok()?);
            let hi = u64::from_le_bytes(take(bytes, &mut at, 8)?.try_into().ok()?);
            (true, [lo, hi])
        } else {
            (false, [0, 0])
        };
        let key_range = if flags & V2_FLAG_KEY_RANGE != 0 {
            decode_key_range_payload(bytes, &mut at)?
        } else {
            SegmentKeyRange::Unknown
        };
        if at != bytes.len() {
            return None;
        }
        Some(Self {
            has_parents,
            has_fts,
            has_senders,
            has_ingested_fine,
            has_ingested_coarse,
            fts,
            senders,
            parents,
            ingested_bloom,
            kinds,
            sources,
            streams,
            has_short_text,
            ascii_chars,
            key_range,
        })
    }

    fn decode_v1(bytes: &[u8]) -> Option<Self> {
        let base_len = 1 + Bloom4096::BYTE_LEN + 256 * 2;
        if bytes.len() < base_len {
            return None;
        }
        let flags = bytes[0];
        let has_parents = flags & (1 << 0) != 0;
        let has_fts = flags & (1 << 1) != 0;
        let has_senders = flags & (1 << 2) != 0;
        let fts_end = 1 + Bloom4096::BYTE_LEN;
        let sender_end = fts_end + 256;
        let parent_end = sender_end + 256;
        let fts_bloom = Bloom4096::decode_slice(&bytes[1..fts_end])?;
        let sender_bloom = Bloom2048::from_bytes(bytes[fts_end..sender_end].try_into().ok()?);
        let parent_bloom = Bloom2048::from_bytes(bytes[sender_end..parent_end].try_into().ok()?);
        let mut at = parent_end;
        let ingested_bloom = if flags & (1 << 3) != 0 {
            let tail = take(bytes, &mut at, Bloom4096::BYTE_LEN)?;
            Some(Box::new(Bloom4096::decode_slice(tail)?))
        } else {
            None
        };
        let has_ingested_fine = ingested_bloom.is_some() && (flags & (1 << 4) != 0);
        let has_ingested_coarse = ingested_bloom.is_some() && (flags & (1 << 5) != 0);
        let (kinds, sources) = if flags & FLAG_KIND_SOURCE_FILTER != 0 {
            let kinds = decode_label_filter(bytes, &mut at, |s| Kind::try_from(s))?;
            let sources = decode_label_filter(bytes, &mut at, |s| InstanceName::try_from(s))?;
            (kinds, sources)
        } else {
            (LabelFilter::Unknown, LabelFilter::Unknown)
        };
        let ext = if flags & FLAG_FUSE8_EXT != 0 {
            Self::decode_fuse8_ext(bytes, &mut at)?
        } else {
            Fuse8Ext::default()
        };
        if at != bytes.len() {
            return None;
        }
        let fts = if let Some(fuse) = ext.fts_fuse {
            TermFilter4096::Fuse(fuse)
        } else if has_fts {
            TermFilter4096::Bloom(Box::new(fts_bloom))
        } else {
            TermFilter4096::None
        };
        let senders = if let Some(fuse) = ext.sender_fuse {
            TermFilter2048::Fuse(fuse)
        } else if has_senders {
            TermFilter2048::Bloom(Box::new(sender_bloom))
        } else {
            TermFilter2048::None
        };
        let parents = if let Some(fuse) = ext.parent_fuse {
            TermFilter2048::Fuse(fuse)
        } else if has_parents {
            TermFilter2048::Bloom(Box::new(parent_bloom))
        } else {
            TermFilter2048::None
        };
        Some(Self {
            has_parents,
            has_fts,
            has_senders,
            has_ingested_fine,
            has_ingested_coarse,
            fts,
            senders,
            parents,
            ingested_bloom,
            kinds,
            sources,
            streams: LabelFilter::Unknown,
            has_short_text: ext.has_short_text,
            ascii_chars: ext.ascii_chars,
            key_range: ext.key_range,
        })
    }

    fn decode_fuse8_ext(bytes: &[u8], at: &mut usize) -> Option<Fuse8Ext> {
        let &sub_flags = bytes.get(*at)?;
        *at += 1;
        let allowed = FUSE8_SUB_FTS
            | FUSE8_SUB_SENDERS
            | FUSE8_SUB_PARENTS
            | FUSE8_SUB_SHORT_TEXT
            | FUSE8_SUB_KEY_RANGE;
        if sub_flags & !allowed != 0 {
            return None;
        }
        let decode_opt = |bit: u8, cursor: &mut usize| -> Option<Option<Fuse8>> {
            if sub_flags & bit != 0 {
                let (fuse, used) = Fuse8::decode_slice(&bytes[*cursor..])?;
                *cursor += used;
                Some(Some(fuse))
            } else {
                Some(None)
            }
        };
        let fts_fuse = decode_opt(FUSE8_SUB_FTS, at)?;
        let sender_fuse = decode_opt(FUSE8_SUB_SENDERS, at)?;
        let parent_fuse = decode_opt(FUSE8_SUB_PARENTS, at)?;
        let (has_short_text, ascii_chars) = if sub_flags & FUSE8_SUB_SHORT_TEXT != 0 {
            let lo = u64::from_le_bytes(take(bytes, at, 8)?.try_into().ok()?);
            let hi = u64::from_le_bytes(take(bytes, at, 8)?.try_into().ok()?);
            (true, [lo, hi])
        } else {
            (false, [0, 0])
        };
        let key_range = if sub_flags & FUSE8_SUB_KEY_RANGE != 0 {
            decode_key_range_payload(bytes, at)?
        } else {
            SegmentKeyRange::Unknown
        };
        Some(Fuse8Ext {
            fts_fuse,
            sender_fuse,
            parent_fuse,
            has_short_text,
            ascii_chars,
            key_range,
        })
    }
}

fn decode_term2048(bytes: &[u8], at: &mut usize, mode: u16) -> Option<TermFilter2048> {
    match mode {
        TERM_MODE_NONE => Some(TermFilter2048::None),
        TERM_MODE_BLOOM => {
            let slice = take(bytes, at, 256)?;
            Some(TermFilter2048::Bloom(Box::new(Bloom2048::from_bytes(
                slice.try_into().ok()?,
            ))))
        }
        TERM_MODE_FUSE => {
            let (fuse, used) = Fuse8::decode_slice(&bytes[*at..])?;
            *at += used;
            Some(TermFilter2048::Fuse(fuse))
        }
        _ => None,
    }
}

fn encode_key_range_payload(key_range: &SegmentKeyRange, out: &mut Vec<u8>) {
    match key_range {
        SegmentKeyRange::Empty => out.push(KEY_RANGE_MODE_EMPTY),
        SegmentKeyRange::ShortlexRange { min, max } => {
            out.push(KEY_RANGE_MODE_SHORTLEX);
            out.push(u8::try_from(min.len()).unwrap_or(0));
            out.extend_from_slice(min);
            out.push(u8::try_from(max.len()).unwrap_or(0));
            out.extend_from_slice(max);
        }
        SegmentKeyRange::Unknown => {}
    }
}

fn decode_key_range_payload(bytes: &[u8], at: &mut usize) -> Option<SegmentKeyRange> {
    let &mode = bytes.get(*at)?;
    *at += 1;
    match mode {
        KEY_RANGE_MODE_EMPTY => Some(SegmentKeyRange::Empty),
        KEY_RANGE_MODE_SHORTLEX => {
            let min_len = usize::from(*bytes.get(*at)?);
            *at += 1;
            if !(1..=KEY_RANGE_MAX_BYTES).contains(&min_len) {
                return None;
            }
            let min = take(bytes, at, min_len)?;
            let max_len = usize::from(*bytes.get(*at)?);
            *at += 1;
            if !(1..=KEY_RANGE_MAX_BYTES).contains(&max_len) {
                return None;
            }
            let max = take(bytes, at, max_len)?;
            if shortlex_cmp(min, max) == Ordering::Greater {
                return None;
            }
            Some(SegmentKeyRange::ShortlexRange {
                min: min.into(),
                max: max.into(),
            })
        }
        _ => None,
    }
}

#[inline]
pub(super) const fn expected_trailer_flags(index: IndexConfig) -> u32 {
    TRAILER_FLAG_BLOCKED_BLOOM2
        | TRAILER_FLAG_CANONICAL_POSTING_KEYS
        | (if index.fts_enabled {
            (1 << 0) | TRAILER_FLAG_SHORT_TEXT
        } else {
            0
        })
        | (if index.sender_enabled { 1 << 1 } else { 0 })
}

pub(super) fn validate_column_descs(descs: &[ColumnDesc; COLUMN_COUNT], body_len: u64) -> bool {
    let known_flags = FLAG_SPARSE_EMPTY
        | FLAG_CONSTANT_KIND
        | FLAG_DELTA_ORIGINS
        | FLAG_UNIT_STRIDE_SEQ
        | FLAG_TIMES_UNSIGNED_DELTA
        | FLAG_TIMES_GCD1000
        | FLAG_CUTS_SINGLE_SPAN_TRANSPOSED
        | FLAG_ZSTD_SEG_DICT
        | FLAG_CUTS_NO_UNSHAPED_REST;
    let mut cursor = 0u64;
    for desc in descs {
        if (desc.flags & !known_flags) != 0 {
            return false;
        }
        if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 && desc.codec != ZSTD_CODEC {
            return false;
        }
        if (desc.raw_len as usize) > MAX_COLUMN_RAW_BYTES {
            return false;
        }
        if u64::from(desc.rel_offset) != cursor {
            return false;
        }
        if desc.flags & FLAG_SPARSE_EMPTY != 0
            && (desc.raw_len != 0
                || desc.packed_len != 0
                || desc.crc32c != 0
                || desc.codec != RAW_CODEC)
        {
            return false;
        }
        let Some(next) = cursor.checked_add(u64::from(desc.packed_len)) else {
            return false;
        };
        cursor = next;
    }
    cursor == body_len
}

pub(super) fn parse_and_validate_block_header(
    raw: &[u8],
    total_block_len: u64,
    compact: bool,
) -> Option<ParsedBlockHeader> {
    if !compact {
        if raw.len() < BLOCK_HEADER_BYTES {
            return None;
        }
        let body_len = total_block_len.checked_sub(BLOCK_HEADER_BYTES as u64)?;
        let descs = parse_block_header(&raw[..BLOCK_HEADER_BYTES]);
        return validate_column_descs(&descs, body_len).then_some(ParsedBlockHeader {
            descs,
            header_len: BLOCK_HEADER_BYTES,
            whole_block_crc: None,
        });
    }
    if raw.len() < 2 {
        return None;
    }
    let word = u16::from_be_bytes([raw[0], raw[1]]);
    let allowed_bits = COMPACT_HEADER_PRESENT_MASK | COMPACT_HEADER_WHOLE_BLOCK_CRC;
    if (word & !allowed_bits) != 0 {
        return None;
    }
    let whole_crc_mode = (word & COMPACT_HEADER_WHOLE_BLOCK_CRC) != 0;
    if whole_crc_mode && total_block_len > u64::from(LAZY_METADATA_PREFIX_BYTES) {
        return None;
    }
    let present_mask = word & COMPACT_HEADER_PRESENT_MASK;
    let mut at = 2usize;
    let mut cursor = 0u64;
    let mut descs = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: FLAG_SPARSE_EMPTY,
        crc32c: 0,
    }; COLUMN_COUNT];

    for (idx, slot) in descs.iter_mut().enumerate() {
        let rel_offset = u32::try_from(cursor).ok()?;
        if (present_mask & (1u16 << idx)) == 0 {
            slot.rel_offset = rel_offset;
            continue;
        }
        let c0 = *raw.get(at)?;
        at += 1;
        let codec = if c0 < 255 {
            CodecId(u16::from(c0))
        } else {
            let hi_lo = take(raw, &mut at, 2)?;
            CodecId(u16::from_be_bytes([hi_lo[0], hi_lo[1]]))
        };
        let flags = u16::try_from(decode_uvarint(raw, &mut at)?).ok()?;
        let packed_len = u32::try_from(decode_uvarint(raw, &mut at)?).ok()?;
        let raw_len = if codec == RAW_CODEC {
            packed_len
        } else {
            u32::try_from(decode_uvarint(raw, &mut at)?).ok()?
        };
        let crc32c = if whole_crc_mode {
            0
        } else {
            read_u32(raw, &mut at)?
        };
        *slot = ColumnDesc {
            rel_offset,
            packed_len,
            raw_len,
            codec,
            flags,
            crc32c,
        };
        cursor = cursor.checked_add(u64::from(packed_len))?;
    }
    let whole_block_crc = if whole_crc_mode {
        Some(read_u32(raw, &mut at)?)
    } else {
        None
    };
    let header_len = at;
    let body_len = total_block_len.checked_sub(header_len as u64)?;
    validate_column_descs(&descs, body_len).then_some(ParsedBlockHeader {
        descs,
        header_len,
        whole_block_crc,
    })
}

/// Writes the compact variable block header immediately preceding `MAX_COMPACT_BLOCK_HEADER_BYTES`
/// inside `frame_buf` and returns the byte offset where the framed block begins.
pub(super) fn finalize_compact_block_in_place(
    descs: &mut [ColumnDesc; COLUMN_COUNT],
    known_crc_mask: u16,
    frame_buf: &mut [u8],
) -> usize {
    let body_len = frame_buf
        .len()
        .saturating_sub(MAX_COMPACT_BLOCK_HEADER_BYTES);
    let mut present_mask = 0u16;
    let mut present_count = 0usize;
    let mut base_hdr_len = 2usize;

    for (idx, desc) in descs.iter().enumerate() {
        let canonical_empty = desc.raw_len == 0
            && desc.packed_len == 0
            && desc.codec == RAW_CODEC
            && desc.flags == FLAG_SPARSE_EMPTY;
        if canonical_empty {
            continue;
        }
        present_mask |= 1u16 << idx;
        present_count += 1;
        base_hdr_len += if desc.codec.0 <= 254 { 1 } else { 3 };
        base_hdr_len += uvarint_len(u64::from(desc.flags));
        base_hdr_len += uvarint_len(u64::from(desc.packed_len));
        if desc.codec != RAW_CODEC {
            base_hdr_len += uvarint_len(u64::from(desc.raw_len));
        }
    }

    let whole_hdr_len = base_hdr_len + 4;
    let use_whole_crc = whole_hdr_len + body_len <= LAZY_METADATA_PREFIX_BYTES as usize;
    let hdr_len = if use_whole_crc {
        whole_hdr_len
    } else {
        base_hdr_len + present_count * 4
    };
    let start = MAX_COMPACT_BLOCK_HEADER_BYTES.saturating_sub(hdr_len);

    let whole_crc = if use_whole_crc {
        let body = &frame_buf[MAX_COMPACT_BLOCK_HEADER_BYTES..];
        crc32c::crc32c(body)
    } else {
        let body = &frame_buf[MAX_COMPACT_BLOCK_HEADER_BYTES..];
        for (idx, desc) in descs.iter_mut().enumerate() {
            if (present_mask & (1u16 << idx)) == 0 || (known_crc_mask & (1u16 << idx)) != 0 {
                continue;
            }
            if desc.packed_len == 0 {
                desc.crc32c = 0;
            } else {
                let s = desc.rel_offset as usize;
                let e = s.saturating_add(desc.packed_len as usize);
                desc.crc32c = body.get(s..e).map_or(0, crc32c::crc32c);
            }
        }
        0
    };

    let mut hdr_scratch = Vec::with_capacity(hdr_len);
    let word = present_mask
        | if use_whole_crc {
            COMPACT_HEADER_WHOLE_BLOCK_CRC
        } else {
            0
        };
    hdr_scratch.extend_from_slice(&word.to_be_bytes());
    for (idx, desc) in descs.iter().enumerate() {
        if (present_mask & (1u16 << idx)) == 0 {
            continue;
        }
        if desc.codec.0 <= 254 {
            hdr_scratch.push(u8::try_from(desc.codec.0).unwrap_or(0));
        } else {
            hdr_scratch.push(255);
            hdr_scratch.extend_from_slice(&desc.codec.0.to_be_bytes());
        }
        encode_uvarint(u64::from(desc.flags), &mut hdr_scratch);
        encode_uvarint(u64::from(desc.packed_len), &mut hdr_scratch);
        if desc.codec != RAW_CODEC {
            encode_uvarint(u64::from(desc.raw_len), &mut hdr_scratch);
        }
        if !use_whole_crc {
            hdr_scratch.extend_from_slice(&desc.crc32c.to_be_bytes());
        }
    }
    if use_whole_crc {
        hdr_scratch.extend_from_slice(&whole_crc.to_be_bytes());
    }
    debug_assert_eq!(hdr_scratch.len(), hdr_len);
    frame_buf[start..MAX_COMPACT_BLOCK_HEADER_BYTES].copy_from_slice(&hdr_scratch);
    start
}

pub(super) fn parse_block_header(header: &[u8]) -> [ColumnDesc; COLUMN_COUNT] {
    let mut out = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: 0,
        crc32c: 0,
    }; COLUMN_COUNT];
    for (idx, slot) in out.iter_mut().enumerate() {
        let base = idx * 20;
        slot.rel_offset = u32::from_be_bytes([
            header[base],
            header[base + 1],
            header[base + 2],
            header[base + 3],
        ]);
        slot.packed_len = u32::from_be_bytes([
            header[base + 4],
            header[base + 5],
            header[base + 6],
            header[base + 7],
        ]);
        slot.raw_len = u32::from_be_bytes([
            header[base + 8],
            header[base + 9],
            header[base + 10],
            header[base + 11],
        ]);
        slot.codec = CodecId(u16::from_be_bytes([header[base + 12], header[base + 13]]));
        slot.flags = u16::from_be_bytes([header[base + 14], header[base + 15]]);
        slot.crc32c = u32::from_be_bytes([
            header[base + 16],
            header[base + 17],
            header[base + 18],
            header[base + 19],
        ]);
    }
    out
}

pub(super) fn encode_sparse_parents(items: &[(u16, u16, u64)]) -> Vec<u8> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + items.len() * 8);
    let count = u16::try_from(items.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for &(row, nid, seq) in items {
        out.extend_from_slice(&row.to_be_bytes());
        out.extend_from_slice(&nid.to_be_bytes());
        encode_uvarint(seq, &mut out);
    }
    out
}

pub(super) fn decode_sparse_parents(bytes: &[u8]) -> Option<Vec<(u16, u16, u64)>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut at = 0;
    let count = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?) as usize;
    if count
        .checked_mul(5)
        .is_none_or(|need| need > bytes.len() - at)
    {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let nid = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let seq = decode_uvarint(bytes, &mut at)?;
        out.push((row, nid, seq));
    }
    (at == bytes.len()).then_some(out)
}

pub(super) fn encode_sparse_dedups(items: &[(u16, [u8; 16])]) -> Vec<u8> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + items.len() * 18);
    let count = u16::try_from(items.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for &(row, key) in items {
        out.extend_from_slice(&row.to_be_bytes());
        out.extend_from_slice(&key);
    }
    out
}

pub(super) fn decode_sparse_dedups(bytes: &[u8]) -> Option<Vec<(u16, [u8; 16])>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut at = 0;
    let count = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?) as usize;
    if count.checked_mul(18) != Some(bytes.len() - at) {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let key: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        out.push((row, key));
    }
    (at == bytes.len()).then_some(out)
}

#[cfg(test)]
pub(super) fn encode_dicts(streams: &[StreamId], kinds: &[Kind], nodes: &[NodeId]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uvarint(streams.len() as u64, &mut out);
    for sid in streams {
        write_str(&mut out, sid.source.as_ref());
        write_str(&mut out, sid.stream.as_ref());
    }
    encode_uvarint(kinds.len() as u64, &mut out);
    for kind in kinds {
        write_str(&mut out, kind.as_ref());
    }
    encode_uvarint(nodes.len() as u64, &mut out);
    for node in nodes {
        out.extend_from_slice(node.as_bytes());
    }
    out
}

pub(super) fn decode_dicts(bytes: &[u8]) -> Option<Dictionaries> {
    let mut at = 0;
    let scount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    if scount
        .checked_mul(2)
        .is_none_or(|need| need > bytes.len() - at)
    {
        return None;
    }
    let mut streams = Vec::with_capacity(scount);
    for _ in 0..scount {
        let source = InstanceName::try_from(read_str(bytes, &mut at)?).ok()?;
        let stream = Stream::try_from(read_str(bytes, &mut at)?).ok()?;
        let sid = StreamId { source, stream };
        if streams.last().is_some_and(|prev| prev >= &sid) {
            return None;
        }
        streams.push(sid);
    }
    let kcount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    if kcount > bytes.len() - at {
        return None;
    }
    let mut kinds = Vec::with_capacity(kcount);
    for _ in 0..kcount {
        kinds.push(Kind::try_from(read_str(bytes, &mut at)?).ok()?);
    }
    let ncount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    if ncount.checked_mul(16) != Some(bytes.len() - at) {
        return None;
    }
    let mut nodes = Vec::with_capacity(ncount);
    for _ in 0..ncount {
        let raw: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        nodes.push(NodeId::from(raw));
    }
    let stream_table = StreamTable::from_stream_ids(&streams)?;
    (at == bytes.len()).then_some(Dictionaries {
        streams: stream_table,
        kinds: Arc::from(kinds),
        nodes: nodes.into_boxed_slice(),
    })
}

pub(super) fn encode_dicts_compact(
    streams: &[StreamId],
    kinds: &[Kind],
    nodes: &[NodeId],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uvarint(streams.len() as u64, &mut out);

    let mut unique_sources: Vec<&InstanceName> = Vec::new();
    let mut source_runs: Vec<(u32, u32)> = Vec::new();
    for sid in streams {
        let src_idx = if unique_sources.last().copied() == Some(&sid.source) {
            u32::try_from(unique_sources.len() - 1).unwrap_or(u32::MAX)
        } else {
            let idx = u32::try_from(unique_sources.len()).unwrap_or(u32::MAX);
            unique_sources.push(&sid.source);
            idx
        };
        if let Some(last_run) = source_runs.last_mut()
            && last_run.0 == src_idx
        {
            last_run.1 = last_run.1.saturating_add(1);
        } else {
            source_runs.push((src_idx, 1));
        }
    }

    encode_uvarint(unique_sources.len() as u64, &mut out);
    for src in &unique_sources {
        write_str(&mut out, src.as_ref());
    }
    encode_uvarint(source_runs.len() as u64, &mut out);
    for (src_idx, run_len) in source_runs {
        encode_uvarint(u64::from(src_idx), &mut out);
        encode_uvarint(u64::from(run_len), &mut out);
    }

    let mut prev_name: &[u8] = &[];
    for sid in streams {
        let cur = sid.stream.as_ref().as_bytes();
        let shared = prev_name
            .iter()
            .zip(cur.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = &cur[shared..];
        encode_uvarint(shared as u64, &mut out);
        encode_uvarint(suffix.len() as u64, &mut out);
        out.extend_from_slice(suffix);
        prev_name = cur;
    }

    encode_uvarint(kinds.len() as u64, &mut out);
    for kind in kinds {
        write_str(&mut out, kind.as_ref());
    }
    encode_uvarint(nodes.len() as u64, &mut out);
    for node in nodes {
        out.extend_from_slice(node.as_bytes());
    }
    out
}

fn decode_compact_source_runs<T: Copy + TryFrom<usize>>(
    bytes: &[u8],
    at: &mut usize,
    scount: usize,
    src_count: usize,
    run_count: usize,
) -> Option<Box<[T]>> {
    let mut indices = Vec::with_capacity(scount);
    for _ in 0..run_count {
        let src_idx = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
        let run_len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
        if src_idx >= src_count || run_len == 0 {
            return None;
        }
        if indices.len().checked_add(run_len)? > scount {
            return None;
        }
        let idx = T::try_from(src_idx).ok()?;
        indices.resize(indices.len() + run_len, idx);
    }
    (indices.len() == scount).then(|| indices.into_boxed_slice())
}

fn decode_compact_stream_table(bytes: &[u8], at: &mut usize) -> Option<StreamTable> {
    let scount = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    if scount
        .checked_mul(2)
        .is_none_or(|need| need > bytes.len() - *at)
    {
        return None;
    }

    let src_count = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    if src_count > scount
        || src_count
            .checked_mul(2)
            .is_none_or(|need| need > bytes.len() - *at)
    {
        return None;
    }
    if (scount == 0) != (src_count == 0) {
        return None;
    }
    let mut sources = Vec::with_capacity(src_count);
    for _ in 0..src_count {
        let src = InstanceName::try_from(read_str(bytes, at)?).ok()?;
        if sources.last().is_some_and(|prev| prev >= &src) {
            return None;
        }
        sources.push(src);
    }

    let run_count = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    if run_count > scount
        || run_count
            .checked_mul(2)
            .is_none_or(|need| need > bytes.len() - *at)
    {
        return None;
    }
    let source_indices = if src_count <= (u16::MAX as usize) + 1 {
        SourceIndices::U16(decode_compact_source_runs::<u16>(
            bytes, at, scount, src_count, run_count,
        )?)
    } else {
        SourceIndices::U32(decode_compact_source_runs::<u32>(
            bytes, at, scount, src_count, run_count,
        )?)
    };

    let mut stream_offsets = Vec::with_capacity(scount.saturating_add(1));
    stream_offsets.push(0u32);
    let mut name_bytes =
        Vec::with_capacity(scount.saturating_mul(16).min(bytes.len().saturating_mul(4)));
    let mut prev_start = 0usize;
    let mut prev_len = 0usize;
    for i in 0..scount {
        let shared = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
        let suffix_len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
        if shared > prev_len {
            return None;
        }
        let cur_len = shared.checked_add(suffix_len)?;
        if cur_len == 0 || cur_len > 256 {
            return None;
        }
        let suffix = take(bytes, at, suffix_len)?;
        let cur_start = name_bytes.len();
        name_bytes.extend_from_within(prev_start..prev_start + shared);
        name_bytes.extend_from_slice(suffix);
        let cur_end = name_bytes.len();
        let cur_str = std::str::from_utf8(&name_bytes[cur_start..cur_end]).ok()?;
        let _ = Stream::try_from(cur_str).ok()?;
        if i > 0 {
            let prev_src = sources.get(source_indices.get(i - 1)?)?;
            let cur_src = sources.get(source_indices.get(i)?)?;
            let prev_str =
                std::str::from_utf8(&name_bytes[prev_start..prev_start + prev_len]).ok()?;
            match prev_src.cmp(cur_src).then_with(|| prev_str.cmp(cur_str)) {
                Ordering::Less => {}
                Ordering::Equal | Ordering::Greater => return None,
            }
        }
        stream_offsets.push(u32::try_from(cur_end).ok()?);
        prev_start = cur_start;
        prev_len = cur_len;
    }
    let stream_names = String::from_utf8(name_bytes).ok()?.into_boxed_str();
    Some(StreamTable {
        sources: sources.into_boxed_slice(),
        source_indices,
        stream_offsets: stream_offsets.into_boxed_slice(),
        stream_names,
    })
}

pub(super) fn decode_dicts_compact(bytes: &[u8]) -> Option<Dictionaries> {
    let mut at = 0usize;
    let streams = decode_compact_stream_table(bytes, &mut at)?;
    let kcount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    if kcount > bytes.len() - at {
        return None;
    }
    let mut kinds = Vec::with_capacity(kcount);
    for _ in 0..kcount {
        kinds.push(Kind::try_from(read_str(bytes, &mut at)?).ok()?);
    }
    let ncount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    if ncount.checked_mul(16) != Some(bytes.len() - at) {
        return None;
    }
    let mut nodes = Vec::with_capacity(ncount);
    for _ in 0..ncount {
        let raw: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        nodes.push(NodeId::from(raw));
    }
    (at == bytes.len()).then_some(Dictionaries {
        streams,
        kinds: Arc::from(kinds),
        nodes: nodes.into_boxed_slice(),
    })
}

#[cfg(test)]
pub(super) fn encode_block_page(blocks: &[BlockMeta]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + blocks.len() * 85);
    let count = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for b in blocks {
        out.extend_from_slice(&b.block_id.to_be_bytes());
        out.extend_from_slice(&b.stream_idx.to_be_bytes());
        out.extend_from_slice(&b.file_offset.to_be_bytes());
        out.extend_from_slice(&b.block_len.to_be_bytes());
        out.extend_from_slice(&b.event_count.to_be_bytes());
        out.extend_from_slice(&b.min_seq.get().to_be_bytes());
        out.extend_from_slice(&b.max_seq.get().to_be_bytes());
        out.extend_from_slice(&b.earliest_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.latest_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.earliest_ingested_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.latest_ingested_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.kind_mask.to_be_bytes());
        let mut flags = 0u8;
        if b.has_parents {
            flags |= META_FLAG_HAS_PARENTS;
        }
        if b.seq_sorted {
            flags |= META_FLAG_SEQ_SORTED;
        }
        if b.has_dedups {
            flags |= META_FLAG_HAS_DEDUPS;
        }
        out.push(flags);
    }
    out
}

pub(super) fn decode_block_page(bytes: &[u8]) -> Option<Vec<BlockMeta>> {
    let mut at = 0;
    let count = read_u32(bytes, &mut at)? as usize;
    if count.checked_mul(81) != Some(bytes.len() - at) {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let block_id = read_u32(bytes, &mut at)?;
        let stream_idx = read_u32(bytes, &mut at)?;
        let file_offset = read_u64(bytes, &mut at)?;
        let block_len = read_u32(bytes, &mut at)?;
        let event_count = read_u32(bytes, &mut at)?;
        let min_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
        let max_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
        let earliest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let earliest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let latest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let kind_mask = read_u64(bytes, &mut at)?;
        let flags = take(bytes, &mut at, 1)?[0];
        out.push(BlockMeta {
            block_id,
            stream_idx,
            file_offset,
            block_len,
            event_count,
            min_seq,
            max_seq,
            earliest_at,
            latest_at,
            earliest_ingested_at,
            latest_ingested_at,
            kind_mask,
            has_parents: flags & META_FLAG_HAS_PARENTS != 0,
            seq_sorted: flags & META_FLAG_SEQ_SORTED != 0,
            has_dedups: flags & META_FLAG_HAS_DEDUPS != 0,
        });
    }
    (at == bytes.len()).then_some(out)
}

fn encode_flag_bitset(
    blocks: &[BlockMeta],
    get: impl Fn(&BlockMeta) -> bool,
    out: &mut Vec<u8>,
) -> u8 {
    let any_true = blocks.iter().any(&get);
    let any_false = blocks.iter().any(|b| !get(b));
    if !any_true {
        return 0;
    }
    if !any_false {
        return 1;
    }
    let byte_len = blocks.len().div_ceil(8);
    let base = out.len();
    out.resize(base + byte_len, 0);
    for (idx, b) in blocks.iter().enumerate() {
        if get(b) {
            out[base + (idx >> 3)] |= 1u8 << (idx & 7);
        }
    }
    2
}

fn decode_flag_bitset(mode: u8, count: usize, bytes: &[u8], at: &mut usize) -> Option<Vec<bool>> {
    match mode {
        0 => Some(vec![false; count]),
        1 => Some(vec![true; count]),
        2 => {
            let byte_len = count.div_ceil(8);
            let slice = take(bytes, at, byte_len)?;
            let rem = count & 7;
            if rem != 0 && (slice[byte_len - 1] >> rem) != 0 {
                return None;
            }
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                out.push(((slice[idx >> 3] >> (idx & 7)) & 1) != 0);
            }
            Some(out)
        }
        _ => None,
    }
}

pub(super) fn encode_block_page_columnar(blocks: &[BlockMeta]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + blocks.len() * 18);
    encode_uvarint(blocks.len() as u64, &mut out);
    let Some(first) = blocks.first() else {
        return out;
    };
    out.extend_from_slice(&first.block_id.to_be_bytes());
    out.extend_from_slice(&first.file_offset.to_be_bytes());

    let mut prev_stream = 0u32;
    for b in blocks {
        encode_uvarint(
            u64::from(b.stream_idx.saturating_sub(prev_stream)),
            &mut out,
        );
        prev_stream = b.stream_idx;
    }
    for b in blocks {
        encode_uvarint(u64::from(b.block_len), &mut out);
    }
    for b in blocks {
        encode_uvarint(u64::from(b.event_count.saturating_sub(1)), &mut out);
    }
    let mut prev_min_seq = 0u64;
    for b in blocks {
        let cur = b.min_seq.get();
        encode_uvarint(
            zigzag_encode(cur.wrapping_sub(prev_min_seq).cast_signed()),
            &mut out,
        );
        prev_min_seq = cur;
    }
    for b in blocks {
        encode_uvarint(b.max_seq.get().saturating_sub(b.min_seq.get()), &mut out);
    }
    let mut prev_earliest = 0i64;
    for b in blocks {
        let cur = b.earliest_at.as_millis();
        encode_uvarint(zigzag_encode(cur.wrapping_sub(prev_earliest)), &mut out);
        prev_earliest = cur;
    }
    for b in blocks {
        let span = b
            .latest_at
            .as_millis()
            .wrapping_sub(b.earliest_at.as_millis())
            .cast_unsigned();
        encode_uvarint(span, &mut out);
    }
    for b in blocks {
        let off = b
            .earliest_ingested_at
            .as_millis()
            .wrapping_sub(b.earliest_at.as_millis());
        encode_uvarint(zigzag_encode(off), &mut out);
    }
    for b in blocks {
        let span = b
            .latest_ingested_at
            .as_millis()
            .wrapping_sub(b.earliest_ingested_at.as_millis())
            .cast_unsigned();
        encode_uvarint(span, &mut out);
    }
    let mut prev_km = 0u64;
    for b in blocks {
        encode_uvarint(b.kind_mask ^ prev_km, &mut out);
        prev_km = b.kind_mask;
    }

    let mode_pos = out.len();
    out.push(0);
    let m_parents = encode_flag_bitset(blocks, |b| b.has_parents, &mut out);
    let m_seq_sorted = encode_flag_bitset(blocks, |b| b.seq_sorted, &mut out);
    let m_dedups = encode_flag_bitset(blocks, |b| b.has_dedups, &mut out);
    out[mode_pos] = m_parents | (m_seq_sorted << 2) | (m_dedups << 4);
    out
}

struct ColumnarTimestamps {
    earliest_at: Vec<Timestamp>,
    latest_at: Vec<Timestamp>,
    earliest_ingested: Vec<Timestamp>,
    latest_ingested: Vec<Timestamp>,
}

fn decode_columnar_timestamps(
    bytes: &[u8],
    at: &mut usize,
    count: usize,
) -> Option<ColumnarTimestamps> {
    let mut earliest_at = Vec::with_capacity(count);
    let mut prev_earliest = 0i64;
    for _ in 0..count {
        let delta = zigzag_decode(decode_uvarint(bytes, at)?);
        prev_earliest = prev_earliest.wrapping_add(delta);
        earliest_at.push(Timestamp::from_millis(prev_earliest));
    }

    let mut latest_at = Vec::with_capacity(count);
    for &earliest in &earliest_at {
        let span = decode_uvarint(bytes, at)?;
        let latest = earliest.as_millis().wrapping_add(span.cast_signed());
        if latest < earliest.as_millis() {
            return None;
        }
        latest_at.push(Timestamp::from_millis(latest));
    }

    let mut earliest_ingested = Vec::with_capacity(count);
    for &earliest in &earliest_at {
        let off = zigzag_decode(decode_uvarint(bytes, at)?);
        earliest_ingested.push(Timestamp::from_millis(
            earliest.as_millis().wrapping_add(off),
        ));
    }

    let mut latest_ingested = Vec::with_capacity(count);
    for &earliest_ing in &earliest_ingested {
        let span = decode_uvarint(bytes, at)?;
        let latest = earliest_ing.as_millis().wrapping_add(span.cast_signed());
        if latest < earliest_ing.as_millis() {
            return None;
        }
        latest_ingested.push(Timestamp::from_millis(latest));
    }

    Some(ColumnarTimestamps {
        earliest_at,
        latest_at,
        earliest_ingested,
        latest_ingested,
    })
}

pub(super) fn decode_block_page_columnar(bytes: &[u8]) -> Option<Vec<BlockMeta>> {
    let mut at = 0usize;
    let count = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    if count == 0 {
        return (at == bytes.len()).then(Vec::new);
    }
    if count > PAGE_BLOCKS
        || count
            .checked_mul(10)
            .is_none_or(|need| need > bytes.len() - at)
    {
        return None;
    }
    let first_block_id = read_u32(bytes, &mut at)?;
    let base_file_offset = read_u64(bytes, &mut at)?;

    let mut stream_indices = Vec::with_capacity(count);
    let mut prev_stream = 0u32;
    for _ in 0..count {
        let delta = u32::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
        prev_stream = prev_stream.checked_add(delta)?;
        stream_indices.push(prev_stream);
    }

    let mut block_lens = Vec::with_capacity(count);
    for _ in 0..count {
        block_lens.push(u32::try_from(decode_uvarint(bytes, &mut at)?).ok()?);
    }

    let mut event_counts = Vec::with_capacity(count);
    for _ in 0..count {
        let raw = u32::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
        event_counts.push(raw.checked_add(1)?);
    }

    let mut min_seqs = Vec::with_capacity(count);
    let mut prev_min_seq = 0u64;
    for _ in 0..count {
        let delta = zigzag_decode(decode_uvarint(bytes, &mut at)?);
        prev_min_seq = prev_min_seq.wrapping_add(delta.cast_unsigned());
        min_seqs.push(Sequence::new(NonZeroU64::new(prev_min_seq)?));
    }

    let mut max_seqs = Vec::with_capacity(count);
    for &min_seq in &min_seqs {
        let span = decode_uvarint(bytes, &mut at)?;
        let max_raw = min_seq.get().checked_add(span)?;
        max_seqs.push(Sequence::new(NonZeroU64::new(max_raw)?));
    }

    let ts = decode_columnar_timestamps(bytes, &mut at, count)?;

    let mut kind_masks = Vec::with_capacity(count);
    let mut prev_km = 0u64;
    for _ in 0..count {
        prev_km ^= decode_uvarint(bytes, &mut at)?;
        kind_masks.push(prev_km);
    }

    let mode_byte = take(bytes, &mut at, 1)?[0];
    if (mode_byte & 0xc0) != 0 {
        return None;
    }
    let has_parents = decode_flag_bitset(mode_byte & 3, count, bytes, &mut at)?;
    let seq_sorted = decode_flag_bitset((mode_byte >> 2) & 3, count, bytes, &mut at)?;
    let has_dedups = decode_flag_bitset((mode_byte >> 4) & 3, count, bytes, &mut at)?;
    if at != bytes.len() {
        return None;
    }

    let mut out = Vec::with_capacity(count);
    let mut file_offset = base_file_offset;
    for i in 0..count {
        let block_id = first_block_id.checked_add(u32::try_from(i).ok()?)?;
        let block_len = block_lens[i];
        out.push(BlockMeta {
            block_id,
            stream_idx: stream_indices[i],
            file_offset,
            block_len,
            event_count: event_counts[i],
            min_seq: min_seqs[i],
            max_seq: max_seqs[i],
            earliest_at: ts.earliest_at[i],
            latest_at: ts.latest_at[i],
            earliest_ingested_at: ts.earliest_ingested[i],
            latest_ingested_at: ts.latest_ingested[i],
            kind_mask: kind_masks[i],
            has_parents: has_parents[i],
            seq_sorted: seq_sorted[i],
            has_dedups: has_dedups[i],
        });
        file_offset = file_offset.checked_add(u64::from(block_len))?;
    }
    Some(out)
}

pub(super) fn encode_overlays(entries: &[(u32, Key, OverlayEntry)]) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    encode_uvarint(entries.len() as u64, &mut out);
    for (stream_idx, key, entry) in entries {
        out.extend_from_slice(&stream_idx.to_be_bytes());
        write_str(&mut out, key.as_ref());
        out.extend_from_slice(&entry.latest_seq.get().to_be_bytes());
        out.extend_from_slice(&entry.latest_at.as_millis().to_be_bytes());
        out.push(u8::from(entry.deleted));
    }
    out
}

pub(super) fn find_overlay_in_raw(
    bytes: &[u8],
    wanted_stream: u32,
    wanted_key: &str,
) -> Result<Option<OverlayEntry>, ()> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut at = 0;
    let count = usize::try_from(decode_uvarint(bytes, &mut at).ok_or(())?).map_err(|_| ())?;
    let mut found = None;
    for _ in 0..count {
        let stream_idx = read_u32(bytes, &mut at).ok_or(())?;
        let key = read_str(bytes, &mut at).ok_or(())?;
        let latest_seq =
            Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at).ok_or(())?).ok_or(())?);
        let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at).ok_or(())?);
        let deleted = take(bytes, &mut at, 1).ok_or(())?[0] != 0;
        if stream_idx == wanted_stream && key == wanted_key {
            found = Some(OverlayEntry {
                latest_seq,
                latest_at,
                deleted,
            });
        }
    }
    if at == bytes.len() {
        Ok(found)
    } else {
        Err(())
    }
}

pub(super) fn decode_overlays_grouped(bytes: &[u8]) -> Option<ReaderOverlaysMap> {
    if bytes.is_empty() {
        return Some(HashMap::with_hasher(FastBuildHasher));
    }
    let mut at = 0;
    let count = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut map: ReaderOverlaysMap = HashMap::with_hasher(FastBuildHasher);
    for _ in 0..count {
        let stream_idx = read_u32(bytes, &mut at)?;
        let key = Key::try_from(read_str(bytes, &mut at)?).ok()?;
        let latest_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
        let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let deleted = take(bytes, &mut at, 1)?[0] != 0;
        map.entry(stream_idx).or_default().push((
            key,
            OverlayEntry {
                latest_seq,
                latest_at,
                deleted,
            },
        ));
    }
    if at != bytes.len() {
        return None;
    }
    for entries in map.values_mut() {
        if !entries.is_sorted_by(|a, b| a.0 <= b.0) {
            entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }
    }
    Some(map)
}

fn uvarint_len(mut v: u64) -> usize {
    let mut len = 1usize;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

fn encoded_label_filter_len<T: AsRef<str>>(filter: &LabelFilter<T>) -> usize {
    match filter {
        LabelFilter::Exact(items) if items.len() <= LABEL_EXACT_MAX => {
            let mut total = 2usize;
            for item in items {
                let raw_len = item.as_ref().len();
                total += uvarint_len(raw_len as u64) + raw_len;
            }
            total
        }
        LabelFilter::Exact(_) | LabelFilter::Bloom(_) => 33,
        LabelFilter::Unknown => 1,
    }
}

fn encode_label_filter_as_bloom<T: AsRef<str>>(filter: &LabelFilter<T>, out: &mut Vec<u8>) {
    match filter {
        LabelFilter::Exact(items) => {
            let mut bloom = Bloom256::default();
            for item in items {
                bloom.insert_bytes(item.as_ref().as_bytes());
            }
            out.push(LABEL_MODE_BLOOM);
            out.extend_from_slice(bloom.as_bytes());
        }
        LabelFilter::Bloom(bloom) => {
            out.push(LABEL_MODE_BLOOM);
            out.extend_from_slice(bloom.as_bytes());
        }
        LabelFilter::Unknown => out.push(LABEL_MODE_UNKNOWN),
    }
}

pub(super) fn encode_label_filter<T: AsRef<str>>(filter: &LabelFilter<T>, out: &mut Vec<u8>) {
    match filter {
        LabelFilter::Exact(items) if items.len() <= LABEL_EXACT_MAX => {
            out.push(LABEL_MODE_EXACT);
            out.push(u8::try_from(items.len()).unwrap_or(0));
            for item in items {
                let raw = item.as_ref().as_bytes();
                encode_uvarint(raw.len() as u64, out);
                out.extend_from_slice(raw);
            }
        }
        LabelFilter::Exact(items) => {
            let mut bloom = Bloom256::default();
            for item in items {
                bloom.insert_bytes(item.as_ref().as_bytes());
            }
            out.push(LABEL_MODE_BLOOM);
            out.extend_from_slice(bloom.as_bytes());
        }
        LabelFilter::Bloom(bloom) => {
            out.push(LABEL_MODE_BLOOM);
            out.extend_from_slice(bloom.as_bytes());
        }
        LabelFilter::Unknown => {
            out.push(LABEL_MODE_UNKNOWN);
        }
    }
}

pub(super) fn decode_label_filter<T, E>(
    bytes: &[u8],
    at: &mut usize,
    parse: impl Fn(&str) -> Result<T, E>,
) -> Option<LabelFilter<T>> {
    let &mode = bytes.get(*at)?;
    *at += 1;
    match mode {
        LABEL_MODE_EXACT => {
            let count = usize::from(*bytes.get(*at)?);
            *at += 1;
            if count > LABEL_EXACT_MAX {
                return None;
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                let len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
                let raw = take(bytes, at, len)?;
                let text = std::str::from_utf8(raw).ok()?;
                items.push(parse(text).ok()?);
            }
            Some(LabelFilter::Exact(items.into_boxed_slice()))
        }
        LABEL_MODE_BLOOM => {
            let raw = take(bytes, at, 32)?;
            let arr: [u8; 32] = raw.try_into().ok()?;
            Some(LabelFilter::Bloom(Bloom256::from_bytes(arr)))
        }
        LABEL_MODE_UNKNOWN => Some(LabelFilter::Unknown),
        _ => None,
    }
}

pub(super) fn build_kinds_label_filter(
    dict_kinds: &[Kind],
    used_low: u64,
    used_high: &HashSet<u16, FastBuildHasher>,
) -> LabelFilter<Kind> {
    let mut kinds = Vec::new();
    let mut mask = used_low;
    while mask != 0 {
        let bit = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if let Some(kind) = dict_kinds.get(bit) {
            kinds.push(kind.clone());
        }
    }
    for &kid in used_high {
        if let Some(kind) = dict_kinds.get(usize::from(kid)) {
            kinds.push(kind.clone());
        }
    }
    if kinds.len() <= LABEL_EXACT_MAX {
        kinds.sort_unstable();
        kinds.dedup();
        LabelFilter::Exact(kinds.into_boxed_slice())
    } else {
        let mut bloom = Bloom256::default();
        for kind in &kinds {
            bloom.insert_bytes(kind.as_ref().as_bytes());
        }
        LabelFilter::Bloom(bloom)
    }
}

pub(super) fn build_sources_label_filter(streams: &[StreamId]) -> LabelFilter<InstanceName> {
    let mut seen: HashSet<InstanceName, FastBuildHasher> = HashSet::with_hasher(FastBuildHasher);
    for stream in streams {
        seen.insert(stream.source.clone());
    }
    if seen.len() <= LABEL_EXACT_MAX {
        let mut sources: Vec<InstanceName> = seen.into_iter().collect();
        sources.sort_unstable();
        LabelFilter::Exact(sources.into_boxed_slice())
    } else {
        let mut bloom = Bloom256::default();
        for source in &seen {
            bloom.insert_bytes(source.as_ref().as_bytes());
        }
        LabelFilter::Bloom(bloom)
    }
}

pub(super) fn build_streams_label_filter(streams: &[StreamId]) -> LabelFilter<Stream> {
    let mut seen: HashSet<Stream, FastBuildHasher> = HashSet::with_hasher(FastBuildHasher);
    for sid in streams {
        seen.insert(sid.stream.clone());
    }
    if seen.len() <= LABEL_EXACT_MAX {
        let mut items: Vec<Stream> = seen.into_iter().collect();
        items.sort_unstable();
        LabelFilter::Exact(items.into_boxed_slice())
    } else {
        let mut bloom = Bloom256::default();
        for stream in &seen {
            bloom.insert_bytes(stream.as_ref().as_bytes());
        }
        LabelFilter::Bloom(bloom)
    }
}

pub(super) fn encode_hot_index_dirs(dirs: [&[u8]; HOT_INDEX_DIR_SLOTS]) -> Vec<u8> {
    let body_len: usize = dirs.iter().map(|s| s.len()).sum();
    if body_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(HOT_INDEX_DIR_SLOTS * 4 + body_len);
    for slice in dirs {
        let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
    }
    for slice in dirs {
        out.extend_from_slice(slice);
    }
    out
}

pub(super) fn decode_hot_index_dirs(raw: Vec<u8>) -> Option<HotIndexDirs> {
    if raw.is_empty() {
        return Some(HotIndexDirs::empty());
    }
    let header_len = HOT_INDEX_DIR_SLOTS * 4;
    if raw.len() < header_len {
        return None;
    }
    let mut spans = [(0usize, 0usize); HOT_INDEX_DIR_SLOTS];
    let mut cursor = header_len;
    for (slot, span) in spans.iter_mut().enumerate() {
        let off = slot * 4;
        let len = u32::from_be_bytes(raw[off..off + 4].try_into().ok()?) as usize;
        let end = cursor.checked_add(len)?;
        if end > raw.len() {
            return None;
        }
        *span = (cursor, end);
        cursor = end;
    }
    (cursor == raw.len()).then(|| HotIndexDirs {
        raw: raw.into_boxed_slice(),
        spans,
    })
}

pub(super) fn encode_directory(dir: &Directory, filter_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dir.event_count.to_be_bytes());
    out.extend_from_slice(&dir.block_count.to_be_bytes());
    out.push(dir.row_bits);
    out.extend_from_slice(&dir.min_seq.get().to_be_bytes());
    out.extend_from_slice(&dir.max_seq.get().to_be_bytes());
    out.extend_from_slice(&dir.earliest_at.as_millis().to_be_bytes());
    out.extend_from_slice(&dir.latest_at.as_millis().to_be_bytes());
    out.extend_from_slice(&dir.earliest_ingested_at.as_millis().to_be_bytes());
    out.extend_from_slice(&dir.latest_ingested_at.as_millis().to_be_bytes());
    let detached = (dir.trailer_flags & TRAILER_FLAG_DETACHED_FILTER) != 0;
    if detached {
        encode_section_ref(
            SectionRef {
                offset: dir.filter_span.0,
                len: dir.filter_span.1,
                crc32c: dir.filter_crc32c,
            },
            &mut out,
        );
        out.push(u8::from(dir.has_short_text));
        out.extend_from_slice(&dir.ascii_chars[0].to_be_bytes());
        out.extend_from_slice(&dir.ascii_chars[1].to_be_bytes());
    } else {
        let flen = u32::try_from(filter_bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&flen.to_be_bytes());
        out.extend_from_slice(filter_bytes);
    }
    for section in [
        dir.dicts,
        dir.overlays,
        dir.fts,
        dir.senders,
        dir.parents,
        dir.seq_map,
        dir.ingested_index,
    ] {
        encode_section_ref(section, &mut out);
    }
    if detached {
        encode_section_ref(dir.index_dirs, &mut out);
    }
    if (dir.trailer_flags & TRAILER_FLAG_AGG_SUMMARY) != 0 {
        let kc = u32::try_from(dir.kind_counts.len()).unwrap_or(0);
        out.extend_from_slice(&kc.to_be_bytes());
        for &c in dir.kind_counts.iter().take(kc as usize) {
            out.extend_from_slice(&c.to_be_bytes());
        }
        let hc = u32::try_from(dir.hour_counts.len()).unwrap_or(0);
        out.extend_from_slice(&hc.to_be_bytes());
        for &(bucket_ms, c) in dir.hour_counts.iter().take(hc as usize) {
            out.extend_from_slice(&bucket_ms.to_be_bytes());
            out.extend_from_slice(&c.to_be_bytes());
        }
    }
    if (dir.trailer_flags & TRAILER_FLAG_REST_DICT) != 0 {
        encode_section_ref(dir.rest_dict, &mut out);
    }
    let pcount = u32::try_from(dir.pages.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&pcount.to_be_bytes());
    for page in &dir.pages {
        out.extend_from_slice(&page.first_stream.to_be_bytes());
        out.extend_from_slice(&page.last_stream.to_be_bytes());
        out.extend_from_slice(&page.first_block.to_be_bytes());
        out.extend_from_slice(&page.last_block.to_be_bytes());
        encode_section_ref(page.section, &mut out);
        encode_section_ref(page.key_filters, &mut out);
    }
    if (dir.trailer_flags & TRAILER_FLAG_TOPK_SUMMARY) != 0 {
        let mut summary_flags = 0u8;
        if dir.has_stream_topk {
            summary_flags |= TOPK_SUMMARY_FLAG_STREAMS;
        }
        if dir.has_sender_topk {
            summary_flags |= TOPK_SUMMARY_FLAG_SENDERS;
        }
        out.push(summary_flags);
        if dir.has_stream_topk {
            encode_uvarint(dir.stream_tail_max, &mut out);
            encode_uvarint(dir.top_streams.len() as u64, &mut out);
            for &(stream_idx, count) in &dir.top_streams {
                encode_uvarint(u64::from(stream_idx), &mut out);
                encode_uvarint(count, &mut out);
            }
        }
        if dir.has_sender_topk {
            encode_uvarint(dir.sender_tail_max, &mut out);
            encode_uvarint(dir.top_senders.len() as u64, &mut out);
            for &(sender_id, count) in &dir.top_senders {
                encode_uvarint(zigzag_encode(sender_id), &mut out);
                encode_uvarint(count, &mut out);
            }
        }
    }
    out
}

#[inline]
fn is_valid_key_range(min: &[u8], max: &[u8]) -> bool {
    (1..=KEY_RANGE_MAX_BYTES).contains(&min.len())
        && (1..=KEY_RANGE_MAX_BYTES).contains(&max.len())
        && shortlex_cmp(min, max) != Ordering::Greater
}

/// Encodes a page of per-block adaptive key filters in word-major `SoA` layout.
///
/// Returns an empty `Vec` when every block in the page has [`BlockKeyFilter::Empty`].
pub(super) fn encode_adaptive_key_filter_page(filters: &[BlockKeyFilter]) -> Vec<u8> {
    if filters.is_empty() || filters.iter().all(BlockKeyFilter::is_empty) {
        return Vec::new();
    }
    let mut bloom_count = 0usize;
    let mut range_bytes = 0usize;
    for kf in filters {
        match kf {
            BlockKeyFilter::Empty => {}
            BlockKeyFilter::ShortlexRange { min, max } => {
                if min == max {
                    range_bytes += 1 + min.len();
                } else {
                    range_bytes += 2 + min.len() + max.len();
                }
            }
            BlockKeyFilter::Bloom(_) => {
                bloom_count += 1;
            }
        }
    }
    let total = 2 + filters.len() + range_bytes + bloom_count * Bloom4096::BYTE_LEN;
    let mut out = Vec::with_capacity(total);
    out.push(u8::try_from(filters.len()).unwrap_or(u8::MAX));
    out.push(u8::try_from(bloom_count).unwrap_or(u8::MAX));
    for kf in filters {
        let tag = match kf {
            BlockKeyFilter::Empty => KEY_FILTER_TAG_EMPTY,
            BlockKeyFilter::ShortlexRange { min, max } => {
                if min == max {
                    KEY_FILTER_TAG_SINGLE
                } else {
                    KEY_FILTER_TAG_RANGE
                }
            }
            BlockKeyFilter::Bloom(_) => KEY_FILTER_TAG_BLOOM,
        };
        out.push(tag);
    }
    for kf in filters {
        if let BlockKeyFilter::ShortlexRange { min, max } = kf {
            out.push(u8::try_from(min.len()).unwrap_or(0));
            out.extend_from_slice(min);
            if min != max {
                out.push(u8::try_from(max.len()).unwrap_or(0));
                out.extend_from_slice(max);
            }
        }
    }
    if bloom_count > 0 {
        for word_idx in 0..64 {
            for kf in filters {
                if let BlockKeyFilter::Bloom(bloom) = kf {
                    out.extend_from_slice(&bloom.as_words()[word_idx].to_le_bytes());
                }
            }
        }
    }
    out
}

/// Validates an encoded [`SegmentFilter`] slice with zero heap allocations and returns
/// `(has_short_text, ascii_chars)`.
pub(super) fn validate_segment_filter_slice(bytes: &[u8]) -> Option<(bool, [u64; 2])> {
    let &first = bytes.first()?;
    if first == SEGMENT_FILTER_V2_TAG {
        return validate_segment_filter_v2_slice(bytes);
    }
    let base_len = 1 + Bloom4096::BYTE_LEN + 256 * 2;
    if bytes.len() < base_len {
        return None;
    }
    let flags = first;
    let mut at = base_len;
    if flags & (1 << 3) != 0 {
        let _ = take(bytes, &mut at, Bloom4096::BYTE_LEN)?;
    }
    if flags & FLAG_KIND_SOURCE_FILTER != 0 {
        validate_label_filter_slice(bytes, &mut at, is_valid_name_bytes)?;
        validate_label_filter_slice(bytes, &mut at, is_valid_name_bytes)?;
    }
    let (has_short_text, ascii_chars) = if flags & FLAG_FUSE8_EXT != 0 {
        let &sub_flags = bytes.get(at)?;
        at += 1;
        let allowed = FUSE8_SUB_FTS
            | FUSE8_SUB_SENDERS
            | FUSE8_SUB_PARENTS
            | FUSE8_SUB_SHORT_TEXT
            | FUSE8_SUB_KEY_RANGE;
        if sub_flags & !allowed != 0 {
            return None;
        }
        for bit in [FUSE8_SUB_FTS, FUSE8_SUB_SENDERS, FUSE8_SUB_PARENTS] {
            if sub_flags & bit != 0 {
                let used = Fuse8::validate_slice(&bytes[at..])?;
                at += used;
            }
        }
        let short_res = if sub_flags & FUSE8_SUB_SHORT_TEXT != 0 {
            let lo = u64::from_le_bytes(take(bytes, &mut at, 8)?.try_into().ok()?);
            let hi = u64::from_le_bytes(take(bytes, &mut at, 8)?.try_into().ok()?);
            (true, [lo, hi])
        } else {
            (false, [0, 0])
        };
        if sub_flags & FUSE8_SUB_KEY_RANGE != 0 {
            validate_key_range_slice(bytes, &mut at)?;
        }
        short_res
    } else {
        (false, [0, 0])
    };
    (at == bytes.len()).then_some((has_short_text, ascii_chars))
}

fn validate_segment_filter_v2_slice(bytes: &[u8]) -> Option<(bool, [u64; 2])> {
    if bytes.len() < 3 {
        return None;
    }
    let flags = u16::from_le_bytes([bytes[1], bytes[2]]);
    let has_ingested_bloom = flags & V2_FLAG_INGESTED_BLOOM != 0;
    if !has_ingested_bloom && (flags & (V2_FLAG_INGESTED_FINE | V2_FLAG_INGESTED_COARSE) != 0) {
        return None;
    }
    let mut at = 3usize;
    validate_term_filter_slice(
        bytes,
        &mut at,
        (flags >> V2_SHIFT_FTS_MODE) & 3,
        Bloom4096::BYTE_LEN,
    )?;
    validate_term_filter_slice(bytes, &mut at, (flags >> V2_SHIFT_SENDERS_MODE) & 3, 256)?;
    validate_term_filter_slice(bytes, &mut at, (flags >> V2_SHIFT_PARENTS_MODE) & 3, 256)?;
    if has_ingested_bloom {
        let _ = take(bytes, &mut at, Bloom4096::BYTE_LEN)?;
    }
    if flags & V2_FLAG_KIND_SOURCE != 0 {
        validate_label_filter_slice(bytes, &mut at, is_valid_name_bytes)?;
        validate_label_filter_slice(bytes, &mut at, is_valid_name_bytes)?;
    }
    if flags & V2_FLAG_STREAMS != 0 {
        validate_label_filter_slice(bytes, &mut at, is_valid_label_bytes)?;
    }
    let (has_short_text, ascii_chars) = if flags & V2_FLAG_SHORT_TEXT != 0 {
        let lo = u64::from_le_bytes(take(bytes, &mut at, 8)?.try_into().ok()?);
        let hi = u64::from_le_bytes(take(bytes, &mut at, 8)?.try_into().ok()?);
        (true, [lo, hi])
    } else {
        (false, [0, 0])
    };
    if flags & V2_FLAG_KEY_RANGE != 0 {
        validate_key_range_slice(bytes, &mut at)?;
    }
    (at == bytes.len()).then_some((has_short_text, ascii_chars))
}

fn validate_term_filter_slice(
    bytes: &[u8],
    at: &mut usize,
    mode: u16,
    bloom_bytes: usize,
) -> Option<()> {
    match mode {
        TERM_MODE_NONE => Some(()),
        TERM_MODE_BLOOM => {
            let _ = take(bytes, at, bloom_bytes)?;
            Some(())
        }
        TERM_MODE_FUSE => {
            let used = Fuse8::validate_slice(&bytes[*at..])?;
            *at += used;
            Some(())
        }
        _ => None,
    }
}

fn validate_key_range_slice(bytes: &[u8], at: &mut usize) -> Option<()> {
    let &mode = bytes.get(*at)?;
    *at += 1;
    match mode {
        KEY_RANGE_MODE_EMPTY => Some(()),
        KEY_RANGE_MODE_SHORTLEX => {
            let min_len = usize::from(*bytes.get(*at)?);
            *at += 1;
            if !(1..=KEY_RANGE_MAX_BYTES).contains(&min_len) {
                return None;
            }
            let min = take(bytes, at, min_len)?;
            let max_len = usize::from(*bytes.get(*at)?);
            *at += 1;
            if !(1..=KEY_RANGE_MAX_BYTES).contains(&max_len) {
                return None;
            }
            let max = take(bytes, at, max_len)?;
            (shortlex_cmp(min, max) != Ordering::Greater).then_some(())
        }
        _ => None,
    }
}

fn validate_label_filter_slice(
    bytes: &[u8],
    at: &mut usize,
    valid: fn(&[u8]) -> bool,
) -> Option<()> {
    let &mode = bytes.get(*at)?;
    *at += 1;
    match mode {
        LABEL_MODE_EXACT => {
            let count = usize::from(*bytes.get(*at)?);
            *at += 1;
            if count > LABEL_EXACT_MAX {
                return None;
            }
            for _ in 0..count {
                let len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
                let raw = take(bytes, at, len)?;
                if !valid(raw) {
                    return None;
                }
            }
            Some(())
        }
        LABEL_MODE_BLOOM => {
            let _ = take(bytes, at, 32)?;
            Some(())
        }
        LABEL_MODE_UNKNOWN => Some(()),
        _ => None,
    }
}

#[inline]
fn is_valid_name_bytes(raw: &[u8]) -> bool {
    (1..=64).contains(&raw.len())
        && raw.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}

#[inline]
fn is_valid_label_bytes(raw: &[u8]) -> bool {
    (1..=256).contains(&raw.len()) && std::str::from_utf8(raw).is_ok()
}

#[allow(clippy::too_many_lines)]
pub(super) fn decode_directory(
    bytes: &[u8],
    dir_file_offset: u64,
    trailer_flags: u32,
) -> Option<Directory> {
    let mut at = 0;
    let event_count = read_u64(bytes, &mut at)?;
    let block_count = read_u32(bytes, &mut at)?;
    let row_bits = take(bytes, &mut at, 1)?[0];
    if row_bits == 0 || row_bits > 16 {
        return None;
    }
    let min_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
    let max_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
    let earliest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let earliest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let latest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let detached = (trailer_flags & TRAILER_FLAG_DETACHED_FILTER) != 0;
    let (filter_span, filter_crc32c, has_short_text, ascii_chars) = if detached {
        let filter_ref = decode_section_ref(bytes, &mut at)?;
        if filter_ref.len == 0 {
            return None;
        }
        let short_flag = take(bytes, &mut at, 1)?[0];
        if short_flag > 1 {
            return None;
        }
        let lo = read_u64(bytes, &mut at)?;
        let hi = read_u64(bytes, &mut at)?;
        (
            (filter_ref.offset, filter_ref.len),
            filter_ref.crc32c,
            short_flag != 0,
            [lo, hi],
        )
    } else {
        let flen_u32 = read_u32(bytes, &mut at)?;
        let filter_rel = at;
        let filter_slice = take(bytes, &mut at, flen_u32 as usize)?;
        let (has_short_text, ascii_chars) = validate_segment_filter_slice(filter_slice)?;
        let filter_offset = dir_file_offset.checked_add(filter_rel as u64)?;
        let filter_crc32c = crc32c::crc32c(filter_slice);
        (
            (filter_offset, flen_u32),
            filter_crc32c,
            has_short_text,
            ascii_chars,
        )
    };
    let dicts = decode_section_ref(bytes, &mut at)?;
    let overlays = decode_section_ref(bytes, &mut at)?;
    let fts = decode_section_ref(bytes, &mut at)?;
    let senders = decode_section_ref(bytes, &mut at)?;
    let parents = decode_section_ref(bytes, &mut at)?;
    let seq_map = decode_section_ref(bytes, &mut at)?;
    let ingested_index = decode_section_ref(bytes, &mut at)?;
    let index_dirs = if detached {
        decode_section_ref(bytes, &mut at)?
    } else {
        SectionRef {
            offset: 0,
            len: 0,
            crc32c: 0,
        }
    };
    let (kind_counts, hour_counts) = if (trailer_flags & TRAILER_FLAG_AGG_SUMMARY) != 0 {
        let kc = read_u32(bytes, &mut at)? as usize;
        if kc > 65_536 {
            return None;
        }
        let mut kinds = Vec::with_capacity(kc);
        for _ in 0..kc {
            kinds.push(read_u64(bytes, &mut at)?);
        }
        let hc = read_u32(bytes, &mut at)? as usize;
        if hc > MAX_AGG_HOUR_BUCKETS {
            return None;
        }
        let mut hours = Vec::with_capacity(hc);
        for _ in 0..hc {
            let bucket_ms = read_i64(bytes, &mut at)?;
            let count = read_u64(bytes, &mut at)?;
            hours.push((bucket_ms, count));
        }
        (kinds.into_boxed_slice(), hours.into_boxed_slice())
    } else {
        (Box::default(), Box::default())
    };
    let rest_dict = if (trailer_flags & TRAILER_FLAG_REST_DICT) != 0 {
        decode_section_ref(bytes, &mut at)?
    } else {
        SectionRef {
            offset: 0,
            len: 0,
            crc32c: 0,
        }
    };
    let pages = decode_directory_pages(bytes, &mut at)?;
    let (
        has_stream_topk,
        top_streams,
        stream_tail_max,
        has_sender_topk,
        top_senders,
        sender_tail_max,
    ) = if (trailer_flags & TRAILER_FLAG_TOPK_SUMMARY) != 0 {
        decode_directory_topk_summary(bytes, &mut at, event_count)?
    } else {
        (false, Box::default(), 0, false, Box::default(), 0)
    };
    (at == bytes.len()).then_some(Directory {
        event_count,
        block_count,
        row_bits,
        trailer_flags,
        min_seq,
        max_seq,
        earliest_at,
        latest_at,
        earliest_ingested_at,
        latest_ingested_at,
        filter_span,
        filter_crc32c,
        has_short_text,
        ascii_chars,
        pages,
        dicts,
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
        index_dirs,
        rest_dict,
        kind_counts,
        hour_counts,
        has_stream_topk,
        top_streams,
        stream_tail_max,
        has_sender_topk,
        top_senders,
        sender_tail_max,
    })
}

type DecodedTopKSummary = (bool, Box<[(u32, u64)]>, u64, bool, Box<[(i64, u64)]>, u64);
type DecodedTopKEntries<K> = (Box<[(K, u64)]>, u64);

fn decode_topk_entries<K, F>(
    bytes: &[u8],
    at: &mut usize,
    event_count: u64,
    limit: usize,
    require_full_coverage: bool,
    mut decode_key: F,
) -> Option<DecodedTopKEntries<K>>
where
    K: Copy + Ord + std::hash::Hash,
    F: FnMut(&[u8], &mut usize) -> Option<K>,
{
    let tail_max = decode_uvarint(bytes, at)?;
    let count = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    if count > limit
        || (count < limit && tail_max > 0)
        || tail_max > event_count
        || (require_full_coverage && event_count > 0 && count == 0)
    {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity_and_hasher(count, FastBuildHasher);
    let mut prev: Option<(K, u64)> = None;
    let mut count_sum = 0u64;
    for _ in 0..count {
        let key = decode_key(bytes, at)?;
        let cnt = decode_uvarint(bytes, at)?;
        if cnt == 0 || cnt < tail_max || !seen.insert(key) {
            return None;
        }
        if let Some((prev_key, prev_cnt)) = prev
            && !(prev_cnt > cnt || (prev_cnt == cnt && prev_key < key))
        {
            return None;
        }
        count_sum = count_sum.checked_add(cnt)?;
        if count_sum > event_count {
            return None;
        }
        prev = Some((key, cnt));
        entries.push((key, cnt));
    }
    if tail_max > 0
        && (entries
            .last()
            .is_some_and(|&(_, min_top)| tail_max > min_top)
            || count_sum
                .checked_add(tail_max)
                .is_none_or(|total| total > event_count))
    {
        return None;
    }
    if require_full_coverage && tail_max == 0 && count_sum != event_count {
        return None;
    }
    Some((entries.into_boxed_slice(), tail_max))
}

fn decode_directory_topk_summary(
    bytes: &[u8],
    at: &mut usize,
    event_count: u64,
) -> Option<DecodedTopKSummary> {
    let summary_flags = take(bytes, at, 1)?[0];
    if (summary_flags & !(TOPK_SUMMARY_FLAG_STREAMS | TOPK_SUMMARY_FLAG_SENDERS)) != 0 {
        return None;
    }
    let has_stream_topk = (summary_flags & TOPK_SUMMARY_FLAG_STREAMS) != 0;
    let has_sender_topk = (summary_flags & TOPK_SUMMARY_FLAG_SENDERS) != 0;

    let (top_streams, stream_tail_max) = if has_stream_topk {
        decode_topk_entries(
            bytes,
            at,
            event_count,
            TOPK_SUMMARY_STREAMS,
            true,
            |b, pos| u32::try_from(decode_uvarint(b, pos)?).ok(),
        )?
    } else {
        (Box::default(), 0)
    };

    let (top_senders, sender_tail_max) = if has_sender_topk {
        decode_topk_entries(
            bytes,
            at,
            event_count,
            TOPK_SUMMARY_SENDERS,
            false,
            |b, pos| Some(zigzag_decode(decode_uvarint(b, pos)?)),
        )?
    } else {
        (Box::default(), 0)
    };

    Some((
        has_stream_topk,
        top_streams,
        stream_tail_max,
        has_sender_topk,
        top_senders,
        sender_tail_max,
    ))
}

fn decode_directory_pages(bytes: &[u8], at: &mut usize) -> Option<Vec<IndexPageRef>> {
    let pcount = read_u32(bytes, at)? as usize;
    if pcount
        .checked_mul(48)
        .is_none_or(|need| need > bytes.len() - *at)
    {
        return None;
    }
    let mut pages = Vec::with_capacity(pcount);
    for _ in 0..pcount {
        let first_stream = read_u32(bytes, at)?;
        let last_stream = read_u32(bytes, at)?;
        let first_block = read_u32(bytes, at)?;
        let last_block = read_u32(bytes, at)?;
        let section = decode_section_ref(bytes, at)?;
        let key_filters = decode_section_ref(bytes, at)?;
        pages.push(IndexPageRef {
            first_stream,
            last_stream,
            first_block,
            last_block,
            section,
            key_filters,
        });
    }
    Some(pages)
}

pub(super) fn encode_section_ref(section: SectionRef, out: &mut Vec<u8>) {
    out.extend_from_slice(&section.offset.to_be_bytes());
    out.extend_from_slice(&section.len.to_be_bytes());
    out.extend_from_slice(&section.crc32c.to_be_bytes());
}

pub(super) fn decode_section_ref(bytes: &[u8], at: &mut usize) -> Option<SectionRef> {
    Some(SectionRef {
        offset: read_u64(bytes, at)?,
        len: read_u32(bytes, at)?,
        crc32c: read_u32(bytes, at)?,
    })
}

pub(super) fn compress_section(raw: &[u8], level: i32) -> Vec<u8> {
    let raw_len = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    if raw.len() >= ZSTD_MIN_BYTES
        && let Some(packed) = zstd_compress_tl(raw, level)
        && packed.len() < raw.len()
    {
        let mut out = Vec::with_capacity(5 + packed.len());
        out.push(1);
        out.extend_from_slice(&raw_len.to_be_bytes());
        out.extend_from_slice(&packed);
        return out;
    }
    let mut out = Vec::with_capacity(5 + raw.len());
    out.push(0);
    out.extend_from_slice(&raw_len.to_be_bytes());
    out.extend_from_slice(raw);
    out
}

pub(super) fn decompress_section(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() < 5 {
        return None;
    }
    let mode = bytes[0];
    let raw_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if raw_len > MAX_COLUMN_RAW_BYTES {
        return None;
    }
    let body = &bytes[5..];
    match mode {
        0 => (body.len() == raw_len).then(|| body.to_vec()),
        1 => zstd_decompress_tl(body, raw_len),
        _ => None,
    }
}

pub(super) fn slice_in_tail(
    section: SectionRef,
    tail_start: u64,
    tail_buf: &[u8],
) -> Option<&[u8]> {
    if section.len == 0 {
        return Some(&[]);
    }
    let rel = usize::try_from(section.offset.checked_sub(tail_start)?).ok()?;
    let end = rel.checked_add(section.len as usize)?;
    tail_buf.get(rel..end)
}

pub(super) fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut handle = file.try_clone()?;
        handle.seek(SeekFrom::Start(offset))?;
        handle.read_exact(buf)
    }
}

pub(super) fn temp_path_for_boot(path: &Path, boot_gen: u64) -> PathBuf {
    use std::fmt::Write as _;

    let mut name = path.file_name().map_or_else(
        || "segment".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    if boot_gen == 0 {
        name.push_str(".tmp");
    } else {
        let _ = write!(name, ".g{boot_gen:x}.tmp");
    }
    path.with_file_name(name)
}

#[cfg(test)]
pub(super) fn temp_path_for(path: &Path) -> PathBuf {
    temp_path_for_boot(path, 0)
}

pub(super) fn write_str(out: &mut Vec<u8>, text: &str) {
    encode_uvarint(text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

pub(super) fn read_str<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    std::str::from_utf8(take(bytes, at, len)?).ok()
}

pub(super) fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(len)?;
    let slice = bytes.get(*at..end)?;
    *at = end;
    Some(slice)
}

pub(super) fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    Some(u32::from_be_bytes(take(bytes, at, 4)?.try_into().ok()?))
}

pub(super) fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    Some(u64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}

pub(super) fn read_i64(bytes: &[u8], at: &mut usize) -> Option<i64> {
    Some(i64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}
