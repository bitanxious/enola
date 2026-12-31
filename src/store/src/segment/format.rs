//! Wire format constants, metadata types, filters, and section codecs for `ENOBLK` v2 segments.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::{
    CodecError, CodecId, FileHash, InstanceName, Key, Kind, NodeId, Sequence, Stream, StreamId,
    Timestamp,
};

use crate::index::{
    BlockBloomProbe, Bloom256, Bloom2048, Bloom4096, FastBuildHasher, Fuse8, decode_uvarint,
    encode_uvarint, shortlex_cmp, shortlex_contains,
};
use crate::postings::{zstd_compress_tl, zstd_decompress_tl};

pub const SEGMENT_MAGIC: &[u8; 8] = b"ENOBLK\0\x02";
pub(super) const MAX_COLUMN_RAW_BYTES: usize = 1 << 28;
pub(super) const MAX_POSTING_PAGE_BYTES: usize = 64 << 20;
pub const COLUMN_COUNT: usize = 11;
pub const BLOCK_HEADER_BYTES: usize = COLUMN_COUNT * 20;
pub const TRAILER_BYTES: usize = 32;

pub(crate) const SEQUENCE_STRIDE: u64 = 4_096;
pub(super) const PAGE_BLOCKS: usize = 128;
pub(super) const ZSTD_MIN_BYTES: usize = 64;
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
pub(super) const SCRATCH_TRIM_BYTES: usize = 4 << 20;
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
pub(super) const MAX_AGG_HOUR_BUCKETS: usize = 4_096;
pub(super) const TRAILER_INDEX_FLAGS_MASK: u32 =
    (1 << 0) | (1 << 1) | TRAILER_FLAG_SHORT_TEXT | TRAILER_FLAG_BLOCKED_BLOOM2;
pub(super) const HOT_INDEX_DIR_SLOTS: usize = 5;
pub(super) const HOT_INDEX_DIR_INGESTED: usize = 4;
pub(super) const KEY_RANGE_MAX_BYTES: usize = 64;
pub(super) const KEY_RANGE_MODE_EMPTY: u8 = 0;
pub(super) const KEY_RANGE_MODE_SHORTLEX: u8 = 1;
pub(super) const KEY_FILTER_TAG_EMPTY: u8 = 0;
pub(super) const KEY_FILTER_TAG_RANGE: u8 = 1;
pub(super) const KEY_FILTER_TAG_BLOOM: u8 = 2;
pub(super) const SHORT_TERM_EPOCH_SLOTS: usize = 2_048;
pub(super) const SHORT_TERM_EPOCH_MAX_UNIQUE: usize = 1_024;
pub(super) const FUSE8_FTS_MIN_KEYS: usize = 900;
pub(super) const FUSE8_SENDER_MIN_KEYS: usize = 450;
pub(super) const FUSE8_PARENT_MIN_KEYS: usize = 450;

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

#[derive(Debug, Clone)]
pub(super) struct Dictionaries {
    pub(super) streams: Box<[StreamId]>,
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
        | (if index.fts_enabled {
            (1 << 0) | TRAILER_FLAG_SHORT_TEXT
        } else {
            0
        })
        | (if index.sender_enabled { 1 << 1 } else { 0 })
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
    (at == bytes.len()).then_some(Dictionaries {
        streams: streams.into_boxed_slice(),
        kinds: Arc::from(kinds),
        nodes: nodes.into_boxed_slice(),
    })
}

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
                range_bytes += 2 + min.len() + max.len();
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
            BlockKeyFilter::ShortlexRange { .. } => KEY_FILTER_TAG_RANGE,
            BlockKeyFilter::Bloom(_) => KEY_FILTER_TAG_BLOOM,
        };
        out.push(tag);
    }
    for kf in filters {
        if let BlockKeyFilter::ShortlexRange { min, max } = kf {
            out.push(u8::try_from(min.len()).unwrap_or(0));
            out.extend_from_slice(min);
            out.push(u8::try_from(max.len()).unwrap_or(0));
            out.extend_from_slice(max);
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
    })
}

fn decode_directory_pages(bytes: &[u8], at: &mut usize) -> Option<Vec<IndexPageRef>> {
    let pcount = read_u32(bytes, at)? as usize;
    if pcount.checked_mul(48) != Some(bytes.len() - *at) {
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
