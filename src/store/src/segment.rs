use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::num::NonZeroU64;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use kernel::{
    CodecError, CodecId, Codecs, Cursor, DedupKey, Event, Extracted, InstanceName, Key, Kind,
    NodeId, Origin, Payload, Sequence, Shape, StoredEvent, Stream, StreamId, Timestamp,
};
use sha2::{Digest, Sha256};

use crate::engine::{WalChunk, WalFrozen};
use crate::index::{
    BlockBloomProbe, Bloom256, Bloom2048, Bloom4096, FastBuildHasher, Fuse8,
    INGESTED_BLOOM_MAX_BUCKETS, INGESTED_SHIFT_COARSE, INGESTED_SHIFT_FINE, TextMatcher,
    decode_uvarint, encode_uvarint, for_each_folded_char, hash_bytes_u64, hash_i64_u64,
    hash_origin, ingested_coarse_hash, ingested_fine_hash, pack_bigram, pack_trigram, pack_unigram,
    zigzag_decode, zigzag_encode,
};
use crate::pool::{PoolError, segment_pool};
use crate::postings::{
    BucketEncoded, DecodedIngestedPage, DecodedPostingPage, DeltaIds, INGESTED_PAGE_ROWS,
    IngestedBucket, IngestedDir, IngestedPageRef, POSTING_PAGE_KEYS, PostingDir, PostingPageRef,
    RawPostingPageBuilder, assemble_ingested_section, assemble_posting_section,
    build_raw_ingested_page, compress_raw_ingested_pages_batch, compress_raw_posting_pages_batch,
    decode_ingested_dir, decode_ingested_page, decode_posting_dir, decode_posting_page,
    encode_ingested_buckets_parallel, encode_posting_buckets_parallel,
    encode_single_ingested_bucket, encode_single_posting_bucket, ordered_i64_to_u64,
    ordered_u64_to_i64, zstd_compress_tl, zstd_compress_tl_into, zstd_decompress_tl,
    zstd_decompress_tl_into,
};
use crate::wal::sync_dir;

pub const SEGMENT_MAGIC: &[u8; 8] = b"ENOBLK\0\x02";
const MAX_COLUMN_RAW_BYTES: usize = 1 << 28;
const MAX_POSTING_PAGE_BYTES: usize = 64 << 20;
pub const COLUMN_COUNT: usize = 11;
pub const BLOCK_HEADER_BYTES: usize = COLUMN_COUNT * 20;
pub const TRAILER_BYTES: usize = 32;

pub(crate) const SEQUENCE_STRIDE: u64 = 4_096;
const PAGE_BLOCKS: usize = 128;
const ZSTD_MIN_BYTES: usize = 64;
const RAW_CODEC: CodecId = CodecId(0);
const ZSTD_CODEC: CodecId = CodecId(1);
const FLAG_SPARSE_EMPTY: u16 = 1 << 0;
const FLAG_CONSTANT_KIND: u16 = 1 << 1;
const FLAG_DELTA_ORIGINS: u16 = 1 << 2;
const META_FLAG_HAS_PARENTS: u8 = 1 << 0;
const META_FLAG_SEQ_SORTED: u8 = 1 << 1;
const META_FLAG_HAS_DEDUPS: u8 = 1 << 2;
const RAW_FLAG_KIND_CONSTANT: u8 = 1 << 0;
const RAW_FLAG_ORIGINS_DELTA: u8 = 1 << 1;
const RAW_FLAG_HAS_PARENTS: u8 = 1 << 2;
const RAW_FLAG_HAS_DEDUPS: u8 = 1 << 3;
const FTS_ROW_LEVEL_MAX: usize = 64;
const SLAB_PAYLOAD_MAX: usize = 4_096;
const TAIL_READ_BYTES: u64 = 64 << 10;
const MAX_COALESCED_TAIL_BYTES: u64 = 4 << 20;
const SPECULATIVE_DIR_READ_BYTES: usize = 16 << 10;
const LAZY_SINGLE_READ_MAX_BYTES: u32 = 64 << 10;
pub(crate) const COALESCE_GAP_BYTES: u64 = 16 << 10;
pub(crate) const COALESCE_MAX_SPAN_BYTES: u64 = 4 << 20;
const WRITE_BUF_BYTES: usize = 256 << 10;
const PARALLEL_BLOCK_WAVE: usize = 512;
const SCRATCH_TRIM_BYTES: usize = 4 << 20;
const RADIX_PARALLEL_MIN_LEN: usize = 4_096;
const L1_L2_PREUNION_MAX_NODES: usize = 4_096;
const PASSTHROUGH_CHUNK_BLOCKS: usize = 64;
const WAVE_RAW_BYTES_CAP: usize = 32 << 20;
const STREAM_MERGE_PAGE_BATCH: usize = 64;
const LABEL_EXACT_MAX: usize = 64;
const LABEL_MODE_EXACT: u8 = 0;
const LABEL_MODE_BLOOM: u8 = 1;
const LABEL_MODE_UNKNOWN: u8 = 2;
const FLAG_KIND_SOURCE_FILTER: u8 = 1 << 6;
const FLAG_FUSE8_EXT: u8 = 1 << 7;
const FUSE8_SUB_FTS: u8 = 1 << 0;
const FUSE8_SUB_SENDERS: u8 = 1 << 1;
const FUSE8_SUB_PARENTS: u8 = 1 << 2;
const FUSE8_SUB_SHORT_TEXT: u8 = 1 << 3;
const TRAILER_FLAG_SHORT_TEXT: u32 = 1 << 2;
const SHORT_TERM_EPOCH_SLOTS: usize = 2_048;
const SHORT_TERM_EPOCH_MAX_UNIQUE: usize = 1_024;
const FUSE8_FTS_MIN_KEYS: usize = 900;
const FUSE8_SENDER_MIN_KEYS: usize = 450;
const FUSE8_PARENT_MIN_KEYS: usize = 450;

thread_local! {
    static BLOCK_ENC_SCRATCH: RefCell<BlockEncoderScratch> = RefCell::new(BlockEncoderScratch::new());
    static COMPACT_DEC_SCRATCH: RefCell<CompactDecodeScratch> = RefCell::new(CompactDecodeScratch::new());
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    #[error("segment io failed")]
    Io(#[from] io::Error),
    #[error("segment {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: &'static str },
    #[error("codec failed during segment operation")]
    Codec(#[from] CodecError),
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayEntry {
    pub latest_seq: Sequence,
    pub latest_at: Timestamp,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LabelFilter<T> {
    Unknown,
    Exact(Box<[T]>),
    Bloom(Bloom256),
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SegmentFilter {
    pub has_parents: bool,
    pub has_fts: bool,
    pub has_senders: bool,
    pub has_ingested_fine: bool,
    pub has_ingested_coarse: bool,
    pub fts_bloom: Bloom4096,
    pub sender_bloom: Bloom2048,
    pub parent_bloom: Bloom2048,
    pub ingested_bloom: Option<Bloom4096>,
    pub kinds: LabelFilter<Kind>,
    pub sources: LabelFilter<InstanceName>,
    pub fts_fuse: Option<Fuse8>,
    pub sender_fuse: Option<Fuse8>,
    pub parent_fuse: Option<Fuse8>,
    pub has_short_text: bool,
    pub ascii_chars: [u64; 2],
}

#[derive(Default)]
struct Fuse8Ext {
    fts_fuse: Option<Fuse8>,
    sender_fuse: Option<Fuse8>,
    parent_fuse: Option<Fuse8>,
    has_short_text: bool,
    ascii_chars: [u64; 2],
}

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
}

#[derive(Debug, Clone)]
struct Directory {
    event_count: u64,
    block_count: u32,
    row_bits: u8,
    trailer_flags: u32,
    min_seq: Sequence,
    max_seq: Sequence,
    earliest_at: Timestamp,
    latest_at: Timestamp,
    earliest_ingested_at: Timestamp,
    latest_ingested_at: Timestamp,
    filter: SegmentFilter,
    pages: Vec<IndexPageRef>,
    dicts: SectionRef,
    overlays: SectionRef,
    fts: SectionRef,
    senders: SectionRef,
    parents: SectionRef,
    seq_map: SectionRef,
    ingested_index: SectionRef,
}

#[derive(Debug, Clone)]
struct Dictionaries {
    streams: Box<[StreamId]>,
    stream_lookup: Option<HashMap<StreamId, u32, FastBuildHasher>>,
    kinds: Arc<[Kind]>,
    nodes: Box<[NodeId]>,
}

struct CachedPostingDir {
    dir: PostingDir,
    inline: Option<Box<[u8]>>,
}

struct CachedIngestedDir {
    dir: IngestedDir,
    inline: Option<Box<[u8]>>,
}

#[derive(Debug)]
pub(crate) enum KindCol {
    Constant {
        kind: Kind,
        version: u16,
    },
    Dense {
        kinds: Box<[u16]>,
        versions: Box<[u16]>,
        dict: Arc<[Kind]>,
    },
}

#[derive(Debug)]
pub(crate) enum OriginCol {
    None,
    UniformNode { node: NodeId, seqs: Box<[u64]> },
    Sparse { rows: Box<[(u16, Origin)]> },
}

#[derive(Debug)]
pub(crate) struct CachedBlock {
    stream: StreamId,
    len: u32,
    sequences: Box<[u64]>,
    times: Box<[i64]>,
    ingested_times: Box<[i64]>,
    kinds: KindCol,
    origins: OriginCol,
    parents: Box<[(u16, Origin)]>,
    dedups: Box<[(u16, DedupKey)]>,
    key_offsets: Box<[u32]>,
    key_arena: Box<[u8]>,
    payload_slab: Arc<[u8]>,
    payload_offsets: Box<[u32]>,
    key_hashes: OnceLock<Box<[(u64, u32)]>>,
}

pub(crate) struct LazyBlock<'a> {
    reader: &'a SegmentReader,
    meta: &'a BlockMeta,
    descs: [ColumnDesc; COLUMN_COUNT],
    raw_block: Option<Vec<u8>>,
    cols: [Option<Vec<u8>>; COLUMN_COUNT],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CoalescedSpan {
    pub start_idx: usize,
    pub end_idx: usize,
    pub file_offset: u64,
    pub span_len: usize,
}

pub struct SegmentWriteOptions<'a> {
    pub codecs: &'a Codecs,
    pub text_codec: Option<&'a str>,
    pub fast_text_codec: bool,
    pub zstd_level: i32,
    pub shapes: &'a [Arc<dyn Shape>],
    pub block_events: usize,
    pub index: IndexConfig,
    pub sync_file: bool,
    pub sync_parent_dir: bool,
}

pub(crate) struct OwnedWriteOptions {
    pub codecs: Arc<Codecs>,
    pub text_codec: Option<Arc<str>>,
    pub fast_text_codec: bool,
    pub zstd_level: i32,
    pub shapes: Arc<[Arc<dyn Shape>]>,
    pub block_events: usize,
    pub index: IndexConfig,
    pub sync_file: bool,
    pub sync_parent_dir: bool,
}

pub(crate) struct CompactInput {
    pub reader: Arc<SegmentReader>,
    pub stream_indices: Option<Arc<[u32]>>,
    pub passthrough_allowed: bool,
}

type BlockHeaderPage = Box<[OnceLock<[ColumnDesc; COLUMN_COUNT]>]>;

pub struct SegmentReader {
    path: PathBuf,
    file: File,
    dir: Directory,
    dicts: Dictionaries,
    codecs: Arc<Codecs>,
    pages_cache: Box<[OnceLock<Box<[BlockMeta]>>]>,
    block_headers: Box<[OnceLock<BlockHeaderPage>]>,
    fts_dir: OnceLock<CachedPostingDir>,
    senders_dir: OnceLock<CachedPostingDir>,
    parents_dir: OnceLock<CachedPostingDir>,
    seq_map_dir: OnceLock<CachedPostingDir>,
    ingested_dir: OnceLock<CachedIngestedDir>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PostingSectionKind {
    Fts = 0,
    Senders = 1,
    Parents = 2,
    SeqMap = 3,
}

struct WriteDicts {
    streams: Vec<StreamId>,
    stream_ids: HashMap<StreamId, u32, FastBuildHasher>,
    kinds: Vec<Kind>,
    kind_ids: HashMap<Kind, u16, FastBuildHasher>,
    nodes: Vec<NodeId>,
    node_ids: HashMap<NodeId, u16, FastBuildHasher>,
}

#[derive(Default)]
struct PostingPairsSoa {
    keys: Vec<u64>,
    vals: Vec<u32>,
}

#[derive(Default)]
struct IngestedSoa {
    times_u: Vec<u64>,
    docs: Vec<u32>,
}

struct SegmentIndexAcc {
    dicts: WriteDicts,
    blocks: Vec<BlockMeta>,
    key_filters: Vec<Bloom4096>,
    active_overlay_stream: Option<u32>,
    active_stream_overlays: HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    finished_overlays: Vec<(u32, Key, OverlayEntry)>,
    fts_row_pairs: PostingPairsSoa,
    fts_heavy_pairs: PostingPairsSoa,
    sender_pairs: PostingPairsSoa,
    parent_pairs: PostingPairsSoa,
    seq_pairs: PostingPairsSoa,
    ingested_rows: IngestedSoa,
    has_parents: bool,
    fts_bloom: Bloom4096,
    sender_bloom: Bloom2048,
    parent_bloom: Bloom2048,
    used_low_kinds: u64,
    used_high_kinds: HashSet<u16, FastBuildHasher>,
    ascii_chars: [u64; 2],
    row_bits: u8,
}

struct SegmentBounds {
    event_count: u64,
    min_seq: Sequence,
    max_seq: Sequence,
    earliest_at: Timestamp,
    latest_at: Timestamp,
    earliest_ingested: Timestamp,
    latest_ingested: Timestamp,
}

struct BuiltBlock {
    meta: BlockMeta,
    key_bloom: Bloom4096,
    fts_bloom: Bloom4096,
    sender_bloom: Bloom2048,
    parent_bloom: Bloom2048,
    bytes: Vec<u8>,
    fts_row_pairs: PostingPairsSoa,
    fts_heavy_pairs: PostingPairsSoa,
    sender_pairs: PostingPairsSoa,
    parent_pairs: PostingPairsSoa,
    seq_strides: Vec<u64>,
    ingested_rows: IngestedSoa,
    overlays: Vec<(Key, u32, OverlayEntry)>,
    low_kind_mask: u64,
    high_kind_ids: Vec<u16>,
    ascii_chars: [u64; 2],
}

struct BlockEncoderScratch {
    cols: RawBlockColumns,
    parent_items: Vec<(u16, u16, u64)>,
    dedup_items: Vec<(u16, [u8; 16])>,
    seq_strides: Vec<u64>,
    extracted: Extracted,
    spans_norm: Vec<(Range<usize>, bool)>,
    key_counts: HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    trigram_keys: [u64; 512],
    trigram_epochs: [u32; 512],
    trigram_epoch: u32,
    row_trigrams: Vec<u64>,
    ascii_chars: [u64; 2],
    folded_ascii_uni: [u64; 2],
    ascii_bigrams: Box<[u64; 256]>,
    has_ascii_bigrams: bool,
    short_keys: Box<[u64; SHORT_TERM_EPOCH_SLOTS]>,
    short_epochs: Box<[u32; SHORT_TERM_EPOCH_SLOTS]>,
    short_epoch: u32,
    block_short_terms: Vec<u64>,
    short_overflowed: bool,
    block_term_counts: HashMap<u64, u16, FastBuildHasher>,
    block_fts_raw: Vec<(u64, u32)>,
    zstd_scratch: Vec<u8>,
    frame_buf: Vec<u8>,
}

struct CompactDecodeScratch {
    raw_buf: Vec<u8>,
    cols: [Vec<u8>; COLUMN_COUNT],
    events: Vec<StoredEvent>,
    sort_keys: Vec<SliceSlot>,
}

#[derive(Default)]
struct IngestedBloomBuilder {
    prev_fine: Option<i64>,
    prev_coarse: Option<i64>,
    fine_count: usize,
    coarse_count: usize,
    fine_bloom: Bloom4096,
    coarse_bloom: Bloom4096,
}

struct PassthroughState<'a> {
    inputs: &'a [CompactInput],
    remaps: &'a [Vec<Option<u32>>],
    has_passthrough: &'a [bool],
}

#[derive(Clone, Copy)]
struct WorkSpanSpec {
    block_id: u32,
    stream_idx: u32,
    is_single_block_stream: bool,
    start: usize,
    end: usize,
}

enum OwnedBlockSource {
    Chunks {
        frozen: Arc<WalFrozen>,
        slots: Arc<[EventSlot]>,
    },
    IndexedSlice {
        events: Arc<[StoredEvent]>,
        slots: Arc<[SliceSlot]>,
    },
    Slice(Arc<[StoredEvent]>),
}

struct TempPathGuard {
    path: Option<PathBuf>,
}

#[derive(Clone, Copy)]
struct EventSlot {
    at_ms: i64,
    chunk_idx: u32,
    row_idx: u32,
}

#[derive(Clone, Copy)]
struct SliceSlot {
    at_ms: i64,
    seq: u64,
    idx: u32,
}

#[derive(Clone, Copy)]
enum BlockRows<'a> {
    IndexedChunks {
        chunks: &'a [WalChunk],
        slots: &'a [EventSlot],
    },
    IndexedSlice {
        events: &'a [StoredEvent],
        slots: &'a [SliceSlot],
    },
    Slice(&'a [StoredEvent]),
}

enum WaveTask {
    PurePassthroughChunk {
        stream_idx: u32,
        old_stream_idx: u32,
        base_block_id: u32,
        reader_idx: usize,
        is_whole_stream_single_block: bool,
        is_stream_end: bool,
        blocks: Vec<BlockMeta>,
    },
    StreamTask {
        stream_idx: u32,
        old_passthrough_stream_idx: Option<u32>,
        base_block_id: u32,
        is_single_block_stream: bool,
        passthrough_reader_idx: Option<usize>,
        passthrough_prefix_len: usize,
        blocks: Vec<(usize, BlockMeta)>,
    },
}

type ReaderOverlaysMap = HashMap<u32, Vec<(Key, OverlayEntry)>, FastBuildHasher>;
type KeyFilterPageCache = Vec<OnceLock<Box<[Bloom4096]>>>;
type AdaptiveBucketSlot = parking_lot::Mutex<Option<(PostingPairsSoa, PostingPairsSoa)>>;

struct PassthroughBlockOutput {
    reader_idx: usize,
    orig_meta: BlockMeta,
    meta: BlockMeta,
    key_bloom: Bloom4096,
    raw_bytes: Vec<u8>,
}

enum WaveBlockOutput {
    Passthrough(Box<PassthroughBlockOutput>),
    Built(Box<BuiltBlock>),
}

struct WaveTaskResult {
    stream_idx: u32,
    old_passthrough_stream_idx: Option<u32>,
    passthrough_reader_idx: Option<usize>,
    is_stream_end: bool,
    outputs: Vec<WaveBlockOutput>,
}

struct CompactOverlayTracker {
    reader_overlays: Vec<Option<ReaderOverlaysMap>>,
    cur_passthrough: Vec<(BlockMeta, Bloom4096)>,
    cur_fresh_keys: Vec<Key>,
    cur_has_passthrough: bool,
    cur_has_built: bool,
}

struct WrittenIndexes {
    overlays: SectionRef,
    fts: SectionRef,
    senders: SectionRef,
    parents: SectionRef,
    seq_map: SectionRef,
    ingested_index: SectionRef,
    key_filter_refs: Vec<SectionRef>,
    ingested_bloom: Option<Bloom4096>,
    has_ingested_fine: bool,
    has_ingested_coarse: bool,
    fts_fuse: Option<Fuse8>,
    sender_fuse: Option<Fuse8>,
    parent_fuse: Option<Fuse8>,
}

struct IndexBlobs {
    overlays: Vec<u8>,
    fts: Vec<u8>,
    senders: Vec<u8>,
    parents: Vec<u8>,
    seq_map: Vec<u8>,
    ingested: Vec<u8>,
    ingested_bloom: Option<Bloom4096>,
    has_ingested_fine: bool,
    has_ingested_coarse: bool,
    fts_fuse: Option<Fuse8>,
    sender_fuse: Option<Fuse8>,
    parent_fuse: Option<Fuse8>,
}

enum SortedPostingBuckets {
    Single(BucketEncoded),
    Partitioned(Arc<[BucketEncoded; 256]>),
}

enum SortedIngestedBuckets {
    Single(IngestedBucket),
    Partitioned(Arc<[IngestedBucket; 256]>),
}

struct FreshPostingCursor {
    buckets: SortedPostingBuckets,
    bucket_idx: usize,
    entry_idx: usize,
}

struct PassthroughPostingCursor<'a> {
    reader: &'a SegmentReader,
    kind: PostingSectionKind,
    pages: &'a [PostingPageRef],
    page_idx: usize,
    page: Option<DecodedPostingPage>,
    entry_idx: usize,
    remap: &'a [Option<u32>],
}

struct FreshIngestedCursor {
    buckets: SortedIngestedBuckets,
    bucket_idx: usize,
    row_idx: usize,
}

struct PassthroughIngestedCursor<'a> {
    reader: &'a SegmentReader,
    pages: &'a [IngestedPageRef],
    page_idx: usize,
    page: Option<DecodedIngestedPage>,
    row_idx: usize,
    remap: &'a [Option<u32>],
    row_bits: u8,
    row_mask: u32,
    current: Option<(i64, u32)>,
}

struct MergeRun {
    is_row_level: bool,
    ids: Vec<u32>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CompactionStats {
    passthrough_blocks: u32,
    decoded_blocks: u32,
}

#[cfg(test)]
type CompactInnerOut = (SegmentSummary, CompactionStats);

#[cfg(not(test))]
type CompactInnerOut = SegmentSummary;

#[derive(Default)]
struct RawBlockColumns {
    seq: Vec<u8>,
    kinds: Vec<u8>,
    times: Vec<u8>,
    ingested: Vec<u8>,
    keys: Vec<u8>,
    origins: Vec<u8>,
    parents: Vec<u8>,
    dedups: Vec<u8>,
    cuts: Vec<u8>,
    text: Vec<u8>,
    rest: Vec<u8>,
    kind_mask: u64,
    low_kind_mask: u64,
    high_kind_ids: Vec<u16>,
    col_flags: u8,
    key_bloom: Bloom4096,
}

struct DictSnapshot {
    kind_ids: HashMap<Kind, u16, FastBuildHasher>,
    node_ids: HashMap<NodeId, u16, FastBuildHasher>,
}

struct HashedWriter {
    writer: BufWriter<File>,
    hasher: Sha256,
    cursor: u64,
}

impl OwnedWriteOptions {
    pub(crate) fn from_borrowed(opts: &SegmentWriteOptions<'_>) -> Self {
        Self {
            codecs: Arc::new(opts.codecs.clone()),
            text_codec: opts.text_codec.map(Arc::from),
            fast_text_codec: opts.fast_text_codec,
            zstd_level: opts.zstd_level,
            shapes: Arc::from(opts.shapes),
            block_events: opts.block_events,
            index: opts.index,
            sync_file: opts.sync_file,
            sync_parent_dir: opts.sync_parent_dir,
        }
    }

    #[inline]
    fn target_text_codec_id(&self) -> Option<CodecId> {
        let name = self.text_codec.as_deref()?;
        self.codecs.named(name).map(|c| c.id())
    }
}

impl PostingPairsSoa {
    #[inline]
    fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[inline]
    fn push(&mut self, key: u64, val: u32) {
        self.keys.push(key);
        self.vals.push(val);
    }

    fn extend_from_soa(&mut self, other: &Self) {
        self.keys.extend_from_slice(&other.keys);
        self.vals.extend_from_slice(&other.vals);
    }
}

impl IngestedSoa {
    fn with_capacity(cap: usize) -> Self {
        Self {
            times_u: Vec::with_capacity(cap),
            docs: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.times_u.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.times_u.is_empty()
    }

    #[inline]
    fn push(&mut self, ts_ms: i64, doc_id: u32) {
        self.times_u.push(ordered_i64_to_u64(ts_ms));
        self.docs.push(doc_id);
    }

    fn extend_from_soa(&mut self, other: &Self) {
        self.times_u.extend_from_slice(&other.times_u);
        self.docs.extend_from_slice(&other.docs);
    }
}

impl RawBlockColumns {
    fn clear(&mut self) {
        self.seq.clear();
        self.kinds.clear();
        self.times.clear();
        self.ingested.clear();
        self.keys.clear();
        self.origins.clear();
        self.parents.clear();
        self.dedups.clear();
        self.cuts.clear();
        self.text.clear();
        self.rest.clear();
        self.kind_mask = 0;
        self.low_kind_mask = 0;
        self.high_kind_ids.clear();
        self.col_flags = 0;
        self.key_bloom = Bloom4096::default();
    }

    fn trim(&mut self) {
        trim_vec(&mut self.seq);
        trim_vec(&mut self.kinds);
        trim_vec(&mut self.times);
        trim_vec(&mut self.ingested);
        trim_vec(&mut self.keys);
        trim_vec(&mut self.origins);
        trim_vec(&mut self.parents);
        trim_vec(&mut self.dedups);
        trim_vec(&mut self.cuts);
        trim_vec(&mut self.text);
        trim_vec(&mut self.rest);
    }
}

impl BlockEncoderScratch {
    fn new() -> Self {
        Self {
            cols: RawBlockColumns::default(),
            parent_items: Vec::new(),
            dedup_items: Vec::new(),
            seq_strides: Vec::new(),
            extracted: Extracted::default(),
            spans_norm: Vec::new(),
            key_counts: HashMap::with_hasher(FastBuildHasher),
            trigram_keys: [0u64; 512],
            trigram_epochs: [0u32; 512],
            trigram_epoch: 0,
            row_trigrams: Vec::new(),
            ascii_chars: [0, 0],
            folded_ascii_uni: [0, 0],
            ascii_bigrams: Box::new([0u64; 256]),
            has_ascii_bigrams: false,
            short_keys: Box::new([0u64; SHORT_TERM_EPOCH_SLOTS]),
            short_epochs: Box::new([0u32; SHORT_TERM_EPOCH_SLOTS]),
            short_epoch: 0,
            block_short_terms: Vec::new(),
            short_overflowed: false,
            block_term_counts: HashMap::with_hasher(FastBuildHasher),
            block_fts_raw: Vec::new(),
            zstd_scratch: Vec::new(),
            frame_buf: Vec::new(),
        }
    }

    fn clear_for_block(&mut self) {
        self.cols.clear();
        self.parent_items.clear();
        self.dedup_items.clear();
        self.seq_strides.clear();
        self.extracted.clear();
        self.spans_norm.clear();
        self.key_counts.clear();
        self.row_trigrams.clear();
        self.ascii_chars = [0, 0];
        self.folded_ascii_uni = [0, 0];
        if self.has_ascii_bigrams {
            self.ascii_bigrams.fill(0);
            self.has_ascii_bigrams = false;
        }
        self.block_short_terms.clear();
        self.short_overflowed = false;
        self.short_epoch = self.short_epoch.wrapping_add(1);
        if self.short_epoch == 0 {
            self.short_epochs.fill(0);
            self.short_epoch = 1;
        }
        self.block_term_counts.clear();
        self.block_fts_raw.clear();
        self.zstd_scratch.clear();
        self.frame_buf.clear();
    }

    fn trim(&mut self) {
        self.cols.trim();
        trim_vec(&mut self.parent_items);
        trim_vec(&mut self.dedup_items);
        trim_vec(&mut self.seq_strides);
        trim_vec(&mut self.spans_norm);
        trim_vec(&mut self.row_trigrams);
        trim_vec(&mut self.block_short_terms);
        trim_vec(&mut self.block_fts_raw);
        trim_vec(&mut self.zstd_scratch);
        trim_vec(&mut self.frame_buf);
        if self.key_counts.capacity() > 65_536 {
            self.key_counts = HashMap::with_hasher(FastBuildHasher);
        }
        if self.block_term_counts.capacity() > 65_536 {
            self.block_term_counts = HashMap::with_hasher(FastBuildHasher);
        }
    }
}

impl CompactDecodeScratch {
    fn new() -> Self {
        Self {
            raw_buf: Vec::new(),
            cols: std::array::from_fn(|_| Vec::new()),
            events: Vec::new(),
            sort_keys: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.raw_buf.clear();
        for col in &mut self.cols {
            col.clear();
        }
        self.events.clear();
        self.sort_keys.clear();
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
    }
}

impl IngestedBloomBuilder {
    #[inline]
    fn push_sorted(&mut self, ts_ms: i64) {
        if self.fine_count <= INGESTED_BLOOM_MAX_BUCKETS {
            let f = ts_ms >> INGESTED_SHIFT_FINE;
            if self.prev_fine != Some(f) {
                self.prev_fine = Some(f);
                self.fine_count += 1;
                if self.fine_count <= INGESTED_BLOOM_MAX_BUCKETS {
                    self.fine_bloom
                        .insert_bit_u64(ingested_fine_hash(Timestamp::from_millis(ts_ms)));
                }
            }
        }
        if self.coarse_count <= INGESTED_BLOOM_MAX_BUCKETS {
            let c = ts_ms >> INGESTED_SHIFT_COARSE;
            if self.prev_coarse != Some(c) {
                self.prev_coarse = Some(c);
                self.coarse_count += 1;
                if self.coarse_count <= INGESTED_BLOOM_MAX_BUCKETS {
                    self.coarse_bloom
                        .insert_bit_u64(ingested_coarse_hash(Timestamp::from_millis(ts_ms)));
                }
            }
        }
    }

    fn finish(self) -> (Option<Bloom4096>, bool, bool) {
        let has_fine = self.fine_count > 0 && self.fine_count <= INGESTED_BLOOM_MAX_BUCKETS;
        let has_coarse = self.coarse_count > 0 && self.coarse_count <= INGESTED_BLOOM_MAX_BUCKETS;
        if !has_fine && !has_coarse {
            return (None, false, false);
        }
        let mut bloom = Bloom4096::default();
        if has_fine {
            bloom.merge_or(&self.fine_bloom);
        }
        if has_coarse {
            bloom.merge_or(&self.coarse_bloom);
        }
        (Some(bloom), has_fine, has_coarse)
    }
}

impl OwnedBlockSource {
    fn rows(&self, start: usize, end: usize) -> BlockRows<'_> {
        match self {
            Self::Chunks { frozen, slots } => BlockRows::IndexedChunks {
                chunks: &frozen.chunks,
                slots: &slots[start..end],
            },
            Self::IndexedSlice { events, slots } => BlockRows::IndexedSlice {
                events,
                slots: &slots[start..end],
            },
            Self::Slice(events) => BlockRows::Slice(&events[start..end]),
        }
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

impl FreshPostingCursor {
    fn new(buckets: SortedPostingBuckets) -> Self {
        let mut cursor = Self {
            buckets,
            bucket_idx: 0,
            entry_idx: 0,
        };
        cursor.skip_empty_buckets();
        cursor
    }

    fn skip_empty_buckets(&mut self) {
        if let SortedPostingBuckets::Partitioned(ref arr) = self.buckets {
            while self.bucket_idx < 256 && self.entry_idx >= arr[self.bucket_idx].keys.len() {
                self.bucket_idx += 1;
                self.entry_idx = 0;
            }
        }
    }

    fn current(&self) -> Option<(u64, bool, &[u8])> {
        match &self.buckets {
            SortedPostingBuckets::Single(b) => {
                let &key = b.keys.get(self.entry_idx)?;
                let is_row = b.is_row_level[self.entry_idx];
                Some((key, is_row, b.entry_bytes(self.entry_idx)))
            }
            SortedPostingBuckets::Partitioned(arr) => {
                if self.bucket_idx >= 256 {
                    return None;
                }
                let b = &arr[self.bucket_idx];
                let &key = b.keys.get(self.entry_idx)?;
                let is_row = b.is_row_level[self.entry_idx];
                Some((key, is_row, b.entry_bytes(self.entry_idx)))
            }
        }
    }

    fn advance(&mut self) {
        self.entry_idx += 1;
        self.skip_empty_buckets();
    }
}

impl<'a> PassthroughPostingCursor<'a> {
    fn open(
        reader: &'a SegmentReader,
        kind: PostingSectionKind,
        remap: &'a [Option<u32>],
    ) -> Result<Option<Self>, SegmentError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(None);
        };
        if dir.pages.is_empty() {
            return Ok(None);
        }
        let mut cursor = Self {
            reader,
            kind,
            pages: &dir.pages,
            page_idx: 0,
            page: None,
            entry_idx: 0,
            remap,
        };
        cursor.load_next_nonempty_page()?;
        Ok(cursor.page.is_some().then_some(cursor))
    }

    fn load_next_nonempty_page(&mut self) -> Result<(), SegmentError> {
        self.page = None;
        self.entry_idx = 0;
        while self.page_idx < self.pages.len() {
            let page_ref = self.pages[self.page_idx];
            self.page_idx += 1;
            let decoded = self
                .reader
                .read_posting_page_raw(self.kind, page_ref, false)?;
            if decoded.len() > 0 {
                self.page = Some(decoded);
                return Ok(());
            }
        }
        Ok(())
    }

    fn current_key(&self) -> Option<u64> {
        let page = self.page.as_ref()?;
        page.entry(self.entry_idx).map(|e| e.key)
    }

    fn remap_current_into(&self, row_bits: u8, row_mask: u32, out: &mut Vec<u32>) -> Option<bool> {
        out.clear();
        let entry = self.page.as_ref()?.entry(self.entry_idx)?;
        if entry.is_row_level {
            for old_doc in DeltaIds::new(entry.bytes) {
                let old_bid = (old_doc >> row_bits) as usize;
                if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                    out.push((new_bid << row_bits) | (old_doc & row_mask));
                }
            }
        } else {
            for old_bid in DeltaIds::new(entry.bytes) {
                if let Some(Some(new_bid)) = self.remap.get(old_bid as usize) {
                    out.push(*new_bid);
                }
            }
        }
        Some(entry.is_row_level)
    }

    fn advance(&mut self) -> Result<(), SegmentError> {
        self.entry_idx += 1;
        if let Some(page) = &self.page
            && self.entry_idx < page.len()
        {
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
}

impl<'a> PassthroughIngestedCursor<'a> {
    fn open(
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
        let mut cursor = Self {
            reader,
            pages: &dir.pages,
            page_idx: 0,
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

    fn advance(&mut self) -> Result<(), SegmentError> {
        self.current = None;
        loop {
            if let Some(page) = &self.page {
                while self.row_idx < page.len() {
                    let Some((ts_ms, old_doc)) = page.entry(self.row_idx) else {
                        break;
                    };
                    self.row_idx += 1;
                    let old_bid = (old_doc >> self.row_bits) as usize;
                    if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                        let new_doc = (new_bid << self.row_bits) | (old_doc & self.row_mask);
                        self.current = Some((ts_ms, new_doc));
                        return Ok(());
                    }
                }
            }
            self.page = None;
            self.row_idx = 0;
            if self.page_idx >= self.pages.len() {
                return Ok(());
            }
            let page_ref = self.pages[self.page_idx];
            self.page_idx += 1;
            let decoded = self.reader.read_ingested_page(page_ref)?;
            if decoded.len() > 0 {
                self.page = Some(decoded);
            }
        }
    }
}

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

impl<'a> BlockRows<'a> {
    #[inline]
    const fn len(&self) -> usize {
        match self {
            Self::IndexedChunks { slots, .. } => slots.len(),
            Self::IndexedSlice { slots, .. } => slots.len(),
            Self::Slice(events) => events.len(),
        }
    }

    #[inline]
    fn get(&self, pos: usize) -> Option<(Sequence, &'a Event)> {
        match self {
            Self::IndexedChunks { chunks, slots } => {
                let slot = slots.get(pos)?;
                let chunk = chunks.get(slot.chunk_idx as usize)?;
                let event = chunk.events.get(slot.row_idx as usize)?;
                Some((chunk.first_seq.plus(u64::from(slot.row_idx)), event))
            }
            Self::IndexedSlice { events, slots } => {
                let slot = slots.get(pos)?;
                let stored = events.get(slot.idx as usize)?;
                Some((stored.sequence, &stored.event))
            }
            Self::Slice(events) => {
                let stored = events.get(pos)?;
                Some((stored.sequence, &stored.event))
            }
        }
    }
}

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

impl SegmentFilter {
    pub fn encode(&self) -> Vec<u8> {
        let has_labels = !matches!(self.kinds, LabelFilter::Unknown)
            || !matches!(self.sources, LabelFilter::Unknown);
        let has_fuse = self.fts_fuse.is_some()
            || self.sender_fuse.is_some()
            || self.parent_fuse.is_some()
            || self.has_short_text;
        let cap = 1
            + Bloom4096::BYTE_LEN
            + 256 * 2
            + if self.ingested_bloom.is_some() {
                Bloom4096::BYTE_LEN
            } else {
                0
            }
            + self.fts_fuse.as_ref().map_or(0, Fuse8::encoded_len)
            + self.sender_fuse.as_ref().map_or(0, Fuse8::encoded_len)
            + self.parent_fuse.as_ref().map_or(0, Fuse8::encoded_len)
            + if self.has_short_text { 16 } else { 0 };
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
        }
        if self.has_ingested_fine {
            flags |= 1 << 4;
        }
        if self.has_ingested_coarse {
            flags |= 1 << 5;
        }
        if has_labels {
            flags |= FLAG_KIND_SOURCE_FILTER;
        }
        if has_fuse {
            flags |= FLAG_FUSE8_EXT;
        }
        out.push(flags);
        self.fts_bloom.encode_into(&mut out);
        out.extend_from_slice(self.sender_bloom.as_bytes());
        out.extend_from_slice(self.parent_bloom.as_bytes());
        if let Some(bloom) = &self.ingested_bloom {
            bloom.encode_into(&mut out);
        }
        if has_labels {
            encode_label_filter(&self.kinds, &mut out);
            encode_label_filter(&self.sources, &mut out);
        }
        if has_fuse {
            let mut sub_flags = 0u8;
            if self.fts_fuse.is_some() {
                sub_flags |= FUSE8_SUB_FTS;
            }
            if self.sender_fuse.is_some() {
                sub_flags |= FUSE8_SUB_SENDERS;
            }
            if self.parent_fuse.is_some() {
                sub_flags |= FUSE8_SUB_PARENTS;
            }
            if self.has_short_text {
                sub_flags |= FUSE8_SUB_SHORT_TEXT;
            }
            out.push(sub_flags);
            if let Some(fuse) = &self.fts_fuse {
                fuse.encode_into(&mut out);
            }
            if let Some(fuse) = &self.sender_fuse {
                fuse.encode_into(&mut out);
            }
            if let Some(fuse) = &self.parent_fuse {
                fuse.encode_into(&mut out);
            }
            if self.has_short_text {
                out.extend_from_slice(&self.ascii_chars[0].to_le_bytes());
                out.extend_from_slice(&self.ascii_chars[1].to_le_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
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
            Some(Bloom4096::decode_slice(tail)?)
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
        Some(Self {
            has_parents,
            has_fts,
            has_senders,
            has_ingested_fine,
            has_ingested_coarse,
            fts_bloom,
            sender_bloom,
            parent_bloom,
            ingested_bloom,
            kinds,
            sources,
            fts_fuse: ext.fts_fuse,
            sender_fuse: ext.sender_fuse,
            parent_fuse: ext.parent_fuse,
            has_short_text: ext.has_short_text,
            ascii_chars: ext.ascii_chars,
        })
    }

    fn decode_fuse8_ext(bytes: &[u8], at: &mut usize) -> Option<Fuse8Ext> {
        let &sub_flags = bytes.get(*at)?;
        *at += 1;
        let allowed = FUSE8_SUB_FTS | FUSE8_SUB_SENDERS | FUSE8_SUB_PARENTS | FUSE8_SUB_SHORT_TEXT;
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
        Some(Fuse8Ext {
            fts_fuse,
            sender_fuse,
            parent_fuse,
            has_short_text,
            ascii_chars,
        })
    }
}

impl WriteDicts {
    fn new() -> Self {
        Self {
            streams: Vec::new(),
            stream_ids: HashMap::with_hasher(FastBuildHasher),
            kinds: Vec::new(),
            kind_ids: HashMap::with_hasher(FastBuildHasher),
            nodes: Vec::new(),
            node_ids: HashMap::with_hasher(FastBuildHasher),
        }
    }

    fn intern_stream(&mut self, stream: StreamId) -> u32 {
        if let Some(&id) = self.stream_ids.get(&stream) {
            return id;
        }
        let id = u32::try_from(self.streams.len()).unwrap_or(u32::MAX);
        self.stream_ids.insert(stream.clone(), id);
        self.streams.push(stream);
        id
    }

    fn intern_kind(&mut self, kind: &Kind, path: &Path) -> Result<u16, SegmentError> {
        if let Some(&id) = self.kind_ids.get(kind) {
            return Ok(id);
        }
        let id = u16::try_from(self.kinds.len()).map_err(|_| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "kind dictionary exceeded u16 capacity",
        })?;
        self.kind_ids.insert(kind.clone(), id);
        self.kinds.push(kind.clone());
        Ok(id)
    }

    fn intern_node(&mut self, node: NodeId, path: &Path) -> Result<u16, SegmentError> {
        if let Some(&id) = self.node_ids.get(&node) {
            return Ok(id);
        }
        let id = u16::try_from(self.nodes.len()).map_err(|_| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "node dictionary exceeded u16 capacity",
        })?;
        self.node_ids.insert(node, id);
        self.nodes.push(node);
        Ok(id)
    }

    fn intern_event_nodes(
        &mut self,
        events: &[StoredEvent],
        path: &Path,
    ) -> Result<(), SegmentError> {
        for stored in events {
            if let Some(origin) = stored.event.origin {
                let _ = self.intern_node(origin.node, path)?;
            }
            if let Some(parent) = stored.event.parent {
                let _ = self.intern_node(parent.node, path)?;
            }
        }
        Ok(())
    }

    fn snapshot(&self) -> DictSnapshot {
        DictSnapshot {
            kind_ids: self.kind_ids.clone(),
            node_ids: self.node_ids.clone(),
        }
    }
}

impl HashedWriter {
    fn create(path: &Path) -> Result<Self, SegmentError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        Ok(Self {
            writer: BufWriter::with_capacity(WRITE_BUF_BYTES, file),
            hasher: Sha256::new(),
            cursor: 0,
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), SegmentError> {
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        self.cursor += bytes.len() as u64;
        Ok(())
    }

    fn write_section(&mut self, bytes: &[u8]) -> Result<SectionRef, SegmentError> {
        let offset = self.cursor;
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let crc32c = crc32c::crc32c(bytes);
        if !bytes.is_empty() {
            self.write_all(bytes)?;
        }
        Ok(SectionRef {
            offset,
            len,
            crc32c,
        })
    }

    fn finish(mut self, sync_file: bool) -> Result<(u64, [u8; 32]), SegmentError> {
        self.writer.flush()?;
        let file = self.writer.into_inner().map_err(io::Error::from)?;
        if sync_file {
            file.sync_all()?;
        }
        Ok((self.cursor, self.hasher.finalize().into()))
    }
}

impl SegmentIndexAcc {
    fn new(row_bits: u8) -> Self {
        Self {
            dicts: WriteDicts::new(),
            blocks: Vec::new(),
            key_filters: Vec::new(),
            active_overlay_stream: None,
            active_stream_overlays: HashMap::with_hasher(FastBuildHasher),
            finished_overlays: Vec::new(),
            fts_row_pairs: PostingPairsSoa::default(),
            fts_heavy_pairs: PostingPairsSoa::default(),
            sender_pairs: PostingPairsSoa::default(),
            parent_pairs: PostingPairsSoa::default(),
            seq_pairs: PostingPairsSoa::default(),
            ingested_rows: IngestedSoa::default(),
            has_parents: false,
            fts_bloom: Bloom4096::default(),
            sender_bloom: Bloom2048::default(),
            parent_bloom: Bloom2048::default(),
            used_low_kinds: 0,
            used_high_kinds: HashSet::with_hasher(FastBuildHasher),
            ascii_chars: [0, 0],
            row_bits,
        }
    }

    fn flush_active_stream_overlays(&mut self) {
        let Some(stream_idx) = self.active_overlay_stream.take() else {
            return;
        };
        if self.active_stream_overlays.is_empty() {
            return;
        }
        let start = self.finished_overlays.len();
        for (key, (count, entry)) in self.active_stream_overlays.drain() {
            if count > 1 || entry.deleted {
                self.finished_overlays.push((stream_idx, key, entry));
            }
        }
        if self.finished_overlays.len() > start + 1 {
            self.finished_overlays[start..].sort_unstable_by(|a, b| a.1.cmp(&b.1));
        }
        if self.active_stream_overlays.capacity() > 65_536 {
            self.active_stream_overlays = HashMap::with_hasher(FastBuildHasher);
        }
    }

    fn record_passthrough(
        &mut self,
        mut meta: BlockMeta,
        key_bloom: &Bloom4096,
        file_offset: u64,
        bounds: &mut SegmentBounds,
        input_kinds_len: usize,
        input_ascii_chars: [u64; 2],
    ) {
        meta.file_offset = file_offset;
        bounds.event_count += u64::from(meta.event_count);
        bounds.min_seq = bounds.min_seq.min(meta.min_seq);
        bounds.max_seq = bounds.max_seq.max(meta.max_seq);
        bounds.earliest_at = bounds.earliest_at.min(meta.earliest_at);
        bounds.latest_at = bounds.latest_at.max(meta.latest_at);
        bounds.earliest_ingested = bounds.earliest_ingested.min(meta.earliest_ingested_at);
        bounds.latest_ingested = bounds.latest_ingested.max(meta.latest_ingested_at);
        if meta.has_parents {
            self.has_parents = true;
        }
        self.ascii_chars[0] |= input_ascii_chars[0];
        self.ascii_chars[1] |= input_ascii_chars[1];
        if input_kinds_len <= 64 {
            self.used_low_kinds |= meta.kind_mask;
        } else {
            let mut m = meta.kind_mask;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                let mut kid = bit;
                while kid < input_kinds_len {
                    if kid < 64 {
                        self.used_low_kinds |= 1u64 << kid;
                    } else if let Ok(kid_u16) = u16::try_from(kid) {
                        self.used_high_kinds.insert(kid_u16);
                    }
                    kid += 64;
                }
            }
        }
        debug_assert_eq!(self.blocks.len(), meta.block_id as usize);
        self.key_filters.push(*key_bloom);
        self.blocks.push(meta);
    }

    fn record_passthrough_stream_overlays(
        &mut self,
        stream_idx: u32,
        entries: &[(Key, OverlayEntry)],
    ) {
        self.flush_active_stream_overlays();
        if entries.is_empty() {
            return;
        }
        self.finished_overlays.reserve(entries.len());
        for (key, entry) in entries {
            self.finished_overlays
                .push((stream_idx, key.clone(), *entry));
        }
    }

    fn seed_active_stream_overlays(&mut self, stream_idx: u32, entries: &[(Key, OverlayEntry)]) {
        if self.active_overlay_stream != Some(stream_idx) {
            self.flush_active_stream_overlays();
            self.active_overlay_stream = Some(stream_idx);
        }
        for (key, entry) in entries {
            let seed_count = if entry.deleted { 1 } else { 2 };
            if let Some((prev_count, prev_entry)) = self.active_stream_overlays.get_mut(key) {
                *prev_count = prev_count.saturating_add(seed_count);
                if entry.latest_seq >= prev_entry.latest_seq {
                    *prev_entry = *entry;
                }
            } else {
                self.active_stream_overlays
                    .insert(key.clone(), (seed_count, *entry));
            }
        }
    }

    fn merge_overlay_hit(&mut self, key: &Key, hits: u32, opt_entry: Option<OverlayEntry>) {
        if let Some((prev_count, prev_entry)) = self.active_stream_overlays.get_mut(key) {
            *prev_count = prev_count.saturating_add(hits);
            if let Some(entry) = opt_entry
                && entry.latest_seq >= prev_entry.latest_seq
            {
                *prev_entry = entry;
            }
        }
    }

    fn record_built(
        &mut self,
        mut built: BuiltBlock,
        file_offset: u64,
        bounds: &mut SegmentBounds,
        fresh_keys_sink: Option<&mut Vec<Key>>,
    ) {
        built.meta.file_offset = file_offset;
        bounds.event_count += u64::from(built.meta.event_count);
        bounds.min_seq = bounds.min_seq.min(built.meta.min_seq);
        bounds.max_seq = bounds.max_seq.max(built.meta.max_seq);
        bounds.earliest_at = bounds.earliest_at.min(built.meta.earliest_at);
        bounds.latest_at = bounds.latest_at.max(built.meta.latest_at);
        bounds.earliest_ingested = bounds
            .earliest_ingested
            .min(built.meta.earliest_ingested_at);
        bounds.latest_ingested = bounds.latest_ingested.max(built.meta.latest_ingested_at);
        if built.meta.has_parents {
            self.has_parents = true;
        }
        self.used_low_kinds |= built.low_kind_mask;
        for kid in built.high_kind_ids {
            self.used_high_kinds.insert(kid);
        }
        self.ascii_chars[0] |= built.ascii_chars[0];
        self.ascii_chars[1] |= built.ascii_chars[1];
        self.fts_bloom.merge_or(&built.fts_bloom);
        self.sender_bloom.merge_or(&built.sender_bloom);
        self.parent_bloom.merge_or(&built.parent_bloom);
        self.fts_row_pairs.extend_from_soa(&built.fts_row_pairs);
        self.fts_heavy_pairs.extend_from_soa(&built.fts_heavy_pairs);
        self.sender_pairs.extend_from_soa(&built.sender_pairs);
        self.parent_pairs.extend_from_soa(&built.parent_pairs);
        for stride in built.seq_strides {
            self.seq_pairs.push(stride, built.meta.block_id);
        }
        self.ingested_rows.extend_from_soa(&built.ingested_rows);
        let stream_idx = built.meta.stream_idx;
        debug_assert!(
            self.active_overlay_stream
                .is_none_or(|prev| stream_idx >= prev)
        );
        if self.active_overlay_stream != Some(stream_idx) {
            self.flush_active_stream_overlays();
            self.active_overlay_stream = Some(stream_idx);
        }
        if let Some(sink) = fresh_keys_sink {
            for (key, count, entry) in built.overlays {
                sink.push(key.clone());
                if let Some((prev_count, prev_entry)) = self.active_stream_overlays.get_mut(&key) {
                    *prev_count = prev_count.saturating_add(count);
                    if entry.latest_seq >= prev_entry.latest_seq {
                        *prev_entry = entry;
                    }
                } else {
                    self.active_stream_overlays.insert(key, (count, entry));
                }
            }
        } else {
            for (key, count, entry) in built.overlays {
                if let Some((prev_count, prev_entry)) = self.active_stream_overlays.get_mut(&key) {
                    *prev_count = prev_count.saturating_add(count);
                    if entry.latest_seq >= prev_entry.latest_seq {
                        *prev_entry = entry;
                    }
                } else {
                    self.active_stream_overlays.insert(key, (count, entry));
                }
            }
        }
        debug_assert_eq!(self.blocks.len(), built.meta.block_id as usize);
        self.key_filters.push(built.key_bloom);
        self.blocks.push(built.meta);
    }
}

#[allow(clippy::needless_pass_by_value)]
pub fn write_segment(
    path: &Path,
    events: Vec<StoredEvent>,
    opts: &SegmentWriteOptions<'_>,
) -> Result<SegmentSummary, SegmentError> {
    let owned_opts = Arc::new(OwnedWriteOptions::from_borrowed(opts));
    write_segment_from_arc_slice(
        path,
        Arc::from(events),
        &owned_opts,
        default_inner_workers(),
    )
}

fn write_segment_from_arc_slice(
    path: &Path,
    events: Arc<[StoredEvent]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<SegmentSummary, SegmentError> {
    if events.is_empty() {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "cannot write empty segment",
        });
    }
    if events.len() > u32::MAX as usize {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "segment event count exceeds u32 capacity",
        });
    }
    let block_cap = opts.block_events.clamp(1, u16::MAX as usize);
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);

    let mut tmp_streams: Vec<Option<StreamId>> = Vec::new();
    let mut tmp_stream_ids: HashMap<(&str, &str), u32, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut stream_counts: Vec<u32> = Vec::new();
    let mut event_stream_ids: Vec<u32> = Vec::with_capacity(events.len());
    for stored in events.iter() {
        let tmp_id = intern_temp_stream(
            &stored.event,
            &mut tmp_streams,
            &mut tmp_stream_ids,
            &mut stream_counts,
            path,
        )?;
        event_stream_ids.push(tmp_id);
        intern_event_dicts(&mut acc.dicts, &stored.event, path)?;
    }

    let (remap, stream_offsets) = sort_and_install_streams(&mut acc, tmp_streams, &stream_counts);
    let slots = partition_slice_slots(&events, &event_stream_ids, &remap, &stream_offsets);
    let specs = build_work_specs(path, &stream_offsets, block_cap, max_blocks)?;
    let source = Arc::new(OwnedBlockSource::IndexedSlice {
        events,
        slots: Arc::from(slots),
    });
    write_segment_from_source(
        path,
        &mut acc,
        &source,
        &specs,
        row_bits,
        opts,
        inner_workers,
    )
}

fn partition_slice_slots(
    events: &[StoredEvent],
    event_stream_ids: &[u32],
    remap: &[u32],
    stream_offsets: &[usize],
) -> Vec<SliceSlot> {
    let num_streams = remap.len();
    let mut cursors = stream_offsets[..num_streams].to_vec();
    let mut last_key = vec![(i64::MIN, 0u64); num_streams];
    let mut has_prev = vec![false; num_streams];
    let mut needs_sort = vec![false; num_streams];
    let mut slots = vec![
        SliceSlot {
            at_ms: 0,
            seq: 0,
            idx: 0,
        };
        events.len()
    ];

    for (idx, stored) in events.iter().enumerate() {
        let sorted_sid = remap[event_stream_ids[idx] as usize] as usize;
        let at_ms = stored.event.at.as_millis();
        let seq = stored.sequence.get();
        if has_prev[sorted_sid] {
            let (prev_at, prev_seq) = last_key[sorted_sid];
            if at_ms < prev_at || (at_ms == prev_at && seq < prev_seq) {
                needs_sort[sorted_sid] = true;
            }
        } else {
            has_prev[sorted_sid] = true;
        }
        last_key[sorted_sid] = (at_ms, seq);
        let dst = cursors[sorted_sid];
        slots[dst] = SliceSlot {
            at_ms,
            seq,
            idx: u32::try_from(idx).unwrap_or(u32::MAX),
        };
        cursors[sorted_sid] = dst + 1;
    }

    for sid in 0..num_streams {
        if needs_sort[sid] {
            slots[stream_offsets[sid]..stream_offsets[sid + 1]]
                .sort_unstable_by_key(|s| (s.at_ms, s.seq, s.idx));
        }
    }
    slots
}

fn build_work_specs(
    path: &Path,
    stream_offsets: &[usize],
    block_cap: usize,
    max_blocks: usize,
) -> Result<Vec<WorkSpanSpec>, SegmentError> {
    let num_streams = stream_offsets.len().saturating_sub(1);
    let total = stream_offsets.last().copied().unwrap_or(0);
    let mut specs = Vec::with_capacity(total.div_ceil(block_cap) + num_streams);
    for sid in 0..num_streams {
        let start = stream_offsets[sid];
        let end = stream_offsets[sid + 1];
        if start == end {
            continue;
        }
        let is_single_block_stream = end - start <= block_cap;
        let stream_idx = u32::try_from(sid).unwrap_or(u32::MAX);
        let mut chunk_start = start;
        while chunk_start < end {
            let chunk_end = (chunk_start + block_cap).min(end);
            if specs.len() >= max_blocks {
                return Err(SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "block id exceeds doc_id capacity",
                });
            }
            let block_id = u32::try_from(specs.len()).unwrap_or(u32::MAX);
            specs.push(WorkSpanSpec {
                block_id,
                stream_idx,
                is_single_block_stream,
                start: chunk_start,
                end: chunk_end,
            });
            chunk_start = chunk_end;
        }
    }
    Ok(specs)
}

pub(crate) fn write_segment_from_wal_chunks(
    path: &Path,
    frozen: Arc<WalFrozen>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<SegmentSummary, SegmentError> {
    let mut total_events = 0usize;
    for chunk in &frozen.chunks {
        if chunk.events.len() > u32::MAX as usize {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "wal chunk exceeds u32 capacity",
            });
        }
        total_events = total_events
            .checked_add(chunk.events.len())
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "segment event count overflow",
            })?;
    }
    if total_events == 0 {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "cannot write empty segment",
        });
    }
    if total_events > u32::MAX as usize || frozen.chunks.len() > u32::MAX as usize {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "segment event count exceeds u32 capacity",
        });
    }

    let block_cap = opts.block_events.clamp(1, u16::MAX as usize);
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);

    let mut tmp_streams: Vec<Option<StreamId>> = Vec::new();
    let mut tmp_stream_ids: HashMap<(&str, &str), u32, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut stream_counts: Vec<u32> = Vec::new();
    let mut event_stream_ids: Vec<u32> = Vec::with_capacity(total_events);
    for chunk in &frozen.chunks {
        for ev in chunk.events.iter() {
            let tmp_id = intern_temp_stream(
                ev,
                &mut tmp_streams,
                &mut tmp_stream_ids,
                &mut stream_counts,
                path,
            )?;
            event_stream_ids.push(tmp_id);
            intern_event_dicts(&mut acc.dicts, ev, path)?;
        }
    }

    let (remap, stream_offsets) = sort_and_install_streams(&mut acc, tmp_streams, &stream_counts);
    let slots = partition_chunk_slots(
        &frozen.chunks,
        total_events,
        &event_stream_ids,
        &remap,
        &stream_offsets,
    );
    let specs = build_work_specs(path, &stream_offsets, block_cap, max_blocks)?;
    let source = Arc::new(OwnedBlockSource::Chunks {
        frozen,
        slots: Arc::from(slots),
    });
    write_segment_from_source(
        path,
        &mut acc,
        &source,
        &specs,
        row_bits,
        opts,
        inner_workers,
    )
}

fn partition_chunk_slots(
    chunks: &[WalChunk],
    total_events: usize,
    event_stream_ids: &[u32],
    remap: &[u32],
    stream_offsets: &[usize],
) -> Vec<EventSlot> {
    let num_streams = remap.len();
    let mut cursors = stream_offsets[..num_streams].to_vec();
    let mut last_key = vec![(i64::MIN, Sequence::FIRST); num_streams];
    let mut has_prev = vec![false; num_streams];
    let mut needs_sort = vec![false; num_streams];
    let mut slots = vec![
        EventSlot {
            at_ms: 0,
            chunk_idx: 0,
            row_idx: 0,
        };
        total_events
    ];

    let mut flat_idx = 0usize;
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let chunk_u32 = u32::try_from(chunk_idx).unwrap_or(u32::MAX);
        for (row_idx, ev) in chunk.events.iter().enumerate() {
            let sorted_sid = remap[event_stream_ids[flat_idx] as usize] as usize;
            let at_ms = ev.at.as_millis();
            let seq = chunk.first_seq.plus(row_idx as u64);
            if has_prev[sorted_sid] {
                let (prev_at, prev_seq) = last_key[sorted_sid];
                if at_ms < prev_at || (at_ms == prev_at && seq < prev_seq) {
                    needs_sort[sorted_sid] = true;
                }
            } else {
                has_prev[sorted_sid] = true;
            }
            last_key[sorted_sid] = (at_ms, seq);
            let dst = cursors[sorted_sid];
            slots[dst] = EventSlot {
                at_ms,
                chunk_idx: chunk_u32,
                row_idx: u32::try_from(row_idx).unwrap_or(u32::MAX),
            };
            cursors[sorted_sid] = dst + 1;
            flat_idx += 1;
        }
    }

    let monotonic_chunks = chunks_have_monotonic_sequences(chunks);
    for sid in 0..num_streams {
        if !needs_sort[sid] {
            continue;
        }
        let slice = &mut slots[stream_offsets[sid]..stream_offsets[sid + 1]];
        if monotonic_chunks {
            slice.sort_unstable_by_key(|s| (s.at_ms, s.chunk_idx, s.row_idx));
        } else {
            slice.sort_unstable_by_key(|s| {
                let chunk = &chunks[s.chunk_idx as usize];
                (
                    s.at_ms,
                    chunk.first_seq.plus(u64::from(s.row_idx)),
                    s.chunk_idx,
                    s.row_idx,
                )
            });
        }
    }
    slots
}

fn intern_temp_stream<'a>(
    ev: &'a Event,
    tmp_streams: &mut Vec<Option<StreamId>>,
    tmp_stream_ids: &mut HashMap<(&'a str, &'a str), u32, FastBuildHasher>,
    stream_counts: &mut Vec<u32>,
    path: &Path,
) -> Result<u32, SegmentError> {
    let key = (ev.source.as_ref(), ev.stream.as_ref());
    if let Some(&id) = tmp_stream_ids.get(&key) {
        stream_counts[id as usize] = stream_counts[id as usize].saturating_add(1);
        return Ok(id);
    }
    let id = u32::try_from(tmp_streams.len()).map_err(|_| SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "stream dictionary exceeded u32 capacity",
    })?;
    tmp_streams.push(Some(StreamId::of(ev)));
    tmp_stream_ids.insert(key, id);
    stream_counts.push(1);
    Ok(id)
}

fn intern_event_dicts(dicts: &mut WriteDicts, ev: &Event, path: &Path) -> Result<(), SegmentError> {
    let _ = dicts.intern_kind(&ev.kind, path)?;
    if let Some(origin) = ev.origin {
        let _ = dicts.intern_node(origin.node, path)?;
    }
    if let Some(parent) = ev.parent {
        let _ = dicts.intern_node(parent.node, path)?;
    }
    Ok(())
}

fn sort_and_install_streams(
    acc: &mut SegmentIndexAcc,
    mut tmp_streams: Vec<Option<StreamId>>,
    stream_counts: &[u32],
) -> (Vec<u32>, Vec<usize>) {
    let num_streams = tmp_streams.len();
    let mut perm: Vec<u32> = (0..u32::try_from(num_streams).unwrap_or(u32::MAX)).collect();
    perm.sort_unstable_by(|&a, &b| tmp_streams[a as usize].cmp(&tmp_streams[b as usize]));
    let mut remap = vec![0u32; num_streams];
    let mut stream_offsets = Vec::with_capacity(num_streams + 1);
    let mut offset = 0usize;
    stream_offsets.push(0);
    acc.dicts.streams.reserve(num_streams);
    for (sorted_sid, &old_id) in perm.iter().enumerate() {
        let sorted_u32 = u32::try_from(sorted_sid).unwrap_or(u32::MAX);
        remap[old_id as usize] = sorted_u32;
        if let Some(sid) = tmp_streams[old_id as usize].take() {
            acc.dicts.streams.push(sid);
        }
        offset += stream_counts[old_id as usize] as usize;
        stream_offsets.push(offset);
    }
    (remap, stream_offsets)
}

fn chunks_have_monotonic_sequences(chunks: &[WalChunk]) -> bool {
    let mut prev_last: Option<Sequence> = None;
    for chunk in chunks {
        let Some(last_off) = chunk.events.len().checked_sub(1) else {
            continue;
        };
        if let Some(prev) = prev_last
            && chunk.first_seq <= prev
        {
            return false;
        }
        prev_last = Some(chunk.first_seq.plus(last_off as u64));
    }
    true
}

fn write_segment_from_source(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    source: &Arc<OwnedBlockSource>,
    specs: &[WorkSpanSpec],
    row_bits: u8,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<SegmentSummary, SegmentError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let snap = Arc::new(acc.dicts.snapshot());
    let tmp_path = temp_path_for(path);
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());
    let mut out = HashedWriter::create(&tmp_path)?;
    out.write_all(SEGMENT_MAGIC)?;
    let mut bounds = empty_bounds();

    for wave in specs.chunks(PARALLEL_BLOCK_WAVE) {
        let built_wave =
            build_block_wave(path, source, wave, row_bits, &snap, opts, inner_workers)?;
        for built in built_wave {
            let file_offset = out.cursor;
            out.write_all(&built.bytes)?;
            acc.record_built(built, file_offset, &mut bounds, None);
        }
    }

    let summary = finish_segment_file(path, out, acc, &bounds, opts, inner_workers, None)?;
    fs::rename(&tmp_path, path)?;
    tmp_guard.disarm();
    if opts.sync_parent_dir
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    Ok(summary)
}

fn push_next_input_stream(
    heap: &mut BinaryHeap<Reverse<(StreamId, usize, usize)>>,
    inputs: &[CompactInput],
    r_idx: usize,
    pos: usize,
) {
    let input = &inputs[r_idx];
    let streams = input.reader.streams();
    let sid_opt = match &input.stream_indices {
        Some(indices) => indices
            .get(pos)
            .and_then(|&sidx| streams.get(sidx as usize)),
        None => streams.get(pos),
    };
    if let Some(sid) = sid_opt {
        heap.push(Reverse((sid.clone(), r_idx, pos)));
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

#[inline]
const fn expected_trailer_flags(index: IndexConfig) -> u32 {
    (if index.fts_enabled {
        (1 << 0) | TRAILER_FLAG_SHORT_TEXT
    } else {
        0
    }) | (if index.sender_enabled { 1 << 1 } else { 0 })
}

fn preunion_compaction_dicts(
    path: &Path,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
) -> Result<(bool, Vec<bool>), SegmentError> {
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

    let is_identity: Vec<bool> = inputs
        .iter()
        .map(|input| {
            if !preunion_nodes {
                return false;
            }
            let r_kinds = input.reader.kinds();
            let r_nodes = input.reader.nodes();
            r_kinds.len() <= acc.dicts.kinds.len()
                && r_nodes.len() <= acc.dicts.nodes.len()
                && acc.dicts.kinds[..r_kinds.len()] == *r_kinds
                && acc.dicts.nodes[..r_nodes.len()] == *r_nodes
        })
        .collect();
    Ok((preunion_nodes, is_identity))
}

fn compute_passthrough_prefix(
    blocks: &[(usize, BlockMeta)],
    reader_eligible: &[bool],
    last_passthrough_old_bid: &[Option<u32>],
    block_cap_u32: u32,
) -> usize {
    let Some(&(p_r_idx, _)) = blocks.first() else {
        return 0;
    };
    if !reader_eligible[p_r_idx] {
        return 0;
    }
    let mut prev_old_bid = last_passthrough_old_bid[p_r_idx];
    let mut prefix_len = 0usize;
    for (idx, &(r_idx, meta)) in blocks.iter().enumerate() {
        if r_idx != p_r_idx {
            break;
        }
        if prev_old_bid.is_some_and(|prev| meta.block_id <= prev) {
            break;
        }
        let is_last = idx + 1 == blocks.len();
        if meta.event_count == 0 || meta.event_count > block_cap_u32 {
            break;
        }
        if !is_last && meta.event_count != block_cap_u32 {
            break;
        }
        if idx > 0 && !block_strictly_before(&blocks[idx - 1].1, &meta) {
            break;
        }
        if !is_last && !block_strictly_before(&meta, &blocks[idx + 1].1) {
            break;
        }
        prev_old_bid = Some(meta.block_id);
        prefix_len = idx + 1;
    }
    prefix_len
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
        let track_fresh = res.passthrough_reader_idx.is_some();
        for item in res.outputs {
            match item {
                WaveBlockOutput::Passthrough(pt) => {
                    let PassthroughBlockOutput {
                        reader_idx,
                        orig_meta,
                        meta,
                        key_bloom,
                        raw_bytes,
                    } = *pt;
                    let file_offset = out.cursor;
                    out.write_all(&raw_bytes)?;
                    if let Some(slot) = remaps[reader_idx].get_mut(orig_meta.block_id as usize) {
                        *slot = Some(meta.block_id);
                    }
                    has_passthrough[reader_idx] = true;
                    tracker.cur_passthrough.push((orig_meta, key_bloom));
                    tracker.cur_has_passthrough = true;
                    acc.record_passthrough(
                        meta,
                        &key_bloom,
                        file_offset,
                        bounds,
                        inputs[reader_idx].reader.kinds().len(),
                        inputs[reader_idx].reader.filter().ascii_chars,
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
            finalize_stream_overlays(
                res.stream_idx,
                res.passthrough_reader_idx,
                res.old_passthrough_stream_idx,
                inputs,
                acc,
                tracker,
            )?;
            tracker.reset_stream();
        }
    }
    Ok(())
}

fn finalize_stream_overlays(
    stream_idx: u32,
    passthrough_reader_idx: Option<usize>,
    old_passthrough_stream_idx: Option<u32>,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
    tracker: &mut CompactOverlayTracker,
) -> Result<(), SegmentError> {
    if !tracker.cur_has_passthrough {
        return Ok(());
    }
    let (Some(p_r_idx), Some(old_sid)) = (passthrough_reader_idx, old_passthrough_stream_idx)
    else {
        return Ok(());
    };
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
        let probe = BlockBloomProbe::for_bytes(key.as_ref().as_bytes());
        for (orig_meta, key_bloom) in &tracker.cur_passthrough {
            if !key_bloom.matches_probe(probe) {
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

#[allow(clippy::too_many_arguments)]
fn execute_wave_task(
    path: &Path,
    task: &WaveTask,
    inputs: &[CompactInput],
    kf_caches: &[Vec<OnceLock<Box<[Bloom4096]>>>],
    block_cap: usize,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    target_text_codec_id: Option<CodecId>,
) -> Result<WaveTaskResult, SegmentError> {
    COMPACT_DEC_SCRATCH.with(|cell| {
        let mut dec = cell.borrow_mut();
        dec.clear();
        let res = match task {
            WaveTask::PurePassthroughChunk {
                stream_idx,
                old_stream_idx,
                base_block_id,
                reader_idx,
                is_whole_stream_single_block,
                is_stream_end,
                blocks,
            } => execute_pure_passthrough_chunk(
                path,
                *stream_idx,
                *old_stream_idx,
                *base_block_id,
                *reader_idx,
                *is_whole_stream_single_block,
                *is_stream_end,
                blocks,
                &inputs[*reader_idx].reader,
                &kf_caches[*reader_idx],
                row_bits,
                snap,
                opts,
                target_text_codec_id,
                &mut dec,
            ),
            WaveTask::StreamTask {
                stream_idx,
                old_passthrough_stream_idx,
                base_block_id,
                is_single_block_stream,
                passthrough_reader_idx,
                passthrough_prefix_len,
                blocks,
            } => execute_compact_stream_task(
                path,
                *stream_idx,
                *old_passthrough_stream_idx,
                *base_block_id,
                *is_single_block_stream,
                *passthrough_reader_idx,
                *passthrough_prefix_len,
                blocks,
                inputs,
                kf_caches,
                block_cap,
                row_bits,
                snap,
                opts,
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
    old_stream_idx: u32,
    base_block_id: u32,
    reader_idx: usize,
    is_whole_stream_single_block: bool,
    is_stream_end: bool,
    blocks: &[BlockMeta],
    reader: &SegmentReader,
    kf_cache: &[OnceLock<Box<[Bloom4096]>>],
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    target_text_codec_id: Option<CodecId>,
    dec: &mut CompactDecodeScratch,
) -> Result<WaveTaskResult, SegmentError> {
    let mut outputs = Vec::with_capacity(blocks.len());
    for (offset, meta) in blocks.iter().enumerate() {
        let new_bid = base_block_id + u32::try_from(offset).unwrap_or(u32::MAX);
        let descs = reader.read_raw_block_into(meta, &mut dec.raw_buf)?;
        if text_codec_passes_gate(&descs, target_text_codec_id) {
            let key_bloom = reader.read_key_filter_cached(kf_cache, meta.block_id)?;
            let updated_meta = BlockMeta {
                block_id: new_bid,
                stream_idx,
                file_offset: 0,
                ..*meta
            };
            outputs.push(WaveBlockOutput::Passthrough(Box::new(
                PassthroughBlockOutput {
                    reader_idx,
                    orig_meta: *meta,
                    meta: updated_meta,
                    key_bloom,
                    raw_bytes: dec.raw_buf.as_slice().to_vec(),
                },
            )));
        } else {
            dec.events.clear();
            reader.decode_block_from_raw_buf(
                meta,
                &descs,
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
            )?;
            outputs.push(WaveBlockOutput::Built(Box::new(built)));
        }
    }
    Ok(WaveTaskResult {
        stream_idx,
        old_passthrough_stream_idx: Some(old_stream_idx),
        passthrough_reader_idx: Some(reader_idx),
        is_stream_end,
        outputs,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_compact_stream_task(
    path: &Path,
    stream_idx: u32,
    old_passthrough_stream_idx: Option<u32>,
    base_block_id: u32,
    is_single_block_stream: bool,
    passthrough_reader_idx: Option<usize>,
    passthrough_prefix_len: usize,
    blocks: &[(usize, BlockMeta)],
    inputs: &[CompactInput],
    kf_caches: &[Vec<OnceLock<Box<[Bloom4096]>>>],
    block_cap: usize,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    target_text_codec_id: Option<CodecId>,
    dec: &mut CompactDecodeScratch,
) -> Result<WaveTaskResult, SegmentError> {
    let mut outputs = Vec::new();
    let mut actual_prefix = 0usize;
    let mut decoded_first_failed = false;

    if let Some(p_r_idx) = passthrough_reader_idx {
        let reader = &inputs[p_r_idx].reader;
        let kf_cache = &kf_caches[p_r_idx];
        for (idx, &(_, meta)) in blocks.iter().take(passthrough_prefix_len).enumerate() {
            let new_bid = base_block_id + u32::try_from(idx).unwrap_or(u32::MAX);
            let descs = reader.read_raw_block_into(&meta, &mut dec.raw_buf)?;
            if text_codec_passes_gate(&descs, target_text_codec_id) {
                let key_bloom = reader.read_key_filter_cached(kf_cache, meta.block_id)?;
                let updated_meta = BlockMeta {
                    block_id: new_bid,
                    stream_idx,
                    file_offset: 0,
                    ..meta
                };
                outputs.push(WaveBlockOutput::Passthrough(Box::new(
                    PassthroughBlockOutput {
                        reader_idx: p_r_idx,
                        orig_meta: meta,
                        meta: updated_meta,
                        key_bloom,
                        raw_bytes: dec.raw_buf.as_slice().to_vec(),
                    },
                )));
                actual_prefix = idx + 1;
            } else {
                dec.events.clear();
                reader.decode_block_from_raw_buf(
                    &meta,
                    &descs,
                    &dec.raw_buf,
                    &mut dec.cols,
                    &mut dec.events,
                )?;
                decoded_first_failed = true;
                break;
            }
        }
    }

    let rem_blocks = &blocks[actual_prefix..];
    if !rem_blocks.is_empty() {
        if !decoded_first_failed {
            dec.events.clear();
        }
        let disjoint = rem_blocks
            .windows(2)
            .all(|w| block_strictly_before(&w[0].1, &w[1].1));
        let skip_first = usize::from(decoded_first_failed);
        for &(r_idx, meta) in &rem_blocks[skip_first..] {
            inputs[r_idx].reader.read_block_into_with_scratch(
                &meta,
                &mut dec.raw_buf,
                &mut dec.cols,
                &mut dec.events,
            )?;
        }
        let next_base = base_block_id + u32::try_from(actual_prefix).unwrap_or(u32::MAX);
        if disjoint {
            for (chunk_idx, chunk) in dec.events.chunks(block_cap).enumerate() {
                let bid = next_base + u32::try_from(chunk_idx).unwrap_or(u32::MAX);
                let built = build_single_block_tl(
                    path,
                    bid,
                    stream_idx,
                    is_single_block_stream,
                    BlockRows::Slice(chunk),
                    row_bits,
                    snap,
                    opts,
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
                let bid = next_base + u32::try_from(chunk_idx).unwrap_or(u32::MAX);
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
                )?;
                outputs.push(WaveBlockOutput::Built(Box::new(built)));
            }
        }
    }

    Ok(WaveTaskResult {
        stream_idx,
        old_passthrough_stream_idx,
        passthrough_reader_idx: (actual_prefix > 0)
            .then_some(passthrough_reader_idx)
            .flatten(),
        is_stream_end: true,
        outputs,
    })
}

#[allow(clippy::too_many_arguments)]
fn flush_compact_wave(
    path: &Path,
    wave: &mut Vec<WaveTask>,
    inputs: &Arc<[CompactInput]>,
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
                kf_caches,
                block_cap,
                row_bits,
                snap,
                opts,
                target_text_codec_id,
            )?);
        }
        seq_results
    } else {
        let tasks: Arc<[WaveTask]> = Arc::from(std::mem::take(wave));
        let path_arc: Arc<Path> = Arc::from(path);
        let inputs_ref = Arc::clone(inputs);
        let kf_ref = Arc::clone(kf_caches);
        let snap_ref = Arc::clone(snap);
        let opts_ref = Arc::clone(opts);
        let task_count = tasks.len();
        let raw_results = segment_pool()
            .run_collect(task_count, inner_workers, move |idx| {
                execute_wave_task(
                    &path_arc,
                    &tasks[idx],
                    &inputs_ref,
                    &kf_ref,
                    block_cap,
                    row_bits,
                    &snap_ref,
                    &opts_ref,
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
        let built_wave =
            build_block_wave(path, &source, wave, row_bits, snap, opts, inner_workers)?;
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

pub(crate) fn compact_segments_streaming(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<SegmentSummary>, SegmentError> {
    #[cfg(test)]
    {
        Ok(
            compact_segments_inner(path, inputs, opts, inner_workers, dedup_fold)?
                .map(|(summary, _)| summary),
        )
    }
    #[cfg(not(test))]
    {
        compact_segments_inner(path, inputs, opts, inner_workers, dedup_fold)
    }
}

#[allow(clippy::too_many_lines)]
fn compact_segments_inner(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<CompactInnerOut>, SegmentError> {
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
    let block_cap_u32 = u32::try_from(block_cap).unwrap_or(u32::MAX);
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);
    let (nodes_preunioned, is_identity_dict) = preunion_compaction_dicts(path, inputs, &mut acc)?;
    let expected_flags = expected_trailer_flags(opts.index);

    let reader_eligible: Vec<bool> = inputs
        .iter()
        .enumerate()
        .map(|(idx, input)| {
            input.passthrough_allowed
                && is_identity_dict[idx]
                && input.reader.row_bits() == row_bits
                && input.reader.trailer_flags() == expected_flags
                && input.reader.has_seq_and_ingested()
        })
        .collect();

    let kf_caches: Arc<[KeyFilterPageCache]> = Arc::from(
        inputs
            .iter()
            .enumerate()
            .map(|(idx, input)| {
                if reader_eligible[idx] {
                    (0..input.reader.dir.pages.len())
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

    let tmp_path = temp_path_for(path);
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());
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
            reader.for_each_stream_block(&cur_stream, |meta| {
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

        if any_dedups || !nodes_preunioned {
            flush_compact_wave(
                path,
                &mut wave,
                inputs,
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
                inner_workers,
                #[cfg(test)]
                &mut stats,
            )?;
            wave_blocks = 0;
            wave_raw_bytes = 0;

            coord_events.clear();
            for &(r_idx, meta) in &blocks {
                inputs[r_idx].reader.read_block_into_with_scratch(
                    &meta,
                    &mut coord_raw_buf,
                    &mut coord_cols,
                    &mut coord_events,
                )?;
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
        let prefix_len = compute_passthrough_prefix(
            &blocks,
            &reader_eligible,
            &last_passthrough_old_bid,
            block_cap_u32,
        );
        if prefix_len > 0 {
            let p_r_idx = blocks[0].0;
            last_passthrough_old_bid[p_r_idx] = Some(blocks[prefix_len - 1].1.block_id);
        }

        let suffix_events: usize = blocks[prefix_len..]
            .iter()
            .map(|&(_, m)| m.event_count as usize)
            .sum();
        let stream_out_blocks = prefix_len + suffix_events.div_ceil(block_cap);
        if next_block_id + stream_out_blocks > max_blocks {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block id exceeds doc_id capacity",
            });
        }

        if prefix_len == blocks.len() {
            let p_r_idx = blocks[0].0;
            let old_stream_idx = blocks[0].1.stream_idx;
            let is_whole_stream_single_block = blocks.len() == 1;
            let total_chunks = blocks.len().div_ceil(PASSTHROUGH_CHUNK_BLOCKS);
            for (c_idx, chunk) in blocks.chunks(PASSTHROUGH_CHUNK_BLOCKS).enumerate() {
                let chunk_metas: Vec<BlockMeta> = chunk.iter().map(|&(_, m)| m).collect();
                let chunk_raw: usize = chunk_metas.iter().map(|m| m.block_len as usize).sum();
                let base_block_id = u32::try_from(next_block_id).unwrap_or(u32::MAX);
                next_block_id += chunk_metas.len();
                wave_blocks += chunk_metas.len();
                wave_raw_bytes += chunk_raw;
                wave.push(WaveTask::PurePassthroughChunk {
                    stream_idx,
                    old_stream_idx,
                    base_block_id,
                    reader_idx: p_r_idx,
                    is_whole_stream_single_block,
                    is_stream_end: c_idx + 1 == total_chunks,
                    blocks: chunk_metas,
                });
                if inner_workers <= 1
                    || wave_blocks >= PARALLEL_BLOCK_WAVE
                    || wave_raw_bytes >= WAVE_RAW_BYTES_CAP
                {
                    flush_compact_wave(
                        path,
                        &mut wave,
                        inputs,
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
                        inner_workers,
                        #[cfg(test)]
                        &mut stats,
                    )?;
                    wave_blocks = 0;
                    wave_raw_bytes = 0;
                }
            }
        } else {
            let base_block_id = u32::try_from(next_block_id).unwrap_or(u32::MAX);
            next_block_id += stream_out_blocks;
            let passthrough_reader_idx = (prefix_len > 0).then(|| blocks[0].0);
            let old_passthrough_stream_idx = (prefix_len > 0).then(|| blocks[0].1.stream_idx);
            let stream_raw: usize = blocks[..prefix_len]
                .iter()
                .map(|&(_, m)| m.block_len as usize)
                .sum();
            let is_single_block_stream = stream_out_blocks == 1;
            wave_blocks += stream_out_blocks;
            wave_raw_bytes += stream_raw;
            wave.push(WaveTask::StreamTask {
                stream_idx,
                old_passthrough_stream_idx,
                base_block_id,
                is_single_block_stream,
                passthrough_reader_idx,
                passthrough_prefix_len: prefix_len,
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
    let passthrough_state = any_passthrough.then_some(PassthroughState {
        inputs,
        remaps: &remaps,
        has_passthrough: &has_passthrough,
    });
    let summary = finish_segment_file(
        path,
        out,
        &mut acc,
        &bounds,
        opts,
        inner_workers,
        passthrough_state,
    )?;
    fs::rename(&tmp_path, path)?;
    tmp_guard.disarm();
    if opts.sync_parent_dir
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    #[cfg(test)]
    {
        Ok(Some((summary, stats)))
    }
    #[cfg(not(test))]
    {
        Ok(Some(summary))
    }
}

fn default_inner_workers() -> usize {
    crate::pool::max_threads()
}

fn empty_bounds() -> SegmentBounds {
    SegmentBounds {
        event_count: 0,
        min_seq: Sequence::new(NonZeroU64::MAX),
        max_seq: Sequence::FIRST,
        earliest_at: Timestamp::from_millis(i64::MAX),
        latest_at: Timestamp::from_millis(i64::MIN),
        earliest_ingested: Timestamp::from_millis(i64::MAX),
        latest_ingested: Timestamp::from_millis(i64::MIN),
    }
}

fn compute_row_bits(block_cap: usize) -> u8 {
    let bits = (usize::BITS - block_cap.saturating_sub(1).leading_zeros()).clamp(1, 16);
    u8::try_from(bits).unwrap_or(16)
}

fn build_block_wave(
    path: &Path,
    source: &Arc<OwnedBlockSource>,
    wave: &[WorkSpanSpec],
    row_bits: u8,
    snap: &Arc<DictSnapshot>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<Vec<BuiltBlock>, SegmentError> {
    let workers = inner_workers.clamp(1, 128).min(wave.len().max(1));
    if wave.len() < 4 || workers <= 1 {
        let mut out = Vec::with_capacity(wave.len());
        for spec in wave {
            out.push(build_single_block_tl(
                path,
                spec.block_id,
                spec.stream_idx,
                spec.is_single_block_stream,
                source.rows(spec.start, spec.end),
                row_bits,
                snap,
                opts,
            )?);
        }
        return Ok(out);
    }

    let specs_arc: Arc<[WorkSpanSpec]> = Arc::from(wave);
    let source_ref = Arc::clone(source);
    let snap_ref = Arc::clone(snap);
    let opts_ref = Arc::clone(opts);
    let path_arc: Arc<Path> = Arc::from(path);
    let results = segment_pool()
        .run_collect(wave.len(), workers, move |idx| {
            let spec = specs_arc[idx];
            build_single_block_tl(
                &path_arc,
                spec.block_id,
                spec.stream_idx,
                spec.is_single_block_stream,
                source_ref.rows(spec.start, spec.end),
                row_bits,
                &snap_ref,
                &opts_ref,
            )
        })
        .map_err(|_| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "segment block worker panicked",
        })?;
    let mut out = Vec::with_capacity(results.len());
    for part in results {
        out.push(part?);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_single_block_tl(
    path: &Path,
    block_id: u32,
    stream_idx: u32,
    is_single_block_stream: bool,
    rows: BlockRows<'_>,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
) -> Result<BuiltBlock, SegmentError> {
    let Some((first_seq, first_ev)) = rows.get(0) else {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "cannot build empty block",
        });
    };
    let mut min_seq = first_seq;
    let mut max_seq = first_seq;
    let mut earliest_at = first_ev.at;
    let mut latest_at = first_ev.at;
    let mut earliest_ingested = first_ev.ingested_at;
    let mut latest_ingested = first_ev.ingested_at;
    let mut seq_sorted = true;
    let mut prev_seq_check = first_seq;

    for pos in 0..rows.len() {
        let Some((sequence, event)) = rows.get(pos) else {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block row index out of bounds",
            });
        };
        min_seq = min_seq.min(sequence);
        max_seq = max_seq.max(sequence);
        if sequence < prev_seq_check {
            seq_sorted = false;
        }
        prev_seq_check = sequence;
        earliest_at = earliest_at.min(event.at);
        latest_at = latest_at.max(event.at);
        earliest_ingested = earliest_ingested.min(event.ingested_at);
        latest_ingested = latest_ingested.max(event.ingested_at);
    }

    BLOCK_ENC_SCRATCH.with(|cell| {
        let scratch = &mut *cell.borrow_mut();
        scratch.clear_for_block();
        let (uniform_kind, uniform_origin_node) =
            init_block_uniformity(&rows, snap, &mut scratch.cols);

        let mut fts_bloom = Bloom4096::default();
        let mut sender_bloom = Bloom2048::default();
        let mut parent_bloom = Bloom2048::default();
        let mut sender_pairs = PostingPairsSoa::default();
        let mut parent_pairs = PostingPairsSoa::default();
        let mut ingested_rows = IngestedSoa::with_capacity(rows.len());
        let mut any_heavy_fts = false;

        let mut prev_origin_seq = 0u64;
        let (mut prev_seq, mut prev_at, mut prev_ingested) = (
            min_seq.get(),
            earliest_at.as_millis(),
            earliest_ingested.as_millis(),
        );

        for row in 0..rows.len() {
            let Some((sequence, event)) = rows.get(row) else {
                break;
            };
            let row_u16 = u16::try_from(row).unwrap_or(u16::MAX);
            let doc_id = (block_id << row_bits) | u32::from(row_u16);

            encode_uvarint(
                zigzag_encode(sequence.get().wrapping_sub(prev_seq).cast_signed()),
                &mut scratch.cols.seq,
            );
            prev_seq = sequence.get();
            scratch.seq_strides.push(sequence.get() / SEQUENCE_STRIDE);

            if !uniform_kind {
                let kind_id = snap.kind_ids.get(&event.kind).copied().unwrap_or(0);
                scratch.cols.kind_mask |= 1u64 << (kind_id % 64);
                if kind_id < 64 {
                    scratch.cols.low_kind_mask |= 1u64 << kind_id;
                } else {
                    scratch.cols.high_kind_ids.push(kind_id);
                }
                scratch.cols.kinds.extend_from_slice(&kind_id.to_be_bytes());
                scratch
                    .cols
                    .kinds
                    .extend_from_slice(&event.version.to_be_bytes());
            }

            encode_uvarint(
                zigzag_encode(event.at.as_millis().wrapping_sub(prev_at)),
                &mut scratch.cols.times,
            );
            prev_at = event.at.as_millis();
            encode_uvarint(
                zigzag_encode(event.ingested_at.as_millis().wrapping_sub(prev_ingested)),
                &mut scratch.cols.ingested,
            );
            prev_ingested = event.ingested_at.as_millis();
            ingested_rows.push(event.ingested_at.as_millis(), doc_id);

            record_row_key_fast(
                sequence,
                event,
                &mut scratch.cols.key_bloom,
                &mut scratch.cols.keys,
                &mut scratch.key_counts,
            );
            record_row_provenance_fast(
                row_u16,
                doc_id,
                event,
                snap,
                uniform_origin_node,
                &mut prev_origin_seq,
                &mut scratch.cols.origins,
                &mut scratch.parent_items,
                &mut parent_pairs,
                &mut parent_bloom,
                &mut scratch.dedup_items,
            );
            record_row_payload_fast(
                doc_id,
                event,
                opts,
                scratch,
                &mut fts_bloom,
                &mut sender_bloom,
                &mut sender_pairs,
                &mut any_heavy_fts,
            );
        }

        scratch.seq_strides.sort_unstable();
        scratch.seq_strides.dedup();
        let seq_strides = scratch.seq_strides.clone();
        let overlays = finalize_block_overlays(&mut scratch.key_counts, is_single_block_stream);

        let (fts_row_pairs, mut fts_heavy_pairs) = finalize_block_fts_pairs(
            block_id,
            &scratch.block_fts_raw,
            &scratch.block_term_counts,
            any_heavy_fts,
        );
        if opts.index.fts_enabled {
            append_block_short_terms(block_id, scratch, &mut fts_heavy_pairs, &mut fts_bloom);
        }
        let ascii_chars = scratch.ascii_chars;

        if !scratch.parent_items.is_empty() {
            scratch.cols.col_flags |= RAW_FLAG_HAS_PARENTS;
        }
        if !scratch.dedup_items.is_empty() {
            scratch.cols.col_flags |= RAW_FLAG_HAS_DEDUPS;
        }
        scratch.cols.parents = encode_sparse_parents(&scratch.parent_items);
        scratch.cols.dedups = encode_sparse_dedups(&scratch.dedup_items);

        let key_bloom = scratch.cols.key_bloom;
        let kind_mask = scratch.cols.kind_mask;
        let low_kind_mask = scratch.cols.low_kind_mask;
        let high_kind_ids = if scratch.cols.high_kind_ids.is_empty() {
            Vec::new()
        } else {
            scratch.cols.high_kind_ids.sort_unstable();
            scratch.cols.high_kind_ids.dedup();
            scratch.cols.high_kind_ids.clone()
        };
        let has_parents = scratch.cols.col_flags & RAW_FLAG_HAS_PARENTS != 0;
        let has_dedups = scratch.cols.col_flags & RAW_FLAG_HAS_DEDUPS != 0;

        frame_block_columns_into(
            &scratch.cols,
            opts,
            &mut scratch.zstd_scratch,
            &mut scratch.frame_buf,
        );
        let bytes = scratch.frame_buf.as_slice().to_vec();
        scratch.trim();

        let meta = BlockMeta {
            block_id,
            stream_idx,
            file_offset: 0,
            block_len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            event_count: u32::try_from(rows.len()).unwrap_or(u32::MAX),
            min_seq,
            max_seq,
            earliest_at,
            latest_at,
            earliest_ingested_at: earliest_ingested,
            latest_ingested_at: latest_ingested,
            kind_mask,
            has_parents,
            seq_sorted,
            has_dedups,
        };
        Ok(BuiltBlock {
            meta,
            key_bloom,
            fts_bloom,
            sender_bloom,
            parent_bloom,
            bytes,
            fts_row_pairs,
            fts_heavy_pairs,
            sender_pairs,
            parent_pairs,
            seq_strides,
            ingested_rows,
            overlays,
            low_kind_mask,
            high_kind_ids,
            ascii_chars,
        })
    })
}

fn finalize_block_fts_pairs(
    block_id: u32,
    raw_pairs: &[(u64, u32)],
    term_counts: &HashMap<u64, u16, FastBuildHasher>,
    any_heavy: bool,
) -> (PostingPairsSoa, PostingPairsSoa) {
    let mut kept_rows = PostingPairsSoa::default();
    let mut heavy_pairs = PostingPairsSoa::default();
    if !any_heavy {
        kept_rows.keys.reserve(raw_pairs.len());
        kept_rows.vals.reserve(raw_pairs.len());
        for &(term, doc_id) in raw_pairs {
            kept_rows.push(term, doc_id);
        }
        return (kept_rows, heavy_pairs);
    }
    for (&term, &count) in term_counts {
        if usize::from(count) > FTS_ROW_LEVEL_MAX {
            heavy_pairs.push(term, block_id);
        }
    }
    for &(term, doc_id) in raw_pairs {
        if term_counts
            .get(&term)
            .copied()
            .is_none_or(|c| usize::from(c) <= FTS_ROW_LEVEL_MAX)
        {
            kept_rows.push(term, doc_id);
        }
    }
    (kept_rows, heavy_pairs)
}

fn init_block_uniformity(
    rows: &BlockRows<'_>,
    snap: &DictSnapshot,
    cols: &mut RawBlockColumns,
) -> (bool, bool) {
    let Some((_, first_ev)) = rows.get(0) else {
        return (false, false);
    };
    let first_kind = snap.kind_ids.get(&first_ev.kind).copied().unwrap_or(0);
    let first_version = first_ev.version;
    let mut uniform_kind = true;
    let first_origin_node = first_ev.origin.map(|o| o.node);
    let mut uniform_origin_node = first_origin_node.is_some();

    for pos in 0..rows.len() {
        let Some((_, event)) = rows.get(pos) else {
            break;
        };
        let kid = snap.kind_ids.get(&event.kind).copied().unwrap_or(0);
        if kid != first_kind || event.version != first_version {
            uniform_kind = false;
        }
        if event.origin.map(|o| o.node) != first_origin_node {
            uniform_origin_node = false;
        }
    }
    if uniform_kind {
        cols.col_flags |= RAW_FLAG_KIND_CONSTANT;
        cols.kinds.extend_from_slice(&first_kind.to_be_bytes());
        cols.kinds.extend_from_slice(&first_version.to_be_bytes());
        cols.kind_mask = 1u64 << (first_kind % 64);
        if first_kind < 64 {
            cols.low_kind_mask = 1u64 << first_kind;
        } else {
            cols.high_kind_ids.push(first_kind);
        }
    }
    if uniform_origin_node && let Some(node) = first_origin_node {
        cols.col_flags |= RAW_FLAG_ORIGINS_DELTA;
        let nid = snap.node_ids.get(&node).copied().unwrap_or(0);
        cols.origins.extend_from_slice(&nid.to_be_bytes());
    }
    (uniform_kind, uniform_origin_node)
}

fn finalize_block_overlays(
    key_counts: &mut HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    is_single_block_stream: bool,
) -> Vec<(Key, u32, OverlayEntry)> {
    if is_single_block_stream {
        key_counts
            .drain()
            .filter(|(_, (count, entry))| *count > 1 || entry.deleted)
            .map(|(k, (count, entry))| (k, count, entry))
            .collect()
    } else {
        key_counts
            .drain()
            .map(|(k, (count, entry))| (k, count, entry))
            .collect()
    }
}

fn record_row_key_fast(
    sequence: Sequence,
    event: &Event,
    key_bloom: &mut Bloom4096,
    col_keys: &mut Vec<u8>,
    key_counts: &mut HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
) {
    let Some(key) = &event.key else {
        encode_uvarint(0, col_keys);
        return;
    };
    let kbytes = key.as_ref().as_bytes();
    key_bloom.insert_bytes(kbytes);
    encode_uvarint(kbytes.len() as u64, col_keys);
    col_keys.extend_from_slice(kbytes);
    let deleted = event.kind.as_ref().ends_with("deleted");
    if let Some((count, entry)) = key_counts.get_mut(key) {
        *count = count.saturating_add(1);
        if sequence >= entry.latest_seq {
            entry.latest_seq = sequence;
            entry.latest_at = event.at;
            entry.deleted = deleted;
        }
    } else {
        key_counts.insert(
            key.clone(),
            (
                1,
                OverlayEntry {
                    latest_seq: sequence,
                    latest_at: event.at,
                    deleted,
                },
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn record_row_provenance_fast(
    row: u16,
    doc_id: u32,
    event: &Event,
    snap: &DictSnapshot,
    uniform_origin_node: bool,
    prev_origin_seq: &mut u64,
    col_origins: &mut Vec<u8>,
    parent_items: &mut Vec<(u16, u16, u64)>,
    parent_pairs: &mut PostingPairsSoa,
    parent_bloom: &mut Bloom2048,
    dedup_items: &mut Vec<(u16, [u8; 16])>,
) {
    if uniform_origin_node {
        if let Some(origin) = event.origin {
            let seq = origin.sequence.get();
            encode_uvarint(
                zigzag_encode(seq.wrapping_sub(*prev_origin_seq).cast_signed()),
                col_origins,
            );
            *prev_origin_seq = seq;
        }
    } else if let Some(origin) = event.origin {
        col_origins.push(1);
        let nid = snap.node_ids.get(&origin.node).copied().unwrap_or(0);
        col_origins.extend_from_slice(&nid.to_be_bytes());
        encode_uvarint(origin.sequence.get(), col_origins);
    } else {
        col_origins.push(0);
    }
    if let Some(parent) = event.parent {
        let nid = snap.node_ids.get(&parent.node).copied().unwrap_or(0);
        parent_items.push((row, nid, parent.sequence.get()));
        let ph = hash_origin(parent);
        parent_bloom.insert_u64(ph);
        parent_pairs.push(ph, doc_id);
    }
    if let Some(dedup) = event.dedup_key {
        dedup_items.push((row, *dedup.as_bytes()));
    }
}

#[inline]
fn push_trigram_epoch(
    h: u64,
    keys: &mut [u64; 512],
    epochs: &mut [u32; 512],
    epoch: u32,
    row_trigrams: &mut Vec<u64>,
    overflowed: &mut bool,
) {
    if *overflowed {
        row_trigrams.push(h);
        return;
    }
    let mut slot = usize::try_from(h & 511).unwrap_or(0);
    loop {
        if epochs[slot] != epoch {
            if row_trigrams.len() < 256 {
                keys[slot] = h;
                epochs[slot] = epoch;
                row_trigrams.push(h);
            } else {
                *overflowed = true;
                row_trigrams.push(h);
            }
            return;
        }
        if keys[slot] == h {
            return;
        }
        slot = (slot + 1) & 511;
    }
}

#[inline]
fn set_ascii_bit(mask: &mut [u64; 2], b: u8) {
    mask[usize::from(b >> 6)] |= 1u64 << (b & 63);
}

#[inline]
fn set_ascii_bigram(bigrams: &mut [u64; 256], a: u8, b: u8) {
    let idx = (usize::from(a) << 7) | usize::from(b);
    bigrams[idx >> 6] |= 1u64 << (idx & 63);
}

#[inline]
fn push_short_epoch(
    h: u64,
    keys: &mut [u64; SHORT_TERM_EPOCH_SLOTS],
    epochs: &mut [u32; SHORT_TERM_EPOCH_SLOTS],
    epoch: u32,
    out: &mut Vec<u64>,
    overflowed: &mut bool,
) {
    if *overflowed {
        out.push(h);
        return;
    }
    let mask = SHORT_TERM_EPOCH_SLOTS - 1;
    let mut slot = usize::try_from(h).unwrap_or(0) & mask;
    loop {
        if epochs[slot] != epoch {
            if out.len() < SHORT_TERM_EPOCH_MAX_UNIQUE {
                keys[slot] = h;
                epochs[slot] = epoch;
                out.push(h);
            } else {
                *overflowed = true;
                out.push(h);
            }
            return;
        }
        if keys[slot] == h {
            return;
        }
        slot = (slot + 1) & mask;
    }
}

fn append_block_short_terms(
    block_id: u32,
    scratch: &mut BlockEncoderScratch,
    heavy_pairs: &mut PostingPairsSoa,
    fts_bloom: &mut Bloom4096,
) {
    for word_idx in 0..2usize {
        let mut word = scratch.folded_ascii_uni[word_idx];
        while word != 0 {
            let bit = word.trailing_zeros() as usize;
            word &= word - 1;
            let b = u8::try_from((word_idx << 6) | bit).unwrap_or(0);
            let h = pack_unigram(char::from(b));
            fts_bloom.insert_bit_u64(h);
            heavy_pairs.push(h, block_id);
        }
    }
    if scratch.has_ascii_bigrams {
        for word_idx in 0..256usize {
            let mut word = scratch.ascii_bigrams[word_idx];
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                let idx = (word_idx << 6) | bit;
                let a = u8::try_from(idx >> 7).unwrap_or(0);
                let b = u8::try_from(idx & 0x7f).unwrap_or(0);
                let h = pack_bigram(char::from(a), char::from(b));
                fts_bloom.insert_bit_u64(h);
                heavy_pairs.push(h, block_id);
            }
        }
    }
    if !scratch.block_short_terms.is_empty() {
        if scratch.short_overflowed {
            scratch.block_short_terms.sort_unstable();
            scratch.block_short_terms.dedup();
        }
        for &h in &scratch.block_short_terms {
            fts_bloom.insert_bit_u64(h);
            heavy_pairs.push(h, block_id);
        }
    }
}

#[inline]
fn record_folded_bigram(scratch: &mut BlockEncoderScratch, short_epoch: u32, a: char, b: char) {
    if a.is_ascii() && b.is_ascii() {
        set_ascii_bigram(&mut scratch.ascii_bigrams, a as u8, b as u8);
        scratch.has_ascii_bigrams = true;
    } else {
        push_short_epoch(
            pack_bigram(a, b),
            &mut scratch.short_keys,
            &mut scratch.short_epochs,
            short_epoch,
            &mut scratch.block_short_terms,
            &mut scratch.short_overflowed,
        );
    }
}

fn extract_non_ascii_span_terms_epoch(
    text_slice: &[u8],
    scratch: &mut BlockEncoderScratch,
    epoch: u32,
    overflowed: &mut bool,
) {
    for &raw in text_slice {
        if raw < 0x80 {
            set_ascii_bit(&mut scratch.ascii_chars, raw.to_ascii_lowercase());
        }
    }
    let Ok(text_str) = std::str::from_utf8(text_slice) else {
        let mut prev_ascii: Option<u8> = None;
        for &raw in text_slice {
            if raw < 0x80 {
                let b = raw.to_ascii_lowercase();
                set_ascii_bit(&mut scratch.folded_ascii_uni, b);
                if let Some(a) = prev_ascii {
                    set_ascii_bigram(&mut scratch.ascii_bigrams, a, b);
                    scratch.has_ascii_bigrams = true;
                }
                prev_ascii = Some(b);
            } else {
                prev_ascii = None;
            }
        }
        return;
    };
    let short_epoch = scratch.short_epoch;
    let (mut c0, mut c1) = ('\0', '\0');
    let mut count = 0usize;
    for_each_folded_char(text_str, |ch| {
        if ch.is_ascii() {
            set_ascii_bit(&mut scratch.folded_ascii_uni, ch as u8);
        } else {
            push_short_epoch(
                pack_unigram(ch),
                &mut scratch.short_keys,
                &mut scratch.short_epochs,
                short_epoch,
                &mut scratch.block_short_terms,
                &mut scratch.short_overflowed,
            );
        }
        match count {
            0 => c0 = ch,
            1 => {
                record_folded_bigram(scratch, short_epoch, c0, ch);
                c1 = ch;
            }
            _ => {
                record_folded_bigram(scratch, short_epoch, c1, ch);
                push_trigram_epoch(
                    pack_trigram(c0, c1, ch),
                    &mut scratch.trigram_keys,
                    &mut scratch.trigram_epochs,
                    epoch,
                    &mut scratch.row_trigrams,
                    overflowed,
                );
                c0 = c1;
                c1 = ch;
            }
        }
        count += 1;
    });
}

fn extract_span_terms_epoch(
    text_slice: &[u8],
    is_ascii: bool,
    scratch: &mut BlockEncoderScratch,
    epoch: u32,
    overflowed: &mut bool,
) {
    if !is_ascii {
        extract_non_ascii_span_terms_epoch(text_slice, scratch, epoch, overflowed);
        return;
    }
    if text_slice.is_empty() {
        return;
    }
    let mut a = text_slice[0].to_ascii_lowercase();
    set_ascii_bit(&mut scratch.ascii_chars, a);
    set_ascii_bit(&mut scratch.folded_ascii_uni, a);
    if text_slice.len() == 1 {
        return;
    }
    let mut b = text_slice[1].to_ascii_lowercase();
    set_ascii_bit(&mut scratch.ascii_chars, b);
    set_ascii_bit(&mut scratch.folded_ascii_uni, b);
    set_ascii_bigram(&mut scratch.ascii_bigrams, a, b);
    scratch.has_ascii_bigrams = true;
    for &raw in &text_slice[2..] {
        let c = raw.to_ascii_lowercase();
        set_ascii_bit(&mut scratch.ascii_chars, c);
        set_ascii_bit(&mut scratch.folded_ascii_uni, c);
        set_ascii_bigram(&mut scratch.ascii_bigrams, b, c);
        let h = pack_trigram(char::from(a), char::from(b), char::from(c));
        push_trigram_epoch(
            h,
            &mut scratch.trigram_keys,
            &mut scratch.trigram_epochs,
            epoch,
            &mut scratch.row_trigrams,
            overflowed,
        );
        a = b;
        b = c;
    }
}

#[allow(clippy::too_many_arguments)]
fn record_row_payload_fast(
    doc_id: u32,
    event: &Event,
    opts: &OwnedWriteOptions,
    scratch: &mut BlockEncoderScratch,
    fts_bloom: &mut Bloom4096,
    sender_bloom: &mut Bloom2048,
    sender_pairs: &mut PostingPairsSoa,
    any_heavy_fts: &mut bool,
) {
    let payload = event.payload.as_ref();
    scratch.extracted.clear();
    let mut matched_shape = false;
    for shape in opts.shapes.iter() {
        if shape.kind().matches(&event.kind, event.version) {
            shape.extract(payload, &mut scratch.extracted);
            matched_shape = true;
            break;
        }
    }
    if opts.index.sender_enabled
        && let Some(sender) = scratch.extracted.sender
    {
        let sh = hash_i64_u64(sender);
        sender_bloom.insert_u64(sh);
        sender_pairs.push(sh, doc_id);
    }
    normalize_spans_with_ascii(
        payload,
        &scratch.extracted.text_spans,
        matched_shape,
        &mut scratch.spans_norm,
    );
    encode_uvarint(payload.len() as u64, &mut scratch.cols.cuts);
    encode_uvarint(scratch.spans_norm.len() as u64, &mut scratch.cols.cuts);

    scratch.row_trigrams.clear();
    let mut overflowed = false;
    let epoch = if opts.index.fts_enabled && !scratch.spans_norm.is_empty() {
        scratch.trigram_epoch = scratch.trigram_epoch.wrapping_add(1);
        if scratch.trigram_epoch == 0 {
            scratch.trigram_epochs.fill(0);
            scratch.trigram_epoch = 1;
        }
        scratch.trigram_epoch
    } else {
        0
    };

    let mut prev_pos = 0usize;
    for idx in 0..scratch.spans_norm.len() {
        let (span_start, span_end, is_ascii) = {
            let (ref r, ascii) = scratch.spans_norm[idx];
            (r.start, r.end, ascii)
        };
        scratch
            .cols
            .rest
            .extend_from_slice(&payload[prev_pos..span_start]);
        let text_slice = &payload[span_start..span_end];
        scratch.cols.text.extend_from_slice(text_slice);
        if opts.index.fts_enabled {
            extract_span_terms_epoch(text_slice, is_ascii, scratch, epoch, &mut overflowed);
        }
        encode_uvarint((span_start - prev_pos) as u64, &mut scratch.cols.cuts);
        encode_uvarint((span_end - span_start) as u64, &mut scratch.cols.cuts);
        prev_pos = span_end;
    }
    scratch.cols.rest.extend_from_slice(&payload[prev_pos..]);

    if !scratch.row_trigrams.is_empty() {
        if overflowed {
            scratch.row_trigrams.sort_unstable();
            scratch.row_trigrams.dedup();
        }
        for &term in &scratch.row_trigrams {
            let count = scratch.block_term_counts.entry(term).or_insert(0);
            *count = count.saturating_add(1);
            if *count == 1 {
                fts_bloom.insert_bit_u64(term);
            }
            if usize::from(*count) <= FTS_ROW_LEVEL_MAX {
                scratch.block_fts_raw.push((term, doc_id));
            } else {
                *any_heavy_fts = true;
            }
        }
    }
}

#[inline]
fn validate_utf8_ascii(slice: &[u8]) -> Option<bool> {
    if slice.is_ascii() {
        Some(true)
    } else if std::str::from_utf8(slice).is_ok() {
        Some(false)
    } else {
        None
    }
}

fn normalize_spans_with_ascii(
    payload: &[u8],
    raw_spans: &[Range<usize>],
    matched_shape: bool,
    out: &mut Vec<(Range<usize>, bool)>,
) {
    out.clear();
    if !matched_shape {
        if !payload.is_empty()
            && let Some(is_ascii) = validate_utf8_ascii(payload)
        {
            out.push((0..payload.len(), is_ascii));
        }
        return;
    }
    if raw_spans.len() == 1 {
        let r = raw_spans[0].clone();
        if r.start < r.end
            && r.end <= payload.len()
            && let Some(is_ascii) = validate_utf8_ascii(&payload[r.start..r.end])
        {
            out.push((r, is_ascii));
        }
        return;
    }
    for r in raw_spans {
        if r.start < r.end
            && r.end <= payload.len()
            && let Some(is_ascii) = validate_utf8_ascii(&payload[r.start..r.end])
        {
            out.push((r.clone(), is_ascii));
        }
    }
    out.sort_unstable_by_key(|(r, _)| (r.start, r.end));
    let mut cursor = 0usize;
    let mut write = 0usize;
    for read in 0..out.len() {
        if out[read].0.start >= cursor {
            cursor = out[read].0.end;
            if write != read {
                out[write] = out[read].clone();
            }
            write += 1;
        }
    }
    out.truncate(write);
}

fn frame_block_columns_into(
    cols: &RawBlockColumns,
    opts: &OwnedWriteOptions,
    zstd_scratch: &mut Vec<u8>,
    frame_buf: &mut Vec<u8>,
) {
    let raw_columns: [&[u8]; COLUMN_COUNT] = [
        &cols.seq,
        &cols.kinds,
        &cols.times,
        &cols.ingested,
        &cols.keys,
        &cols.origins,
        &cols.parents,
        &cols.dedups,
        &cols.cuts,
        &cols.text,
        &cols.rest,
    ];
    frame_buf.clear();
    frame_buf.resize(BLOCK_HEADER_BYTES, 0);

    let kind_constant = cols.col_flags & RAW_FLAG_KIND_CONSTANT != 0;
    let origins_delta = cols.col_flags & RAW_FLAG_ORIGINS_DELTA != 0;
    for (idx, &raw) in raw_columns.iter().enumerate() {
        let is_text = idx == ColumnKind::Text as usize;
        let skip_compress = (idx == ColumnKind::Kinds as usize && kind_constant) || raw.is_empty();
        let rel_offset = frame_buf.len() - BLOCK_HEADER_BYTES;
        let packed_start = frame_buf.len();
        let codec_id = if skip_compress {
            frame_buf.extend_from_slice(raw);
            RAW_CODEC
        } else {
            pack_column_into(raw, is_text, opts, zstd_scratch, frame_buf)
        };
        let packed_end = frame_buf.len();
        let packed_len = packed_end - packed_start;
        let crc = crc32c::crc32c(&frame_buf[packed_start..packed_end]);

        let mut flags = if raw.is_empty() { FLAG_SPARSE_EMPTY } else { 0 };
        if idx == ColumnKind::Kinds as usize && kind_constant {
            flags |= FLAG_CONSTANT_KIND;
        }
        if idx == ColumnKind::Origins as usize && origins_delta {
            flags |= FLAG_DELTA_ORIGINS;
        }
        let base = idx * 20;
        frame_buf[base..base + 4]
            .copy_from_slice(&u32::try_from(rel_offset).unwrap_or(u32::MAX).to_be_bytes());
        frame_buf[base + 4..base + 8]
            .copy_from_slice(&u32::try_from(packed_len).unwrap_or(u32::MAX).to_be_bytes());
        frame_buf[base + 8..base + 12]
            .copy_from_slice(&u32::try_from(raw.len()).unwrap_or(u32::MAX).to_be_bytes());
        frame_buf[base + 12..base + 14].copy_from_slice(&codec_id.0.to_be_bytes());
        frame_buf[base + 14..base + 16].copy_from_slice(&flags.to_be_bytes());
        frame_buf[base + 16..base + 20].copy_from_slice(&crc.to_be_bytes());
    }
}

fn pack_column_into(
    raw: &[u8],
    is_text: bool,
    opts: &OwnedWriteOptions,
    zstd_scratch: &mut Vec<u8>,
    frame_buf: &mut Vec<u8>,
) -> CodecId {
    if is_text
        && let Some(name) = opts.text_codec.as_deref()
        && let Some(codec) = opts.codecs.named(name)
    {
        let encoded = if opts.fast_text_codec {
            codec.encode_fast(raw)
        } else {
            codec.encode(raw)
        };
        if let Ok(packed) = encoded
            && packed.len() < raw.len()
        {
            frame_buf.extend_from_slice(&packed);
            return codec.id();
        }
    }
    if raw.len() >= ZSTD_MIN_BYTES && zstd_compress_tl_into(raw, opts.zstd_level, zstd_scratch) {
        frame_buf.extend_from_slice(zstd_scratch);
        return ZSTD_CODEC;
    }
    frame_buf.extend_from_slice(raw);
    RAW_CODEC
}

fn trim_vec<T>(v: &mut Vec<T>) {
    if v.capacity().saturating_mul(std::mem::size_of::<T>()) > SCRATCH_TRIM_BYTES {
        *v = Vec::new();
    }
}

fn build_overlays_section(overlays: &[(u32, Key, OverlayEntry)], zstd_level: i32) -> Vec<u8> {
    let overlays_raw = encode_overlays(overlays);
    if overlays_raw.is_empty() {
        Vec::new()
    } else {
        compress_section(&overlays_raw, zstd_level)
    }
}

fn pool_err(path: &Path, _err: PoolError) -> SegmentError {
    SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "segment worker panicked",
    }
}

fn insertion_sort_soa(keys: &mut [u64], vals: &mut [u32]) {
    for i in 1..keys.len() {
        let k = keys[i];
        let v = vals[i];
        let mut j = i;
        while j > 0 && keys[j - 1] > k {
            keys[j] = keys[j - 1];
            vals[j] = vals[j - 1];
            j -= 1;
        }
        keys[j] = k;
        vals[j] = v;
    }
}

fn sort_soa_radix(keys: &mut Vec<u64>, vals: &mut Vec<u32>, num_passes: usize) {
    let n = keys.len();
    if n <= 1 {
        return;
    }
    if n <= 48 {
        insertion_sort_soa(keys, vals);
        return;
    }
    let mut tmp_keys = vec![0u64; n];
    let mut tmp_vals = vec![0u32; n];
    let mut counts = [0usize; 256];
    let mut offsets = [0usize; 256];
    for pass in 0..num_passes {
        let shift = pass * 8;
        let first_byte = ((keys[0] >> shift) & 0xff) as usize;
        counts.fill(0);
        for &k in keys.iter() {
            counts[((k >> shift) & 0xff) as usize] += 1;
        }
        if counts[first_byte] == n {
            continue;
        }
        let mut sum = 0usize;
        for b in 0..256 {
            offsets[b] = sum;
            sum += counts[b];
        }
        for idx in 0..n {
            let k = keys[idx];
            let b = ((k >> shift) & 0xff) as usize;
            let dst = offsets[b];
            offsets[b] = dst + 1;
            tmp_keys[dst] = k;
            tmp_vals[dst] = vals[idx];
        }
        std::mem::swap(keys, &mut tmp_keys);
        std::mem::swap(vals, &mut tmp_vals);
    }
}

fn partition_soa_msb(pairs: &PostingPairsSoa) -> [PostingPairsSoa; 256] {
    let mut counts = [0usize; 256];
    for &k in &pairs.keys {
        counts[(k >> 56) as usize] += 1;
    }
    let mut buckets: [PostingPairsSoa; 256] = std::array::from_fn(|b| PostingPairsSoa {
        keys: Vec::with_capacity(counts[b]),
        vals: Vec::with_capacity(counts[b]),
    });
    for idx in 0..pairs.keys.len() {
        let k = pairs.keys[idx];
        let b = (k >> 56) as usize;
        buckets[b].push(k, pairs.vals[idx]);
    }
    buckets
}

fn partition_soa_range(
    keys: &[u64],
    vals: &[u32],
    min_k: u64,
    shift: u32,
) -> [PostingPairsSoa; 256] {
    let mut counts = [0usize; 256];
    for &k in keys {
        counts[(((k - min_k) >> shift) & 0xff) as usize] += 1;
    }
    let mut buckets: [PostingPairsSoa; 256] = std::array::from_fn(|b| PostingPairsSoa {
        keys: Vec::with_capacity(counts[b]),
        vals: Vec::with_capacity(counts[b]),
    });
    for idx in 0..keys.len() {
        let k = keys[idx];
        let b = (((k - min_k) >> shift) & 0xff) as usize;
        buckets[b].push(k, vals[idx]);
    }
    buckets
}

fn encode_sorted_bucket_adaptive(
    row_keys: &[u64],
    row_vals: &[u32],
    heavy_keys: &[u64],
    heavy_vals: &[u32],
    row_bits: u8,
    adaptive: bool,
) -> BucketEncoded {
    let mut out = BucketEncoded::default();
    let mut merged_bids: Vec<u32> = Vec::new();
    let (mut ri, mut hi) = (0usize, 0usize);

    while ri < row_keys.len() || hi < heavy_keys.len() {
        let take_row =
            hi == heavy_keys.len() || (ri < row_keys.len() && row_keys[ri] < heavy_keys[hi]);
        let take_heavy =
            ri == row_keys.len() || (hi < heavy_keys.len() && heavy_keys[hi] < row_keys[ri]);

        if take_row {
            let key = row_keys[ri];
            let mut r_end = ri + 1;
            while r_end < row_keys.len() && row_keys[r_end] == key {
                r_end += 1;
            }
            let run = &row_vals[ri..r_end];
            if !adaptive || run.len() <= FTS_ROW_LEVEL_MAX {
                out.push_delta_ids(key, true, run);
            } else {
                merged_bids.clear();
                let mut last = u32::MAX;
                for &doc_id in run {
                    let bid = doc_id >> row_bits;
                    if merged_bids.is_empty() || bid != last {
                        merged_bids.push(bid);
                        last = bid;
                    }
                }
                out.push_delta_ids(key, false, &merged_bids);
            }
            ri = r_end;
        } else if take_heavy {
            let key = heavy_keys[hi];
            let mut h_end = hi + 1;
            while h_end < heavy_keys.len() && heavy_keys[h_end] == key {
                h_end += 1;
            }
            out.push_delta_ids(key, false, &heavy_vals[hi..h_end]);
            hi = h_end;
        } else {
            let key = row_keys[ri];
            let mut r_end = ri + 1;
            while r_end < row_keys.len() && row_keys[r_end] == key {
                r_end += 1;
            }
            let mut h_end = hi + 1;
            while h_end < heavy_keys.len() && heavy_keys[h_end] == key {
                h_end += 1;
            }
            merged_bids.clear();
            let (mut a, mut b) = (ri, hi);
            let mut last = u32::MAX;
            while a < r_end && b < h_end {
                let ba = row_vals[a] >> row_bits;
                let bb = heavy_vals[b];
                let pick = if ba <= bb {
                    a += 1;
                    ba
                } else {
                    b += 1;
                    bb
                };
                if merged_bids.is_empty() || pick != last {
                    merged_bids.push(pick);
                    last = pick;
                }
            }
            while a < r_end {
                let ba = row_vals[a] >> row_bits;
                a += 1;
                if merged_bids.is_empty() || ba != last {
                    merged_bids.push(ba);
                    last = ba;
                }
            }
            while b < h_end {
                let bb = heavy_vals[b];
                b += 1;
                if merged_bids.is_empty() || bb != last {
                    merged_bids.push(bb);
                    last = bb;
                }
            }
            out.push_delta_ids(key, false, &merged_bids);
            ri = r_end;
            hi = h_end;
        }
    }
    out
}

fn encode_sorted_bucket_block(keys: &[u64], vals: &[u32]) -> BucketEncoded {
    let mut out = BucketEncoded::default();
    let mut idx = 0usize;
    while idx < keys.len() {
        let key = keys[idx];
        let mut end = idx + 1;
        while end < keys.len() && keys[end] == key {
            end += 1;
        }
        out.push_delta_ids(key, false, &vals[idx..end]);
        idx = end;
    }
    out
}

fn sort_adaptive_postings_soa(
    path: &Path,
    row_pairs: &mut PostingPairsSoa,
    heavy_pairs: &mut PostingPairsSoa,
    row_bits: u8,
    adaptive: bool,
    inner_workers: usize,
) -> Result<Option<SortedPostingBuckets>, SegmentError> {
    let total = row_pairs.len() + heavy_pairs.len();
    if total == 0 {
        *row_pairs = PostingPairsSoa::default();
        *heavy_pairs = PostingPairsSoa::default();
        return Ok(None);
    }
    if total < RADIX_PARALLEL_MIN_LEN || inner_workers <= 1 {
        sort_soa_radix(&mut row_pairs.keys, &mut row_pairs.vals, 8);
        sort_soa_radix(&mut heavy_pairs.keys, &mut heavy_pairs.vals, 8);
        let bucket = encode_sorted_bucket_adaptive(
            &row_pairs.keys,
            &row_pairs.vals,
            &heavy_pairs.keys,
            &heavy_pairs.vals,
            row_bits,
            adaptive,
        );
        *row_pairs = PostingPairsSoa::default();
        *heavy_pairs = PostingPairsSoa::default();
        return Ok(Some(SortedPostingBuckets::Single(bucket)));
    }

    let row_parts = partition_soa_msb(row_pairs);
    *row_pairs = PostingPairsSoa::default();
    let heavy_parts = partition_soa_msb(heavy_pairs);
    *heavy_pairs = PostingPairsSoa::default();
    let parts: Arc<[AdaptiveBucketSlot]> = Arc::from(
        row_parts
            .into_iter()
            .zip(heavy_parts)
            .map(|pair| parking_lot::Mutex::new(Some(pair)))
            .collect::<Vec<_>>(),
    );
    let parts_ref = Arc::clone(&parts);
    let vec_buckets = segment_pool()
        .run_collect(256, inner_workers, move |b| {
            let Some((mut rows, mut heavy)) = parts_ref[b].lock().take() else {
                return BucketEncoded::default();
            };
            sort_soa_radix(&mut rows.keys, &mut rows.vals, 7);
            sort_soa_radix(&mut heavy.keys, &mut heavy.vals, 7);
            encode_sorted_bucket_adaptive(
                &rows.keys,
                &rows.vals,
                &heavy.keys,
                &heavy.vals,
                row_bits,
                adaptive,
            )
        })
        .map_err(|err| pool_err(path, err))?;
    let arr: [BucketEncoded; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
    Ok(Some(SortedPostingBuckets::Partitioned(Arc::new(arr))))
}

fn sort_block_postings_soa(
    path: &Path,
    pairs: &mut PostingPairsSoa,
    inner_workers: usize,
) -> Result<Option<SortedPostingBuckets>, SegmentError> {
    if pairs.is_empty() {
        *pairs = PostingPairsSoa::default();
        return Ok(None);
    }
    let mut min_k = pairs.keys[0];
    let mut max_k = min_k;
    for &k in &pairs.keys {
        min_k = min_k.min(k);
        max_k = max_k.max(k);
    }
    if min_k == max_k {
        let mut bucket = BucketEncoded::default();
        bucket.push_delta_ids(min_k, false, &pairs.vals);
        *pairs = PostingPairsSoa::default();
        return Ok(Some(SortedPostingBuckets::Single(bucket)));
    }
    if pairs.len() < RADIX_PARALLEL_MIN_LEN || inner_workers <= 1 {
        sort_soa_radix(&mut pairs.keys, &mut pairs.vals, 8);
        let bucket = encode_sorted_bucket_block(&pairs.keys, &pairs.vals);
        *pairs = PostingPairsSoa::default();
        return Ok(Some(SortedPostingBuckets::Single(bucket)));
    }

    let shift = (64 - (max_k - min_k).leading_zeros()).saturating_sub(8);
    let range_parts = partition_soa_range(&pairs.keys, &pairs.vals, min_k, shift);
    *pairs = PostingPairsSoa::default();
    let parts: Arc<[parking_lot::Mutex<Option<PostingPairsSoa>>]> = Arc::from(
        range_parts
            .into_iter()
            .map(|p| parking_lot::Mutex::new(Some(p)))
            .collect::<Vec<_>>(),
    );
    let parts_ref = Arc::clone(&parts);
    let vec_buckets = segment_pool()
        .run_collect(256, inner_workers, move |b| {
            let Some(mut p) = parts_ref[b].lock().take() else {
                return BucketEncoded::default();
            };
            sort_soa_radix(&mut p.keys, &mut p.vals, 8);
            encode_sorted_bucket_block(&p.keys, &p.vals)
        })
        .map_err(|err| pool_err(path, err))?;
    let arr: [BucketEncoded; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
    Ok(Some(SortedPostingBuckets::Partitioned(Arc::new(arr))))
}

fn sort_ingested_soa(
    path: &Path,
    rows: &mut IngestedSoa,
    inner_workers: usize,
) -> Result<Option<SortedIngestedBuckets>, SegmentError> {
    if rows.is_empty() {
        *rows = IngestedSoa::default();
        return Ok(None);
    }
    let mut min_u = rows.times_u[0];
    let mut max_u = min_u;
    for &u in &rows.times_u {
        min_u = min_u.min(u);
        max_u = max_u.max(u);
    }
    if min_u == max_u {
        let bucket = IngestedBucket {
            times_u: std::mem::take(&mut rows.times_u),
            docs: std::mem::take(&mut rows.docs),
        };
        return Ok(Some(SortedIngestedBuckets::Single(bucket)));
    }
    if rows.len() < RADIX_PARALLEL_MIN_LEN || inner_workers <= 1 {
        sort_soa_radix(&mut rows.times_u, &mut rows.docs, 8);
        let bucket = IngestedBucket {
            times_u: std::mem::take(&mut rows.times_u),
            docs: std::mem::take(&mut rows.docs),
        };
        return Ok(Some(SortedIngestedBuckets::Single(bucket)));
    }

    let shift = (64 - (max_u - min_u).leading_zeros()).saturating_sub(8);
    let range_parts = partition_soa_range(&rows.times_u, &rows.docs, min_u, shift);
    *rows = IngestedSoa::default();
    let parts: Arc<[parking_lot::Mutex<Option<PostingPairsSoa>>]> = Arc::from(
        range_parts
            .into_iter()
            .map(|p| parking_lot::Mutex::new(Some(p)))
            .collect::<Vec<_>>(),
    );
    let parts_ref = Arc::clone(&parts);
    let vec_buckets = segment_pool()
        .run_collect(256, inner_workers, move |b| {
            let Some(mut p) = parts_ref[b].lock().take() else {
                return IngestedBucket::default();
            };
            sort_soa_radix(&mut p.keys, &mut p.vals, 8);
            IngestedBucket {
                times_u: p.keys,
                docs: p.vals,
            }
        })
        .map_err(|err| pool_err(path, err))?;
    let arr: [IngestedBucket; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| IngestedBucket::default()));
    Ok(Some(SortedIngestedBuckets::Partitioned(Arc::new(arr))))
}

fn encode_sorted_posting_buckets(
    path: &Path,
    sorted: Option<SortedPostingBuckets>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<u8>, SegmentError> {
    match sorted {
        None => Ok(Vec::new()),
        Some(SortedPostingBuckets::Single(bucket)) => {
            Ok(encode_single_posting_bucket(&bucket, zstd_level))
        }
        Some(SortedPostingBuckets::Partitioned(buckets)) => {
            encode_posting_buckets_parallel(buckets, zstd_level, inner_workers)
                .map_err(|err| pool_err(path, err))
        }
    }
}

fn build_ingested_bloom_from_sorted(
    sorted: &SortedIngestedBuckets,
) -> (Option<Bloom4096>, bool, bool) {
    let mut builder = IngestedBloomBuilder::default();
    match sorted {
        SortedIngestedBuckets::Single(bucket) => {
            for &ts_u in &bucket.times_u {
                builder.push_sorted(ordered_u64_to_i64(ts_u));
            }
        }
        SortedIngestedBuckets::Partitioned(buckets) => {
            for bucket in buckets.iter() {
                for &ts_u in &bucket.times_u {
                    builder.push_sorted(ordered_u64_to_i64(ts_u));
                }
            }
        }
    }
    builder.finish()
}

fn encode_sorted_ingested_buckets(
    path: &Path,
    sorted: Option<SortedIngestedBuckets>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(Vec<u8>, Option<Bloom4096>, bool, bool), SegmentError> {
    let Some(sorted) = sorted else {
        return Ok((Vec::new(), None, false, false));
    };
    let (bloom, has_fine, has_coarse) = build_ingested_bloom_from_sorted(&sorted);
    let bytes = match sorted {
        SortedIngestedBuckets::Single(bucket) => encode_single_ingested_bucket(&bucket, zstd_level),
        SortedIngestedBuckets::Partitioned(buckets) => {
            encode_ingested_buckets_parallel(buckets, zstd_level, inner_workers)
                .map_err(|err| pool_err(path, err))?
        }
    };
    Ok((bytes, bloom, has_fine, has_coarse))
}

fn merge_sorted_u32_runs(runs: &[MergeRun], out: &mut Vec<u32>) {
    out.clear();
    if runs.is_empty() {
        return;
    }
    if runs.len() == 1 {
        out.extend_from_slice(&runs[0].ids);
        return;
    }
    if runs.len() == 2 {
        let left = &runs[0].ids;
        let right = &runs[1].ids;
        out.reserve(left.len() + right.len());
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
        return;
    }
    let total: usize = runs.iter().map(|r| r.ids.len()).sum();
    out.reserve(total);
    let mut cursors = vec![0usize; runs.len()];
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
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn merge_posting_section_streaming(
    path: &Path,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    fresh: Option<SortedPostingBuckets>,
    passthrough: &PassthroughState<'_>,
    zstd_level: i32,
    inner_workers: usize,
    mut bloom_sink: impl FnMut(u64),
) -> Result<Vec<u8>, SegmentError> {
    let row_mask = (1u32 << row_bits) - 1;
    let mut fresh_cursor = fresh.map(FreshPostingCursor::new);
    let mut pt_cursors: Vec<PassthroughPostingCursor<'_>> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        if let Some(cursor) =
            PassthroughPostingCursor::open(&input.reader, kind, &passthrough.remaps[r_idx])?
        {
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
        return Ok(Vec::new());
    }

    let mut page_builder = RawPostingPageBuilder::new();
    let mut pending_raw_pages: Vec<(u64, Vec<u8>)> = Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);
    let mut encoded_pages: Vec<(PostingPageRef, Vec<u8>)> = Vec::new();
    let mut popped_sources: Vec<usize> = Vec::with_capacity(pt_cursors.len() + 1);
    let mut active_runs: Vec<MergeRun> = Vec::new();
    let mut spare_bufs: Vec<Vec<u32>> = Vec::new();
    let mut merged_ids: Vec<u32> = Vec::new();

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
        if has_fresh && popped_sources.len() == 1 {
            if let Some(fc) = &mut fresh_cursor {
                if let Some((key, is_row, bytes)) = fc.current() {
                    page_builder.push_raw_bytes(key, is_row, bytes);
                    bloom_sink(key);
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
                if let Some(is_row) = pt.remap_current_into(row_bits, row_mask, &mut buf)
                    && !buf.is_empty()
                {
                    active_runs.push(MergeRun {
                        is_row_level: is_row,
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
                if active_runs.is_empty() {
                    if let Some((key, is_row, bytes)) = fc.current() {
                        page_builder.push_raw_bytes(key, is_row, bytes);
                        bloom_sink(key);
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
                                inner_workers,
                            )
                            .map_err(|err| pool_err(path, err))?;
                            encoded_pages.extend(batch);
                        }
                    }
                    continue;
                }
                if let Some((_, is_row, bytes)) = fc.current() {
                    let mut buf = spare_bufs.pop().unwrap_or_default();
                    buf.clear();
                    buf.extend(DeltaIds::new(bytes));
                    if buf.is_empty() {
                        spare_bufs.push(buf);
                    } else {
                        active_runs.push(MergeRun {
                            is_row_level: is_row,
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
            if active_runs.len() == 1 {
                let run = &active_runs[0];
                page_builder.push_ids(min_key, run.is_row_level, &run.ids);
                bloom_sink(min_key);
            } else {
                let out_row_level = if adaptive {
                    !active_runs.iter().any(|r| !r.is_row_level)
                        && active_runs.iter().map(|r| r.ids.len()).sum::<usize>()
                            <= FTS_ROW_LEVEL_MAX
                } else {
                    active_runs[0].is_row_level
                };
                if !out_row_level {
                    for run in &mut active_runs {
                        if run.is_row_level {
                            for id in &mut run.ids {
                                *id >>= row_bits;
                            }
                            run.ids.dedup();
                            run.is_row_level = false;
                        }
                    }
                }
                merge_sorted_u32_runs(&active_runs, &mut merged_ids);
                page_builder.push_ids(min_key, out_row_level, &merged_ids);
                bloom_sink(min_key);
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
                    inner_workers,
                )
                .map_err(|err| pool_err(path, err))?;
                encoded_pages.extend(batch);
            }
        }
    }

    if !page_builder.is_empty()
        && let Some(raw) = page_builder.finish_raw_page()
    {
        pending_raw_pages.push(raw);
    }
    if !pending_raw_pages.is_empty() {
        let batch = compress_raw_posting_pages_batch(pending_raw_pages, zstd_level, inner_workers)
            .map_err(|err| pool_err(path, err))?;
        encoded_pages.extend(batch);
    }
    Ok(assemble_posting_section(encoded_pages))
}

fn merge_ingested_section_streaming(
    path: &Path,
    row_bits: u8,
    fresh: Option<SortedIngestedBuckets>,
    passthrough: &PassthroughState<'_>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(Vec<u8>, Option<Bloom4096>, bool, bool), SegmentError> {
    let mut fresh_cursor = fresh.map(FreshIngestedCursor::new);
    let mut pt_cursors: Vec<PassthroughIngestedCursor<'_>> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        if let Some(cursor) =
            PassthroughIngestedCursor::open(&input.reader, &passthrough.remaps[r_idx], row_bits)?
        {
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
        return Ok((Vec::new(), None, false, false));
    }

    let mut bloom_builder = IngestedBloomBuilder::default();
    let mut page_rows: Vec<(i64, u32)> = Vec::with_capacity(INGESTED_PAGE_ROWS);
    let mut pending_raw: Vec<(i64, i64, Vec<u8>)> = Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);
    let mut encoded_pages: Vec<(IngestedPageRef, Vec<u8>)> = Vec::new();

    while let Some(Reverse((ts, doc, src))) = heap.pop() {
        bloom_builder.push_sorted(ts);
        page_rows.push((ts, doc));
        if src == 0 {
            if let Some(fc) = &mut fresh_cursor {
                fc.advance();
                if let Some((next_ts, next_doc)) = fc.current() {
                    heap.push(Reverse((next_ts, next_doc, 0)));
                }
            }
        } else {
            let pt = &mut pt_cursors[src - 1];
            pt.advance()?;
            if let Some((next_ts, next_doc)) = pt.current {
                heap.push(Reverse((next_ts, next_doc, src)));
            }
        }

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
                encoded_pages.extend(batch);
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
        encoded_pages.extend(batch);
    }
    let (bloom, has_fine, has_coarse) = bloom_builder.finish();
    Ok((
        assemble_ingested_section(encoded_pages),
        bloom,
        has_fine,
        has_coarse,
    ))
}

#[allow(clippy::too_many_arguments)]
fn merge_posting_with_fuse(
    path: &Path,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    sorted: Option<SortedPostingBuckets>,
    pt: &PassthroughState<'_>,
    zstd_level: i32,
    inner_workers: usize,
    min_fuse_keys: usize,
    mut bloom_sink: impl FnMut(u64),
) -> Result<(Vec<u8>, Option<Fuse8>), SegmentError> {
    let mut keys = Vec::new();
    let bytes = merge_posting_section_streaming(
        path,
        kind,
        adaptive,
        row_bits,
        sorted,
        pt,
        zstd_level,
        inner_workers,
        |k| {
            bloom_sink(k);
            keys.push(k);
        },
    )?;
    let fuse = (keys.len() > min_fuse_keys)
        .then(|| Fuse8::build(&keys))
        .flatten();
    Ok((bytes, fuse))
}

#[allow(clippy::too_many_arguments)]
fn merge_all_passthrough_indexes(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
    overlays: Vec<u8>,
    fts_sorted: Option<SortedPostingBuckets>,
    sender_sorted: Option<SortedPostingBuckets>,
    parent_sorted: Option<SortedPostingBuckets>,
    seq_sorted: Option<SortedPostingBuckets>,
    ing_sorted: Option<SortedIngestedBuckets>,
    pt: &PassthroughState<'_>,
) -> Result<IndexBlobs, SegmentError> {
    let zstd_level = opts.zstd_level;
    let row_bits = acc.row_bits;
    acc.fts_bloom = Bloom4096::default();
    acc.sender_bloom = Bloom2048::default();
    acc.parent_bloom = Bloom2048::default();
    let (fts, fts_fuse) = if opts.index.fts_enabled {
        let bloom = &mut acc.fts_bloom;
        merge_posting_with_fuse(
            path,
            PostingSectionKind::Fts,
            true,
            row_bits,
            fts_sorted,
            pt,
            zstd_level,
            inner_workers,
            FUSE8_FTS_MIN_KEYS,
            |k| bloom.insert_bit_u64(k),
        )?
    } else {
        (Vec::new(), None)
    };
    let (senders, sender_fuse) = if opts.index.sender_enabled {
        let bloom = &mut acc.sender_bloom;
        merge_posting_with_fuse(
            path,
            PostingSectionKind::Senders,
            false,
            row_bits,
            sender_sorted,
            pt,
            zstd_level,
            inner_workers,
            FUSE8_SENDER_MIN_KEYS,
            |k| bloom.insert_u64(k),
        )?
    } else {
        (Vec::new(), None)
    };
    let (parents, parent_fuse) = if acc.has_parents {
        let bloom = &mut acc.parent_bloom;
        merge_posting_with_fuse(
            path,
            PostingSectionKind::Parents,
            false,
            row_bits,
            parent_sorted,
            pt,
            zstd_level,
            inner_workers,
            FUSE8_PARENT_MIN_KEYS,
            |k| bloom.insert_u64(k),
        )?
    } else {
        (Vec::new(), None)
    };
    let seq_map = merge_posting_section_streaming(
        path,
        PostingSectionKind::SeqMap,
        false,
        row_bits,
        seq_sorted,
        pt,
        zstd_level,
        inner_workers,
        |_| {},
    )?;
    let (ingested, ingested_bloom, has_ingested_fine, has_ingested_coarse) =
        merge_ingested_section_streaming(
            path,
            row_bits,
            ing_sorted,
            pt,
            zstd_level,
            inner_workers,
        )?;
    Ok(IndexBlobs {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested,
        ingested_bloom,
        has_ingested_fine,
        has_ingested_coarse,
        fts_fuse,
        sender_fuse,
        parent_fuse,
    })
}

fn build_index_blobs(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
    passthrough: Option<PassthroughState<'_>>,
) -> Result<IndexBlobs, SegmentError> {
    acc.flush_active_stream_overlays();
    let zstd_level = opts.zstd_level;
    let row_bits = acc.row_bits;
    let overlays = build_overlays_section(&acc.finished_overlays, zstd_level);

    let fts_sorted = if opts.index.fts_enabled {
        sort_adaptive_postings_soa(
            path,
            &mut acc.fts_row_pairs,
            &mut acc.fts_heavy_pairs,
            row_bits,
            true,
            inner_workers,
        )?
    } else {
        None
    };
    let mut empty_heavy = PostingPairsSoa::default();
    let sender_sorted = if opts.index.sender_enabled {
        sort_adaptive_postings_soa(
            path,
            &mut acc.sender_pairs,
            &mut empty_heavy,
            row_bits,
            false,
            inner_workers,
        )?
    } else {
        None
    };
    let parent_sorted = if acc.has_parents {
        sort_adaptive_postings_soa(
            path,
            &mut acc.parent_pairs,
            &mut empty_heavy,
            row_bits,
            false,
            inner_workers,
        )?
    } else {
        None
    };
    let seq_sorted = sort_block_postings_soa(path, &mut acc.seq_pairs, inner_workers)?;
    let ing_sorted = sort_ingested_soa(path, &mut acc.ingested_rows, inner_workers)?;

    if let Some(pt) = passthrough {
        return merge_all_passthrough_indexes(
            path,
            acc,
            opts,
            inner_workers,
            overlays,
            fts_sorted,
            sender_sorted,
            parent_sorted,
            seq_sorted,
            ing_sorted,
            &pt,
        );
    }

    let fts_fuse = build_fuse8_from_sorted(fts_sorted.as_ref(), FUSE8_FTS_MIN_KEYS);
    let sender_fuse = build_fuse8_from_sorted(sender_sorted.as_ref(), FUSE8_SENDER_MIN_KEYS);
    let parent_fuse = build_fuse8_from_sorted(parent_sorted.as_ref(), FUSE8_PARENT_MIN_KEYS);
    let fts = encode_sorted_posting_buckets(path, fts_sorted, zstd_level, inner_workers)?;
    let senders = encode_sorted_posting_buckets(path, sender_sorted, zstd_level, inner_workers)?;
    let parents = encode_sorted_posting_buckets(path, parent_sorted, zstd_level, inner_workers)?;
    let seq_map = encode_sorted_posting_buckets(path, seq_sorted, zstd_level, inner_workers)?;
    let (ingested, ingested_bloom, has_ingested_fine, has_ingested_coarse) =
        encode_sorted_ingested_buckets(path, ing_sorted, zstd_level, inner_workers)?;
    Ok(IndexBlobs {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested,
        ingested_bloom,
        has_ingested_fine,
        has_ingested_coarse,
        fts_fuse,
        sender_fuse,
        parent_fuse,
    })
}

fn write_segment_indexes(
    path: &Path,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
    passthrough: Option<PassthroughState<'_>>,
) -> Result<WrittenIndexes, SegmentError> {
    let blobs = build_index_blobs(path, acc, opts, inner_workers, passthrough)?;
    let overlays = out.write_section(&blobs.overlays)?;
    let fts = out.write_section(&blobs.fts)?;
    let senders = out.write_section(&blobs.senders)?;
    let parents = out.write_section(&blobs.parents)?;
    let seq_map = out.write_section(&blobs.seq_map)?;
    let ingested_index = out.write_section(&blobs.ingested)?;

    let mut key_filter_refs = Vec::with_capacity(acc.blocks.len().div_ceil(PAGE_BLOCKS));
    for kf_chunk in acc.key_filters.chunks(PAGE_BLOCKS) {
        let mut raw_kf = Vec::with_capacity(kf_chunk.len() * Bloom4096::BYTE_LEN);
        for bloom in kf_chunk {
            bloom.encode_into(&mut raw_kf);
        }
        key_filter_refs.push(out.write_section(&raw_kf)?);
    }

    Ok(WrittenIndexes {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
        key_filter_refs,
        ingested_bloom: blobs.ingested_bloom,
        has_ingested_fine: blobs.has_ingested_fine,
        has_ingested_coarse: blobs.has_ingested_coarse,
        fts_fuse: blobs.fts_fuse,
        sender_fuse: blobs.sender_fuse,
        parent_fuse: blobs.parent_fuse,
    })
}

fn finish_segment_file(
    path: &Path,
    mut out: HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &SegmentBounds,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
    passthrough: Option<PassthroughState<'_>>,
) -> Result<SegmentSummary, SegmentError> {
    let indexes = write_segment_indexes(path, &mut out, acc, opts, inner_workers, passthrough)?;
    let tail_start = out.cursor;
    let mut pages = Vec::with_capacity(indexes.key_filter_refs.len());
    for (page_idx, page_slice) in acc.blocks.chunks(PAGE_BLOCKS).enumerate() {
        let section = out.write_section(&encode_block_page(page_slice))?;
        if let (Some(first), Some(last)) = (page_slice.first(), page_slice.last()) {
            pages.push(IndexPageRef {
                first_stream: first.stream_idx,
                last_stream: last.stream_idx,
                first_block: first.block_id,
                last_block: last.block_id,
                section,
                key_filters: indexes.key_filter_refs[page_idx],
            });
        }
    }
    let dicts_ref = out.write_section(&encode_dicts(&acc.dicts))?;

    let kinds =
        build_kinds_label_filter(&acc.dicts.kinds, acc.used_low_kinds, &acc.used_high_kinds);
    let sources = build_sources_label_filter(&acc.dicts.streams);
    let filter = SegmentFilter {
        has_parents: acc.has_parents,
        has_fts: indexes.fts.len > 0,
        has_senders: indexes.senders.len > 0,
        has_ingested_fine: indexes.has_ingested_fine,
        has_ingested_coarse: indexes.has_ingested_coarse,
        fts_bloom: acc.fts_bloom,
        sender_bloom: acc.sender_bloom,
        parent_bloom: acc.parent_bloom,
        ingested_bloom: indexes.ingested_bloom,
        kinds,
        sources,
        fts_fuse: indexes.fts_fuse,
        sender_fuse: indexes.sender_fuse,
        parent_fuse: indexes.parent_fuse,
        has_short_text: opts.index.fts_enabled,
        ascii_chars: if opts.index.fts_enabled {
            acc.ascii_chars
        } else {
            [0, 0]
        },
    };
    let filter_blob = filter.encode();
    let trailer_flags = expected_trailer_flags(opts.index);

    let dir = Directory {
        event_count: bounds.event_count,
        block_count: u32::try_from(acc.blocks.len()).unwrap_or(u32::MAX),
        row_bits: acc.row_bits,
        trailer_flags,
        min_seq: bounds.min_seq,
        max_seq: bounds.max_seq,
        earliest_at: bounds.earliest_at,
        latest_at: bounds.latest_at,
        earliest_ingested_at: bounds.earliest_ingested,
        latest_ingested_at: bounds.latest_ingested,
        filter,
        pages,
        dicts: dicts_ref,
        overlays: indexes.overlays,
        fts: indexes.fts,
        senders: indexes.senders,
        parents: indexes.parents,
        seq_map: indexes.seq_map,
        ingested_index: indexes.ingested_index,
    };
    let dir_ref = out.write_section(&encode_directory(&dir, &filter_blob))?;
    let tail_len = u32::try_from(out.cursor.saturating_sub(tail_start) + TRAILER_BYTES as u64)
        .unwrap_or(u32::MAX);

    let mut trailer = [0u8; TRAILER_BYTES];
    trailer[0..8].copy_from_slice(&dir_ref.offset.to_be_bytes());
    trailer[8..12].copy_from_slice(&dir_ref.len.to_be_bytes());
    trailer[12..16].copy_from_slice(&dir_ref.crc32c.to_be_bytes());
    trailer[16..20].copy_from_slice(&tail_len.to_be_bytes());
    trailer[20..24].copy_from_slice(&trailer_flags.to_be_bytes());
    trailer[24..32].copy_from_slice(SEGMENT_MAGIC);
    out.write_all(&trailer)?;
    let (size_bytes, sha256) = out.finish(opts.sync_file)?;

    Ok(SegmentSummary {
        event_count: bounds.event_count,
        block_count: dir.block_count,
        min_seq: bounds.min_seq,
        max_seq: bounds.max_seq,
        earliest_at: bounds.earliest_at,
        latest_at: bounds.latest_at,
        earliest_ingested_at: bounds.earliest_ingested,
        latest_ingested_at: bounds.latest_ingested,
        size_bytes,
        sha256,
        filter: dir.filter,
        filter_blob,
    })
}

impl CachedBlock {
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub(crate) fn sequences(&self) -> &[u64] {
        &self.sequences
    }

    #[inline]
    pub(crate) fn times(&self) -> &[i64] {
        &self.times
    }

    #[inline]
    pub(crate) fn ingested_times(&self) -> &[i64] {
        &self.ingested_times
    }

    #[inline]
    pub(crate) fn sequence_at(&self, row: usize) -> Option<Sequence> {
        let raw = *self.sequences.get(row)?;
        NonZeroU64::new(raw).map(Sequence::new)
    }

    #[inline]
    pub(crate) fn cursor_at(&self, row: usize) -> Option<Cursor> {
        let at = Timestamp::from_millis(*self.times.get(row)?);
        let sequence = self.sequence_at(row)?;
        Some(Cursor { at, sequence })
    }

    #[inline]
    pub(crate) fn kind_at(&self, row: usize) -> Option<(&Kind, u16)> {
        match &self.kinds {
            KindCol::Constant { kind, version } => {
                (row < self.len as usize).then_some((kind, *version))
            }
            KindCol::Dense {
                kinds,
                versions,
                dict,
            } => {
                let kid = usize::from(*kinds.get(row)?);
                let version = *versions.get(row)?;
                Some((dict.get(kid)?, version))
            }
        }
    }

    #[inline]
    pub(crate) fn origin_at(&self, row: usize) -> Option<Origin> {
        match &self.origins {
            OriginCol::None => None,
            OriginCol::UniformNode { node, seqs } => {
                let seq = NonZeroU64::new(*seqs.get(row)?)?;
                Some(Origin {
                    node: *node,
                    sequence: Sequence::new(seq),
                })
            }
            OriginCol::Sparse { rows } => {
                let target = u16::try_from(row).ok()?;
                let pos = rows.binary_search_by_key(&target, |&(r, _)| r).ok()?;
                Some(rows[pos].1)
            }
        }
    }

    #[inline]
    pub(crate) fn parent_at(&self, row: usize) -> Option<Origin> {
        if self.parents.is_empty() {
            return None;
        }
        let target = u16::try_from(row).ok()?;
        let pos = self
            .parents
            .binary_search_by_key(&target, |&(r, _)| r)
            .ok()?;
        Some(self.parents[pos].1)
    }

    #[inline]
    pub(crate) fn dedup_at(&self, row: usize) -> Option<DedupKey> {
        if self.dedups.is_empty() {
            return None;
        }
        let target = u16::try_from(row).ok()?;
        let pos = self
            .dedups
            .binary_search_by_key(&target, |&(r, _)| r)
            .ok()?;
        Some(self.dedups[pos].1)
    }

    #[inline]
    pub(crate) fn key_bytes_at(&self, row: usize) -> Option<&[u8]> {
        let start = *self.key_offsets.get(row)? as usize;
        let end = *self.key_offsets.get(row + 1)? as usize;
        if start == end {
            return None;
        }
        self.key_arena.get(start..end)
    }

    #[inline]
    pub(crate) fn payload_at(&self, row: usize) -> Option<&[u8]> {
        let start = *self.payload_offsets.get(row)? as usize;
        let end = *self.payload_offsets.get(row + 1)? as usize;
        self.payload_slab.get(start..end)
    }

    #[inline]
    pub(crate) fn payload_slab(&self) -> &[u8] {
        &self.payload_slab
    }

    #[inline]
    pub(crate) fn payload_offset(&self, row: usize) -> usize {
        self.payload_offsets
            .get(row)
            .map_or(self.payload_slab.len(), |&off| off as usize)
    }

    #[inline]
    pub(crate) fn row_for_payload_offset(&self, lo: usize, hi: usize, offset: usize) -> usize {
        lo + self.payload_offsets[lo + 1..=hi].partition_point(|&end| (end as usize) <= offset)
    }

    pub(crate) fn materialize_row(&self, row: usize) -> Option<StoredEvent> {
        let sequence = self.sequence_at(row)?;
        let at = Timestamp::from_millis(*self.times.get(row)?);
        let ingested_at = Timestamp::from_millis(*self.ingested_times.get(row)?);
        let (kind, version) = self.kind_at(row)?;
        let key = match self.key_bytes_at(row) {
            Some(bytes) => Some(Key::try_from(std::str::from_utf8(bytes).ok()?).ok()?),
            None => None,
        };
        let start = *self.payload_offsets.get(row)? as usize;
        let end = *self.payload_offsets.get(row + 1)? as usize;
        let payload =
            Payload::from_shared_slice(Arc::clone(&self.payload_slab), start, end - start)?;
        Some(StoredEvent {
            sequence,
            event: Event {
                source: self.stream.source.clone(),
                kind: kind.clone(),
                version,
                stream: self.stream.stream.clone(),
                key,
                at,
                ingested_at,
                origin: self.origin_at(row),
                parent: self.parent_at(row),
                dedup_key: self.dedup_at(row),
                payload,
            },
        })
    }

    pub(crate) fn key_hashes(&self) -> &[(u64, u32)] {
        self.key_hashes.get_or_init(|| {
            let count = self.len as usize;
            let mut pairs = Vec::with_capacity(count);
            for row in 0..count {
                if let Some(bytes) = self.key_bytes_at(row) {
                    let hash = hash_bytes_u64(bytes);
                    pairs.push((hash, u32::try_from(row).unwrap_or(u32::MAX)));
                }
            }
            pairs.sort_unstable_by_key(|&(hash, idx)| (hash, idx));
            pairs.into_boxed_slice()
        })
    }

    pub(crate) fn visit_key(
        &self,
        key: &Key,
        key_hash: u64,
        mut visit: impl FnMut(StoredEvent) -> bool,
    ) -> bool {
        let hashes = self.key_hashes();
        let target = key.as_ref().as_bytes();
        let start = hashes.partition_point(|&(h, _)| h < key_hash);
        for &(h, idx) in &hashes[start..] {
            if h != key_hash {
                break;
            }
            let row = idx as usize;
            if self.key_bytes_at(row) == Some(target)
                && let Some(stored) = self.materialize_row(row)
                && !visit(stored)
            {
                return false;
            }
        }
        true
    }

    pub(crate) fn newest_for_key(
        &self,
        key: &Key,
        key_hash: u64,
        found: &mut HashMap<Key, StoredEvent>,
    ) {
        let hashes = self.key_hashes();
        let target = key.as_ref().as_bytes();
        let start = hashes.partition_point(|&(h, _)| h < key_hash);
        let mut best_row: Option<(Sequence, usize)> = None;
        for &(h, idx) in &hashes[start..] {
            if h != key_hash {
                break;
            }
            let row = idx as usize;
            if self.key_bytes_at(row) == Some(target)
                && let Some(seq) = self.sequence_at(row)
                && best_row.is_none_or(|(best_seq, _)| seq > best_seq)
            {
                best_row = Some((seq, row));
            }
        }
        if let Some((seq, row)) = best_row {
            if found
                .get(key)
                .is_some_and(|existing| existing.sequence >= seq)
            {
                return;
            }
            if let Some(stored) = self.materialize_row(row) {
                found.insert(key.clone(), stored);
            }
        }
    }

    pub(crate) fn partition_point_cursor_lt(&self, before: Cursor) -> usize {
        let target_at = before.at.as_millis();
        let target_seq = before.sequence.get();
        let mut lo = 0usize;
        let mut hi = self.len as usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.times[mid];
            let lt = at < target_at || (at == target_at && self.sequences[mid] < target_seq);
            if lt {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    #[cfg(test)]
    pub(crate) fn approx_heap_bytes(&self) -> usize {
        let base = self.sequences.len() * std::mem::size_of::<u64>()
            + self.times.len() * std::mem::size_of::<i64>()
            + self.ingested_times.len() * std::mem::size_of::<i64>()
            + self.parents.len() * std::mem::size_of::<(u16, Origin)>()
            + self.dedups.len() * std::mem::size_of::<(u16, DedupKey)>()
            + self.key_offsets.len() * std::mem::size_of::<u32>()
            + self.key_arena.len()
            + self.payload_slab.len()
            + self.payload_offsets.len() * std::mem::size_of::<u32>();
        let kind_bytes = match &self.kinds {
            KindCol::Constant { .. } => 0,
            KindCol::Dense {
                kinds, versions, ..
            } => (kinds.len() + versions.len()) * std::mem::size_of::<u16>(),
        };
        let origin_bytes = match &self.origins {
            OriginCol::None => 0,
            OriginCol::UniformNode { seqs, .. } => seqs.len() * std::mem::size_of::<u64>(),
            OriginCol::Sparse { rows } => rows.len() * std::mem::size_of::<(u16, Origin)>(),
        };
        base + kind_bytes + origin_bytes
    }
}

impl<'a> LazyBlock<'a> {
    pub(crate) fn open(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
    ) -> Result<Self, SegmentError> {
        let (descs, raw_block) = if meta.block_len <= LAZY_SINGLE_READ_MAX_BYTES {
            let mut raw = vec![0u8; meta.block_len as usize];
            read_exact_at(&reader.file, meta.file_offset, &mut raw)?;
            if raw.len() < BLOCK_HEADER_BYTES {
                return Err(SegmentError::Corrupt {
                    path: reader.path.clone(),
                    reason: "block shorter than header",
                });
            }
            let parsed = parse_block_header(&raw[..BLOCK_HEADER_BYTES]);
            if let Some(slot) = reader.block_header_slot(meta.block_id) {
                let _ = slot.set(parsed);
            }
            (parsed, Some(raw))
        } else {
            let parsed = reader.read_block_header(meta)?;
            (parsed, None)
        };
        Ok(Self {
            reader,
            meta,
            descs,
            raw_block,
            cols: std::array::from_fn(|_| None),
        })
    }

    #[cfg(test)]
    pub(crate) fn is_col_loaded(&self, col: ColumnKind) -> bool {
        self.cols[col as usize].is_some()
    }

    pub(crate) fn ensure_col(&mut self, col: ColumnKind) -> Result<&[u8], SegmentError> {
        let idx = col as usize;
        if self.cols[idx].is_none() {
            let desc = self.descs[idx];
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                self.cols[idx] = Some(Vec::new());
            } else if let Some(raw) = &self.raw_block {
                let body = &raw[BLOCK_HEADER_BYTES..];
                let start = desc.rel_offset as usize;
                let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    }
                })?;
                let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                })?;
                if crc32c::crc32c(packed) != desc.crc32c {
                    return Err(SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column checksum mismatch",
                    });
                }
                let mut unpacked = Vec::new();
                unpack_column_into(
                    desc.codec,
                    packed,
                    desc.raw_len as usize,
                    &self.reader.codecs,
                    &mut unpacked,
                )?;
                self.cols[idx] = Some(unpacked);
            } else {
                let body_len = u64::from(self.meta.block_len)
                    .checked_sub(BLOCK_HEADER_BYTES as u64)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "block shorter than header",
                    })?;
                let end = u64::from(desc.rel_offset)
                    .checked_add(u64::from(desc.packed_len))
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    })?;
                if end > body_len {
                    return Err(SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    });
                }
                let col_offset = self
                    .meta
                    .file_offset
                    .checked_add(BLOCK_HEADER_BYTES as u64)
                    .and_then(|base| base.checked_add(u64::from(desc.rel_offset)))
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column offset overflow",
                    })?;
                let mut packed = vec![0u8; desc.packed_len as usize];
                read_exact_at(&self.reader.file, col_offset, &mut packed)?;
                if crc32c::crc32c(&packed) != desc.crc32c {
                    return Err(SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column checksum mismatch",
                    });
                }
                let mut unpacked = Vec::new();
                unpack_column_into(
                    desc.codec,
                    &packed,
                    desc.raw_len as usize,
                    &self.reader.codecs,
                    &mut unpacked,
                )?;
                self.cols[idx] = Some(unpacked);
            }
        }
        Ok(self.cols[idx].as_deref().unwrap_or(&[]))
    }

    pub(crate) fn filter_rows_by_kind(
        &mut self,
        wanted_kind_idx: u16,
        rows: &mut Vec<usize>,
    ) -> Result<(), SegmentError> {
        if rows.is_empty() {
            return Ok(());
        }
        if !self.meta.may_contain_kind(wanted_kind_idx) {
            rows.clear();
            return Ok(());
        }
        let constant_kind = self.descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
        let path = self.reader.path.clone();
        let expected_len = (self.meta.event_count as usize).saturating_mul(4);
        let raw = self.ensure_col(ColumnKind::Kinds)?;
        if constant_kind {
            if raw.len() != 4 {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "malformed constant kind column",
                });
            }
            let kid = u16::from_be_bytes([raw[0], raw[1]]);
            if kid != wanted_kind_idx {
                rows.clear();
            }
            return Ok(());
        }
        if raw.len() != expected_len {
            return Err(SegmentError::Corrupt {
                path,
                reason: "truncated kinds column",
            });
        }
        rows.retain(|&row| {
            let base = row * 4;
            raw.get(base..base + 2)
                .is_some_and(|kb| u16::from_be_bytes([kb[0], kb[1]]) == wanted_kind_idx)
        });
        Ok(())
    }

    pub(crate) fn filter_rows_by_parent(
        &mut self,
        wanted_parent: Origin,
        rows: &mut Vec<usize>,
    ) -> Result<(), SegmentError> {
        if rows.is_empty() {
            return Ok(());
        }
        if !self.meta.has_parents {
            rows.clear();
            return Ok(());
        }
        let Some(wanted_nid) = self
            .reader
            .dicts
            .nodes
            .iter()
            .position(|node| *node == wanted_parent.node)
            .and_then(|idx| u16::try_from(idx).ok())
        else {
            rows.clear();
            return Ok(());
        };
        let path = self.reader.path.clone();
        let raw = self.ensure_col(ColumnKind::Parents)?;
        let parents = decode_sparse_parents(raw).ok_or(SegmentError::Corrupt {
            path,
            reason: "malformed parents column",
        })?;
        let wanted_seq = wanted_parent.sequence.get();
        let mut p_cursor = 0usize;
        let mut write = 0usize;
        for read in 0..rows.len() {
            let row = rows[read];
            while p_cursor < parents.len() && usize::from(parents[p_cursor].0) < row {
                p_cursor += 1;
            }
            if p_cursor < parents.len()
                && usize::from(parents[p_cursor].0) == row
                && parents[p_cursor].1 == wanted_nid
                && parents[p_cursor].2 == wanted_seq
            {
                rows[write] = row;
                write += 1;
                p_cursor += 1;
            }
        }
        rows.truncate(write);
        Ok(())
    }

    pub(crate) fn filter_rows_by_time(
        &mut self,
        col: ColumnKind,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
        rows: &mut Vec<usize>,
    ) -> Result<(), SegmentError> {
        if rows.is_empty() || (since.is_none() && until.is_none()) {
            return Ok(());
        }
        let base = match col {
            ColumnKind::Times => self.meta.earliest_at,
            ColumnKind::IngestedTimes => self.meta.earliest_ingested_at,
            _ => return Ok(()),
        };
        let Some(&last_row) = rows.last() else {
            return Ok(());
        };
        if last_row >= self.meta.event_count as usize {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "row index out of block bounds",
            });
        }
        let path = self.reader.path.clone();
        let raw = self.ensure_col(col)?;
        let mut at = 0usize;
        let mut prev = base.as_millis();
        let mut r_cursor = 0usize;
        let mut write = 0usize;
        for row in 0..=last_row {
            let delta = zigzag_decode(decode_uvarint(raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed time column",
                }
            })?);
            prev = prev.wrapping_add(delta);
            if r_cursor < rows.len() && rows[r_cursor] == row {
                r_cursor += 1;
                let ts = Timestamp::from_millis(prev);
                if since.is_none_or(|s| ts >= s) && until.is_none_or(|u| ts <= u) {
                    rows[write] = row;
                    write += 1;
                }
            }
        }
        rows.truncate(write);
        Ok(())
    }

    pub(crate) fn text_column_matches(
        &mut self,
        matcher: &TextMatcher,
        lower_scratch: &mut String,
    ) -> Result<bool, SegmentError> {
        let raw = self.ensure_col(ColumnKind::Text)?;
        if raw.is_empty() {
            return Ok(false);
        }
        Ok(matcher.matches_bytes(raw, lower_scratch))
    }

    pub(crate) fn scan_key_rows(
        &mut self,
        wanted: &Key,
        out: &mut Vec<usize>,
    ) -> Result<(), SegmentError> {
        out.clear();
        let path = self.reader.path.clone();
        let count = self.meta.event_count as usize;
        let target = wanted.as_ref().as_bytes();
        let raw = self.ensure_col(ColumnKind::Keys)?;
        let mut at = 0usize;
        for row in 0..count {
            let len = usize::try_from(decode_uvarint(raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed keys column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "key length overflow",
            })?;
            if len == 0 {
                continue;
            }
            let slice = take(raw, &mut at, len).ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "truncated key slice",
            })?;
            if slice == target {
                out.push(row);
            }
        }
        Ok(())
    }

    pub(crate) fn scan_multi_key_rows(
        &mut self,
        wanted: &[(&Key, u64)],
        out: &mut Vec<(usize, usize)>,
    ) -> Result<(), SegmentError> {
        out.clear();
        if wanted.is_empty() {
            return Ok(());
        }
        let lookup: Option<HashMap<&[u8], usize, FastBuildHasher>> = if wanted.len() > 16 {
            let mut map = HashMap::with_capacity_and_hasher(wanted.len(), FastBuildHasher);
            for (slot, &(key, _)) in wanted.iter().enumerate() {
                map.insert(key.as_ref().as_bytes(), slot);
            }
            Some(map)
        } else {
            None
        };
        let path = self.reader.path.clone();
        let count = self.meta.event_count as usize;
        let raw = self.ensure_col(ColumnKind::Keys)?;
        let mut at = 0usize;
        for row in 0..count {
            let len = usize::try_from(decode_uvarint(raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed keys column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "key length overflow",
            })?;
            if len == 0 {
                continue;
            }
            let slice = take(raw, &mut at, len).ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "truncated key slice",
            })?;
            if let Some(map) = &lookup {
                if let Some(&slot) = map.get(slice) {
                    out.push((row, slot));
                }
            } else {
                for (slot, &(key, _)) in wanted.iter().enumerate() {
                    if slice == key.as_ref().as_bytes() {
                        out.push((row, slot));
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn select_newest_key_rows(
        &mut self,
        candidates: &[(usize, usize)],
        min_seqs: &[Option<Sequence>],
        out: &mut Vec<usize>,
    ) -> Result<(), SegmentError> {
        out.clear();
        let Some(&(last_row, _)) = candidates.last() else {
            return Ok(());
        };
        if last_row >= self.meta.event_count as usize {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "row index out of block bounds",
            });
        }
        let path = self.reader.path.clone();
        let base_seq = self.meta.min_seq.get();
        let raw = self.ensure_col(ColumnKind::Sequences)?;
        let mut best: Vec<Option<(Sequence, Option<usize>)>> = min_seqs
            .iter()
            .map(|opt| opt.map(|seq| (seq, None)))
            .collect();
        let mut at = 0usize;
        let mut prev_seq = base_seq;
        let mut c_cursor = 0usize;
        for row in 0..=last_row {
            let seq_delta = zigzag_decode(decode_uvarint(raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed sequence column",
                }
            })?);
            prev_seq = prev_seq.wrapping_add(seq_delta.cast_unsigned());
            if c_cursor < candidates.len() && candidates[c_cursor].0 == row {
                let slot = candidates[c_cursor].1;
                c_cursor += 1;
                let nz = NonZeroU64::new(prev_seq).ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "zero sequence in block",
                })?;
                let seq = Sequence::new(nz);
                if let Some(entry) = best.get_mut(slot)
                    && entry.is_none_or(|(cur, _)| seq > cur)
                {
                    *entry = Some((seq, Some(row)));
                }
            }
        }
        for item in best.into_iter().flatten() {
            if let Some(row) = item.1 {
                out.push(row);
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(())
    }

    pub(crate) fn decode_selected_rows(
        mut self,
        wanted_rows: &[usize],
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), SegmentError> {
        if wanted_rows.is_empty() {
            return Ok(());
        }
        let count = self.meta.event_count as usize;
        if wanted_rows
            .windows(2)
            .any(|w| w[0] >= w[1] || w[1] >= count)
            || wanted_rows[0] >= count
        {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid selected row indices",
            });
        }
        let cols = self.load_remaining_cols()?;
        let stream = self
            .reader
            .dicts
            .streams
            .get(self.meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(
            self.meta,
            &self.descs,
            stream,
            &self.reader.dicts,
            &cols,
            Some(wanted_rows),
            out,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.reader.path.clone(),
            reason: "malformed column data",
        })
    }

    pub(crate) fn into_cached_block(mut self) -> Result<CachedBlock, SegmentError> {
        let cols = self.load_remaining_cols()?;
        let stream = self
            .reader
            .dicts
            .streams
            .get(self.meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_columns_to_soa(self.meta, &self.descs, stream, &self.reader.dicts, &cols).ok_or_else(
            || SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "malformed column data",
            },
        )
    }

    fn load_remaining_cols(&mut self) -> Result<[Vec<u8>; COLUMN_COUNT], SegmentError> {
        if let Some(raw) = self.raw_block.take() {
            let body = &raw[BLOCK_HEADER_BYTES..];
            for idx in 0..COLUMN_COUNT {
                if self.cols[idx].is_some() {
                    continue;
                }
                let desc = self.descs[idx];
                if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                    self.cols[idx] = Some(Vec::new());
                    continue;
                }
                let start = desc.rel_offset as usize;
                let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    }
                })?;
                let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                })?;
                if crc32c::crc32c(packed) != desc.crc32c {
                    return Err(SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column checksum mismatch",
                    });
                }
                let mut unpacked = Vec::new();
                unpack_column_into(
                    desc.codec,
                    packed,
                    desc.raw_len as usize,
                    &self.reader.codecs,
                    &mut unpacked,
                )?;
                self.cols[idx] = Some(unpacked);
            }
        } else {
            self.load_remaining_cols_coalesced()?;
        }
        Ok(std::array::from_fn(|idx| {
            self.cols[idx].take().unwrap_or_default()
        }))
    }

    fn load_remaining_cols_coalesced(&mut self) -> Result<(), SegmentError> {
        let pending = self.collect_pending_cols()?;
        if pending.is_empty() {
            return Ok(());
        }
        let body_base = self
            .meta
            .file_offset
            .checked_add(BLOCK_HEADER_BYTES as u64)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "block offset overflow",
            })?;
        let mut buf = Vec::new();
        let mut i = 0usize;
        while i < pending.len() {
            let group_start = pending[i].1;
            let mut group_end = pending[i].2;
            let mut j = i + 1;
            while j < pending.len() {
                let (_, next_start, next_end) = pending[j];
                if next_start < group_end {
                    break;
                }
                let gap = next_start - group_end;
                let span = next_end.saturating_sub(group_start);
                if gap <= COALESCE_GAP_BYTES && span <= COALESCE_MAX_SPAN_BYTES {
                    group_end = next_end;
                    j += 1;
                } else {
                    break;
                }
            }
            let span_len =
                usize::try_from(group_end - group_start).map_err(|_| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column span overflow",
                })?;
            let read_offset =
                body_base
                    .checked_add(group_start)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column offset overflow",
                    })?;
            buf.resize(span_len, 0);
            read_exact_at(&self.reader.file, read_offset, &mut buf)?;
            self.unpack_coalesced_col_group(&pending[i..j], group_start, &buf)?;
            i = j;
        }
        Ok(())
    }

    fn collect_pending_cols(&mut self) -> Result<Vec<(usize, u64, u64)>, SegmentError> {
        let body_len = u64::from(self.meta.block_len)
            .checked_sub(BLOCK_HEADER_BYTES as u64)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "block shorter than header",
            })?;
        let mut pending: Vec<(usize, u64, u64)> = Vec::with_capacity(COLUMN_COUNT);
        for idx in 0..COLUMN_COUNT {
            if self.cols[idx].is_some() {
                continue;
            }
            let desc = self.descs[idx];
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                self.cols[idx] = Some(Vec::new());
                continue;
            }
            let start = u64::from(desc.rel_offset);
            let end = start
                .checked_add(u64::from(desc.packed_len))
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                })?;
            if end > body_len {
                return Err(SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                });
            }
            pending.push((idx, start, end));
        }
        pending.sort_unstable_by_key(|&(_, start, _)| start);
        Ok(pending)
    }

    fn unpack_coalesced_col_group(
        &mut self,
        group: &[(usize, u64, u64)],
        group_start: u64,
        buf: &[u8],
    ) -> Result<(), SegmentError> {
        for &(idx, start, end) in group {
            let desc = self.descs[idx];
            let rel_s =
                usize::try_from(start - group_start).map_err(|_| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                })?;
            let rel_e = usize::try_from(end - group_start).map_err(|_| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "column slice out of bounds",
            })?;
            let packed = buf.get(rel_s..rel_e).ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "column slice out of bounds",
            })?;
            if crc32c::crc32c(packed) != desc.crc32c {
                return Err(SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column checksum mismatch",
                });
            }
            let mut unpacked = Vec::new();
            unpack_column_into(
                desc.codec,
                packed,
                desc.raw_len as usize,
                &self.reader.codecs,
                &mut unpacked,
            )?;
            self.cols[idx] = Some(unpacked);
        }
        Ok(())
    }
}

impl SegmentReader {
    pub fn open(path: &Path, codecs: Arc<Codecs>) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Self::open_file_with_size(path, file, len, codecs)
    }

    pub fn open_with_size(
        path: &Path,
        size_bytes: u64,
        codecs: Arc<Codecs>,
    ) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        Self::open_file_with_size(path, file, size_bytes, codecs)
    }

    fn open_file_with_size(
        path: &Path,
        file: File,
        len: u64,
        codecs: Arc<Codecs>,
    ) -> Result<Self, SegmentError> {
        if len < (SEGMENT_MAGIC.len() + TRAILER_BYTES) as u64 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "segment file is too short",
            });
        }
        let tail_read = len.min(TAIL_READ_BYTES);
        let mut tail_start = len - tail_read;
        let mut tail_buf = vec![0u8; tail_read as usize];
        read_exact_at(&file, tail_start, &mut tail_buf)?;
        let trailer = &tail_buf[tail_buf.len() - TRAILER_BYTES..];
        if &trailer[24..32] != SEGMENT_MAGIC {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "bad segment trailer magic",
            });
        }
        let dir_ref = SectionRef {
            offset: u64::from_be_bytes(trailer[0..8].try_into().unwrap_or([0; 8])),
            len: u32::from_be_bytes(trailer[8..12].try_into().unwrap_or([0; 4])),
            crc32c: u32::from_be_bytes(trailer[12..16].try_into().unwrap_or([0; 4])),
        };
        let tail_len = u64::from(u32::from_be_bytes(
            trailer[16..20].try_into().unwrap_or([0; 4]),
        ));
        let trailer_flags = u32::from_be_bytes(trailer[20..24].try_into().unwrap_or([0; 4]));
        if tail_len > tail_read
            && tail_len >= TRAILER_BYTES as u64
            && tail_len <= len
            && tail_len <= MAX_COALESCED_TAIL_BYTES
            && let Ok(full_len) = usize::try_from(tail_len)
            && let Ok(missing) = usize::try_from(tail_len - tail_read)
        {
            let new_start = len - tail_len;
            let mut full_tail = vec![0u8; full_len];
            if read_exact_at(&file, new_start, &mut full_tail[..missing]).is_ok() {
                full_tail[missing..].copy_from_slice(&tail_buf);
                tail_buf = full_tail;
                tail_start = new_start;
            }
        }
        let dir_bytes = read_section_cow_from_tail(&file, path, dir_ref, tail_start, &tail_buf)?;
        let mut dir = decode_directory(&dir_bytes).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed top-level directory",
        })?;
        dir.trailer_flags = trailer_flags;
        let dicts_bytes =
            read_section_cow_from_tail(&file, path, dir.dicts, tail_start, &tail_buf)?;
        let dicts = decode_dicts(&dicts_bytes).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed segment dictionaries",
        })?;

        let pages_cache: Vec<OnceLock<Box<[BlockMeta]>>> =
            (0..dir.pages.len()).map(|_| OnceLock::new()).collect();
        for (page_idx, page) in dir.pages.iter().enumerate() {
            if let Some(slice) = slice_in_tail(page.section, tail_start, &tail_buf)
                && crc32c::crc32c(slice) == page.section.crc32c
                && let Some(decoded) = decode_block_page(slice)
            {
                let _ = pages_cache[page_idx].set(decoded.into_boxed_slice());
            }
        }
        let max_expected_blocks = dir.pages.len().saturating_mul(PAGE_BLOCKS);
        if (dir.block_count as usize) > max_expected_blocks {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block_count exceeds directory pages",
            });
        }
        let block_headers: Vec<OnceLock<BlockHeaderPage>> =
            (0..dir.pages.len()).map(|_| OnceLock::new()).collect();

        Ok(Self {
            path: path.to_path_buf(),
            file,
            dir,
            dicts,
            codecs,
            pages_cache: pages_cache.into_boxed_slice(),
            block_headers: block_headers.into_boxed_slice(),
            fts_dir: OnceLock::new(),
            senders_dir: OnceLock::new(),
            parents_dir: OnceLock::new(),
            seq_map_dir: OnceLock::new(),
            ingested_dir: OnceLock::new(),
        })
    }

    pub const fn event_count(&self) -> u64 {
        self.dir.event_count
    }

    pub const fn block_count(&self) -> u32 {
        self.dir.block_count
    }

    pub const fn min_seq(&self) -> Sequence {
        self.dir.min_seq
    }

    pub const fn max_seq(&self) -> Sequence {
        self.dir.max_seq
    }

    pub const fn row_bits(&self) -> u8 {
        self.dir.row_bits
    }

    pub(crate) const fn trailer_flags(&self) -> u32 {
        self.dir.trailer_flags
    }

    pub(crate) const fn has_seq_and_ingested(&self) -> bool {
        self.dir.seq_map.len > 0 && self.dir.ingested_index.len > 0
    }

    pub(crate) fn kinds(&self) -> &[Kind] {
        &self.dicts.kinds
    }

    pub(crate) fn nodes(&self) -> &[NodeId] {
        &self.dicts.nodes
    }

    #[inline]
    pub const fn split_doc_id(&self, doc_id: u32) -> (u32, usize) {
        let mask = (1u32 << self.dir.row_bits) - 1;
        (doc_id >> self.dir.row_bits, (doc_id & mask) as usize)
    }

    pub fn streams(&self) -> &[StreamId] {
        &self.dicts.streams
    }

    pub fn stream_at(&self, stream_idx: u32) -> Option<&StreamId> {
        self.dicts.streams.get(stream_idx as usize)
    }

    pub fn has_source(&self, source: &InstanceName) -> bool {
        self.dicts
            .streams
            .iter()
            .any(|stream| &stream.source == source)
    }

    pub fn kind_index(&self, kind: &Kind) -> Option<u16> {
        self.dicts
            .kinds
            .iter()
            .position(|k| k == kind)
            .and_then(|idx| u16::try_from(idx).ok())
    }

    pub const fn filter(&self) -> &SegmentFilter {
        &self.dir.filter
    }

    pub const fn has_short_text(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_SHORT_TEXT) != 0 && self.dir.filter.has_short_text
    }

    #[inline]
    pub fn stream_index(&self, stream: &StreamId) -> Option<u32> {
        if let Some(map) = &self.dicts.stream_lookup {
            return map.get(stream).copied();
        }
        self.dicts
            .streams
            .binary_search(stream)
            .ok()
            .and_then(|idx| u32::try_from(idx).ok())
    }

    pub fn all_blocks(&self) -> Result<Vec<BlockMeta>, SegmentError> {
        let mut all = Vec::with_capacity(self.dir.block_count as usize);
        for page_idx in 0..self.dir.pages.len() {
            all.extend_from_slice(self.read_page_cached(page_idx)?);
        }
        Ok(all)
    }

    pub fn blocks_for_stream(&self, stream: &StreamId) -> Result<Vec<BlockMeta>, SegmentError> {
        let mut found = Vec::new();
        self.for_each_stream_block(stream, |meta| {
            found.push(*meta);
            Ok::<bool, SegmentError>(true)
        })?;
        Ok(found)
    }

    pub fn block_meta_by_id(&self, block_id: u32) -> Result<Option<BlockMeta>, SegmentError> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        if page_idx >= self.dir.pages.len() {
            return Ok(None);
        }
        let page = self.read_page_cached(page_idx)?;
        let Some(offset) =
            (block_id as usize).checked_sub(self.dir.pages[page_idx].first_block as usize)
        else {
            return Ok(None);
        };
        Ok(page.get(offset).copied().filter(|m| m.block_id == block_id))
    }

    #[inline]
    fn stream_page_range(&self, idx: u32) -> Range<usize> {
        let first_p = self.dir.pages.partition_point(|p| p.last_stream < idx);
        let end_p = self.dir.pages.partition_point(|p| p.first_stream <= idx);
        first_p..end_p
    }

    pub(crate) fn stream_block_id_range(
        &self,
        stream: &StreamId,
    ) -> Result<Option<(u32, u32)>, SegmentError> {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(None);
        };
        let page_range = self.stream_page_range(idx);
        if page_range.is_empty() {
            return Ok(None);
        }
        let first_p = page_range.start;
        let last_p = page_range.end - 1;
        let first_page = self.read_page_cached(first_p)?;
        let lo_pos = first_page.partition_point(|m| m.stream_idx < idx);
        let Some(first_meta) = first_page.get(lo_pos).filter(|m| m.stream_idx == idx) else {
            return Ok(None);
        };
        let lo_bid = first_meta.block_id;
        if last_p == first_p {
            let hi_end = lo_pos + first_page[lo_pos..].partition_point(|m| m.stream_idx == idx);
            let hi_bid = first_page[hi_end - 1].block_id;
            return Ok(Some((lo_bid, hi_bid)));
        }
        let last_page = self.read_page_cached(last_p)?;
        let hi_start = last_page.partition_point(|m| m.stream_idx < idx);
        let hi_end = hi_start + last_page[hi_start..].partition_point(|m| m.stream_idx == idx);
        if hi_end == hi_start {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "stream missing from directory tail page",
            });
        }
        let hi_bid = last_page[hi_end - 1].block_id;
        Ok(Some((lo_bid, hi_bid)))
    }

    pub fn for_each_stream_block<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for page_idx in self.stream_page_range(idx) {
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            for meta in &page_blocks[start..] {
                if meta.stream_idx != idx {
                    break;
                }
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_stream_block_with_page<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(usize, usize, &BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for page_idx in self.stream_page_range(idx) {
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            for (slot, meta) in page_blocks[start..].iter().enumerate() {
                if meta.stream_idx != idx {
                    break;
                }
                if !visit(page_idx, start + slot, meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_stream_block_rev<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for page_idx in self.stream_page_range(idx).rev() {
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            for meta in page_blocks[start..end].iter().rev() {
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_stream_block_rev_with_page<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(usize, usize, &BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for page_idx in self.stream_page_range(idx).rev() {
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            for (offset, meta) in page_blocks[start..end].iter().enumerate().rev() {
                if !visit(page_idx, start + offset, meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_all_blocks<E>(
        &self,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        for page_idx in 0..self.dir.pages.len() {
            let page_blocks = self.read_page_cached(page_idx)?;
            for meta in page_blocks {
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_block_by_ids<E>(
        &self,
        wanted: &[u32],
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        if wanted.is_empty() {
            return Ok(());
        }
        for (page_idx, page) in self.dir.pages.iter().enumerate() {
            let lo = wanted.partition_point(|&id| id < page.first_block);
            if lo >= wanted.len() || wanted[lo] > page.last_block {
                continue;
            }
            let page_blocks = self.read_page_cached(page_idx)?;
            for &id in &wanted[lo..] {
                if id > page.last_block {
                    break;
                }
                let offset = (id - page.first_block) as usize;
                if let Some(meta) = page_blocks.get(offset)
                    && meta.block_id == id
                    && !visit(meta)?
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn read_key_filter_page(
        &self,
        page_idx: usize,
    ) -> Result<Box<[Bloom4096]>, SegmentError> {
        let Some(page) = self.dir.pages.get(page_idx) else {
            return Ok(Box::default());
        };
        let bytes = read_section(&self.file, &self.path, page.key_filters)?;
        if bytes.len() % Bloom4096::BYTE_LEN != 0 {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed key filter page",
            });
        }
        let mut out = Vec::with_capacity(bytes.len() / Bloom4096::BYTE_LEN);
        for chunk in bytes.chunks_exact(Bloom4096::BYTE_LEN) {
            let bloom = Bloom4096::decode_slice(chunk).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed key bloom",
            })?;
            out.push(bloom);
        }
        Ok(out.into_boxed_slice())
    }

    fn load_posting_dir_entry(
        &self,
        kind: PostingSectionKind,
    ) -> Result<Option<&CachedPostingDir>, SegmentError> {
        let (section, cell) = match kind {
            PostingSectionKind::Fts => (self.dir.fts, &self.fts_dir),
            PostingSectionKind::Senders => (self.dir.senders, &self.senders_dir),
            PostingSectionKind::Parents => (self.dir.parents, &self.parents_dir),
            PostingSectionKind::SeqMap => (self.dir.seq_map, &self.seq_map_dir),
        };
        if section.len == 0 {
            return Ok(None);
        }
        if let Some(entry) = cell.get() {
            return Ok(Some(entry));
        }
        let section_len = section.len as usize;
        if section_len < 4 {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting section shorter than header",
            });
        }
        let spec_len = section_len.min(SPECULATIVE_DIR_READ_BYTES);
        let mut spec_buf = vec![0u8; spec_len];
        read_exact_at(&self.file, section.offset, &mut spec_buf)?;
        let count =
            u32::from_le_bytes([spec_buf[0], spec_buf[1], spec_buf[2], spec_buf[3]]) as usize;
        let dir_bytes_len = 4usize
            .checked_add(count.checked_mul(24).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir overflow",
            })?)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir overflow",
            })?;
        if dir_bytes_len > section_len {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir exceeds section",
            });
        }
        let keep_inline = if dir_bytes_len > spec_len {
            spec_buf.resize(dir_bytes_len, 0);
            read_exact_at(
                &self.file,
                section.offset + spec_len as u64,
                &mut spec_buf[spec_len..],
            )?;
            false
        } else {
            spec_buf.len() > dir_bytes_len
        };
        let parsed = decode_posting_dir(&spec_buf[..dir_bytes_len]).ok_or_else(|| {
            SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed posting directory",
            }
        })?;
        for page in &parsed.pages {
            let end = u64::from(page.rel_offset).checked_add(u64::from(page.packed_len));
            if end.is_none_or(|e| e > u64::from(section.len))
                || (page.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "posting page out of section bounds",
                });
            }
        }
        let inline = keep_inline.then(|| spec_buf.into_boxed_slice());
        let _ = cell.set(CachedPostingDir {
            dir: parsed,
            inline,
        });
        Ok(cell.get())
    }

    pub(crate) fn posting_dir(
        &self,
        kind: PostingSectionKind,
    ) -> Result<Option<&PostingDir>, SegmentError> {
        Ok(self.load_posting_dir_entry(kind)?.map(|entry| &entry.dir))
    }

    pub(crate) fn read_posting_page(
        &self,
        kind: PostingSectionKind,
        page_ref: PostingPageRef,
    ) -> Result<DecodedPostingPage, SegmentError> {
        let build_radix = !matches!(kind, PostingSectionKind::SeqMap);
        self.read_posting_page_raw(kind, page_ref, build_radix)
    }

    pub(crate) fn read_posting_page_raw(
        &self,
        kind: PostingSectionKind,
        page_ref: PostingPageRef,
        build_radix: bool,
    ) -> Result<DecodedPostingPage, SegmentError> {
        let (section, cell) = match kind {
            PostingSectionKind::Fts => (self.dir.fts, &self.fts_dir),
            PostingSectionKind::Senders => (self.dir.senders, &self.senders_dir),
            PostingSectionKind::Parents => (self.dir.parents, &self.parents_dir),
            PostingSectionKind::SeqMap => (self.dir.seq_map, &self.seq_map_dir),
        };
        if (page_ref.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(page_ref.packed_len))
                .is_none_or(|end| end > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting page exceeds section",
            });
        }
        if let Some(inline) = cell.get().and_then(|entry| entry.inline.as_deref()) {
            let start = page_ref.rel_offset as usize;
            if let Some(end) = start.checked_add(page_ref.packed_len as usize)
                && let Some(slice) = inline.get(start..end)
            {
                return decode_posting_page(slice, page_ref, build_radix).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "malformed posting page",
                    }
                });
            }
        }
        let abs_offset = section.offset + u64::from(page_ref.rel_offset);
        let mut packed = vec![0u8; page_ref.packed_len as usize];
        read_exact_at(&self.file, abs_offset, &mut packed)?;
        decode_posting_page(&packed, page_ref, build_radix).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed posting page",
        })
    }

    fn load_ingested_dir_entry(&self) -> Result<Option<&CachedIngestedDir>, SegmentError> {
        let section = self.dir.ingested_index;
        if section.len == 0 {
            return Ok(None);
        }
        if let Some(entry) = self.ingested_dir.get() {
            return Ok(Some(entry));
        }
        let section_len = section.len as usize;
        if section_len < 4 {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested section shorter than header",
            });
        }
        let spec_len = section_len.min(SPECULATIVE_DIR_READ_BYTES);
        let mut spec_buf = vec![0u8; spec_len];
        read_exact_at(&self.file, section.offset, &mut spec_buf)?;
        let count =
            u32::from_le_bytes([spec_buf[0], spec_buf[1], spec_buf[2], spec_buf[3]]) as usize;
        let dir_bytes_len = 4usize
            .checked_add(count.checked_mul(32).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir overflow",
            })?)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir overflow",
            })?;
        if dir_bytes_len > section_len {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir exceeds section",
            });
        }
        let keep_inline = if dir_bytes_len > spec_len {
            spec_buf.resize(dir_bytes_len, 0);
            read_exact_at(
                &self.file,
                section.offset + spec_len as u64,
                &mut spec_buf[spec_len..],
            )?;
            false
        } else {
            spec_buf.len() > dir_bytes_len
        };
        let parsed = decode_ingested_dir(&spec_buf[..dir_bytes_len]).ok_or_else(|| {
            SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed ingested directory",
            }
        })?;
        for page in &parsed.pages {
            let end = u64::from(page.rel_offset).checked_add(u64::from(page.packed_len));
            if end.is_none_or(|e| e > u64::from(section.len))
                || (page.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "ingested page out of section bounds",
                });
            }
        }
        let inline = keep_inline.then(|| spec_buf.into_boxed_slice());
        let _ = self.ingested_dir.set(CachedIngestedDir {
            dir: parsed,
            inline,
        });
        Ok(self.ingested_dir.get())
    }

    pub(crate) fn ingested_dir(&self) -> Result<Option<&IngestedDir>, SegmentError> {
        Ok(self.load_ingested_dir_entry()?.map(|entry| &entry.dir))
    }

    pub(crate) fn read_ingested_page(
        &self,
        page_ref: IngestedPageRef,
    ) -> Result<DecodedIngestedPage, SegmentError> {
        let section = self.dir.ingested_index;
        if (page_ref.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(page_ref.packed_len))
                .is_none_or(|end| end > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested page exceeds section",
            });
        }
        if let Some(inline) = self
            .ingested_dir
            .get()
            .and_then(|entry| entry.inline.as_deref())
        {
            let start = page_ref.rel_offset as usize;
            if let Some(end) = start.checked_add(page_ref.packed_len as usize)
                && let Some(slice) = inline.get(start..end)
            {
                return decode_ingested_page(slice, page_ref).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "malformed ingested page",
                    }
                });
            }
        }
        let abs_offset = section.offset + u64::from(page_ref.rel_offset);
        let mut packed = vec![0u8; page_ref.packed_len as usize];
        read_exact_at(&self.file, abs_offset, &mut packed)?;
        decode_ingested_page(&packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed ingested page",
        })
    }

    pub fn blocks_in_sequence_range(
        &self,
        min_wanted: Sequence,
        max_wanted: Sequence,
    ) -> Result<Vec<BlockMeta>, SegmentError> {
        if min_wanted > self.dir.max_seq || max_wanted < self.dir.min_seq {
            return Ok(Vec::new());
        }
        if min_wanted <= self.dir.min_seq && max_wanted >= self.dir.max_seq {
            return self.all_blocks();
        }
        let Some(dir) = self.posting_dir(PostingSectionKind::SeqMap)? else {
            return self.all_blocks();
        };
        let min_stride = min_wanted.get() / SEQUENCE_STRIDE;
        let max_stride = max_wanted.get() / SEQUENCE_STRIDE;
        let start_page = dir.first_page_ge(min_stride);
        let mut ids = Vec::new();
        for &page_ref in &dir.pages[start_page..] {
            if page_ref.first_key > max_stride {
                break;
            }
            let page = self.read_posting_page(PostingSectionKind::SeqMap, page_ref)?;
            page.collect_range(min_stride, max_stride, &mut ids);
        }
        ids.sort_unstable();
        ids.dedup();
        let mut out = Vec::with_capacity(ids.len());
        self.for_each_block_by_ids(&ids, |meta| {
            if meta.max_seq >= min_wanted && meta.min_seq <= max_wanted {
                out.push(*meta);
            }
            Ok::<bool, SegmentError>(true)
        })?;
        Ok(out)
    }

    pub fn overlay_for(
        &self,
        stream: &StreamId,
        key: &Key,
    ) -> Result<Option<OverlayEntry>, SegmentError> {
        let Some(stream_idx) = self.stream_index(stream) else {
            return Ok(None);
        };
        if self.dir.overlays.len == 0 {
            return Ok(None);
        }
        let bytes = read_section(&self.file, &self.path, self.dir.overlays)?;
        let raw = decompress_section(&bytes).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed overlay section",
        })?;
        find_overlay_in_raw(&raw, stream_idx, key.as_ref()).map_err(|()| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed overlay entries",
        })
    }

    pub(crate) fn read_all_overlays(&self) -> Result<ReaderOverlaysMap, SegmentError> {
        if self.dir.overlays.len == 0 {
            return Ok(HashMap::with_hasher(FastBuildHasher));
        }
        let bytes = read_section(&self.file, &self.path, self.dir.overlays)?;
        let raw = decompress_section(&bytes).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed overlay section",
        })?;
        decode_overlays_grouped(&raw).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed overlay entries",
        })
    }

    fn scan_block_key_rows(
        &self,
        meta: &BlockMeta,
        wanted: &Key,
    ) -> Result<Vec<usize>, SegmentError> {
        let keys_raw = self.read_column(meta, ColumnKind::Keys)?;
        let target = wanted.as_ref().as_bytes();
        let mut at = 0usize;
        let mut matched_rows = Vec::new();
        for row in 0..(meta.event_count as usize) {
            let len = usize::try_from(decode_uvarint(&keys_raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed keys column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "key length overflow",
            })?;
            if len == 0 {
                continue;
            }
            let slice = take(&keys_raw, &mut at, len).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "truncated key slice",
            })?;
            if slice == target {
                matched_rows.push(row);
            }
        }
        Ok(matched_rows)
    }

    fn row_kind_is_deleted(
        &self,
        constant_kind: bool,
        const_deleted: bool,
        kinds_col: &[u8],
        row: usize,
    ) -> Result<bool, SegmentError> {
        if constant_kind {
            return Ok(const_deleted);
        }
        let base = row * 4;
        let kbytes = kinds_col
            .get(base..base + 2)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "truncated kinds column",
            })?;
        let kind_idx = u16::from_be_bytes([kbytes[0], kbytes[1]]) as usize;
        let entry_kind = self
            .dicts
            .kinds
            .get(kind_idx)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid kind id",
            })?;
        Ok(entry_kind.as_ref().ends_with("deleted"))
    }

    pub(crate) fn block_key_overlay_info(
        &self,
        meta: &BlockMeta,
        wanted: &Key,
        known_latest_seq: Sequence,
    ) -> Result<Option<(u32, Option<OverlayEntry>)>, SegmentError> {
        let matched_rows = self.scan_block_key_rows(meta, wanted)?;
        if matched_rows.is_empty() {
            return Ok(None);
        }
        let hits = u32::try_from(matched_rows.len()).unwrap_or(u32::MAX);
        if meta.max_seq < known_latest_seq {
            return Ok(Some((hits, None)));
        }

        let descs = self.read_block_header(meta)?;
        let constant_kind = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
        let seq_col = self.read_column(meta, ColumnKind::Sequences)?;
        let times_col = self.read_column(meta, ColumnKind::Times)?;
        let kinds_col = self.read_column(meta, ColumnKind::Kinds)?;
        let const_deleted = if constant_kind {
            if kinds_col.len() != 4 {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed constant kind column",
                });
            }
            let kind_idx = u16::from_be_bytes([kinds_col[0], kinds_col[1]]) as usize;
            let entry_kind =
                self.dicts
                    .kinds
                    .get(kind_idx)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "invalid kind id",
                    })?;
            entry_kind.as_ref().ends_with("deleted")
        } else {
            false
        };

        let last_row = matched_rows[matched_rows.len() - 1];
        let mut s_at = 0usize;
        let mut t_at = 0usize;
        let mut prev_seq = meta.min_seq.get();
        let mut prev_at = meta.earliest_at.as_millis();
        let mut m_cursor = 0usize;
        let mut best: Option<OverlayEntry> = None;

        for row in 0..=last_row {
            let seq_delta =
                zigzag_decode(decode_uvarint(&seq_col, &mut s_at).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "malformed sequence column",
                    }
                })?);
            prev_seq = prev_seq.wrapping_add(seq_delta.cast_unsigned());
            let at_delta =
                zigzag_decode(decode_uvarint(&times_col, &mut t_at).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "malformed time column",
                    }
                })?);
            prev_at = prev_at.wrapping_add(at_delta);

            if m_cursor < matched_rows.len() && matched_rows[m_cursor] == row {
                m_cursor += 1;
                let nz = NonZeroU64::new(prev_seq).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "zero sequence in block",
                })?;
                let deleted =
                    self.row_kind_is_deleted(constant_kind, const_deleted, &kinds_col, row)?;
                let entry = OverlayEntry {
                    latest_seq: Sequence::new(nz),
                    latest_at: Timestamp::from_millis(prev_at),
                    deleted,
                };
                if best.is_none_or(|b| entry.latest_seq >= b.latest_seq) {
                    best = Some(entry);
                }
            }
        }
        Ok(Some((hits, best)))
    }

    pub fn read_column(&self, meta: &BlockMeta, col: ColumnKind) -> Result<Vec<u8>, SegmentError> {
        let descs = self.read_block_header(meta)?;
        let desc = descs[col as usize];
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            return Ok(Vec::new());
        }
        let col_offset = meta.file_offset + BLOCK_HEADER_BYTES as u64 + u64::from(desc.rel_offset);
        let mut packed = vec![0u8; desc.packed_len as usize];
        read_exact_at(&self.file, col_offset, &mut packed)?;
        if crc32c::crc32c(&packed) != desc.crc32c {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column checksum mismatch",
            });
        }
        let mut out = Vec::new();
        unpack_column_into(
            desc.codec,
            &packed,
            desc.raw_len as usize,
            &self.codecs,
            &mut out,
        )?;
        Ok(out)
    }

    pub fn read_block(&self, meta: &BlockMeta) -> Result<Vec<StoredEvent>, SegmentError> {
        let mut raw_buf = Vec::new();
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        let mut out = Vec::with_capacity(meta.event_count as usize);
        self.read_block_into_with_scratch(meta, &mut raw_buf, &mut cols, &mut out)?;
        Ok(out)
    }

    pub(crate) fn decode_block_soa(&self, meta: &BlockMeta) -> Result<CachedBlock, SegmentError> {
        let mut raw_buf = Vec::new();
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        let descs = self.unpack_all_columns_into(meta, &mut raw_buf, &mut cols)?;
        let stream = self
            .dicts
            .streams
            .get(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_columns_to_soa(meta, &descs, stream, &self.dicts, &cols).ok_or_else(|| {
            SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed column data",
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn for_each_block_coalesced<E>(
        &self,
        blocks: &[BlockMeta],
        gap_bytes: u64,
        max_span_bytes: u64,
        raw_buf: &mut Vec<u8>,
        cols: &mut [Vec<u8>; COLUMN_COUNT],
        tmp: &mut Vec<StoredEvent>,
        mut visit_block: impl FnMut(&BlockMeta, &mut Vec<StoredEvent>) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        if blocks.is_empty() {
            return Ok(());
        }
        let spans = plan_coalesced_spans(blocks, gap_bytes, max_span_bytes).ok_or_else(|| {
            SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "coalesced block offset overflow",
            }
        })?;
        for span in spans {
            raw_buf.resize(span.span_len, 0);
            read_exact_at(&self.file, span.file_offset, raw_buf).map_err(SegmentError::Io)?;
            for meta in &blocks[span.start_idx..span.end_idx] {
                let rel_start = meta
                    .file_offset
                    .checked_sub(span.file_offset)
                    .and_then(|d| usize::try_from(d).ok())
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "coalesced block offset out of bounds",
                    })?;
                let rel_end = rel_start
                    .checked_add(meta.block_len as usize)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "coalesced block length overflow",
                    })?;
                let block_slice =
                    raw_buf
                        .get(rel_start..rel_end)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: self.path.clone(),
                            reason: "coalesced block slice out of bounds",
                        })?;
                let descs = self.validate_raw_block_slice(meta, block_slice)?;
                tmp.clear();
                self.decode_block_from_raw_buf(meta, &descs, block_slice, cols, tmp)?;
                if !visit_block(meta, tmp)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn read_block_into_with_scratch(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
        cols: &mut [Vec<u8>; COLUMN_COUNT],
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), SegmentError> {
        let descs = self.unpack_all_columns_into(meta, raw_buf, cols)?;
        let stream = self
            .dicts
            .streams
            .get(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(meta, &descs, stream, &self.dicts, cols, None, out).ok_or_else(
            || SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed column data",
            },
        )
    }

    fn validate_raw_block_slice(
        &self,
        meta: &BlockMeta,
        raw_slice: &[u8],
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        if raw_slice.len() < BLOCK_HEADER_BYTES {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "block shorter than header",
            });
        }
        let descs = parse_block_header(&raw_slice[..BLOCK_HEADER_BYTES]);
        let body = &raw_slice[BLOCK_HEADER_BYTES..];
        for desc in &descs {
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                continue;
            }
            let start = desc.rel_offset as usize;
            let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "column slice out of bounds",
                }
            })?;
            let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column slice out of bounds",
            })?;
            if crc32c::crc32c(packed) != desc.crc32c {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "column checksum mismatch",
                });
            }
        }
        if let Some(slot) = self.block_header_slot(meta.block_id) {
            let _ = slot.set(descs);
        }
        Ok(descs)
    }

    fn read_raw_block_into(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        raw_buf.resize(meta.block_len as usize, 0);
        read_exact_at(&self.file, meta.file_offset, raw_buf)?;
        self.validate_raw_block_slice(meta, raw_buf)
    }

    fn unpack_columns_from_body(
        &self,
        descs: &[ColumnDesc; COLUMN_COUNT],
        body: &[u8],
        cols: &mut [Vec<u8>; COLUMN_COUNT],
    ) -> Result<(), SegmentError> {
        for (idx, desc) in descs.iter().enumerate() {
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                cols[idx].clear();
                continue;
            }
            let start = desc.rel_offset as usize;
            let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "column slice out of bounds",
                }
            })?;
            let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column slice out of bounds",
            })?;
            unpack_column_into(
                desc.codec,
                packed,
                desc.raw_len as usize,
                &self.codecs,
                &mut cols[idx],
            )?;
        }
        Ok(())
    }

    fn decode_block_from_raw_buf(
        &self,
        meta: &BlockMeta,
        descs: &[ColumnDesc; COLUMN_COUNT],
        raw_buf: &[u8],
        cols: &mut [Vec<u8>; COLUMN_COUNT],
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), SegmentError> {
        self.unpack_columns_from_body(descs, &raw_buf[BLOCK_HEADER_BYTES..], cols)?;
        let stream = self
            .dicts
            .streams
            .get(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(meta, descs, stream, &self.dicts, cols, None, out).ok_or_else(
            || SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed column data",
            },
        )
    }

    fn unpack_all_columns_into(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
        cols: &mut [Vec<u8>; COLUMN_COUNT],
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        let descs = self.read_raw_block_into(meta, raw_buf)?;
        self.unpack_columns_from_body(&descs, &raw_buf[BLOCK_HEADER_BYTES..], cols)?;
        Ok(descs)
    }

    fn read_key_filter_cached(
        &self,
        cache: &[OnceLock<Box<[Bloom4096]>>],
        block_id: u32,
    ) -> Result<Bloom4096, SegmentError> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        let Some(page_ref) = self.dir.pages.get(page_idx) else {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "key filter page index out of bounds",
            });
        };
        let Some(slot) = (block_id as usize).checked_sub(page_ref.first_block as usize) else {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "key filter block slot out of bounds",
            });
        };
        if let Some(cell) = cache.get(page_idx) {
            if let Some(cached) = cell.get() {
                return cached
                    .get(slot)
                    .copied()
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "key filter slot out of bounds",
                    });
            }
            let loaded = self.read_key_filter_page(page_idx)?;
            let bloom = loaded
                .get(slot)
                .copied()
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "key filter slot out of bounds",
                })?;
            let _ = cell.set(loaded);
            return Ok(bloom);
        }
        let loaded = self.read_key_filter_page(page_idx)?;
        loaded
            .get(slot)
            .copied()
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "key filter slot out of bounds",
            })
    }

    fn cached_block_header(&self, block_id: u32) -> Option<[ColumnDesc; COLUMN_COUNT]> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        let page_ref = self.dir.pages.get(page_idx)?;
        if block_id < page_ref.first_block || block_id > page_ref.last_block {
            return None;
        }
        let offset = (block_id - page_ref.first_block) as usize;
        let slots = self.block_headers.get(page_idx)?.get()?;
        slots.get(offset)?.get().copied()
    }

    fn block_header_slot(&self, block_id: u32) -> Option<&OnceLock<[ColumnDesc; COLUMN_COUNT]>> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        let page_ref = self.dir.pages.get(page_idx)?;
        if block_id < page_ref.first_block || block_id > page_ref.last_block {
            return None;
        }
        let span = (page_ref.last_block - page_ref.first_block) as usize;
        if span >= PAGE_BLOCKS {
            return None;
        }
        let page_len = span + 1;
        let offset = (block_id - page_ref.first_block) as usize;
        let page_cell = self.block_headers.get(page_idx)?;
        let slots = page_cell.get_or_init(|| {
            (0..page_len)
                .map(|_| OnceLock::new())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        });
        slots.get(offset)
    }

    fn read_block_header(
        &self,
        meta: &BlockMeta,
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        if let Some(cached) = self.cached_block_header(meta.block_id) {
            return Ok(cached);
        }
        let mut header = [0u8; BLOCK_HEADER_BYTES];
        read_exact_at(&self.file, meta.file_offset, &mut header)?;
        let parsed = parse_block_header(&header);
        if let Some(slot) = self.block_header_slot(meta.block_id) {
            let _ = slot.set(parsed);
        }
        Ok(parsed)
    }

    fn read_page_cached(&self, page_idx: usize) -> Result<&[BlockMeta], SegmentError> {
        if let Some(cached) = self.pages_cache[page_idx].get() {
            return Ok(cached);
        }
        let section = self.dir.pages[page_idx].section;
        let bytes = read_section(&self.file, &self.path, section)?;
        let decoded = decode_block_page(&bytes).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed block index page",
        })?;
        let _ = self.pages_cache[page_idx].set(decoded.into_boxed_slice());
        Ok(self.pages_cache[page_idx]
            .get()
            .map_or(&[], |boxed| boxed.as_ref()))
    }
}

fn unpack_column_into(
    codec_id: CodecId,
    packed: &[u8],
    raw_len: usize,
    codecs: &Codecs,
    out: &mut Vec<u8>,
) -> Result<(), SegmentError> {
    if raw_len > MAX_COLUMN_RAW_BYTES {
        return Err(SegmentError::Codec(CodecError::TooLarge(raw_len)));
    }
    if codec_id == RAW_CODEC {
        if packed.len() != raw_len {
            return Err(SegmentError::Codec(CodecError::Damaged(
                "raw column length mismatch",
            )));
        }
        out.clear();
        out.extend_from_slice(packed);
        return Ok(());
    }
    if codec_id == ZSTD_CODEC {
        if zstd_decompress_tl_into(packed, raw_len, out) {
            return Ok(());
        }
        return Err(SegmentError::Codec(CodecError::Damaged("zstd column body")));
    }
    *out = codecs.decode(codec_id, packed, raw_len)?;
    Ok(())
}

fn parse_block_header(header: &[u8]) -> [ColumnDesc; COLUMN_COUNT] {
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

pub(crate) fn plan_coalesced_spans(
    blocks: &[BlockMeta],
    gap_bytes: u64,
    max_span_bytes: u64,
) -> Option<Vec<CoalescedSpan>> {
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < blocks.len() {
        let start_offset = blocks[i].file_offset;
        let mut end_offset = start_offset.checked_add(u64::from(blocks[i].block_len))?;
        let mut j = i + 1;
        while j < blocks.len() {
            let next_start = blocks[j].file_offset;
            if next_start < end_offset {
                break;
            }
            let next_end = next_start.checked_add(u64::from(blocks[j].block_len))?;
            let gap = next_start - end_offset;
            let total_span = next_end.saturating_sub(start_offset);
            if gap <= gap_bytes && total_span <= max_span_bytes {
                end_offset = next_end;
                j += 1;
            } else {
                break;
            }
        }
        let span_len = usize::try_from(end_offset - start_offset).ok()?;
        spans.push(CoalescedSpan {
            start_idx: i,
            end_idx: j,
            file_offset: start_offset,
            span_len,
        });
        i = j;
    }
    Some(spans)
}

#[allow(clippy::too_many_lines)]
fn decode_columns_to_soa(
    meta: &BlockMeta,
    descs: &[ColumnDesc; COLUMN_COUNT],
    stream: &StreamId,
    dicts: &Dictionaries,
    cols: &[Vec<u8>; COLUMN_COUNT],
) -> Option<CachedBlock> {
    let count = meta.event_count as usize;
    let constant_kind = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
    let delta_origins = descs[ColumnKind::Origins as usize].flags & FLAG_DELTA_ORIGINS != 0;

    let kinds_col = &cols[ColumnKind::Kinds as usize];
    let kinds = if constant_kind {
        if kinds_col.len() != 4 {
            return None;
        }
        let kid = u16::from_be_bytes([kinds_col[0], kinds_col[1]]) as usize;
        let version = u16::from_be_bytes([kinds_col[2], kinds_col[3]]);
        KindCol::Constant {
            kind: dicts.kinds.get(kid)?.clone(),
            version,
        }
    } else {
        if kinds_col.len() != count.checked_mul(4)? {
            return None;
        }
        let mut kind_ids = Vec::with_capacity(count);
        let mut versions = Vec::with_capacity(count);
        for chunk in kinds_col.chunks_exact(4) {
            let kid = u16::from_be_bytes([chunk[0], chunk[1]]);
            if usize::from(kid) >= dicts.kinds.len() {
                return None;
            }
            let ver = u16::from_be_bytes([chunk[2], chunk[3]]);
            kind_ids.push(kid);
            versions.push(ver);
        }
        KindCol::Dense {
            kinds: kind_ids.into_boxed_slice(),
            versions: versions.into_boxed_slice(),
            dict: Arc::clone(&dicts.kinds),
        }
    };

    let raw_parents = decode_sparse_parents(&cols[ColumnKind::Parents as usize])?;
    let mut parents = Vec::with_capacity(raw_parents.len());
    for (row, nid, seq) in raw_parents {
        if usize::from(row) >= count {
            return None;
        }
        let node = *dicts.nodes.get(usize::from(nid))?;
        let sequence = Sequence::new(NonZeroU64::new(seq)?);
        parents.push((row, Origin { node, sequence }));
    }
    if !parents.is_sorted_by_key(|&(row, _)| row) {
        parents.sort_unstable_by_key(|&(row, _)| row);
    }

    let raw_dedups = decode_sparse_dedups(&cols[ColumnKind::DedupKeys as usize])?;
    let mut dedups = Vec::with_capacity(raw_dedups.len());
    for (row, key_bytes) in raw_dedups {
        if usize::from(row) >= count {
            return None;
        }
        dedups.push((row, DedupKey::from(key_bytes)));
    }
    if !dedups.is_sorted_by_key(|&(row, _)| row) {
        dedups.sort_unstable_by_key(|&(row, _)| row);
    }

    let seq_col = &cols[ColumnKind::Sequences as usize];
    let times_col = &cols[ColumnKind::Times as usize];
    let ing_col = &cols[ColumnKind::IngestedTimes as usize];
    let keys_col = &cols[ColumnKind::Keys as usize];
    let orig_col = &cols[ColumnKind::Origins as usize];
    let cuts_col = &cols[ColumnKind::Cuts as usize];
    let text_col = &cols[ColumnKind::Text as usize];
    let rest_col = &cols[ColumnKind::Rest as usize];

    let mut sequences = Vec::with_capacity(count);
    let mut times = Vec::with_capacity(count);
    let mut ingested_times = Vec::with_capacity(count);
    let mut key_offsets = Vec::with_capacity(count + 1);
    key_offsets.push(0u32);
    let mut key_arena = Vec::with_capacity(keys_col.len());
    let mut payload_offsets = Vec::with_capacity(count + 1);
    payload_offsets.push(0u32);
    let mut payload_slab = Vec::with_capacity(text_col.len().saturating_add(rest_col.len()));

    let (delta_node, mut o_at) = if delta_origins {
        if orig_col.len() < 2 {
            return None;
        }
        let nid = u16::from_be_bytes([orig_col[0], orig_col[1]]) as usize;
        (Some(*dicts.nodes.get(nid)?), 2usize)
    } else {
        (None, 0usize)
    };
    let mut uniform_origin_seqs = if delta_node.is_some() {
        Vec::with_capacity(count)
    } else {
        Vec::new()
    };
    let mut sparse_origins: Vec<(u16, Origin)> = Vec::new();

    let (mut s_at, mut t_at, mut i_at, mut key_at) = (0usize, 0usize, 0usize, 0usize);
    let (mut c_at, mut txt_at, mut rst_at) = (0usize, 0usize, 0usize);
    let (mut prev_seq, mut prev_at, mut prev_ing, mut origin_seq_acc) = (
        meta.min_seq.get(),
        meta.earliest_at.as_millis(),
        meta.earliest_ingested_at.as_millis(),
        0u64,
    );

    for row in 0..count {
        let seq_delta = zigzag_decode(decode_uvarint(seq_col, &mut s_at)?);
        prev_seq = prev_seq.wrapping_add(seq_delta.cast_unsigned());
        let _ = NonZeroU64::new(prev_seq)?;
        sequences.push(prev_seq);

        let at_delta = zigzag_decode(decode_uvarint(times_col, &mut t_at)?);
        prev_at = prev_at.wrapping_add(at_delta);
        times.push(prev_at);

        let ing_delta = zigzag_decode(decode_uvarint(ing_col, &mut i_at)?);
        prev_ing = prev_ing.wrapping_add(ing_delta);
        ingested_times.push(prev_ing);

        if delta_node.is_some() {
            let odelta = zigzag_decode(decode_uvarint(orig_col, &mut o_at)?);
            origin_seq_acc = origin_seq_acc.wrapping_add(odelta.cast_unsigned());
            let _ = NonZeroU64::new(origin_seq_acc)?;
            uniform_origin_seqs.push(origin_seq_acc);
        } else {
            let tag = *orig_col.get(o_at)?;
            o_at += 1;
            if tag == 1 {
                let nid =
                    u16::from_be_bytes(take(orig_col, &mut o_at, 2)?.try_into().ok()?) as usize;
                let oseq = decode_uvarint(orig_col, &mut o_at)?;
                let node = *dicts.nodes.get(nid)?;
                let sequence = Sequence::new(NonZeroU64::new(oseq)?);
                let row_u16 = u16::try_from(row).ok()?;
                sparse_origins.push((row_u16, Origin { node, sequence }));
            } else if tag != 0 {
                return None;
            }
        }

        let key_len = usize::try_from(decode_uvarint(keys_col, &mut key_at)?).ok()?;
        if key_len > 0 {
            let slice = take(keys_col, &mut key_at, key_len)?;
            let text = std::str::from_utf8(slice).ok()?;
            let _ = Key::try_from(text).ok()?;
            key_arena.extend_from_slice(slice);
        }
        key_offsets.push(u32::try_from(key_arena.len()).ok()?);

        let total = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
        let spans = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
        let p_start = payload_slab.len();
        for _ in 0..spans {
            let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
            let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
            payload_slab.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
            payload_slab.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
        }
        let rem = total.checked_sub(payload_slab.len() - p_start)?;
        payload_slab.extend_from_slice(take(rest_col, &mut rst_at, rem)?);
        payload_offsets.push(u32::try_from(payload_slab.len()).ok()?);
    }

    if s_at != seq_col.len()
        || t_at != times_col.len()
        || i_at != ing_col.len()
        || key_at != keys_col.len()
        || o_at != orig_col.len()
        || c_at != cuts_col.len()
        || txt_at != text_col.len()
        || rst_at != rest_col.len()
    {
        return None;
    }
    if key_offsets.last().copied() != u32::try_from(key_arena.len()).ok()
        || payload_offsets.last().copied() != u32::try_from(payload_slab.len()).ok()
    {
        return None;
    }

    let origins = if let Some(node) = delta_node {
        OriginCol::UniformNode {
            node,
            seqs: uniform_origin_seqs.into_boxed_slice(),
        }
    } else if sparse_origins.is_empty() {
        OriginCol::None
    } else {
        OriginCol::Sparse {
            rows: sparse_origins.into_boxed_slice(),
        }
    };

    Some(CachedBlock {
        stream: stream.clone(),
        len: meta.event_count,
        sequences: sequences.into_boxed_slice(),
        times: times.into_boxed_slice(),
        ingested_times: ingested_times.into_boxed_slice(),
        kinds,
        origins,
        parents: parents.into_boxed_slice(),
        dedups: dedups.into_boxed_slice(),
        key_offsets: key_offsets.into_boxed_slice(),
        key_arena: key_arena.into_boxed_slice(),
        payload_slab: Arc::from(payload_slab),
        payload_offsets: payload_offsets.into_boxed_slice(),
        key_hashes: OnceLock::new(),
    })
}

#[allow(clippy::too_many_lines)]
fn decode_block_columns_into(
    meta: &BlockMeta,
    descs: &[ColumnDesc; COLUMN_COUNT],
    stream: &StreamId,
    dicts: &Dictionaries,
    cols: &[Vec<u8>; COLUMN_COUNT],
    wanted_rows: Option<&[usize]>,
    out: &mut Vec<StoredEvent>,
) -> Option<()> {
    let count = meta.event_count as usize;
    let constant_kind = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
    let delta_origins = descs[ColumnKind::Origins as usize].flags & FLAG_DELTA_ORIGINS != 0;

    let const_kv = if constant_kind {
        let kb = &cols[ColumnKind::Kinds as usize];
        if kb.len() != 4 {
            return None;
        }
        let kid = u16::from_be_bytes([kb[0], kb[1]]) as usize;
        let ver = u16::from_be_bytes([kb[2], kb[3]]);
        Some((dicts.kinds.get(kid)?.clone(), ver))
    } else {
        None
    };

    let delta_node = if delta_origins {
        let ob = &cols[ColumnKind::Origins as usize];
        if ob.len() < 2 {
            return None;
        }
        let nid = u16::from_be_bytes([ob[0], ob[1]]) as usize;
        Some(*dicts.nodes.get(nid)?)
    } else {
        None
    };

    let parents = decode_sparse_parents(&cols[ColumnKind::Parents as usize])?;
    let dedups = decode_sparse_dedups(&cols[ColumnKind::DedupKeys as usize])?;
    let mut p_cursor = 0usize;
    let mut d_cursor = 0usize;

    let seq_col = &cols[ColumnKind::Sequences as usize];
    let kinds_col = &cols[ColumnKind::Kinds as usize];
    let times_col = &cols[ColumnKind::Times as usize];
    let ing_col = &cols[ColumnKind::IngestedTimes as usize];
    let keys_col = &cols[ColumnKind::Keys as usize];
    let orig_col = &cols[ColumnKind::Origins as usize];
    let cuts_col = &cols[ColumnKind::Cuts as usize];
    let text_col = &cols[ColumnKind::Text as usize];
    let rest_col = &cols[ColumnKind::Rest as usize];

    let (mut s_at, mut k_at, mut t_at, mut i_at, mut key_at, mut o_at) = (
        0usize,
        0usize,
        0usize,
        0usize,
        0usize,
        if delta_origins { 2 } else { 0 },
    );
    let (mut c_at, mut txt_at, mut rst_at) = (0usize, 0usize, 0usize);
    let (mut prev_seq, mut prev_at, mut prev_ing, mut origin_seq_acc) = (
        meta.min_seq.get(),
        meta.earliest_at.as_millis(),
        meta.earliest_ingested_at.as_millis(),
        0u64,
    );

    let reserve_n = wanted_rows.map_or(count, <[usize]>::len);
    out.reserve(reserve_n);
    let mut slab = Vec::with_capacity(if wanted_rows.is_some() {
        reserve_n * 128
    } else {
        text_col.len() + rest_col.len()
    });
    let mut slab_slots: Vec<(usize, usize, usize)> = Vec::new();
    let mut w_cursor = 0usize;
    let last_wanted = wanted_rows.and_then(|rows| rows.last().copied());

    for row in 0..count {
        if let Some(limit_row) = last_wanted
            && row > limit_row
        {
            break;
        }
        let seq_delta = zigzag_decode(decode_uvarint(seq_col, &mut s_at)?);
        prev_seq = prev_seq.wrapping_add(seq_delta.cast_unsigned());
        let sequence = Sequence::new(NonZeroU64::new(prev_seq)?);

        let at_delta = zigzag_decode(decode_uvarint(times_col, &mut t_at)?);
        prev_at = prev_at.wrapping_add(at_delta);

        let ing_delta = zigzag_decode(decode_uvarint(ing_col, &mut i_at)?);
        prev_ing = prev_ing.wrapping_add(ing_delta);

        let origin = if let Some(node) = delta_node {
            let odelta = zigzag_decode(decode_uvarint(orig_col, &mut o_at)?);
            origin_seq_acc = origin_seq_acc.wrapping_add(odelta.cast_unsigned());
            Some(Origin {
                node,
                sequence: Sequence::new(NonZeroU64::new(origin_seq_acc)?),
            })
        } else {
            let tag = *orig_col.get(o_at)?;
            o_at += 1;
            if tag == 0 {
                None
            } else if tag == 1 {
                let nid =
                    u16::from_be_bytes(take(orig_col, &mut o_at, 2)?.try_into().ok()?) as usize;
                let oseq = decode_uvarint(orig_col, &mut o_at)?;
                Some(Origin {
                    node: *dicts.nodes.get(nid)?,
                    sequence: Sequence::new(NonZeroU64::new(oseq)?),
                })
            } else {
                return None;
            }
        };

        let key_len = usize::try_from(decode_uvarint(keys_col, &mut key_at)?).ok()?;
        let key_slice = if key_len == 0 {
            None
        } else {
            Some(take(keys_col, &mut key_at, key_len)?)
        };

        let total = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
        let spans = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;

        let keep = if let Some(wanted) = wanted_rows {
            while w_cursor < wanted.len() && wanted[w_cursor] < row {
                w_cursor += 1;
            }
            w_cursor < wanted.len() && wanted[w_cursor] == row
        } else {
            true
        };

        if !keep {
            if !constant_kind {
                k_at = k_at.checked_add(4)?;
                if k_at > kinds_col.len() {
                    return None;
                }
            }
            let mut consumed = 0usize;
            for _ in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                rst_at = rst_at.checked_add(gap)?;
                txt_at = txt_at.checked_add(tlen)?;
                consumed = consumed.checked_add(gap)?.checked_add(tlen)?;
            }
            let rem = total.checked_sub(consumed)?;
            rst_at = rst_at.checked_add(rem)?;
            if rst_at > rest_col.len() || txt_at > text_col.len() {
                return None;
            }
            continue;
        }

        let (kind, version) = if let Some((k, v)) = &const_kv {
            (k.clone(), *v)
        } else {
            let kid = u16::from_be_bytes(take(kinds_col, &mut k_at, 2)?.try_into().ok()?) as usize;
            let ver = u16::from_be_bytes(take(kinds_col, &mut k_at, 2)?.try_into().ok()?);
            (dicts.kinds.get(kid)?.clone(), ver)
        };

        let key = if let Some(bytes) = key_slice {
            Some(Key::try_from(std::str::from_utf8(bytes).ok()?).ok()?)
        } else {
            None
        };

        while p_cursor < parents.len() && usize::from(parents[p_cursor].0) < row {
            p_cursor += 1;
        }
        let parent = if p_cursor < parents.len() && usize::from(parents[p_cursor].0) == row {
            let (_, nid, seq) = parents[p_cursor];
            p_cursor += 1;
            Some(Origin {
                node: *dicts.nodes.get(usize::from(nid))?,
                sequence: Sequence::new(NonZeroU64::new(seq)?),
            })
        } else {
            None
        };

        while d_cursor < dedups.len() && usize::from(dedups[d_cursor].0) < row {
            d_cursor += 1;
        }
        let dedup_key = if d_cursor < dedups.len() && usize::from(dedups[d_cursor].0) == row {
            let (_, raw_dk) = dedups[d_cursor];
            d_cursor += 1;
            Some(DedupKey::from(raw_dk))
        } else {
            None
        };

        let out_idx = out.len();
        let payload = if total <= SLAB_PAYLOAD_MAX {
            let s_start = slab.len();
            for _ in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                slab.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
                slab.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
            }
            let rem = total.checked_sub(slab.len() - s_start)?;
            slab.extend_from_slice(take(rest_col, &mut rst_at, rem)?);
            slab_slots.push((out_idx, s_start, total));
            Payload::default()
        } else {
            let mut buf = Vec::with_capacity(total);
            for _ in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                buf.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
                buf.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
            }
            let rem = total.checked_sub(buf.len())?;
            buf.extend_from_slice(take(rest_col, &mut rst_at, rem)?);
            Payload::from(buf)
        };

        out.push(StoredEvent {
            sequence,
            event: Event {
                source: stream.source.clone(),
                kind,
                version,
                stream: stream.stream.clone(),
                key,
                at: Timestamp::from_millis(prev_at),
                ingested_at: Timestamp::from_millis(prev_ing),
                origin,
                parent,
                dedup_key,
                payload,
            },
        });
    }

    if !slab_slots.is_empty() {
        let shared: Arc<[u8]> = Arc::from(slab);
        for (idx, s_start, plen) in slab_slots {
            out[idx].event.payload =
                Payload::from_shared_slice(Arc::clone(&shared), s_start, plen)?;
        }
    }
    if wanted_rows.is_none()
        && (s_at != seq_col.len()
            || t_at != times_col.len()
            || i_at != ing_col.len()
            || key_at != keys_col.len()
            || o_at != orig_col.len()
            || c_at != cuts_col.len()
            || txt_at != text_col.len()
            || rst_at != rest_col.len())
    {
        return None;
    }
    Some(())
}

fn encode_sparse_parents(items: &[(u16, u16, u64)]) -> Vec<u8> {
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

fn decode_sparse_parents(bytes: &[u8]) -> Option<Vec<(u16, u16, u64)>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut at = 0;
    let count = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let nid = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let seq = decode_uvarint(bytes, &mut at)?;
        out.push((row, nid, seq));
    }
    (at == bytes.len()).then_some(out)
}

fn encode_sparse_dedups(items: &[(u16, [u8; 16])]) -> Vec<u8> {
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

fn decode_sparse_dedups(bytes: &[u8]) -> Option<Vec<(u16, [u8; 16])>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut at = 0;
    let count = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let key: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        out.push((row, key));
    }
    (at == bytes.len()).then_some(out)
}

fn encode_dicts(dicts: &WriteDicts) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uvarint(dicts.streams.len() as u64, &mut out);
    for sid in &dicts.streams {
        write_str(&mut out, sid.source.as_ref());
        write_str(&mut out, sid.stream.as_ref());
    }
    encode_uvarint(dicts.kinds.len() as u64, &mut out);
    for kind in &dicts.kinds {
        write_str(&mut out, kind.as_ref());
    }
    encode_uvarint(dicts.nodes.len() as u64, &mut out);
    for node in &dicts.nodes {
        out.extend_from_slice(node.as_bytes());
    }
    out
}

fn decode_dicts(bytes: &[u8]) -> Option<Dictionaries> {
    let mut at = 0;
    let scount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut streams = Vec::with_capacity(scount);
    let mut stream_lookup = if scount > 64 {
        Some(HashMap::with_capacity_and_hasher(scount, FastBuildHasher))
    } else {
        None
    };
    for idx in 0..scount {
        let source = InstanceName::try_from(read_str(bytes, &mut at)?).ok()?;
        let stream = Stream::try_from(read_str(bytes, &mut at)?).ok()?;
        let sid = StreamId { source, stream };
        if let Some(map) = stream_lookup.as_mut() {
            map.insert(sid.clone(), u32::try_from(idx).ok()?);
        }
        streams.push(sid);
    }
    let kcount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut kinds = Vec::with_capacity(kcount);
    for _ in 0..kcount {
        kinds.push(Kind::try_from(read_str(bytes, &mut at)?).ok()?);
    }
    let ncount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut nodes = Vec::with_capacity(ncount);
    for _ in 0..ncount {
        let raw: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        nodes.push(NodeId::from(raw));
    }
    (at == bytes.len()).then_some(Dictionaries {
        streams: streams.into_boxed_slice(),
        stream_lookup,
        kinds: Arc::from(kinds),
        nodes: nodes.into_boxed_slice(),
    })
}

fn encode_block_page(blocks: &[BlockMeta]) -> Vec<u8> {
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

fn decode_block_page(bytes: &[u8]) -> Option<Vec<BlockMeta>> {
    let mut at = 0;
    let count = read_u32(bytes, &mut at)? as usize;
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

fn encode_overlays(entries: &[(u32, Key, OverlayEntry)]) -> Vec<u8> {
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

fn find_overlay_in_raw(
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

fn decode_overlays_grouped(bytes: &[u8]) -> Option<ReaderOverlaysMap> {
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

fn encode_label_filter<T: AsRef<str>>(filter: &LabelFilter<T>, out: &mut Vec<u8>) {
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

fn decode_label_filter<T, E>(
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

fn build_kinds_label_filter(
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

fn build_sources_label_filter(streams: &[StreamId]) -> LabelFilter<InstanceName> {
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

fn build_fuse8_from_sorted(
    sorted: Option<&SortedPostingBuckets>,
    min_keys: usize,
) -> Option<Fuse8> {
    let sorted = sorted?;
    match sorted {
        SortedPostingBuckets::Single(bucket) => {
            if bucket.keys.len() <= min_keys {
                return None;
            }
            Fuse8::build(&bucket.keys)
        }
        SortedPostingBuckets::Partitioned(buckets) => {
            let total: usize = buckets.iter().map(|b| b.keys.len()).sum();
            if total <= min_keys {
                return None;
            }
            let mut keys = Vec::with_capacity(total);
            for bucket in buckets.iter() {
                keys.extend_from_slice(&bucket.keys);
            }
            Fuse8::build(&keys)
        }
    }
}

fn encode_directory(dir: &Directory, filter_bytes: &[u8]) -> Vec<u8> {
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
    let flen = u32::try_from(filter_bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&flen.to_be_bytes());
    out.extend_from_slice(filter_bytes);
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

fn decode_directory(bytes: &[u8]) -> Option<Directory> {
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
    let flen = read_u32(bytes, &mut at)? as usize;
    let filter = SegmentFilter::decode(take(bytes, &mut at, flen)?)?;
    let dicts = decode_section_ref(bytes, &mut at)?;
    let overlays = decode_section_ref(bytes, &mut at)?;
    let fts = decode_section_ref(bytes, &mut at)?;
    let senders = decode_section_ref(bytes, &mut at)?;
    let parents = decode_section_ref(bytes, &mut at)?;
    let seq_map = decode_section_ref(bytes, &mut at)?;
    let ingested_index = decode_section_ref(bytes, &mut at)?;
    let pcount = read_u32(bytes, &mut at)? as usize;
    let mut pages = Vec::with_capacity(pcount);
    for _ in 0..pcount {
        let first_stream = read_u32(bytes, &mut at)?;
        let last_stream = read_u32(bytes, &mut at)?;
        let first_block = read_u32(bytes, &mut at)?;
        let last_block = read_u32(bytes, &mut at)?;
        let section = decode_section_ref(bytes, &mut at)?;
        let key_filters = decode_section_ref(bytes, &mut at)?;
        pages.push(IndexPageRef {
            first_stream,
            last_stream,
            first_block,
            last_block,
            section,
            key_filters,
        });
    }
    (at == bytes.len()).then_some(Directory {
        event_count,
        block_count,
        row_bits,
        trailer_flags: 0,
        min_seq,
        max_seq,
        earliest_at,
        latest_at,
        earliest_ingested_at,
        latest_ingested_at,
        filter,
        pages,
        dicts,
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
    })
}

fn encode_section_ref(section: SectionRef, out: &mut Vec<u8>) {
    out.extend_from_slice(&section.offset.to_be_bytes());
    out.extend_from_slice(&section.len.to_be_bytes());
    out.extend_from_slice(&section.crc32c.to_be_bytes());
}

fn decode_section_ref(bytes: &[u8], at: &mut usize) -> Option<SectionRef> {
    Some(SectionRef {
        offset: read_u64(bytes, at)?,
        len: read_u32(bytes, at)?,
        crc32c: read_u32(bytes, at)?,
    })
}

fn compress_section(raw: &[u8], level: i32) -> Vec<u8> {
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

fn decompress_section(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() < 5 {
        return None;
    }
    let mode = bytes[0];
    let raw_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    let body = &bytes[5..];
    match mode {
        0 => (body.len() == raw_len).then(|| body.to_vec()),
        1 => zstd_decompress_tl(body, raw_len),
        _ => None,
    }
}

fn slice_in_tail(section: SectionRef, tail_start: u64, tail_buf: &[u8]) -> Option<&[u8]> {
    if section.len == 0 {
        return Some(&[]);
    }
    let rel = usize::try_from(section.offset.checked_sub(tail_start)?).ok()?;
    let end = rel.checked_add(section.len as usize)?;
    tail_buf.get(rel..end)
}

fn read_section_cow_from_tail<'a>(
    file: &File,
    path: &Path,
    section: SectionRef,
    tail_start: u64,
    tail_buf: &'a [u8],
) -> Result<Cow<'a, [u8]>, SegmentError> {
    if let Some(slice) = slice_in_tail(section, tail_start, tail_buf) {
        if crc32c::crc32c(slice) != section.crc32c {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "section checksum mismatch",
            });
        }
        return Ok(Cow::Borrowed(slice));
    }
    Ok(Cow::Owned(read_section(file, path, section)?))
}

fn read_section(file: &File, path: &Path, section: SectionRef) -> Result<Vec<u8>, SegmentError> {
    if section.len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; section.len as usize];
    read_exact_at(file, section.offset, &mut buf)?;
    if crc32c::crc32c(&buf) != section.crc32c {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "section checksum mismatch",
        });
    }
    Ok(buf)
}

fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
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

fn temp_path_for(path: &Path) -> PathBuf {
    let mut name = path.file_name().map_or_else(
        || "segment".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    name.push_str(".tmp");
    path.with_file_name(name)
}

fn write_str(out: &mut Vec<u8>, text: &str) {
    encode_uvarint(text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn read_str<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    std::str::from_utf8(take(bytes, at, len)?).ok()
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(len)?;
    let slice = bytes.get(*at..end)?;
    *at = end;
    Some(slice)
}

fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    Some(u32::from_be_bytes(take(bytes, at, 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    Some(u64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}

fn read_i64(bytes: &[u8], at: &mut usize) -> Option<i64> {
    Some(i64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use super::*;

    #[derive(Clone, Copy)]
    struct EventSpec<'a> {
        source: &'a str,
        stream: &'a str,
        kind: &'a str,
        key: Option<&'a str>,
        at_ms: i64,
        node_tag: &'a [u8],
        origin_seq: u64,
        parent: Option<Origin>,
        body: &'a str,
    }

    fn mk_event(spec: EventSpec<'_>) -> Event {
        Event {
            source: InstanceName::try_from(spec.source).unwrap(),
            kind: Kind::try_from(spec.kind).unwrap(),
            version: 1,
            stream: Stream::try_from(spec.stream).unwrap(),
            key: spec.key.map(|k| Key::try_from(k).unwrap()),
            at: Timestamp::from_millis(spec.at_ms),
            ingested_at: Timestamp::from_millis(spec.at_ms + 50),
            origin: Some(Origin {
                node: NodeId::from_public_key(spec.node_tag),
                sequence: Sequence::new(NonZeroU64::new(spec.origin_seq.max(1)).unwrap()),
            }),
            parent: spec.parent,
            dedup_key: None,
            payload: Payload::from(spec.body.as_bytes()),
        }
    }

    fn sort_stored_events(events: &mut [StoredEvent]) {
        events.sort_by(|a, b| {
            a.event
                .source
                .cmp(&b.event.source)
                .then_with(|| a.event.stream.cmp(&b.event.stream))
                .then_with(|| a.event.at.cmp(&b.event.at))
                .then_with(|| a.sequence.cmp(&b.sequence))
        });
    }

    fn assert_readers_match(r_chunks: &SegmentReader, r_ref: &SegmentReader) {
        assert_eq!(r_chunks.streams(), r_ref.streams());
        let b_chunks = r_chunks.all_blocks().unwrap();
        let b_ref = r_ref.all_blocks().unwrap();
        assert_eq!(b_chunks.len(), b_ref.len());
        for (mc, mr) in b_chunks.iter().zip(b_ref.iter()) {
            assert_eq!(mc.stream_idx, mr.stream_idx);
            assert_eq!(mc.event_count, mr.event_count);
            assert_eq!(mc.min_seq, mr.min_seq);
            assert_eq!(mc.max_seq, mr.max_seq);
            assert_eq!(mc.earliest_at, mr.earliest_at);
            assert_eq!(mc.latest_at, mr.latest_at);
            assert_eq!(mc.seq_sorted, mr.seq_sorted);
            assert_eq!(mc.has_parents, mr.has_parents);
            assert_eq!(
                r_chunks.read_block(mc).unwrap(),
                r_ref.read_block(mr).unwrap()
            );
        }
    }

    fn build_reference_overlays_section(
        reader: &SegmentReader,
        events: &[StoredEvent],
        zstd_level: i32,
    ) -> Vec<u8> {
        let mut ref_counts: BTreeMap<(u32, String), (u32, OverlayEntry)> = BTreeMap::new();
        for stored in events {
            let sid = StreamId::of(&stored.event);
            let sidx = reader.stream_index(&sid).unwrap();
            let Some(key) = &stored.event.key else {
                continue;
            };
            let deleted = stored.event.kind.as_ref().ends_with("deleted");
            ref_counts
                .entry((sidx, key.as_ref().to_owned()))
                .and_modify(|(c, e)| {
                    *c = c.saturating_add(1);
                    if stored.sequence >= e.latest_seq {
                        e.latest_seq = stored.sequence;
                        e.latest_at = stored.event.at;
                        e.deleted = deleted;
                    }
                })
                .or_insert((
                    1,
                    OverlayEntry {
                        latest_seq: stored.sequence,
                        latest_at: stored.event.at,
                        deleted,
                    },
                ));
        }
        let ref_filtered: BTreeMap<(u32, String), OverlayEntry> = ref_counts
            .into_iter()
            .filter(|(_, (c, e))| *c > 1 || e.deleted)
            .map(|(k, (_, e))| (k, e))
            .collect();
        compress_section(&legacy_encode_overlays_btreemap(&ref_filtered), zstd_level)
    }

    fn legacy_encode_overlays_btreemap(map: &BTreeMap<(u32, String), OverlayEntry>) -> Vec<u8> {
        if map.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        encode_uvarint(map.len() as u64, &mut out);
        for ((stream_idx, key), entry) in map {
            out.extend_from_slice(&stream_idx.to_be_bytes());
            write_str(&mut out, key);
            out.extend_from_slice(&entry.latest_seq.get().to_be_bytes());
            out.extend_from_slice(&entry.latest_at.as_millis().to_be_bytes());
            out.push(u8::from(entry.deleted));
        }
        out
    }

    #[test]
    fn write_segment_from_wal_chunks_matches_write_segment_bit_for_bit_on_canonical_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };

        let streams = ["zebra", "alpha", "middle", "beta", "gamma"];
        let mut chunks = Vec::with_capacity(15);
        let mut flat_stored = Vec::new();
        let mut next_seq = 1u64;

        for c in 0..15usize {
            let first_seq = Sequence::new(NonZeroU64::new(next_seq).unwrap());
            let mut batch = Vec::new();
            for j in 0..12usize {
                let s = streams[(c * 3 + j) % streams.len()];
                let at_ms = if j % 4 == 0 {
                    1_700_000_005_000
                } else {
                    1_700_000_000_000 + i64::try_from((14 - c) * 1000 + (11 - j) * 7).unwrap()
                };
                let key = match j % 5 {
                    0 => Some("dup-key".to_owned()),
                    1 => Some(format!("u-{c}-{j}")),
                    2 => Some("long_heap_key_over_22_bytes_for_test".to_owned()),
                    _ => None,
                };
                let body = format!("payload chunk={c} row={j} stream={s}");
                let ev = mk_event(EventSpec {
                    source: "src",
                    stream: s,
                    kind: "post",
                    key: key.as_deref(),
                    at_ms,
                    node_tag: b"node-a",
                    origin_seq: next_seq,
                    parent: None,
                    body: &body,
                });
                flat_stored.push(StoredEvent {
                    sequence: Sequence::new(NonZeroU64::new(next_seq).unwrap()),
                    event: ev.clone(),
                });
                batch.push(ev);
                next_seq += 1;
            }
            chunks.push(WalChunk {
                first_seq,
                events: Arc::new(batch),
            });
        }

        let frozen = Arc::new(WalFrozen {
            total_events: flat_stored.len(),
            chunks,
        });
        let mut sorted_stored = flat_stored;
        sort_stored_events(&mut sorted_stored);

        let path_chunks = dir.path().join("chunks.eblk");
        let path_ref = dir.path().join("ref.eblk");
        let owned_opts = Arc::new(OwnedWriteOptions::from_borrowed(&opts));
        let sum_chunks =
            write_segment_from_wal_chunks(&path_chunks, frozen, &owned_opts, 4).unwrap();
        let sum_ref = write_segment(&path_ref, sorted_stored, &opts).unwrap();

        assert_eq!(sum_chunks.sha256, sum_ref.sha256);
        assert_eq!(sum_chunks.size_bytes, sum_ref.size_bytes);
        assert_eq!(
            fs::read(&path_chunks).unwrap(),
            fs::read(&path_ref).unwrap()
        );
    }

    #[test]
    fn write_segment_from_wal_chunks_matches_write_segment_on_multi_kind_multi_node() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 8,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };

        let streams = ["s3", "s1", "s4", "s2"];
        let kinds = ["post", "edit", "post.deleted"];
        let nodes: [&[u8]; 3] = [b"n0", b"n1", b"n2"];
        let mut chunks = Vec::with_capacity(15);
        let mut flat_stored = Vec::new();

        for c in 0..15usize {
            let chunk_seq_base = u64::try_from((14 - c) * 20 + 1).unwrap();
            let first_seq = Sequence::new(NonZeroU64::new(chunk_seq_base).unwrap());
            let mut batch = Vec::new();
            for j in 0..9usize {
                let s = streams[(c + j * 2) % streams.len()];
                let k = kinds[(c * 5 + j) % kinds.len()];
                let node = nodes[(c + j) % nodes.len()];
                let seq_num = chunk_seq_base + u64::try_from(j).unwrap();
                let at_ms = 1_700_000_000_000 + i64::try_from((j % 3) * 100).unwrap();
                let parent = if j % 4 == 0 {
                    Some(Origin {
                        node: NodeId::from_public_key(nodes[(j + 1) % nodes.len()]),
                        sequence: Sequence::FIRST,
                    })
                } else {
                    None
                };
                let key = match j % 4 {
                    0 => Some("shared-k".to_owned()),
                    1 => Some(format!("del-{c}")),
                    2 => Some(format!("uniq-{c}-{j}")),
                    _ => None,
                };
                let body = format!("multi kind={k} c={c} j={j}");
                let ev = mk_event(EventSpec {
                    source: if c % 2 == 0 { "src_a" } else { "src_b" },
                    stream: s,
                    kind: k,
                    key: key.as_deref(),
                    at_ms,
                    node_tag: node,
                    origin_seq: seq_num,
                    parent,
                    body: &body,
                });
                flat_stored.push(StoredEvent {
                    sequence: Sequence::new(NonZeroU64::new(seq_num).unwrap()),
                    event: ev.clone(),
                });
                batch.push(ev);
            }
            chunks.push(WalChunk {
                first_seq,
                events: Arc::new(batch),
            });
        }

        let frozen = Arc::new(WalFrozen {
            total_events: flat_stored.len(),
            chunks,
        });
        let mut sorted_stored = flat_stored;
        sort_stored_events(&mut sorted_stored);

        let path_chunks = dir.path().join("multi_chunks.eblk");
        let path_ref = dir.path().join("multi_ref.eblk");
        let owned_opts = Arc::new(OwnedWriteOptions::from_borrowed(&opts));
        let sum_chunks =
            write_segment_from_wal_chunks(&path_chunks, frozen, &owned_opts, 4).unwrap();
        let sum_ref = write_segment(&path_ref, sorted_stored, &opts).unwrap();
        assert_eq!(sum_chunks.event_count, sum_ref.event_count);
        assert_eq!(sum_chunks.block_count, sum_ref.block_count);
        assert_eq!(sum_chunks.min_seq, sum_ref.min_seq);
        assert_eq!(sum_chunks.max_seq, sum_ref.max_seq);

        let r_chunks = SegmentReader::open(&path_chunks, Arc::clone(&codecs)).unwrap();
        let r_ref = SegmentReader::open(&path_ref, Arc::clone(&codecs)).unwrap();
        assert_readers_match(&r_chunks, &r_ref);

        for sid in r_ref.streams() {
            for k in ["shared-k", "del-0", "del-1", "uniq-0-2"] {
                let key = Key::try_from(k).unwrap();
                assert_eq!(
                    r_chunks.overlay_for(sid, &key).unwrap(),
                    r_ref.overlay_for(sid, &key).unwrap()
                );
            }
        }
    }

    fn assert_overlay_eq(
        reader: &SegmentReader,
        sid: &StreamId,
        key: &str,
        expected_at_ms: i64,
        expected_deleted: bool,
    ) {
        let entry = reader
            .overlay_for(sid, &Key::try_from(key).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(entry.latest_at, Timestamp::from_millis(expected_at_ms));
        assert_eq!(entry.deleted, expected_deleted);
    }

    #[test]
    fn stream_scoped_overlay_accumulator_matches_btreemap_reference_bit_for_bit() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 256,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };

        let mut events = Vec::new();
        let mut seq = 1u64;
        let mut push_ev = |stream: &str, kind: &str, key: Option<&str>, at_ms: i64| {
            let s = Sequence::new(NonZeroU64::new(seq).unwrap());
            events.push(StoredEvent {
                sequence: s,
                event: mk_event(EventSpec {
                    source: "src",
                    stream,
                    kind,
                    key,
                    at_ms,
                    node_tag: b"n",
                    origin_seq: seq,
                    parent: None,
                    body: "body",
                }),
            });
            seq += 1;
        };

        push_ev("a_single", "post", Some("k_unique"), 1_000);
        push_ev("a_single", "post", Some("k_dup"), 1_100);
        push_ev("a_single", "post", Some("k_dup"), 1_200);
        push_ev("a_single", "post.deleted", Some("k_del_once"), 1_300);

        let long_key = "long_heap_allocated_overlay_key_0123456789";
        for i in 0..700i64 {
            let (kind, key): (&str, Option<String>) = match i {
                5 | 550 => ("post", Some("k_cross_block".to_owned())),
                12 => ("post.deleted", Some("k_block0_deleted".to_owned())),
                20 | 650 => ("post", Some(long_key.to_owned())),
                300 => ("post", Some("k_unique_mid".to_owned())),
                _ => ("post", Some(format!("row-{i}"))),
            };
            push_ev("b_multi", kind, key.as_deref(), 2_000 + i);
        }

        let path = dir.path().join("overlays.eblk");
        write_segment(&path, events.clone(), &opts).unwrap();
        let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();

        let single_sid = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("a_single").unwrap(),
        };
        let multi_sid = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("b_multi").unwrap(),
        };

        assert!(
            reader
                .overlay_for(&single_sid, &Key::try_from("k_unique").unwrap())
                .unwrap()
                .is_none()
        );
        assert_overlay_eq(&reader, &single_sid, "k_dup", 1_200, false);
        assert_overlay_eq(&reader, &single_sid, "k_del_once", 1_300, true);
        assert_overlay_eq(&reader, &multi_sid, "k_cross_block", 2_550, false);
        assert_overlay_eq(&reader, &multi_sid, "k_block0_deleted", 2_012, true);
        assert!(
            reader
                .overlay_for(&multi_sid, &Key::try_from("k_unique_mid").unwrap())
                .unwrap()
                .is_none()
        );
        assert_overlay_eq(&reader, &multi_sid, long_key, 2_650, false);

        let ref_section = build_reference_overlays_section(&reader, &events, opts.zstd_level);
        let actual_section = read_section(&reader.file, &reader.path, reader.dir.overlays).unwrap();
        assert_eq!(actual_section, ref_section);
    }

    struct SenderTextShape;

    impl Shape for SenderTextShape {
        fn kind(&self) -> kernel::KindVersion {
            kernel::KindVersion::static_new("post", 1)
        }

        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            let Ok(text) = std::str::from_utf8(payload) else {
                return;
            };
            let Some(rest) = text.strip_prefix("s=") else {
                return;
            };
            let Some(sep) = rest.find("|t=") else {
                return;
            };
            if let Ok(sender) = rest[..sep].parse::<i64>() {
                out.sender = Some(sender);
            }
            let start = "s=".len() + sep + "|t=".len();
            if start < payload.len() {
                out.text_spans.push(start..payload.len());
            }
        }
    }

    struct TagCodec {
        id: CodecId,
        name: &'static str,
        tag: u8,
    }

    impl kernel::Codec for TagCodec {
        fn id(&self) -> CodecId {
            self.id
        }

        fn name(&self) -> &'static str {
            self.name
        }

        fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
            let Some(z) = zstd_compress_tl(block, 1) else {
                return Err(CodecError::Unsuitable("zstd"));
            };
            let mut out = Vec::with_capacity(1 + z.len());
            out.push(self.tag);
            out.extend_from_slice(&z);
            Ok(out)
        }

        fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError> {
            let (&first, rest) = packed
                .split_first()
                .ok_or(CodecError::Damaged("empty tag"))?;
            if first != self.tag {
                return Err(CodecError::Damaged("wrong tag"));
            }
            zstd_decompress_tl(rest, raw_size).ok_or(CodecError::Damaged("tag zstd"))
        }
    }

    fn legacy_frame_block_columns(cols: &RawBlockColumns, opts: &OwnedWriteOptions) -> Vec<u8> {
        let raw_columns: [&[u8]; COLUMN_COUNT] = [
            &cols.seq,
            &cols.kinds,
            &cols.times,
            &cols.ingested,
            &cols.keys,
            &cols.origins,
            &cols.parents,
            &cols.dedups,
            &cols.cuts,
            &cols.text,
            &cols.rest,
        ];
        let mut body = Vec::new();
        let mut descriptors = [ColumnDesc {
            rel_offset: 0,
            packed_len: 0,
            raw_len: 0,
            codec: RAW_CODEC,
            flags: 0,
            crc32c: 0,
        }; COLUMN_COUNT];
        let kind_constant = cols.col_flags & RAW_FLAG_KIND_CONSTANT != 0;
        let origins_delta = cols.col_flags & RAW_FLAG_ORIGINS_DELTA != 0;
        for (idx, &raw) in raw_columns.iter().enumerate() {
            let is_text = idx == ColumnKind::Text as usize;
            let skip = (idx == ColumnKind::Kinds as usize && kind_constant) || raw.is_empty();
            let mut best_id = RAW_CODEC;
            let mut best: Option<Vec<u8>> = None;
            let mut best_len = raw.len();
            if !skip {
                if is_text
                    && let Some(name) = opts.text_codec.as_deref()
                    && let Some(codec) = opts.codecs.named(name)
                    && let Ok(packed) = codec.encode(raw)
                    && packed.len() < best_len
                {
                    best_id = codec.id();
                    best_len = packed.len();
                    best = Some(packed);
                }
                let skip_zstd = is_text && opts.text_codec.is_some() && best_id != RAW_CODEC;
                if !skip_zstd
                    && raw.len() >= ZSTD_MIN_BYTES
                    && let Some(packed) = zstd_compress_tl(raw, opts.zstd_level)
                    && packed.len() < best_len
                {
                    best_id = ZSTD_CODEC;
                    best = Some(packed);
                }
            }
            let packed = best.as_deref().unwrap_or(raw);
            let mut flags = if raw.is_empty() { FLAG_SPARSE_EMPTY } else { 0 };
            if idx == ColumnKind::Kinds as usize && kind_constant {
                flags |= FLAG_CONSTANT_KIND;
            }
            if idx == ColumnKind::Origins as usize && origins_delta {
                flags |= FLAG_DELTA_ORIGINS;
            }
            descriptors[idx] = ColumnDesc {
                rel_offset: u32::try_from(body.len()).unwrap(),
                packed_len: u32::try_from(packed.len()).unwrap(),
                raw_len: u32::try_from(raw.len()).unwrap(),
                codec: best_id,
                flags,
                crc32c: crc32c::crc32c(packed),
            };
            body.extend_from_slice(packed);
        }
        let mut bytes = Vec::with_capacity(BLOCK_HEADER_BYTES + body.len());
        for d in descriptors {
            bytes.extend_from_slice(&d.rel_offset.to_be_bytes());
            bytes.extend_from_slice(&d.packed_len.to_be_bytes());
            bytes.extend_from_slice(&d.raw_len.to_be_bytes());
            bytes.extend_from_slice(&d.codec.0.to_be_bytes());
            bytes.extend_from_slice(&d.flags.to_be_bytes());
            bytes.extend_from_slice(&d.crc32c.to_be_bytes());
        }
        bytes.extend_from_slice(&body);
        bytes
    }

    #[test]
    fn epoch_table_trigram_extractor_matches_reference_across_ascii_unicode_and_overflow() {
        let mut long_overflow = String::with_capacity(10_500);
        long_overflow.push_str("alpha beta gamma alpha ");
        for i in 0..1_200usize {
            let _ = write!(long_overflow, "tok{i:04} ");
        }
        long_overflow.push_str("alpha beta gamma tok0001 tok0002");

        let cases: [&str; 9] = [
            "",
            "a",
            "ab",
            "Hello WORLD 123 hello world",
            "ΟΔΥΣΣΕΥΣ οδυσσευς σίγμα",
            "Привет Мир привет Тысяча 你好世界你好",
            "aaa aaa aaaa bbb",
            "mixed ASCII + Кириллица + 日本語 + ςσ",
            long_overflow.as_str(),
        ];

        let mut scratch = BlockEncoderScratch::new();
        let mut expected = Vec::new();

        for text in cases {
            scratch.clear_for_block();
            expected.clear();
            scratch.trigram_epoch = scratch.trigram_epoch.wrapping_add(1);
            if scratch.trigram_epoch == 0 {
                scratch.trigram_epochs.fill(0);
                scratch.trigram_epoch = 1;
            }
            let epoch = scratch.trigram_epoch;
            let mut overflowed = false;
            extract_span_terms_epoch(
                text.as_bytes(),
                text.is_ascii(),
                &mut scratch,
                epoch,
                &mut overflowed,
            );
            if overflowed {
                scratch.row_trigrams.sort_unstable();
                scratch.row_trigrams.dedup();
            }
            crate::index::index_trigrams_into(text, &mut expected);
            expected.sort_unstable();
            expected.dedup();

            let mut got_sorted = scratch.row_trigrams.clone();
            got_sorted.sort_unstable();
            assert_eq!(scratch.row_trigrams.len(), got_sorted.len());
            assert_eq!(got_sorted, expected, "mismatch on len={}", text.len());
        }
    }

    #[test]
    fn inplace_block_framing_matches_two_buffer_reference_bit_for_bit() {
        let mut codecs = Codecs::default();
        codecs
            .add(TagCodec {
                id: CodecId(51),
                name: "tag-a",
                tag: 0xAA,
            })
            .unwrap();
        let opts = OwnedWriteOptions {
            codecs: Arc::new(codecs),
            text_codec: Some(Arc::from("tag-a")),
            fast_text_codec: false,
            zstd_level: 3,
            shapes: Arc::from([]),
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        let cols = RawBlockColumns {
            col_flags: RAW_FLAG_KIND_CONSTANT | RAW_FLAG_ORIGINS_DELTA,
            seq: vec![1, 2, 3, 4, 5, 6, 7, 8],
            kinds: vec![0, 0, 0, 1],
            times: b"times-repeated-column-bytes-".repeat(8),
            ingested: b"ingested-repeated-column-bytes-".repeat(8),
            keys: b"k1k2k3k4".repeat(16),
            origins: vec![0, 0, 2, 2, 2, 2],
            cuts: b"cuts-repeated-".repeat(10),
            text: b"repetitive chat text payload for tag codec compression ".repeat(12),
            rest: b"json-rest-".repeat(20),
            ..RawBlockColumns::default()
        };

        let expected = legacy_frame_block_columns(&cols, &opts);
        let mut zstd_scratch = Vec::new();
        let mut frame_buf = Vec::new();
        frame_block_columns_into(&cols, &opts, &mut zstd_scratch, &mut frame_buf);
        assert_eq!(frame_buf, expected);
    }

    fn all_posting_entries(
        reader: &SegmentReader,
        kind: PostingSectionKind,
    ) -> Vec<(u64, bool, Vec<u32>)> {
        let Some(dir) = reader.posting_dir(kind).unwrap() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &page_ref in &dir.pages {
            let page = reader.read_posting_page(kind, page_ref).unwrap();
            for idx in 0..page.len() {
                let entry = page.entry(idx).unwrap();
                let ids: Vec<u32> = DeltaIds::new(entry.bytes).collect();
                out.push((entry.key, entry.is_row_level, ids));
            }
        }
        out
    }

    fn all_ingested_entries(reader: &SegmentReader) -> Vec<(i64, u32)> {
        let Some(dir) = reader.ingested_dir().unwrap() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &page_ref in &dir.pages {
            let page = reader.read_ingested_page(page_ref).unwrap();
            for idx in 0..page.len() {
                out.push(page.entry(idx).unwrap());
            }
        }
        out
    }

    #[test]
    fn parallel_radix_postings_match_single_worker_bit_for_bit_across_heavy_terms_unicode_and_extremes()
     {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let shapes: Arc<[Arc<dyn Shape>]> =
            Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes,
            block_events: 128,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        });

        let mut events = Vec::new();
        let mut seq = 1u64;
        let extreme_ingested = [
            i64::MIN / 2,
            -10_000_000,
            -1,
            0,
            1,
            1_700_000_000_000,
            i64::MAX / 2,
        ];
        let parent_a = Origin {
            node: NodeId::from_public_key(b"parent-node"),
            sequence: Sequence::FIRST,
        };
        for i in 0..4_500usize {
            let stream = if i < 200 { "heavy_s" } else { "mixed_s" };
            let heavy_word = if i < 90 || (210..220).contains(&i) {
                "the_common_stopword"
            } else {
                "rare_term"
            };
            let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
            let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
            let c = char::from(b'a' + u8::try_from((i * 7 + 3) % 26).unwrap());
            let payload = format!(
                "s={}|t={heavy_word} uniq{i:04} {a}{b}{c}{i:03} q{c}{a}{b}x Привет{i:03} 你好{i:03}",
                i64::try_from(i % 25).unwrap() - 12,
            );
            let mut ev = mk_event(EventSpec {
                source: "src",
                stream,
                kind: "post",
                key: Some(&format!("k-{i:04}")),
                at_ms: 1_700_000_000_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"edge-1",
                origin_seq: seq,
                parent: (i % 7 == 0).then_some(parent_a),
                body: &payload,
            });
            ev.ingested_at = Timestamp::from_millis(
                extreme_ingested[i % extreme_ingested.len()] + i64::try_from(i).unwrap(),
            );
            events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: ev,
            });
            seq += 1;
        }
        let shared: Arc<[StoredEvent]> = Arc::from(events);
        let path_1 = dir.path().join("w1.eblk");
        let path_8 = dir.path().join("w8.eblk");
        let sum_1 = write_segment_from_arc_slice(&path_1, Arc::clone(&shared), &opts, 1).unwrap();
        let sum_8 = write_segment_from_arc_slice(&path_8, shared, &opts, 8).unwrap();

        assert_eq!(sum_1.sha256, sum_8.sha256);
        assert_eq!(sum_1.size_bytes, sum_8.size_bytes);
        assert_eq!(sum_1.filter_blob, sum_8.filter_blob);
        assert_eq!(fs::read(&path_1).unwrap(), fs::read(&path_8).unwrap());

        let reader = SegmentReader::open(&path_8, codecs).unwrap();
        let fts_dir = reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        assert!(fts_dir.pages.len() >= 5);
        let ing_dir = reader.ingested_dir().unwrap().unwrap();
        assert!(ing_dir.pages.len() >= 9);
        let stop_terms = crate::index::query_trigrams("the_common_stopword");
        let stop_term = stop_terms[0];
        let p_idx = fts_dir.find_page(stop_term).unwrap();
        let page = reader
            .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[p_idx])
            .unwrap();
        let lookup = page.lookup_entry(stop_term).unwrap();
        assert!(!lookup.is_row_level);
        let bids: Vec<u32> = DeltaIds::new(page.slice(lookup)).collect();
        assert_eq!(bids, vec![0, 2]);

        let rare_terms = crate::index::query_trigrams("uniq0350");
        let rare_term = rare_terms[0];
        let rp_idx = fts_dir.find_page(rare_term).unwrap();
        let rpage = reader
            .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[rp_idx])
            .unwrap();
        let rlookup = rpage.lookup_entry(rare_term).unwrap();
        assert!(rlookup.is_row_level);
    }

    fn fold_dedup_test(events: Vec<StoredEvent>) -> Vec<StoredEvent> {
        let mut kept = Vec::new();
        let mut seen: HashMap<DedupKey, StoredEvent> = HashMap::new();
        for stored in events {
            let Some(dk) = stored.event.dedup_key else {
                kept.push(stored);
                continue;
            };
            seen.entry(dk)
                .and_modify(|cur| {
                    if stored.event.at < cur.event.at {
                        *cur = stored.clone();
                    }
                })
                .or_insert(stored);
        }
        kept.extend(seen.into_values());
        kept
    }

    #[test]
    fn wave_fused_compaction_matches_single_worker_across_overlaps_and_dedups() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let shapes: Arc<[Arc<dyn Shape>]> =
            Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes,
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        });

        let mut seg_readers = Vec::new();
        let mut seq = 1u64;
        for seg_idx in 0..4usize {
            let mut batch = Vec::new();
            for j in 0..40usize {
                let stream = match j % 4 {
                    0 => "s_disjoint",
                    1 => "s_overlap",
                    2 => "s_dedup",
                    _ => "s_multi",
                };
                let at_ms = if stream == "s_overlap" {
                    1_700_000_000_000 + i64::try_from((3 - seg_idx) * 100 + j * 10).unwrap()
                } else {
                    1_700_000_000_000 + i64::try_from(seg_idx * 10_000 + j * 10).unwrap()
                };
                let body = format!("s={}|t=wave item seg={seg_idx} j={j}", seg_idx * 10 + j % 5);
                let mut ev = mk_event(EventSpec {
                    source: "src",
                    stream,
                    kind: "post",
                    key: Some(&format!("k-{}", j % 15)),
                    at_ms,
                    node_tag: if seg_idx % 2 == 0 { b"n0" } else { b"n1" },
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                });
                if stream == "s_dedup" {
                    ev.dedup_key = Some(DedupKey::of(format!("dk-{}", j % 5).as_bytes()));
                }
                batch.push(StoredEvent {
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                    event: ev,
                });
                seq += 1;
            }
            let seg_path = dir.path().join(format!("in_{seg_idx}.eblk"));
            write_segment_from_arc_slice(&seg_path, Arc::from(batch), &opts, 2).unwrap();
            seg_readers.push(Arc::new(
                SegmentReader::open(&seg_path, Arc::clone(&codecs)).unwrap(),
            ));
        }

        let inputs: Arc<[CompactInput]> = Arc::from(
            seg_readers
                .into_iter()
                .map(|reader| CompactInput {
                    reader,
                    stream_indices: None,
                    passthrough_allowed: false,
                })
                .collect::<Vec<_>>(),
        );

        let out_1 = dir.path().join("out_1.eblk");
        let out_8 = dir.path().join("out_8.eblk");
        let (sum_1, _) = compact_segments_inner(&out_1, &inputs, &opts, 1, fold_dedup_test)
            .unwrap()
            .unwrap();
        let (sum_8, _) = compact_segments_inner(&out_8, &inputs, &opts, 8, fold_dedup_test)
            .unwrap()
            .unwrap();

        assert_eq!(sum_1.event_count, sum_8.event_count);
        assert_eq!(sum_1.block_count, sum_8.block_count);
        let r1 = SegmentReader::open(&out_1, Arc::clone(&codecs)).unwrap();
        let r8 = SegmentReader::open(&out_8, codecs).unwrap();
        assert_readers_match(&r1, &r8);
        assert_eq!(
            all_posting_entries(&r1, PostingSectionKind::Fts),
            all_posting_entries(&r8, PostingSectionKind::Fts)
        );
        assert_eq!(
            all_posting_entries(&r1, PostingSectionKind::Senders),
            all_posting_entries(&r8, PostingSectionKind::Senders)
        );
        assert_eq!(all_ingested_entries(&r1), all_ingested_entries(&r8));
    }

    fn build_passthrough_fixture_events(parent_a: Origin) -> (Vec<StoredEvent>, Vec<StoredEvent>) {
        let mut seg0_events = Vec::new();
        let mut seq = 10u64;
        for i in 0..40usize {
            let body = format!(
                "s=701|t=untouched_stream common_bridge привет{i} 你好{i} pad_repeat_pad_repeat"
            );
            let key_str = if i == 10 || i == 25 {
                "dup-untouched".to_owned()
            } else {
                format!("u-{i}")
            };
            let ev = mk_event(EventSpec {
                source: "src",
                stream: "a_untouched",
                kind: if i == 35 { "post.deleted" } else { "post" },
                key: Some(&key_str),
                at_ms: 1_700_000_000_000 + i64::try_from(i * 100).unwrap(),
                node_tag: b"edge-a",
                origin_seq: seq,
                parent: (i == 3).then_some(parent_a),
                body: &body,
            });
            seg0_events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: ev,
            });
            seq += 1;
        }
        for i in 0..32usize {
            let body = format!(
                "s=702|t=mixed_prefix common_bridge row={i} pad_repeat_pad_repeat_pad_repeat"
            );
            let key_str = match i {
                2 => "k_cross_edit".to_owned(),
                5 => "k_backfill_check".to_owned(),
                10 | 20 => "k_already_overlay".to_owned(),
                _ => format!("mp-{i}"),
            };
            let ev_seq = if i == 5 { 5_000 } else { seq };
            let ev = mk_event(EventSpec {
                source: "src",
                stream: "b_mixed",
                kind: "post",
                key: Some(&key_str),
                at_ms: 1_700_001_000_000 + i64::try_from(i * 100).unwrap(),
                node_tag: b"edge-a",
                origin_seq: ev_seq,
                parent: (i == 1).then_some(parent_a),
                body: &body,
            });
            seg0_events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(ev_seq).unwrap()),
                event: ev,
            });
            seq += 1;
        }

        let mut seg1_events = Vec::new();
        let mut seq2 = 6_000u64;
        for i in 0..35usize {
            let body = format!(
                "s=703|t=mixed_suffix common_bridge row={i} pad_repeat_pad_repeat_pad_repeat"
            );
            let (key_str, ev_seq, kind) = match i {
                0 => ("k_cross_edit".to_owned(), seq2, "post"),
                1 => ("k_backfill_check".to_owned(), 4_500, "post"),
                2 => ("k_already_overlay".to_owned(), seq2, "post.deleted"),
                _ => (format!("ms-{i}"), seq2, "post"),
            };
            let ev = mk_event(EventSpec {
                source: "src",
                stream: "b_mixed",
                kind,
                key: Some(&key_str),
                at_ms: 1_700_002_000_000 + i64::try_from(i * 100).unwrap(),
                node_tag: b"edge-a",
                origin_seq: ev_seq,
                parent: (i == 4).then_some(parent_a),
                body: &body,
            });
            seg1_events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(ev_seq).unwrap()),
                event: ev,
            });
            seq2 += 1;
        }
        (seg0_events, seg1_events)
    }

    fn assert_passthrough_postings_and_overlays_match(rpt: &SegmentReader, rdec: &SegmentReader) {
        assert_readers_match(rpt, rdec);
        for kind in [
            PostingSectionKind::Fts,
            PostingSectionKind::Senders,
            PostingSectionKind::Parents,
            PostingSectionKind::SeqMap,
        ] {
            assert_eq!(
                all_posting_entries(rpt, kind),
                all_posting_entries(rdec, kind),
                "posting mismatch for {kind:?}"
            );
        }
        assert_eq!(all_ingested_entries(rpt), all_ingested_entries(rdec));

        let sid_a = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("a_untouched").unwrap(),
        };
        let sid_b = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("b_mixed").unwrap(),
        };
        for (sid, k) in [
            (&sid_a, "dup-untouched"),
            (&sid_a, "u-35"),
            (&sid_a, "u-0"),
            (&sid_b, "k_cross_edit"),
            (&sid_b, "k_backfill_check"),
            (&sid_b, "k_already_overlay"),
            (&sid_b, "mp-0"),
            (&sid_b, "ms-5"),
        ] {
            let key = Key::try_from(k).unwrap();
            assert_eq!(
                rpt.overlay_for(sid, &key).unwrap(),
                rdec.overlay_for(sid, &key).unwrap(),
                "overlay mismatch for {k}"
            );
        }
        let bf_ov = rpt
            .overlay_for(&sid_b, &Key::try_from("k_backfill_check").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(bf_ov.latest_seq.get(), 5_000);

        let bridge_term = crate::index::query_trigrams("common_bridge")[0];
        let fts_dir = rpt.posting_dir(PostingSectionKind::Fts).unwrap().unwrap();
        let bp_idx = fts_dir.find_page(bridge_term).unwrap();
        let bpage = rpt
            .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[bp_idx])
            .unwrap();
        assert!(!bpage.lookup_entry(bridge_term).unwrap().is_row_level);
    }

    fn assert_passthrough_bitrot_rejected(
        dir: &Path,
        p0: &Path,
        r0: &SegmentReader,
        codecs: Arc<Codecs>,
        opts_v1: &Arc<OwnedWriteOptions>,
    ) {
        let mut corrupt_bytes = fs::read(p0).unwrap();
        let first_block = r0.all_blocks().unwrap()[0];
        let text_desc = r0.read_block_header(&first_block).unwrap()[ColumnKind::Text as usize];
        let flip_pos = usize::try_from(
            first_block.file_offset + BLOCK_HEADER_BYTES as u64 + u64::from(text_desc.rel_offset),
        )
        .unwrap();
        corrupt_bytes[flip_pos] ^= 0xff;
        let corrupt_path = dir.join("corrupt.eblk");
        fs::write(&corrupt_path, corrupt_bytes).unwrap();
        let corrupt_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader: Arc::new(SegmentReader::open(&corrupt_path, codecs).unwrap()),
            stream_indices: None,
            passthrough_allowed: true,
        }]);
        let out_corrupt = dir.join("out_corrupt.eblk");
        let err =
            compact_segments_inner(&out_corrupt, &corrupt_inputs, opts_v1, 4, fold_dedup_test)
                .unwrap_err();
        assert!(matches!(
            err,
            SegmentError::Corrupt {
                reason: "column checksum mismatch",
                ..
            }
        ));
        assert!(corrupt_inputs[0].reader.cached_block_header(0).is_none());
        assert!(!out_corrupt.exists());
        assert!(!temp_path_for(&out_corrupt).exists());
    }

    fn tag_codec_options(
        codecs: &Arc<Codecs>,
        shapes: &Arc<[Arc<dyn Shape>]>,
        name: &str,
    ) -> Arc<OwnedWriteOptions> {
        Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(codecs),
            text_codec: Some(Arc::from(name)),
            fast_text_codec: false,
            zstd_level: 3,
            shapes: Arc::clone(shapes),
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        })
    }

    #[test]
    fn passthrough_compaction_matches_full_decode_across_untouched_mixed_heavy_overlays_and_indexes()
     {
        let dir = tempfile::tempdir().unwrap();
        let mut codecs_mut = Codecs::default();
        codecs_mut
            .add(TagCodec {
                id: CodecId(61),
                name: "tag-v1",
                tag: 0x11,
            })
            .unwrap();
        codecs_mut
            .add(TagCodec {
                id: CodecId(62),
                name: "tag-v2",
                tag: 0x22,
            })
            .unwrap();
        let codecs = Arc::new(codecs_mut);
        let shapes: Arc<[Arc<dyn Shape>]> =
            Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
        let opts_v1 = tag_codec_options(&codecs, &shapes, "tag-v1");

        let parent_a = Origin {
            node: NodeId::from_public_key(b"pnode"),
            sequence: Sequence::FIRST,
        };
        let (seg0_events, seg1_events) = build_passthrough_fixture_events(parent_a);
        let p0 = dir.path().join("s0.eblk");
        let p1 = dir.path().join("s1.eblk");
        write_segment_from_arc_slice(&p0, Arc::from(seg0_events), &opts_v1, 2).unwrap();
        write_segment_from_arc_slice(&p1, Arc::from(seg1_events), &opts_v1, 2).unwrap();
        let r0 = Arc::new(SegmentReader::open(&p0, Arc::clone(&codecs)).unwrap());
        let r1 = Arc::new(SegmentReader::open(&p1, Arc::clone(&codecs)).unwrap());

        let mk_inputs = |pt: bool| -> Arc<[CompactInput]> {
            Arc::from([
                CompactInput {
                    reader: Arc::clone(&r0),
                    stream_indices: None,
                    passthrough_allowed: pt,
                },
                CompactInput {
                    reader: Arc::clone(&r1),
                    stream_indices: None,
                    passthrough_allowed: pt,
                },
            ])
        };
        let inputs_pt = mk_inputs(true);
        let inputs_dec = mk_inputs(false);

        let out_pt = dir.path().join("out_pt.eblk");
        let out_dec = dir.path().join("out_dec.eblk");
        let (sum_pt, stats_pt) =
            compact_segments_inner(&out_pt, &inputs_pt, &opts_v1, 4, fold_dedup_test)
                .unwrap()
                .unwrap();
        let (sum_dec, stats_dec) =
            compact_segments_inner(&out_dec, &inputs_dec, &opts_v1, 4, fold_dedup_test)
                .unwrap()
                .unwrap();

        assert!(stats_pt.passthrough_blocks >= 5);
        assert!(stats_pt.decoded_blocks >= 2);
        assert_eq!(stats_dec.passthrough_blocks, 0);
        assert_eq!(sum_pt.event_count, sum_dec.event_count);
        assert_eq!(sum_pt.block_count, sum_dec.block_count);
        assert_eq!(sum_pt.filter_blob, sum_dec.filter_blob);

        let rpt = SegmentReader::open(&out_pt, Arc::clone(&codecs)).unwrap();
        let rdec = SegmentReader::open(&out_dec, Arc::clone(&codecs)).unwrap();
        assert_passthrough_postings_and_overlays_match(&rpt, &rdec);

        let opts_v2 = tag_codec_options(&codecs, &shapes, "tag-v2");
        let out_v2 = dir.path().join("out_v2.eblk");
        let (_, stats_v2) =
            compact_segments_inner(&out_v2, &inputs_pt, &opts_v2, 4, fold_dedup_test)
                .unwrap()
                .unwrap();
        assert_eq!(stats_v2.passthrough_blocks, 0);
        assert_eq!(stats_v2.decoded_blocks, sum_pt.block_count);
        assert_readers_match(
            &SegmentReader::open(&out_v2, Arc::clone(&codecs)).unwrap(),
            &rdec,
        );

        assert_passthrough_bitrot_rejected(dir.path(), &p0, &r0, codecs, &opts_v1);
    }

    fn build_overlap_fallback_events() -> (Vec<StoredEvent>, Vec<StoredEvent>) {
        let mut evs_a = Vec::new();
        let mut evs_b = Vec::new();
        for i in 0..8usize {
            let seq_a = u64::try_from(i + 1).unwrap();
            evs_a.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq_a).unwrap()),
                event: mk_event(EventSpec {
                    source: "src",
                    stream: "s1",
                    kind: "post",
                    key: Some(&format!("a-{i}")),
                    at_ms: 1_000 + i64::try_from(i * 100).unwrap(),
                    node_tag: b"n",
                    origin_seq: seq_a,
                    parent: None,
                    body: "hello searchable phrase",
                }),
            });
            let seq_b = u64::try_from(i + 100).unwrap();
            evs_b.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq_b).unwrap()),
                event: mk_event(EventSpec {
                    source: "src",
                    stream: "s1",
                    kind: "post",
                    key: Some(&format!("b-{i}")),
                    at_ms: 1_050 + i64::try_from(i * 100).unwrap(),
                    node_tag: b"n",
                    origin_seq: seq_b,
                    parent: None,
                    body: "overlapping phrase",
                }),
            });
        }
        (evs_a, evs_b)
    }

    #[test]
    fn passthrough_falls_back_on_overlap_trailer_flags_row_bits_and_dedups() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let mk_opts = |block_events: usize, fts_enabled: bool| {
            Arc::new(OwnedWriteOptions {
                codecs: Arc::clone(&codecs),
                text_codec: None,
                fast_text_codec: false,
                zstd_level: 1,
                shapes: Arc::from([]),
                block_events,
                index: IndexConfig {
                    fts_enabled,
                    sender_enabled: true,
                },
                sync_file: false,
                sync_parent_dir: false,
            })
        };
        let (evs_a, evs_b) = build_overlap_fallback_events();
        let pa = dir.path().join("a.eblk");
        let pb = dir.path().join("b.eblk");
        write_segment_from_arc_slice(&pa, Arc::from(evs_a), &mk_opts(8, false), 2).unwrap();
        write_segment_from_arc_slice(&pb, Arc::from(evs_b), &mk_opts(8, true), 2).unwrap();
        let ra = Arc::new(SegmentReader::open(&pa, Arc::clone(&codecs)).unwrap());
        let rb = Arc::new(SegmentReader::open(&pb, Arc::clone(&codecs)).unwrap());
        let opts_fts = mk_opts(8, true);

        let inputs_flags: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader: ra,
            stream_indices: None,
            passthrough_allowed: true,
        }]);
        let out_flags = dir.path().join("out_flags.eblk");
        let (sum_flags, stats_flags) =
            compact_segments_inner(&out_flags, &inputs_flags, &opts_fts, 2, fold_dedup_test)
                .unwrap()
                .unwrap();
        assert_eq!(stats_flags.passthrough_blocks, 0);
        assert!(sum_flags.filter.has_fts);

        let inputs_overlap: Arc<[CompactInput]> = Arc::from([
            CompactInput {
                reader: Arc::clone(&rb),
                stream_indices: None,
                passthrough_allowed: true,
            },
            CompactInput {
                reader: Arc::new(SegmentReader::open(&out_flags, Arc::clone(&codecs)).unwrap()),
                stream_indices: None,
                passthrough_allowed: true,
            },
        ]);
        let out_overlap = dir.path().join("out_overlap.eblk");
        let (_, stats_overlap) =
            compact_segments_inner(&out_overlap, &inputs_overlap, &opts_fts, 2, fold_dedup_test)
                .unwrap()
                .unwrap();
        assert_eq!(stats_overlap.passthrough_blocks, 0);

        let inputs_rowbits: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader: rb,
            stream_indices: None,
            passthrough_allowed: true,
        }]);
        let out_rb = dir.path().join("out_rb.eblk");
        let (_, stats_rb) = compact_segments_inner(
            &out_rb,
            &inputs_rowbits,
            &mk_opts(64, true),
            2,
            fold_dedup_test,
        )
        .unwrap()
        .unwrap();
        assert_eq!(stats_rb.passthrough_blocks, 0);
    }

    #[test]
    fn bucket_filtered_compaction_isolates_nodes_when_unique_nodes_exceed_cap() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: Arc::from([]),
            block_events: 64,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        });

        let mut events = Vec::with_capacity(4_200);
        for i in 0..4_200u64 {
            let stream = if i < 20 {
                "keep_stream"
            } else {
                "other_stream"
            };
            let mut raw_node = [0u8; 16];
            raw_node[..8].copy_from_slice(&(i + 1).to_le_bytes());
            let mut ev = mk_event(EventSpec {
                source: "src",
                stream,
                kind: "post",
                key: Some(&format!("k-{i}")),
                at_ms: 1_700_000_000_000 + i64::try_from(i).unwrap(),
                node_tag: b"unused",
                origin_seq: i + 1,
                parent: None,
                body: "node isolation payload",
            });
            ev.origin = Some(Origin {
                node: NodeId::from(raw_node),
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            });
            events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                event: ev,
            });
        }
        let in_path = dir.path().join("many_nodes.eblk");
        write_segment_from_arc_slice(&in_path, Arc::from(events), &opts, 4).unwrap();
        let reader = Arc::new(SegmentReader::open(&in_path, Arc::clone(&codecs)).unwrap());
        assert_eq!(reader.nodes().len(), 4_200);

        let keep_idx = reader
            .stream_index(&StreamId {
                source: InstanceName::try_from("src").unwrap(),
                stream: Stream::try_from("keep_stream").unwrap(),
            })
            .unwrap();
        let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader,
            stream_indices: Some(Arc::from([keep_idx])),
            passthrough_allowed: false,
        }]);
        let out_path = dir.path().join("filtered_nodes.eblk");
        let (summary, stats) =
            compact_segments_inner(&out_path, &inputs, &opts, 4, fold_dedup_test)
                .unwrap()
                .unwrap();
        assert_eq!(summary.event_count, 20);
        assert_eq!(stats.passthrough_blocks, 0);
        let out_reader = SegmentReader::open(&out_path, codecs).unwrap();
        assert_eq!(out_reader.nodes().len(), 20);
        assert_eq!(out_reader.streams().len(), 1);
    }

    #[test]
    fn lazy_block_headers_cold_open_and_concurrent_reads() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: Arc::from([]),
            block_events: 1,
            index: IndexConfig {
                fts_enabled: false,
                sender_enabled: false,
            },
            sync_file: false,
            sync_parent_dir: false,
        });
        let events: Vec<StoredEvent> = (0..5_000u64)
            .map(|i| StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                event: mk_event(EventSpec {
                    source: "src",
                    stream: "many-blocks",
                    kind: "post",
                    key: None,
                    at_ms: 1_700_000_000_000 + i64::try_from(i).unwrap(),
                    node_tag: b"n0",
                    origin_seq: i + 1,
                    parent: None,
                    body: "x",
                }),
            })
            .collect();
        let path = dir.path().join("blocks5000.eblk");
        write_segment_from_arc_slice(&path, Arc::from(events), &opts, 4).unwrap();

        let reader = Arc::new(SegmentReader::open(&path, codecs).unwrap());
        assert_eq!(reader.block_count(), 5_000);
        assert_eq!(reader.block_headers.len(), 5_000usize.div_ceil(PAGE_BLOCKS));
        assert!(reader.block_headers.iter().all(|cell| cell.get().is_none()));
        assert!(reader.cached_block_header(0).is_none());
        assert!(reader.block_header_slot(5_000).is_none());
        assert!(reader.block_header_slot(u32::MAX).is_none());

        let targets = [0u32, 255, 4_999];
        let metas: Vec<BlockMeta> = targets
            .iter()
            .map(|&bid| reader.block_meta_by_id(bid).unwrap().unwrap())
            .collect();
        let expected: Vec<[ColumnDesc; COLUMN_COUNT]> = metas
            .iter()
            .map(|m| reader.read_block_header(m).unwrap())
            .collect();

        let reader2 = Arc::new(SegmentReader::open(&path, Arc::new(Codecs::default())).unwrap());
        assert!(
            reader2
                .block_headers
                .iter()
                .all(|cell| cell.get().is_none())
        );
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                let r = Arc::clone(&reader2);
                let ms = metas.clone();
                let exp = expected.clone();
                handles.push(scope.spawn(move || {
                    for (m, e) in ms.iter().zip(exp.iter()) {
                        let got = r.read_block_header(m).unwrap();
                        assert_eq!(&got, e);
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
        assert!(reader2.block_headers[0].get().is_some());
        assert!(reader2.block_headers[1].get().is_some());
        assert!(reader2.block_headers[39].get().is_some());
        for untouched in 2..39 {
            assert!(reader2.block_headers[untouched].get().is_none());
        }
    }

    #[test]
    fn segment_filter_backward_forward_round_trip_and_corruption() {
        let mut legacy = SegmentFilter {
            has_parents: true,
            has_fts: true,
            has_senders: true,
            has_ingested_fine: false,
            has_ingested_coarse: false,
            fts_bloom: Bloom4096::default(),
            sender_bloom: Bloom2048::default(),
            parent_bloom: Bloom2048::default(),
            ingested_bloom: None,
            kinds: LabelFilter::Unknown,
            sources: LabelFilter::Unknown,
            fts_fuse: None,
            sender_fuse: None,
            parent_fuse: None,
            has_short_text: false,
            ascii_chars: [0, 0],
        };
        legacy.fts_bloom.insert_bit_u64(12345);
        let legacy_bytes = legacy.encode();
        assert_eq!(legacy_bytes.len(), 1 + Bloom4096::BYTE_LEN + 512);
        assert_eq!(
            legacy_bytes[0] & (FLAG_KIND_SOURCE_FILTER | FLAG_FUSE8_EXT),
            0
        );
        let dec_legacy = SegmentFilter::decode(&legacy_bytes).unwrap();
        assert_eq!(dec_legacy.kinds, LabelFilter::Unknown);
        assert_eq!(dec_legacy.sources, LabelFilter::Unknown);
        assert!(dec_legacy.fts_fuse.is_none());
        assert_eq!(dec_legacy.encode(), legacy_bytes);

        let mut bit6_only = legacy.clone();
        bit6_only.kinds = LabelFilter::Exact(Box::from([
            Kind::try_from("post").unwrap(),
            Kind::try_from("reply").unwrap(),
        ]));
        bit6_only.sources =
            LabelFilter::Exact(Box::from([InstanceName::try_from("edge-a").unwrap()]));
        let bit6_bytes = bit6_only.encode();
        assert_ne!(bit6_bytes[0] & FLAG_KIND_SOURCE_FILTER, 0);
        assert_eq!(bit6_bytes[0] & FLAG_FUSE8_EXT, 0);
        let dec_bit6 = SegmentFilter::decode(&bit6_bytes).unwrap();
        assert_eq!(dec_bit6.kinds, bit6_only.kinds);
        assert_eq!(dec_bit6.sources, bit6_only.sources);
        assert!(dec_bit6.fts_fuse.is_none());

        let fuse = Fuse8::build(&[10u64, 20, 30, 40, 50]).unwrap();
        let mut bit7_only = legacy.clone();
        bit7_only.fts_fuse = Some(fuse.clone());
        bit7_only.parent_fuse = Some(fuse.clone());
        let bit7_bytes = bit7_only.encode();
        assert_eq!(bit7_bytes[0] & FLAG_KIND_SOURCE_FILTER, 0);
        assert_ne!(bit7_bytes[0] & FLAG_FUSE8_EXT, 0);
        let dec_bit7 = SegmentFilter::decode(&bit7_bytes).unwrap();
        assert_eq!(dec_bit7.kinds, LabelFilter::Unknown);
        assert_eq!(dec_bit7.fts_fuse, Some(fuse.clone()));
        assert!(dec_bit7.sender_fuse.is_none());
        assert_eq!(dec_bit7.parent_fuse, Some(fuse.clone()));

        let mut both = bit6_only;
        both.ingested_bloom = Some(Bloom4096::default());
        both.has_ingested_fine = true;
        both.fts_fuse = Some(fuse.clone());
        both.sender_fuse = Some(fuse);
        both.has_short_text = true;
        both.ascii_chars = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
        let both_bytes = both.encode();
        let dec_both = SegmentFilter::decode(&both_bytes).unwrap();
        assert_eq!(dec_both.kinds, both.kinds);
        assert_eq!(dec_both.sources, both.sources);
        assert_eq!(dec_both.fts_fuse, both.fts_fuse);
        assert_eq!(dec_both.sender_fuse, both.sender_fuse);
        assert!(dec_both.parent_fuse.is_none());
        assert!(dec_both.has_short_text);
        assert_eq!(dec_both.ascii_chars, both.ascii_chars);

        assert!(SegmentFilter::decode(&both_bytes[..both_bytes.len() - 1]).is_none());
        let mut with_extra = both_bytes.clone();
        with_extra.push(0);
        assert!(SegmentFilter::decode(&with_extra).is_none());

        let mut bad_sub = bit7_bytes;
        let sub_pos = 1 + Bloom4096::BYTE_LEN + 512;
        bad_sub[sub_pos] = 0x08;
        assert!(SegmentFilter::decode(&bad_sub).is_none());

        let mut bad_mode = bit6_bytes.clone();
        bad_mode[sub_pos] = 9;
        assert!(SegmentFilter::decode(&bad_mode).is_none());

        let mut bad_count = bit6_bytes;
        bad_count[sub_pos + 1] = 65;
        assert!(SegmentFilter::decode(&bad_count).is_none());
    }

    #[test]
    fn bucket_filtered_compaction_emits_only_used_kinds_and_over64_bloom() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: Arc::from([]),
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        });

        let events = vec![
            StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(1).unwrap()),
                event: mk_event(EventSpec {
                    source: "src-a",
                    stream: "only-alpha",
                    kind: "alpha",
                    key: None,
                    at_ms: 1_000,
                    node_tag: b"n1",
                    origin_seq: 1,
                    parent: None,
                    body: "alpha row",
                }),
            },
            StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(2).unwrap()),
                event: mk_event(EventSpec {
                    source: "src-b",
                    stream: "only-beta",
                    kind: "beta",
                    key: None,
                    at_ms: 2_000,
                    node_tag: b"n1",
                    origin_seq: 2,
                    parent: None,
                    body: "beta row",
                }),
            },
        ];
        let in_path = dir.path().join("in_kinds.eblk");
        write_segment_from_arc_slice(&in_path, Arc::from(events), &opts, 2).unwrap();
        let reader = Arc::new(SegmentReader::open(&in_path, Arc::clone(&codecs)).unwrap());
        let alpha_idx = reader
            .stream_index(&StreamId {
                source: InstanceName::try_from("src-a").unwrap(),
                stream: Stream::try_from("only-alpha").unwrap(),
            })
            .unwrap();
        let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader,
            stream_indices: Some(Arc::from([alpha_idx])),
            passthrough_allowed: false,
        }]);
        let out_path = dir.path().join("out_alpha_only.eblk");
        let (summary, _) = compact_segments_inner(&out_path, &inputs, &opts, 2, fold_dedup_test)
            .unwrap()
            .unwrap();
        assert_eq!(
            summary.filter.kinds,
            LabelFilter::Exact(Box::from([Kind::try_from("alpha").unwrap()]))
        );
        assert_eq!(
            summary.filter.sources,
            LabelFilter::Exact(Box::from([InstanceName::try_from("src-a").unwrap()]))
        );

        let mut many_events = Vec::with_capacity(70);
        for i in 0..70u64 {
            let src = format!("src-{i:03}");
            let kind = format!("kind-{i:03}");
            many_events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                event: mk_event(EventSpec {
                    source: &src,
                    stream: "room",
                    kind: &kind,
                    key: None,
                    at_ms: 10_000 + i64::try_from(i).unwrap(),
                    node_tag: b"n1",
                    origin_seq: i + 1,
                    parent: None,
                    body: "many labels",
                }),
            });
        }
        let many_path = dir.path().join("many_labels.eblk");
        let many_summary =
            write_segment_from_arc_slice(&many_path, Arc::from(many_events), &opts, 2).unwrap();
        assert!(matches!(many_summary.filter.kinds, LabelFilter::Bloom(_)));
        assert!(matches!(many_summary.filter.sources, LabelFilter::Bloom(_)));
        for i in 0..70u64 {
            let kind = Kind::try_from(format!("kind-{i:03}")).unwrap();
            let src = InstanceName::try_from(format!("src-{i:03}")).unwrap();
            assert!(many_summary.filter.kinds.might_contain(&kind));
            assert!(many_summary.filter.sources.might_contain(&src));
        }
    }

    fn build_fuse8_test_events(count: u64) -> (Vec<StoredEvent>, Vec<u64>, Vec<u64>, Vec<u64>) {
        let mut events = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        let mut senders = Vec::with_capacity(events.capacity());
        let mut parents = Vec::with_capacity(events.capacity());
        let mut terms = Vec::new();
        for i in 0..count {
            let sender = i64::try_from(10_000 + i).unwrap();
            let parent = Origin {
                node: NodeId::from_public_key(b"parent-node"),
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            };
            let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
            let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
            let c = char::from(b'0' + u8::try_from(i % 10).unwrap());
            let text_part = format!("tok{a}{b}{c}w{i:04}z");
            let body = format!("s={sender}|t={text_part}");
            for &term in crate::index::QueryTerms::from_needle(&text_part).as_slice() {
                terms.push(term);
            }
            senders.push(hash_i64_u64(sender));
            parents.push(hash_origin(parent));
            events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                event: mk_event(EventSpec {
                    source: "edge",
                    stream: "s-pt",
                    kind: "post",
                    key: None,
                    at_ms: 1_000 + i64::try_from(i).unwrap(),
                    node_tag: b"n1",
                    origin_seq: i + 1,
                    parent: Some(parent),
                    body: &body,
                }),
            });
        }
        (events, terms, senders, parents)
    }

    fn assert_filter_covers_fuse_and_bloom(
        filter: &SegmentFilter,
        terms: &[u64],
        senders: &[u64],
        parents: &[u64],
    ) {
        let fts_fuse = filter.fts_fuse.as_ref().unwrap();
        let sender_fuse = filter.sender_fuse.as_ref().unwrap();
        let parent_fuse = filter.parent_fuse.as_ref().unwrap();
        for &term in terms {
            assert!(fts_fuse.might_contain(term));
            assert!(
                crate::index::bloom4096_bits_u64(term)
                    .into_iter()
                    .all(|bit| filter.fts_bloom.bit_is_set(bit))
            );
        }
        for &sh in senders {
            assert!(sender_fuse.might_contain(sh));
            assert!(filter.sender_bloom.might_contain_u64(sh));
        }
        for &ph in parents {
            assert!(parent_fuse.might_contain(ph));
            assert!(filter.parent_bloom.might_contain_u64(ph));
        }
    }

    #[test]
    fn fuse8_activates_on_large_segment_and_passthrough_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let shapes: Arc<[Arc<dyn Shape>]> =
            Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes,
            block_events: 64,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        });

        let (events_a, expected_terms, expected_senders, expected_parents) =
            build_fuse8_test_events(600);
        let p_a = dir.path().join("fuse_a.eblk");
        let sum_a = write_segment_from_arc_slice(&p_a, Arc::from(events_a), &opts, 4).unwrap();
        assert_filter_covers_fuse_and_bloom(
            &sum_a.filter,
            &expected_terms,
            &expected_senders,
            &expected_parents,
        );

        let events_b = vec![
            StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(10_000).unwrap()),
                event: mk_event(EventSpec {
                    source: "edge",
                    stream: "s-fresh",
                    kind: "post",
                    key: None,
                    at_ms: 50_000,
                    node_tag: b"n2",
                    origin_seq: 1,
                    parent: None,
                    body: "s=999999|t=uniquefreshtokenxyz",
                }),
            },
            StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(10_001).unwrap()),
                event: mk_event(EventSpec {
                    source: "edge",
                    stream: "s-fresh",
                    kind: "reply",
                    key: None,
                    at_ms: 50_001,
                    node_tag: b"n2",
                    origin_seq: 2,
                    parent: None,
                    body: "reply payload",
                }),
            },
        ];
        let p_b = dir.path().join("fuse_b.eblk");
        write_segment_from_arc_slice(&p_b, Arc::from(events_b), &opts, 2).unwrap();

        let inputs: Arc<[CompactInput]> = Arc::from([
            CompactInput {
                reader: Arc::new(SegmentReader::open(&p_a, Arc::clone(&codecs)).unwrap()),
                stream_indices: None,
                passthrough_allowed: true,
            },
            CompactInput {
                reader: Arc::new(SegmentReader::open(&p_b, Arc::clone(&codecs)).unwrap()),
                stream_indices: None,
                passthrough_allowed: false,
            },
        ]);
        let p_merged = dir.path().join("fuse_merged.eblk");
        let (sum_merged, stats) =
            compact_segments_inner(&p_merged, &inputs, &opts, 4, fold_dedup_test)
                .unwrap()
                .unwrap();
        assert!(stats.passthrough_blocks > 0);
        assert_eq!(
            sum_merged.filter.kinds,
            LabelFilter::Exact(Box::from([
                Kind::try_from("post").unwrap(),
                Kind::try_from("reply").unwrap(),
            ]))
        );
        let merged_reader = SegmentReader::open(&p_merged, codecs).unwrap();
        let mf = merged_reader.filter();
        assert_filter_covers_fuse_and_bloom(
            mf,
            &expected_terms,
            &expected_senders,
            &expected_parents,
        );
        let merged_fts = mf.fts_fuse.as_ref().unwrap();
        for &term in crate::index::QueryTerms::from_needle("uniquefreshtokenxyz").as_slice() {
            assert!(merged_fts.might_contain(term));
        }
        assert!(
            mf.sender_fuse
                .as_ref()
                .unwrap()
                .might_contain(hash_i64_u64(999_999))
        );
    }

    fn make_stored(seq: u64, spec: EventSpec<'_>) -> StoredEvent {
        StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: mk_event(spec),
        }
    }

    struct CountingTestCodec {
        decode_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl kernel::Codec for CountingTestCodec {
        fn id(&self) -> CodecId {
            CodecId(99)
        }

        fn name(&self) -> &'static str {
            "count-text"
        }

        fn encode(&self, raw: &[u8]) -> Result<Vec<u8>, CodecError> {
            let mut out = Vec::with_capacity(raw.len());
            let mut i = 0usize;
            while i < raw.len() {
                if raw[i] == b'p' {
                    let mut run = 1usize;
                    while i + run < raw.len() && raw[i + run] == b'p' && run < 255 {
                        run += 1;
                    }
                    if run >= 3 {
                        out.push(0xfe);
                        out.push(u8::try_from(run).unwrap());
                        i += run;
                        continue;
                    }
                }
                if raw[i] == 0xfe {
                    out.push(0xfe);
                    out.push(0);
                } else {
                    out.push(raw[i]);
                }
                i += 1;
            }
            Ok(out)
        }

        fn decode(&self, packed: &[u8], expected_len: usize) -> Result<Vec<u8>, CodecError> {
            self.decode_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut out = Vec::with_capacity(expected_len);
            let mut i = 0usize;
            while i < packed.len() {
                if packed[i] == 0xfe {
                    if i + 1 >= packed.len() {
                        return Err(CodecError::Damaged("truncated escape"));
                    }
                    let count = packed[i + 1];
                    if count == 0 {
                        out.push(0xfe);
                    } else {
                        out.extend(std::iter::repeat_n(b'p', usize::from(count)));
                    }
                    i += 2;
                } else {
                    out.push(packed[i]);
                    i += 1;
                }
            }
            if out.len() != expected_len {
                return Err(CodecError::Damaged("count-text len mismatch"));
            }
            Ok(out)
        }
    }

    fn build_q8_diverse_events() -> Vec<StoredEvent> {
        let mut events = Vec::new();
        let mut seq = 1u64;
        let node_a = NodeId::from_public_key(b"q8-node-a");
        let node_b = NodeId::from_public_key(b"q8-node-b");

        for i in 0..40u64 {
            let mut ev = make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: "s-const",
                    kind: "post",
                    key: Some(&format!("k-{i:03}")),
                    at_ms: 1_000 + i64::try_from(i * 10).unwrap(),
                    node_tag: b"q8-node-a",
                    origin_seq: i + 1,
                    parent: None,
                    body: &format!("constant-kind row payload number {i:03}"),
                },
            );
            ev.event.origin = Some(Origin {
                node: node_a,
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            });
            events.push(ev);
            seq += 1;
        }

        let big_payload = "B".repeat(SLAB_PAYLOAD_MAX + 1_024);
        for i in 0..40u64 {
            let kind = if i % 3 == 0 { "post" } else { "reply" };
            let key = if i % 2 == 0 {
                Some(format!("mk-{}", i % 7))
            } else {
                None
            };
            let parent = if i % 5 == 0 {
                Some(Origin {
                    node: node_b,
                    sequence: Sequence::new(NonZeroU64::new(500 + i).unwrap()),
                })
            } else {
                None
            };
            let body = if i == 17 {
                big_payload.as_str()
            } else {
                "mixed-kind payload body"
            };
            let mut ev = make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: "s-mixed",
                    kind,
                    key: key.as_deref(),
                    at_ms: 2_000 + i64::try_from(i * 10).unwrap(),
                    node_tag: b"q8-node-a",
                    origin_seq: i + 1,
                    parent,
                    body,
                },
            );
            ev.event.version = u16::try_from((i % 3) + 1).unwrap();
            ev.event.origin = match i % 3 {
                0 => None,
                1 => Some(Origin {
                    node: node_a,
                    sequence: Sequence::new(NonZeroU64::new(i + 100).unwrap()),
                }),
                _ => Some(Origin {
                    node: node_b,
                    sequence: Sequence::new(NonZeroU64::new(i + 200).unwrap()),
                }),
            };
            if i % 4 == 0 {
                ev.event.dedup_key = Some(DedupKey::of(format!("dedup-{i}").as_bytes()));
            }
            events.push(ev);
            seq += 1;
        }

        for i in 0..20u64 {
            let mut ev = make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: "s-noorig",
                    kind: "post",
                    key: None,
                    at_ms: 3_000 + i64::try_from(i * 10).unwrap(),
                    node_tag: b"q8-node-a",
                    origin_seq: 1,
                    parent: None,
                    body: "origin-none payload",
                },
            );
            ev.event.origin = None;
            events.push(ev);
            seq += 1;
        }
        events
    }

    #[test]
    fn cached_block_soa_matches_read_block_and_shrinks_footprint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q8.eblk");
        let codecs = Arc::new(Codecs::default());
        let events = build_q8_diverse_events();
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 64,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&path, events, &opts).unwrap();

        let reader = SegmentReader::open(&path, codecs).unwrap();
        let blocks = reader.all_blocks().unwrap();
        assert_eq!(blocks.len(), 3);

        for meta in &blocks {
            let expected = reader.read_block(meta).unwrap();
            let cached = reader.decode_block_soa(meta).unwrap();
            assert_eq!(cached.len(), expected.len());
            for (row, exp) in expected.iter().enumerate() {
                assert_eq!(cached.materialize_row(row).as_ref(), Some(exp));
                assert_eq!(cached.cursor_at(row), Some(Cursor::of(exp)));
                assert_eq!(cached.payload_at(row), Some(exp.event.payload.as_ref()));
            }
            assert!(cached.materialize_row(expected.len()).is_none());

            let mid_cursor = Cursor::of(&expected[expected.len() / 2]);
            let expected_pp = expected.partition_point(|s| Cursor::of(s) < mid_cursor);
            assert_eq!(cached.partition_point_cursor_lt(mid_cursor), expected_pp);

            if let Some(sample_key) = expected.iter().find_map(|s| s.event.key.clone()) {
                let kh = hash_bytes_u64(sample_key.as_ref().as_bytes());
                let mut visited = Vec::new();
                cached.visit_key(&sample_key, kh, |stored| {
                    visited.push(stored);
                    true
                });
                let exp_matches: Vec<StoredEvent> = expected
                    .iter()
                    .filter(|s| s.event.key.as_ref() == Some(&sample_key))
                    .cloned()
                    .collect();
                assert_eq!(visited, exp_matches);

                let mut newest = HashMap::new();
                cached.newest_for_key(&sample_key, kh, &mut newest);
                assert_eq!(newest.get(&sample_key), exp_matches.last());
            }

            let aos_struct_bytes = expected.len() * std::mem::size_of::<StoredEvent>();
            let payload_bytes: usize = expected.iter().map(|s| s.event.payload.len()).sum();
            assert!(cached.approx_heap_bytes() < aos_struct_bytes + payload_bytes);
        }
    }

    fn verify_lazy_block_pruning_and_single_decode(
        reader: &SegmentReader,
        meta: &BlockMeta,
        decode_calls: &Arc<std::sync::atomic::AtomicUsize>,
        wanted_kind_idx: u16,
        absent_kind_idx: u16,
        parent: Origin,
    ) {
        let count = meta.event_count as usize;
        decode_calls.store(0, std::sync::atomic::Ordering::SeqCst);

        let mut lazy = LazyBlock::open(reader, meta).unwrap();
        let mut rows: Vec<usize> = (0..count).collect();
        lazy.filter_rows_by_kind(absent_kind_idx, &mut rows)
            .unwrap();
        assert!(rows.is_empty());
        assert!(!lazy.is_col_loaded(ColumnKind::Text));
        assert!(!lazy.is_col_loaded(ColumnKind::Rest));
        assert!(!lazy.is_col_loaded(ColumnKind::Sequences));
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut lazy_time = LazyBlock::open(reader, meta).unwrap();
        let mut rows_time: Vec<usize> = (0..count).collect();
        lazy_time
            .filter_rows_by_time(
                ColumnKind::Times,
                Some(Timestamp::from_millis(9_999_999)),
                None,
                &mut rows_time,
            )
            .unwrap();
        assert!(rows_time.is_empty());
        assert!(lazy_time.is_col_loaded(ColumnKind::Times));
        assert!(!lazy_time.is_col_loaded(ColumnKind::Text));
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut lazy_key = LazyBlock::open(reader, meta).unwrap();
        let mut key_rows = Vec::new();
        lazy_key
            .scan_key_rows(&Key::try_from("nonexistent-key").unwrap(), &mut key_rows)
            .unwrap();
        assert!(key_rows.is_empty());
        assert!(lazy_key.is_col_loaded(ColumnKind::Keys));
        assert!(!lazy_key.is_col_loaded(ColumnKind::Text));
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut lazy_match = LazyBlock::open(reader, meta).unwrap();
        let mut surviving: Vec<usize> = (0..count).collect();
        lazy_match
            .filter_rows_by_kind(wanted_kind_idx, &mut surviving)
            .unwrap();
        lazy_match
            .filter_rows_by_parent(parent, &mut surviving)
            .unwrap();
        assert_eq!(surviving, vec![3]);
        let matcher = TextMatcher::new("needle_target_row");
        let mut lower = String::new();
        assert!(
            lazy_match
                .text_column_matches(&matcher, &mut lower)
                .unwrap()
        );
        assert!(lazy_match.is_col_loaded(ColumnKind::Text));
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let mut decoded = Vec::new();
        lazy_match
            .decode_selected_rows(&surviving, &mut decoded)
            .unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let full = reader.read_block(meta).unwrap();
        assert_eq!(decoded[0], full[3]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lazy_block_prunes_unneeded_columns_single_decodes_and_checks_crc() {
        let dir = tempfile::tempdir().unwrap();
        let decode_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut codecs = Codecs::default();
        codecs
            .add(CountingTestCodec {
                decode_calls: Arc::clone(&decode_calls),
            })
            .unwrap();
        let codecs = Arc::new(codecs);

        let target_parent = Origin {
            node: NodeId::from_public_key(b"q5-parent"),
            sequence: Sequence::new(NonZeroU64::new(42).unwrap()),
        };

        for (label, noise_len, p_len) in
            [("small", 0usize, 32usize), ("large", 3_600usize, 400usize)]
        {
            let path = dir.path().join(format!("q5-{label}.eblk"));
            let p_run = "p".repeat(p_len);
            let mut events = Vec::new();
            for i in 0..24u64 {
                let mut noise = String::with_capacity(noise_len);
                let mut state = crate::index::splitmix64(i + 100);
                for _ in 0..noise_len {
                    state = crate::index::splitmix64(state);
                    let ch = b'a' + u8::try_from(state % 26).unwrap();
                    noise.push(char::from(if ch == b'p' { b'q' } else { ch }));
                }
                let body = if i == 3 {
                    format!("needle_target_row {p_run} {noise}")
                } else {
                    format!("other_row_{i:02} {p_run} {noise}")
                };
                events.push(make_stored(
                    i + 1,
                    EventSpec {
                        source: "src",
                        stream: "room",
                        kind: "post",
                        key: Some(&format!("k-{i:02}")),
                        at_ms: 10_000 + i64::try_from(i * 100).unwrap(),
                        node_tag: b"q5-node",
                        origin_seq: i + 1,
                        parent: (i == 3).then_some(target_parent),
                        body: &body,
                    },
                ));
            }
            events.push(make_stored(
                25,
                EventSpec {
                    source: "src",
                    stream: "other-stream",
                    kind: "reply",
                    key: None,
                    at_ms: 99_000,
                    node_tag: b"q5-node",
                    origin_seq: 25,
                    parent: None,
                    body: "other kind",
                },
            ));
            let opts = SegmentWriteOptions {
                codecs: &codecs,
                text_codec: Some("count-text"),
                fast_text_codec: false,
                zstd_level: 1,
                shapes: &[],
                block_events: 64,
                index: IndexConfig::default(),
                sync_file: false,
                sync_parent_dir: false,
            };
            write_segment(&path, events, &opts).unwrap();

            let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
            let room_blocks = reader
                .blocks_for_stream(&StreamId {
                    source: InstanceName::try_from("src").unwrap(),
                    stream: Stream::try_from("room").unwrap(),
                })
                .unwrap();
            assert_eq!(room_blocks.len(), 1);
            let meta = room_blocks[0];
            if label == "small" {
                assert!(meta.block_len <= LAZY_SINGLE_READ_MAX_BYTES);
            } else {
                assert!(meta.block_len > LAZY_SINGLE_READ_MAX_BYTES);
            }

            let post_kid = reader.kind_index(&Kind::try_from("post").unwrap()).unwrap();
            let reply_kid = reader
                .kind_index(&Kind::try_from("reply").unwrap())
                .unwrap();
            verify_lazy_block_pruning_and_single_decode(
                &reader,
                &meta,
                &decode_calls,
                post_kid,
                reply_kid,
                target_parent,
            );

            let corrupt_path = dir.path().join(format!("q5-{label}-corrupt.eblk"));
            let mut raw = fs::read(&path).unwrap();
            let descs = reader.read_block_header(&meta).unwrap();
            let text_desc = descs[ColumnKind::Text as usize];
            let flip = usize::try_from(
                meta.file_offset + BLOCK_HEADER_BYTES as u64 + u64::from(text_desc.rel_offset),
            )
            .unwrap();
            raw[flip] ^= 0xff;
            fs::write(&corrupt_path, raw).unwrap();

            let corrupt_reader = SegmentReader::open(&corrupt_path, Arc::clone(&codecs)).unwrap();
            let mut corrupt_lazy = LazyBlock::open(&corrupt_reader, &meta).unwrap();
            let mut keys_out = Vec::new();
            corrupt_lazy
                .scan_key_rows(&Key::try_from("k-03").unwrap(), &mut keys_out)
                .unwrap();
            assert_eq!(keys_out, vec![3]);
            let mut lower = String::new();
            let err = corrupt_lazy
                .text_column_matches(&TextMatcher::new("needle"), &mut lower)
                .unwrap_err();
            assert!(matches!(err, SegmentError::Corrupt { .. }));
        }
    }

    #[test]
    fn stream_block_id_range_lookup_is_exact_and_logarithmic_across_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q7-streams.eblk");
        let codecs = Arc::new(Codecs::default());
        let mut events = Vec::new();
        let mut seq = 1u64;
        for s in 0..320u64 {
            let rows_in_stream = if s % 40 == 0 { 12u64 } else { 2u64 };
            let sname = format!("stream-{s:04}");
            for j in 0..rows_in_stream {
                events.push(make_stored(
                    seq,
                    EventSpec {
                        source: "src",
                        stream: &sname,
                        kind: "post",
                        key: None,
                        at_ms: 1_000 + i64::try_from(j).unwrap(),
                        node_tag: b"q7-node",
                        origin_seq: seq,
                        parent: None,
                        body: "payload",
                    },
                ));
                seq += 1;
            }
        }
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 4,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&path, events, &opts).unwrap();

        let reader = SegmentReader::open(&path, codecs).unwrap();
        assert!(reader.dir.pages.len() >= 3);
        for s in 0..320u64 {
            let sid = StreamId {
                source: InstanceName::try_from("src").unwrap(),
                stream: Stream::try_from(format!("stream-{s:04}").as_str()).unwrap(),
            };
            let blocks = reader.blocks_for_stream(&sid).unwrap();
            let expected = (blocks[0].block_id, blocks[blocks.len() - 1].block_id);
            assert_eq!(reader.stream_block_id_range(&sid).unwrap(), Some(expected));
        }
        let missing = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("stream-absent").unwrap(),
        };
        assert_eq!(reader.stream_block_id_range(&missing).unwrap(), None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn coalesced_spans_and_block_reads_respect_gaps_caps_parity_and_crc() {
        let mk_meta = |id: u32, off: u64, len: u32| BlockMeta {
            block_id: id,
            stream_idx: 0,
            file_offset: off,
            block_len: len,
            event_count: 1,
            min_seq: Sequence::FIRST,
            max_seq: Sequence::FIRST,
            earliest_at: Timestamp::from_millis(0),
            latest_at: Timestamp::from_millis(0),
            earliest_ingested_at: Timestamp::from_millis(0),
            latest_ingested_at: Timestamp::from_millis(0),
            kind_mask: 1,
            has_parents: false,
            seq_sorted: true,
            has_dedups: false,
        };

        let synthetic = vec![
            mk_meta(0, 100, 1_000),
            mk_meta(1, 1_100, 1_000),
            mk_meta(2, 2_600, 1_000),
            mk_meta(3, 50_000, 2_000),
            mk_meta(4, 52_000, 5_000),
            mk_meta(5, 57_000, 20_000),
        ];
        let spans = plan_coalesced_spans(&synthetic, 1_000, 8_000).unwrap();
        assert_eq!(spans.len(), 3);
        assert!(plan_coalesced_spans(&[mk_meta(0, u64::MAX - 10, 100)], 1_000, 8_000).is_none());
        assert_eq!(
            spans[0],
            CoalescedSpan {
                start_idx: 0,
                end_idx: 3,
                file_offset: 100,
                span_len: 3_500
            }
        );
        assert_eq!(
            spans[1],
            CoalescedSpan {
                start_idx: 3,
                end_idx: 5,
                file_offset: 50_000,
                span_len: 7_000
            }
        );
        assert_eq!(
            spans[2],
            CoalescedSpan {
                start_idx: 5,
                end_idx: 6,
                file_offset: 57_000,
                span_len: 20_000
            }
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q9-coalesce.eblk");
        let codecs = Arc::new(Codecs::default());
        let mut events = Vec::new();
        for i in 0..80u64 {
            events.push(make_stored(
                i + 1,
                EventSpec {
                    source: "src",
                    stream: "s",
                    kind: "post",
                    key: Some(&format!("k-{i:03}")),
                    at_ms: 1_000 + i64::try_from(i).unwrap(),
                    node_tag: b"q9-node",
                    origin_seq: i + 1,
                    parent: None,
                    body: &format!("coalesced block event payload {i:03} padding"),
                },
            ));
        }
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 8,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&path, events, &opts).unwrap();

        let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
        let blocks = reader.all_blocks().unwrap();
        assert_eq!(blocks.len(), 10);

        let mut expected = Vec::new();
        for meta in &blocks {
            expected.extend(reader.read_block(meta).unwrap());
        }
        let mut got = Vec::new();
        let mut raw_buf = Vec::new();
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        let mut tmp = Vec::new();
        reader
            .for_each_block_coalesced(
                &blocks,
                COALESCE_GAP_BYTES,
                COALESCE_MAX_SPAN_BYTES,
                &mut raw_buf,
                &mut cols,
                &mut tmp,
                |_, decoded| -> Result<bool, SegmentError> {
                    got.append(decoded);
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(got, expected);

        let mut early_blocks = 0usize;
        reader
            .for_each_block_coalesced(
                &blocks,
                COALESCE_GAP_BYTES,
                COALESCE_MAX_SPAN_BYTES,
                &mut raw_buf,
                &mut cols,
                &mut tmp,
                |_, _| -> Result<bool, SegmentError> {
                    early_blocks += 1;
                    Ok(early_blocks < 3)
                },
            )
            .unwrap();
        assert_eq!(early_blocks, 3);

        let corrupt_path = dir.path().join("q9-coalesce-corrupt.eblk");
        let mut file_bytes = fs::read(&path).unwrap();
        let mid_meta = blocks[5];
        let mid_desc = reader.read_block_header(&mid_meta).unwrap()[ColumnKind::Text as usize];
        let flip = usize::try_from(
            mid_meta.file_offset + BLOCK_HEADER_BYTES as u64 + u64::from(mid_desc.rel_offset),
        )
        .unwrap();
        file_bytes[flip] ^= 0xff;
        fs::write(&corrupt_path, file_bytes).unwrap();
        let corrupt_reader = SegmentReader::open(&corrupt_path, codecs).unwrap();
        let err = corrupt_reader
            .for_each_block_coalesced(
                &blocks,
                COALESCE_GAP_BYTES,
                COALESCE_MAX_SPAN_BYTES,
                &mut raw_buf,
                &mut cols,
                &mut tmp,
                |_, _| -> Result<bool, SegmentError> { Ok(true) },
            )
            .unwrap_err();
        assert!(matches!(err, SegmentError::Corrupt { .. }));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tail_coalescence_corrupt_tail_len_and_speculative_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());

        let small_path = dir.path().join("q9-small.eblk");
        let small_events: Vec<StoredEvent> = (0..16u64)
            .map(|i| {
                make_stored(
                    i + 1,
                    EventSpec {
                        source: "src",
                        stream: "room",
                        kind: "post",
                        key: Some(&format!("sk-{i}")),
                        at_ms: 1_000 + i64::try_from(i).unwrap(),
                        node_tag: b"q9-s",
                        origin_seq: i + 1,
                        parent: None,
                        body: &format!("smallspeculative{i:03} token"),
                    },
                )
            })
            .collect();
        let small_opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 8,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&small_path, small_events, &small_opts).unwrap();
        let small_reader = SegmentReader::open(&small_path, Arc::clone(&codecs)).unwrap();
        let fts_dir = small_reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        assert!(small_reader.fts_dir.get().unwrap().inline.is_some());
        let term = crate::index::query_trigrams("smallspeculative005")[0];
        let pidx = fts_dir.find_page(term).unwrap();
        let page = small_reader
            .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[pidx])
            .unwrap();
        assert!(page.lookup_entry(term).is_some());
        let ing_dir = small_reader.ingested_dir().unwrap().unwrap();
        assert!(small_reader.ingested_dir.get().unwrap().inline.is_some());
        let ing_page = small_reader.read_ingested_page(ing_dir.pages[0]).unwrap();
        assert_eq!(ing_page.len(), 16);

        let big_path = dir.path().join("q9-big-tail.eblk");
        let mut big_events = Vec::with_capacity(2_600);
        for i in 0..2_600u64 {
            let sname = format!("long-stream-name-padding-for-large-tail-{i:05}");
            let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
            let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
            let c = char::from(b'a' + u8::try_from((i / 676) % 26).unwrap());
            big_events.push(make_stored(
                i + 1,
                EventSpec {
                    source: "src-big",
                    stream: &sname,
                    kind: "post",
                    key: None,
                    at_ms: 5_000 + i64::try_from(i).unwrap(),
                    node_tag: b"q9-b",
                    origin_seq: i + 1,
                    parent: None,
                    body: &format!("bigtail{a}{b}{c}t{i:04}q"),
                },
            ));
        }
        let big_opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 4,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&big_path, big_events, &big_opts).unwrap();
        let mut raw_big = fs::read(&big_path).unwrap();
        let trailer_start = raw_big.len() - TRAILER_BYTES;
        let orig_tail_len = u32::from_be_bytes(
            raw_big[trailer_start + 16..trailer_start + 20]
                .try_into()
                .unwrap(),
        );
        assert!(u64::from(orig_tail_len) > TAIL_READ_BYTES);

        let big_reader = SegmentReader::open(&big_path, Arc::clone(&codecs)).unwrap();
        assert_eq!(big_reader.streams().len(), 2_600);
        assert_eq!(big_reader.event_count(), 2_600);
        let big_fts = big_reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        assert!(!big_fts.pages.is_empty());
        let big_term = crate::index::query_trigrams("bigtailaaat0000q")[0];
        let bp = big_fts.find_page(big_term).unwrap();
        let bpage = big_reader
            .read_posting_page(PostingSectionKind::Fts, big_fts.pages[bp])
            .unwrap();
        assert!(bpage.lookup_entry(big_term).is_some());

        let corrupt_tail_path = dir.path().join("q9-corrupt-tail-len.eblk");
        raw_big[trailer_start + 16..trailer_start + 20].copy_from_slice(&u32::MAX.to_be_bytes());
        fs::write(&corrupt_tail_path, &raw_big).unwrap();
        let fallback_reader = SegmentReader::open(&corrupt_tail_path, codecs).unwrap();
        assert_eq!(fallback_reader.streams().len(), 2_600);
        assert_eq!(fallback_reader.event_count(), 2_600);
        assert_eq!(
            fallback_reader.all_blocks().unwrap().len(),
            big_reader.all_blocks().unwrap().len()
        );
    }

    #[test]
    fn block_header_slot_guards_corrupt_u32_max_span() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nit-slot.eblk");
        let codecs = Arc::new(Codecs::default());
        let events = vec![make_stored(
            1,
            EventSpec {
                source: "src",
                stream: "room",
                kind: "post",
                key: None,
                at_ms: 1_000,
                node_tag: b"nit",
                origin_seq: 1,
                parent: None,
                body: "ok",
            },
        )];
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 8,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&path, events, &opts).unwrap();
        let mut reader = SegmentReader::open(&path, codecs).unwrap();
        reader.dir.pages[0].first_block = 0;
        reader.dir.pages[0].last_block = u32::MAX;
        assert!(reader.block_header_slot(0).is_none());
    }
}
