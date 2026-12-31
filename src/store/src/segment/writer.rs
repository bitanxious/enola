//! Fresh segment writer, columnar block encoding, term extraction, radix sort, and index finalization.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::num::NonZeroU64;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::{
    CodecId, Codecs, Event, Extracted, FileHash, Key, Kind, NodeId, Sequence, Shape, StoredEvent,
    StreamId, Timestamp, time_bucket_start,
};
#[cfg(not(feature = "mesh"))]
use sha2::{Digest, Sha256};

use crate::engine::{WalChunk, WalFrozen};
use crate::index::{
    Bloom2048, Bloom4096, FastBuildHasher, Fuse8, INGESTED_BLOOM_MAX_BUCKETS,
    INGESTED_SHIFT_COARSE, INGESTED_SHIFT_FINE, canonical_fts_to_filter_hash,
    canonical_sender_to_filter_hash, decode_uvarint, encode_uvarint, for_each_folded_char,
    hash_i64_u64, hash_origin, ingested_coarse_hash, ingested_fine_hash, ordered_i64_to_u64,
    pack_bigram, pack_canonical_bigram, pack_canonical_unigram, pack_trigram_raw,
    pack_trigram_raw_to_canonical, pack_unigram, roll_trigram_raw, shortlex_cmp, splitmix64,
    unorder_u64_to_i64, zigzag_encode,
};
use crate::pool::{PoolError, segment_pool};
use crate::postings::{
    BucketEncoded, FTS_PROMOTE_ROW_MAX, IngestedBucket, MINI_GROUP_BITS, MULTIGRAN_BUDGET_DEN,
    MULTIGRAN_BUDGET_NUM, MULTIGRAN_MIN_BLOCKS, POSTING_PAGE_KEYS, PostingDirBuilder,
    PostingGranularity, RawCompactPostingPage, RawPostingPageBuilder, UNIVERSAL_DF_DEN,
    UNIVERSAL_DF_NUM, compress_raw_posting_pages_batch, delta_uvarint_byte_len,
    stream_ingested_buckets, stream_posting_buckets, stream_single_ingested_bucket,
    stream_single_posting_bucket, zstd_compress_dict_scratch, zstd_compress_tl_scratch,
};
#[cfg(test)]
use crate::postings::{
    encode_ingested_buckets_parallel, encode_posting_buckets_parallel,
    encode_single_ingested_bucket, encode_single_posting_bucket,
};
use crate::wal::sync_dir;

use super::format::{
    BlockKeyFilter, BlockMeta, COLUMN_COUNT, ColumnDesc, ColumnKind, DICT_COL_MAX_BYTES, Directory,
    FLAG_CONSTANT_KIND, FLAG_CUTS_NO_UNSHAPED_REST, FLAG_CUTS_SINGLE_SPAN_TRANSPOSED,
    FLAG_DELTA_ORIGINS, FLAG_SPARSE_EMPTY, FLAG_TIMES_GCD1000, FLAG_TIMES_UNSIGNED_DELTA,
    FLAG_UNIT_STRIDE_SEQ, FLAG_ZSTD_SEG_DICT, FTS_ROW_LEVEL_MAX, FUSE8_FTS_MIN_KEYS,
    FUSE8_PARENT_MIN_KEYS, FUSE8_SENDER_MIN_KEYS, IndexConfig, IndexPageRef, KEY_RANGE_MAX_BYTES,
    MAX_AGG_HOUR_BUCKETS, MAX_COMPACT_BLOCK_HEADER_BYTES, OverlayEntry, PAGE_BLOCKS,
    PARALLEL_BLOCK_WAVE, RADIX_PARALLEL_MIN_LEN, RAW_CODEC, RAW_FLAG_CUTS_NO_UNSHAPED_REST,
    RAW_FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, RAW_FLAG_HAS_DEDUPS, RAW_FLAG_HAS_PARENTS,
    RAW_FLAG_INGESTED_GCD1000, RAW_FLAG_INGESTED_UNSIGNED_DELTA, RAW_FLAG_KIND_CONSTANT,
    RAW_FLAG_ORIGINS_DELTA, RAW_FLAG_TIMES_GCD1000, RAW_FLAG_TIMES_UNSIGNED_DELTA,
    RAW_FLAG_UNIT_STRIDE_SEQ, SCRATCH_TRIM_BYTES, SEGMENT_MAGIC, SEQUENCE_STRIDE,
    SHORT_TERM_EPOCH_MAX_UNIQUE, SHORT_TERM_EPOCH_SLOTS, STREAM_MERGE_PAGE_BATCH, SectionRef,
    SegmentError, SegmentFilter, SegmentKeyRange, SegmentSummary, TOPK_SUMMARY_SENDERS,
    TOPK_SUMMARY_STREAMS, TRAILER_BYTES, TRAILER_FLAG_ADAPTIVE_KEY_FILTERS,
    TRAILER_FLAG_AGG_SUMMARY, TRAILER_FLAG_COLUMNAR_META, TRAILER_FLAG_COMPACT_BLOCKS,
    TRAILER_FLAG_COMPRESSED_META, TRAILER_FLAG_DETACHED_FILTER, TRAILER_FLAG_REST_DICT,
    TRAILER_FLAG_TOPK_SUMMARY, TermFilter2048, TermFilter4096, TopKTracker, WRITE_BUF_BYTES,
    ZSTD_CODEC, ZSTD_MIN_BYTES, build_kinds_label_filter, build_sources_label_filter,
    build_streams_label_filter, compress_section, encode_adaptive_key_filter_page,
    encode_block_page_columnar, encode_dicts_compact, encode_directory, encode_hot_index_dirs,
    encode_overlays, encode_sparse_dedups, encode_sparse_parents, expected_trailer_flags,
    finalize_compact_block_in_place, temp_path_for_boot,
};

const RADIX_PARTITION_SINGLE_MIN_LEN: usize = 65_536;
const QUANTILE_SAMPLE_SIZE: usize = 4_096;
const FTS_FLUSH_BATCH_MAX: usize = 16;

thread_local! {
    static BLOCK_ENC_SCRATCH: RefCell<BlockEncoderScratch> = RefCell::new(BlockEncoderScratch::new());
    static MSD_SORT_SCRATCH: RefCell<(Vec<u64>, Vec<u32>)> = const { RefCell::new((Vec::new(), Vec::new())) };
}

/// Options controlling encoding, indexing, and durability when writing a segment file.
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
    pub boot_gen: u64,
}

pub(super) struct WriteDicts {
    pub(super) streams: Vec<StreamId>,
    pub(super) stream_ids: HashMap<StreamId, u32, FastBuildHasher>,
    pub(super) kinds: Vec<Kind>,
    pub(super) kind_ids: HashMap<Kind, u16, FastBuildHasher>,
    pub(super) nodes: Vec<NodeId>,
    pub(super) node_ids: HashMap<NodeId, u16, FastBuildHasher>,
}

#[derive(Default)]
pub(super) struct PostingPairsSoa {
    pub(super) keys: Vec<u64>,
    pub(super) vals: Vec<u32>,
}

#[derive(Default)]
pub(super) struct ChunkedPairsSoa {
    pub(super) chunks: Vec<PostingPairsSoa>,
    pub(super) total_len: usize,
}

struct ScatteredChunk256 {
    keys: Vec<u64>,
    vals: Vec<u32>,
    offsets: [usize; 257],
}

#[derive(Default)]
pub(super) enum SegmentKeyRangeAcc {
    #[default]
    Empty,
    ShortlexRange {
        min: Vec<u8>,
        max: Vec<u8>,
    },
    Unknown,
}

#[derive(Default)]
pub(super) struct BlockKeyFilterAcc {
    key_count: u32,
    inversions: u32,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
    prev_key: Vec<u8>,
}

pub(super) struct SegmentIndexAcc {
    pub(super) dicts: WriteDicts,
    pub(super) blocks: Vec<BlockMeta>,
    pub(super) key_filters: Vec<BlockKeyFilter>,
    pub(super) key_range: SegmentKeyRangeAcc,
    pub(super) active_overlay_stream: Option<u32>,
    pub(super) active_stream_overlays: HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    pub(super) finished_overlays: Vec<(u32, Key, OverlayEntry)>,
    pub(super) fts_row_pairs: ChunkedPairsSoa,
    pub(super) fts_mg_pairs: ChunkedPairsSoa,
    pub(super) fts_heavy_pairs: ChunkedPairsSoa,
    pub(super) sender_pairs: ChunkedPairsSoa,
    pub(super) parent_pairs: ChunkedPairsSoa,
    pub(super) seq_pairs: PostingPairsSoa,
    pub(super) ingested_rows: ChunkedPairsSoa,
    pub(super) has_parents: bool,
    pub(super) fts_bloom: Bloom4096,
    pub(super) sender_bloom: Bloom2048,
    pub(super) parent_bloom: Bloom2048,
    pub(super) used_low_kinds: u64,
    pub(super) used_high_kinds: HashSet<u16, FastBuildHasher>,
    pub(super) file_hashes: HashSet<FileHash, FastBuildHasher>,
    pub(super) ascii_chars: [u64; 2],
    pub(super) row_bits: u8,
    pub(super) kind_counts: Vec<u64>,
    pub(super) kind_counts_valid: bool,
    pub(super) hour_counts: BTreeMap<i64, u64>,
    pub(super) hour_counts_valid: bool,
    pub(super) rest_dict_raw: Option<Vec<u8>>,
}

pub(super) struct SegmentBounds {
    pub(super) event_count: u64,
    pub(super) min_seq: Sequence,
    pub(super) max_seq: Sequence,
    pub(super) earliest_at: Timestamp,
    pub(super) latest_at: Timestamp,
    pub(super) earliest_ingested: Timestamp,
    pub(super) latest_ingested: Timestamp,
}

pub(super) struct BuiltBlock {
    pub(super) meta: BlockMeta,
    pub(super) key_filter: BlockKeyFilter,
    pub(super) fts_bloom: Bloom4096,
    pub(super) sender_bloom: Bloom2048,
    pub(super) parent_bloom: Bloom2048,
    pub(super) bytes: Vec<u8>,
    pub(super) fts_row_pairs: PostingPairsSoa,
    pub(super) fts_mg_pairs: PostingPairsSoa,
    pub(super) fts_heavy_pairs: PostingPairsSoa,
    pub(super) sender_pairs: PostingPairsSoa,
    pub(super) parent_pairs: PostingPairsSoa,
    pub(super) seq_strides: Vec<u64>,
    pub(super) ingested_rows: PostingPairsSoa,
    pub(super) overlays: Vec<(Key, u32, OverlayEntry)>,
    pub(super) low_kind_mask: u64,
    pub(super) high_kind_ids: Vec<u16>,
    pub(super) kind_counts: Vec<(u16, u32)>,
    pub(super) hour_counts: Vec<(i64, u32)>,
    pub(super) file_hashes: Vec<FileHash>,
    pub(super) ascii_chars: [u64; 2],
}

#[derive(Clone, Copy)]
pub(super) struct BlockTermEntry {
    pub(super) key: u64,
    pub(super) count: u16,
    pub(super) mg_mask: u16,
}

#[derive(Clone, Copy, Default)]
struct BlockTermSlot {
    key: u64,
    epoch: u32,
    id: u32,
}

pub(super) struct BlockTermEpochMap {
    slots: Vec<BlockTermSlot>,
    epoch: u32,
    len: usize,
}

impl BlockTermEpochMap {
    const INIT_SLOTS: usize = 4_096;
    const MAX_RETAINED_SLOTS: usize = 65_536;

    fn new() -> Self {
        Self {
            slots: vec![BlockTermSlot::default(); Self::INIT_SLOTS],
            epoch: 1,
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.len = 0;
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.slots.fill(BlockTermSlot::default());
            self.epoch = 1;
        }
    }

    fn trim(&mut self) {
        if self.slots.len() > Self::MAX_RETAINED_SLOTS {
            self.slots = vec![BlockTermSlot::default(); Self::INIT_SLOTS];
            self.epoch = 1;
            self.len = 0;
        }
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = self.slots.len().saturating_mul(2).max(Self::INIT_SLOTS);
        let mask = new_cap - 1;
        let shift = 64 - new_cap.trailing_zeros();
        let mut next = vec![BlockTermSlot::default(); new_cap];
        let cur_epoch = self.epoch;
        for slot in &self.slots {
            if slot.epoch != cur_epoch {
                continue;
            }
            let mut idx =
                usize::try_from(slot.key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> shift).unwrap_or(0);
            while next[idx].epoch == 1 {
                idx = (idx + 1) & mask;
            }
            next[idx] = BlockTermSlot {
                key: slot.key,
                epoch: 1,
                id: slot.id,
            };
        }
        self.slots = next;
        self.epoch = 1;
    }

    #[inline]
    fn get_or_insert(&mut self, packed: u64, next_id: u32) -> Result<u32, u32> {
        if self.len.saturating_add(1).saturating_mul(5) > self.slots.len().saturating_mul(3) {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let shift = 64 - self.slots.len().trailing_zeros();
        let mut idx =
            usize::try_from(packed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> shift).unwrap_or(0);
        let cur_epoch = self.epoch;
        loop {
            let slot = &mut self.slots[idx];
            if slot.epoch != cur_epoch {
                slot.key = packed;
                slot.epoch = cur_epoch;
                slot.id = next_id;
                self.len += 1;
                return Err(next_id);
            }
            if slot.key == packed {
                return Ok(slot.id);
            }
            idx = (idx + 1) & mask;
        }
    }
}

pub(crate) struct StagedSegment {
    file: File,
    tmp_path: PathBuf,
    final_path: PathBuf,
    tmp_guard: TempPathGuard,
    sync_file: bool,
    sync_parent_dir: bool,
    summary: SegmentSummary,
}

impl StagedSegment {
    #[allow(clippy::too_many_arguments)]
    pub(super) const fn new(
        file: File,
        tmp_path: PathBuf,
        final_path: PathBuf,
        tmp_guard: TempPathGuard,
        sync_file: bool,
        sync_parent_dir: bool,
        summary: SegmentSummary,
    ) -> Self {
        Self {
            file,
            tmp_path,
            final_path,
            tmp_guard,
            sync_file,
            sync_parent_dir,
            summary,
        }
    }

    pub(crate) fn publish(mut self) -> Result<SegmentSummary, SegmentError> {
        if self.sync_file {
            self.file.sync_all()?;
        }
        drop(self.file);
        fs::rename(&self.tmp_path, &self.final_path)?;
        self.tmp_guard.disarm();
        if self.sync_parent_dir
            && let Some(parent) = self.final_path.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir(parent)?;
        }
        Ok(self.summary)
    }
}

#[allow(clippy::struct_excessive_bools)]
pub(super) struct BlockEncoderScratch {
    pub(super) cols: RawBlockColumns,
    pub(super) key_filter: BlockKeyFilterAcc,
    pub(super) all_single_span: bool,
    pub(super) has_unshaped_or_dropped_rest_span: bool,
    pub(super) cuts_gaps: Vec<u8>,
    pub(super) cuts_tlens: Vec<u8>,
    pub(super) cuts_tails: Vec<u8>,
    pub(super) parent_items: Vec<(u16, u16, u64)>,
    pub(super) dedup_items: Vec<(u16, [u8; 16])>,
    pub(super) seq_strides: Vec<u64>,
    pub(super) extracted: Extracted,
    pub(super) file_hashes: Vec<FileHash>,
    pub(super) spans_norm: Vec<(Range<usize>, bool)>,
    pub(super) key_counts: HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    pub(super) trigram_keys: [u64; 512],
    pub(super) trigram_epochs: [u32; 512],
    pub(super) trigram_epoch: u32,
    pub(super) row_trigrams: Vec<u64>,
    pub(super) ascii_chars: [u64; 2],
    pub(super) folded_ascii_uni: [u64; 2],
    pub(super) ascii_bigrams: Box<[u64; 256]>,
    pub(super) ascii_bigrams_multi: Box<[u64; 256]>,
    pub(super) bigram_row: Box<[u16]>,
    pub(super) has_ascii_bigrams: bool,
    pub(super) short_keys: Box<[u64; SHORT_TERM_EPOCH_SLOTS]>,
    pub(super) short_epochs: Box<[u32; SHORT_TERM_EPOCH_SLOTS]>,
    pub(super) short_epoch: u32,
    pub(super) block_short_terms: Vec<u64>,
    pub(super) short_overflowed: bool,
    pub(super) block_term_ids: BlockTermEpochMap,
    pub(super) block_terms: Vec<BlockTermEntry>,
    pub(super) block_fts_raw: Vec<(u32, u32)>,
    pub(super) zstd_scratch: Vec<u8>,
    pub(super) frame_buf: Vec<u8>,
}

#[derive(Default)]
pub(super) struct IngestedBloomBuilder {
    pub(super) prev_fine: Option<i64>,
    pub(super) prev_coarse: Option<i64>,
    pub(super) fine_count: usize,
    pub(super) coarse_count: usize,
    pub(super) fine_bloom: Bloom4096,
    pub(super) coarse_bloom: Bloom4096,
}

#[derive(Clone, Copy)]
pub(super) struct WorkSpanSpec {
    pub(super) block_id: u32,
    pub(super) stream_idx: u32,
    pub(super) is_single_block_stream: bool,
    pub(super) start: usize,
    pub(super) end: usize,
}

pub(super) enum OwnedBlockSource {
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

pub(super) struct TempPathGuard {
    pub(super) path: Option<PathBuf>,
}

#[derive(Clone, Copy)]
pub(super) struct EventSlot {
    at_ms: i64,
    chunk_idx: u32,
    row_idx: u32,
}

#[derive(Clone, Copy)]
pub(super) struct SliceSlot {
    pub(super) at_ms: i64,
    pub(super) seq: u64,
    pub(super) idx: u32,
}

#[derive(Clone, Copy)]
pub(super) enum BlockRows<'a> {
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

type MultigranEmitSlot =
    parking_lot::Mutex<Option<(FtsSortedBucket, Vec<(u64, PostingGranularity)>)>>;

struct FtsSortedBucket {
    rows: PostingPairsSoa,
    mgs: PostingPairsSoa,
    heavies: PostingPairsSoa,
}

struct MultigranCandidate {
    tier: u8,
    score: usize,
    key: u64,
    bucket_idx: u8,
    extra_cost: usize,
    target: PostingGranularity,
}

pub(super) struct StreamedIndexes {
    pub(super) overlays: SectionRef,
    pub(super) fts: SectionRef,
    pub(super) senders: SectionRef,
    pub(super) parents: SectionRef,
    pub(super) seq_map: SectionRef,
    pub(super) ingested_index: SectionRef,
    pub(super) fts_dir: Vec<u8>,
    pub(super) senders_dir: Vec<u8>,
    pub(super) parents_dir: Vec<u8>,
    pub(super) seq_map_dir: Vec<u8>,
    pub(super) ingested_dir: Vec<u8>,
    pub(super) ingested_bloom: Option<Bloom4096>,
    pub(super) has_ingested_fine: bool,
    pub(super) has_ingested_coarse: bool,
    pub(super) fts_fuse: Option<Fuse8>,
    pub(super) sender_fuse: Option<Fuse8>,
    pub(super) parent_fuse: Option<Fuse8>,
    pub(super) has_sender_topk: bool,
    pub(super) top_senders: Box<[(i64, u64)]>,
    pub(super) sender_tail_max: u64,
}

#[derive(Clone, Copy)]
pub(super) struct StreamingSection {
    offset: u64,
    len: u32,
    crc32c: u32,
}

pub(super) struct StreamedIngestedSection {
    pub(super) section: SectionRef,
    pub(super) dir: Vec<u8>,
    pub(super) bloom: Option<Bloom4096>,
    pub(super) has_fine: bool,
    pub(super) has_coarse: bool,
}

#[cfg(test)]
#[derive(Default)]
struct EncodedIngestedParts {
    dir: Vec<u8>,
    body: Vec<u8>,
    bloom: Option<Bloom4096>,
    has_fine: bool,
    has_coarse: bool,
}

#[cfg(test)]
struct IndexBlobs {
    overlays: Vec<u8>,
    fts_dir: Vec<u8>,
    fts_body: Vec<u8>,
    senders_dir: Vec<u8>,
    senders_body: Vec<u8>,
    parents_dir: Vec<u8>,
    parents_body: Vec<u8>,
    seq_map_dir: Vec<u8>,
    seq_map_body: Vec<u8>,
    ingested_dir: Vec<u8>,
    ingested_body: Vec<u8>,
    ingested_bloom: Option<Bloom4096>,
    has_ingested_fine: bool,
    has_ingested_coarse: bool,
    fts_fuse: Option<Fuse8>,
    sender_fuse: Option<Fuse8>,
    parent_fuse: Option<Fuse8>,
    has_sender_topk: bool,
    top_senders: Box<[(i64, u64)]>,
    sender_tail_max: u64,
}

#[derive(Clone)]
pub(super) enum SortedPostingBuckets {
    Single(Arc<BucketEncoded>),
    Partitioned(Arc<[BucketEncoded; 256]>),
}

pub(super) enum SortedIngestedBuckets {
    Single(IngestedBucket),
    Partitioned(Arc<[IngestedBucket; 256]>),
}

#[derive(Default)]
pub(super) struct RawBlockColumns {
    pub(super) seq: Vec<u8>,
    pub(super) kinds: Vec<u8>,
    pub(super) times: Vec<u8>,
    pub(super) ingested: Vec<u8>,
    pub(super) keys: Vec<u8>,
    pub(super) origins: Vec<u8>,
    pub(super) parents: Vec<u8>,
    pub(super) dedups: Vec<u8>,
    pub(super) cuts: Vec<u8>,
    pub(super) text: Vec<u8>,
    pub(super) rest: Vec<u8>,
    pub(super) kind_mask: u64,
    pub(super) low_kind_mask: u64,
    pub(super) high_kind_ids: Vec<u16>,
    pub(super) col_flags: u16,
}

pub(super) struct DictSnapshot {
    pub(super) kind_ids: HashMap<Kind, u16, FastBuildHasher>,
    pub(super) node_ids: HashMap<NodeId, u16, FastBuildHasher>,
}

struct FastSha256 {
    #[cfg(feature = "mesh")]
    inner: ring::digest::Context,
    #[cfg(not(feature = "mesh"))]
    inner: Sha256,
}

pub(super) struct HashedWriter {
    path: PathBuf,
    pub(super) writer: BufWriter<File>,
    hasher: FastSha256,
    pub(super) cursor: u64,
}

#[cfg(test)]
struct FreshSortedBuckets {
    overlays: Vec<u8>,
    fts_sorted: Option<SortedPostingBuckets>,
    sender_sorted: Option<SortedPostingBuckets>,
    has_sender_topk: bool,
    top_senders: Box<[(i64, u64)]>,
    sender_tail_max: u64,
    parent_sorted: Option<SortedPostingBuckets>,
    seq_sorted: Option<SortedPostingBuckets>,
    ing_sorted: Option<SortedIngestedBuckets>,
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
            boot_gen: 0,
        }
    }

    #[inline]
    pub(super) fn target_text_codec_id(&self) -> Option<CodecId> {
        let name = self.text_codec.as_deref()?;
        self.codecs.named(name).map(|c| c.id())
    }
}

impl PostingPairsSoa {
    fn with_capacity(cap: usize) -> Self {
        Self {
            keys: Vec::with_capacity(cap),
            vals: Vec::with_capacity(cap),
        }
    }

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

    #[inline]
    fn push_ingested(&mut self, ts_ms: i64, doc_id: u32) {
        self.keys.push(ordered_i64_to_u64(ts_ms));
        self.vals.push(doc_id);
    }
}

impl ChunkedPairsSoa {
    #[inline]
    fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    #[inline]
    fn push_chunk(&mut self, chunk: PostingPairsSoa) {
        if !chunk.is_empty() {
            self.total_len = self.total_len.saturating_add(chunk.len());
            self.chunks.push(chunk);
        }
    }

    fn into_flat(mut self) -> PostingPairsSoa {
        if self.chunks.is_empty() {
            return PostingPairsSoa::default();
        }
        if self.chunks.len() == 1 {
            return self.chunks.pop().unwrap_or_default();
        }
        let mut out = PostingPairsSoa::with_capacity(self.total_len);
        for chunk in self.chunks {
            out.keys.extend_from_slice(&chunk.keys);
            out.vals.extend_from_slice(&chunk.vals);
        }
        out
    }
}

impl SegmentKeyRangeAcc {
    pub(super) fn record(&mut self, filter: &BlockKeyFilter) {
        match filter {
            BlockKeyFilter::Empty => {}
            BlockKeyFilter::ShortlexRange { min, max } => match self {
                Self::Empty => {
                    *self = Self::ShortlexRange {
                        min: min.to_vec(),
                        max: max.to_vec(),
                    };
                }
                Self::ShortlexRange {
                    min: cur_min,
                    max: cur_max,
                } => {
                    if shortlex_cmp(min, cur_min) == Ordering::Less {
                        cur_min.clear();
                        cur_min.extend_from_slice(min);
                    }
                    if shortlex_cmp(max, cur_max) == Ordering::Greater {
                        cur_max.clear();
                        cur_max.extend_from_slice(max);
                    }
                }
                Self::Unknown => {}
            },
            BlockKeyFilter::Bloom(_) => {
                *self = Self::Unknown;
            }
        }
    }

    pub(super) fn finish(&self) -> SegmentKeyRange {
        match self {
            Self::Empty => SegmentKeyRange::Empty,
            Self::ShortlexRange { min, max } => SegmentKeyRange::ShortlexRange {
                min: min.as_slice().into(),
                max: max.as_slice().into(),
            },
            Self::Unknown => SegmentKeyRange::Unknown,
        }
    }
}

impl BlockKeyFilterAcc {
    fn clear(&mut self) {
        self.key_count = 0;
        self.inversions = 0;
        self.min_key.clear();
        self.max_key.clear();
        self.prev_key.clear();
    }

    fn trim(&mut self) {
        trim_vec(&mut self.min_key);
        trim_vec(&mut self.max_key);
        trim_vec(&mut self.prev_key);
    }

    fn record(&mut self, kbytes: &[u8]) -> bool {
        let strictly_greater = if self.key_count == 0 {
            self.min_key.extend_from_slice(kbytes);
            self.max_key.extend_from_slice(kbytes);
            self.prev_key.extend_from_slice(kbytes);
            true
        } else {
            let prev_ord = shortlex_cmp(kbytes, &self.prev_key);
            if prev_ord == Ordering::Greater && self.inversions == 0 {
                self.max_key.clear();
                self.max_key.extend_from_slice(kbytes);
            } else {
                if shortlex_cmp(kbytes, &self.min_key) == Ordering::Less {
                    self.min_key.clear();
                    self.min_key.extend_from_slice(kbytes);
                }
                if shortlex_cmp(kbytes, &self.max_key) == Ordering::Greater {
                    self.max_key.clear();
                    self.max_key.extend_from_slice(kbytes);
                }
                if prev_ord == Ordering::Less {
                    self.inversions = self.inversions.saturating_add(1);
                }
            }
            self.prev_key.clear();
            self.prev_key.extend_from_slice(kbytes);
            prev_ord == Ordering::Greater
        };
        self.key_count = self.key_count.saturating_add(1);
        strictly_greater
    }

    fn finish(&self, rows: BlockRows<'_>) -> BlockKeyFilter {
        if self.key_count == 0 {
            return BlockKeyFilter::Empty;
        }
        if self.min_key.len() <= KEY_RANGE_MAX_BYTES
            && self.max_key.len() <= KEY_RANGE_MAX_BYTES
            && (self.key_count <= 8
                || u64::from(self.inversions).saturating_mul(8) <= u64::from(self.key_count))
        {
            return BlockKeyFilter::ShortlexRange {
                min: self.min_key.as_slice().into(),
                max: self.max_key.as_slice().into(),
            };
        }
        let mut bloom = Bloom4096::default();
        for row in 0..rows.len() {
            if let Some((_, event)) = rows.get(row)
                && let Some(key) = &event.key
            {
                bloom.insert_bytes_blocked2(key.as_bytes());
            }
        }
        BlockKeyFilter::Bloom(Box::new(bloom))
    }
}

impl RawBlockColumns {
    pub(super) fn clear(&mut self) {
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
    pub(super) fn new() -> Self {
        Self {
            cols: RawBlockColumns::default(),
            key_filter: BlockKeyFilterAcc::default(),
            all_single_span: true,
            has_unshaped_or_dropped_rest_span: false,
            cuts_gaps: Vec::new(),
            cuts_tlens: Vec::new(),
            cuts_tails: Vec::new(),
            parent_items: Vec::new(),
            dedup_items: Vec::new(),
            seq_strides: Vec::new(),
            extracted: Extracted::default(),
            file_hashes: Vec::new(),
            spans_norm: Vec::new(),
            key_counts: HashMap::with_hasher(FastBuildHasher),
            trigram_keys: [0u64; 512],
            trigram_epochs: [0u32; 512],
            trigram_epoch: 0,
            row_trigrams: Vec::new(),
            ascii_chars: [0, 0],
            folded_ascii_uni: [0, 0],
            ascii_bigrams: Box::new([0u64; 256]),
            ascii_bigrams_multi: Box::new([0u64; 256]),
            bigram_row: vec![0u16; 16_384].into_boxed_slice(),
            has_ascii_bigrams: false,
            short_keys: Box::new([0u64; SHORT_TERM_EPOCH_SLOTS]),
            short_epochs: Box::new([0u32; SHORT_TERM_EPOCH_SLOTS]),
            short_epoch: 0,
            block_short_terms: Vec::new(),
            short_overflowed: false,
            block_term_ids: BlockTermEpochMap::new(),
            block_terms: Vec::new(),
            block_fts_raw: Vec::new(),
            zstd_scratch: Vec::new(),
            frame_buf: Vec::new(),
        }
    }

    pub(super) fn clear_for_block(&mut self) {
        self.cols.clear();
        self.key_filter.clear();
        self.all_single_span = true;
        self.has_unshaped_or_dropped_rest_span = false;
        self.cuts_gaps.clear();
        self.cuts_tlens.clear();
        self.cuts_tails.clear();
        self.parent_items.clear();
        self.dedup_items.clear();
        self.seq_strides.clear();
        self.extracted.clear();
        self.file_hashes.clear();
        self.spans_norm.clear();
        self.key_counts.clear();
        self.row_trigrams.clear();
        self.ascii_chars = [0, 0];
        self.folded_ascii_uni = [0, 0];
        if self.has_ascii_bigrams {
            self.ascii_bigrams.fill(0);
            self.ascii_bigrams_multi.fill(0);
            self.has_ascii_bigrams = false;
        }
        self.block_short_terms.clear();
        self.short_overflowed = false;
        self.short_epoch = self.short_epoch.wrapping_add(1);
        if self.short_epoch == 0 {
            self.short_epochs.fill(0);
            self.short_epoch = 1;
        }
        self.block_term_ids.clear();
        self.block_terms.clear();
        self.block_fts_raw.clear();
        self.frame_buf.clear();
    }

    fn trim(&mut self) {
        self.cols.trim();
        self.key_filter.trim();
        trim_vec(&mut self.cuts_gaps);
        trim_vec(&mut self.cuts_tlens);
        trim_vec(&mut self.cuts_tails);
        trim_vec(&mut self.parent_items);
        trim_vec(&mut self.dedup_items);
        trim_vec(&mut self.seq_strides);
        trim_vec(&mut self.file_hashes);
        trim_vec(&mut self.spans_norm);
        trim_vec(&mut self.row_trigrams);
        trim_vec(&mut self.block_short_terms);
        trim_vec(&mut self.block_terms);
        trim_vec(&mut self.block_fts_raw);
        trim_vec(&mut self.zstd_scratch);
        trim_vec(&mut self.frame_buf);
        if self.key_counts.capacity() > 65_536 {
            self.key_counts = HashMap::with_hasher(FastBuildHasher);
        }
        self.block_term_ids.trim();
    }
}

impl IngestedBloomBuilder {
    #[inline]
    pub(super) fn push_sorted(&mut self, ts_ms: i64) {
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

    pub(super) fn finish(self) -> (Option<Bloom4096>, bool, bool) {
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

impl TempPathGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(super) fn disarm(&mut self) {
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
                let event = chunk.events().get(slot.row_idx as usize)?;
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

impl WriteDicts {
    pub(super) fn new() -> Self {
        Self {
            streams: Vec::new(),
            stream_ids: HashMap::with_hasher(FastBuildHasher),
            kinds: Vec::new(),
            kind_ids: HashMap::with_hasher(FastBuildHasher),
            nodes: Vec::new(),
            node_ids: HashMap::with_hasher(FastBuildHasher),
        }
    }

    pub(super) fn intern_stream(&mut self, stream: StreamId) -> u32 {
        if let Some(&id) = self.stream_ids.get(&stream) {
            return id;
        }
        let id = u32::try_from(self.streams.len()).unwrap_or(u32::MAX);
        self.stream_ids.insert(stream.clone(), id);
        self.streams.push(stream);
        id
    }

    pub(super) fn intern_kind(&mut self, kind: &Kind, path: &Path) -> Result<u16, SegmentError> {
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

    pub(super) fn intern_node(&mut self, node: NodeId, path: &Path) -> Result<u16, SegmentError> {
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

    pub(super) fn intern_event_nodes(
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

    pub(super) fn snapshot(&self) -> DictSnapshot {
        DictSnapshot {
            kind_ids: self.kind_ids.clone(),
            node_ids: self.node_ids.clone(),
        }
    }
}

impl FastSha256 {
    fn new() -> Self {
        Self {
            #[cfg(feature = "mesh")]
            inner: ring::digest::Context::new(&ring::digest::SHA256),
            #[cfg(not(feature = "mesh"))]
            inner: Sha256::new(),
        }
    }

    #[inline]
    fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    fn finalize(self) -> [u8; 32] {
        #[cfg(feature = "mesh")]
        {
            let digest = self.inner.finish();
            let mut out = [0u8; 32];
            out.copy_from_slice(digest.as_ref());
            out
        }
        #[cfg(not(feature = "mesh"))]
        {
            self.inner.finalize().into()
        }
    }
}

impl HashedWriter {
    pub(super) fn create(path: &Path) -> Result<Self, SegmentError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            writer: BufWriter::with_capacity(WRITE_BUF_BYTES, file),
            hasher: FastSha256::new(),
            cursor: 0,
        })
    }

    pub(super) fn write_all(&mut self, bytes: &[u8]) -> Result<(), SegmentError> {
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        self.cursor += bytes.len() as u64;
        Ok(())
    }

    pub(super) fn write_section(&mut self, bytes: &[u8]) -> Result<SectionRef, SegmentError> {
        let offset = self.cursor;
        let len = u32::try_from(bytes.len()).map_err(|_| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "index section exceeds 4 GiB u32 limit",
        })?;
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

    pub(super) const fn begin_section(&self) -> StreamingSection {
        StreamingSection {
            offset: self.cursor,
            len: 0,
            crc32c: 0,
        }
    }

    pub(super) fn write_section_chunk(
        &mut self,
        sec: &mut StreamingSection,
        bytes: &[u8],
    ) -> Result<(), SegmentError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let chunk_len = u32::try_from(bytes.len()).map_err(|_| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "index section exceeds 4 GiB u32 limit",
        })?;
        let new_len = sec
            .len
            .checked_add(chunk_len)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "index section exceeds 4 GiB u32 limit",
            })?;
        self.write_all(bytes)?;
        sec.len = new_len;
        sec.crc32c = crc32c::crc32c_append(sec.crc32c, bytes);
        Ok(())
    }

    pub(super) const fn finish_section(sec: StreamingSection) -> SectionRef {
        SectionRef {
            offset: sec.offset,
            len: sec.len,
            crc32c: sec.crc32c,
        }
    }

    pub(super) fn finish_flushed(mut self) -> Result<(File, u64, [u8; 32]), SegmentError> {
        self.writer.flush()?;
        let file = self.writer.into_inner().map_err(io::Error::from)?;
        Ok((file, self.cursor, self.hasher.finalize()))
    }
}

pub(super) enum PassthroughKindInfo {
    Identity(usize),
    Remapped(u64, Vec<u16>),
}

impl SegmentIndexAcc {
    pub(super) fn new(row_bits: u8) -> Self {
        Self {
            dicts: WriteDicts::new(),
            blocks: Vec::new(),
            key_filters: Vec::new(),
            key_range: SegmentKeyRangeAcc::default(),
            active_overlay_stream: None,
            active_stream_overlays: HashMap::with_hasher(FastBuildHasher),
            finished_overlays: Vec::new(),
            fts_row_pairs: ChunkedPairsSoa::default(),
            fts_mg_pairs: ChunkedPairsSoa::default(),
            fts_heavy_pairs: ChunkedPairsSoa::default(),
            sender_pairs: ChunkedPairsSoa::default(),
            parent_pairs: ChunkedPairsSoa::default(),
            seq_pairs: PostingPairsSoa::default(),
            ingested_rows: ChunkedPairsSoa::default(),
            has_parents: false,
            fts_bloom: Bloom4096::default(),
            sender_bloom: Bloom2048::default(),
            parent_bloom: Bloom2048::default(),
            used_low_kinds: 0,
            used_high_kinds: HashSet::with_hasher(FastBuildHasher),
            file_hashes: HashSet::with_hasher(FastBuildHasher),
            ascii_chars: [0, 0],
            row_bits,
            kind_counts: Vec::new(),
            kind_counts_valid: true,
            hour_counts: BTreeMap::new(),
            hour_counts_valid: true,
            rest_dict_raw: None,
        }
    }

    fn absorb_agg_counts(
        &mut self,
        kind_counts: Option<&[(u16, u32)]>,
        hour_counts: Option<&[(i64, u32)]>,
    ) {
        if self.kind_counts_valid {
            if let Some(kc) = kind_counts {
                for &(kid, cnt) in kc {
                    let idx = usize::from(kid);
                    if idx >= self.kind_counts.len() {
                        self.kind_counts.resize(idx + 1, 0);
                    }
                    self.kind_counts[idx] = self.kind_counts[idx].saturating_add(u64::from(cnt));
                }
            } else {
                self.kind_counts_valid = false;
                self.kind_counts.clear();
            }
        }
        if self.hour_counts_valid {
            if let Some(hc) = hour_counts {
                for &(hour_ms, cnt) in hc {
                    *self.hour_counts.entry(hour_ms).or_insert(0) += u64::from(cnt);
                }
                if self.hour_counts.len() > MAX_AGG_HOUR_BUCKETS {
                    self.hour_counts_valid = false;
                    self.hour_counts.clear();
                }
            } else {
                self.hour_counts_valid = false;
                self.hour_counts.clear();
            }
        }
    }

    pub(super) fn flush_active_stream_overlays(&mut self) {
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_passthrough(
        &mut self,
        mut meta: BlockMeta,
        key_filter: BlockKeyFilter,
        file_offset: u64,
        bounds: &mut SegmentBounds,
        input_ascii_chars: [u64; 2],
        kind_info: PassthroughKindInfo,
        kind_counts: Option<&[(u16, u32)]>,
        hour_counts: Option<&[(i64, u32)]>,
    ) {
        self.absorb_agg_counts(kind_counts, hour_counts);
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
        match kind_info {
            PassthroughKindInfo::Remapped(low_mask, high_ids) => {
                self.used_low_kinds |= low_mask;
                for kid in high_ids {
                    self.used_high_kinds.insert(kid);
                }
            }
            PassthroughKindInfo::Identity(input_kinds_len) => {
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
            }
        }
        debug_assert_eq!(self.blocks.len(), meta.block_id as usize);
        self.key_range.record(&key_filter);
        self.key_filters.push(key_filter);
        self.blocks.push(meta);
    }

    pub(super) fn record_passthrough_stream_overlays(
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

    pub(super) fn seed_active_stream_overlays(
        &mut self,
        stream_idx: u32,
        entries: &[(Key, OverlayEntry)],
    ) {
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

    pub(super) fn merge_overlay_hit(
        &mut self,
        key: &Key,
        hits: u32,
        opt_entry: Option<OverlayEntry>,
    ) {
        if let Some((prev_count, prev_entry)) = self.active_stream_overlays.get_mut(key) {
            *prev_count = prev_count.saturating_add(hits);
            if let Some(entry) = opt_entry
                && entry.latest_seq >= prev_entry.latest_seq
            {
                *prev_entry = entry;
            }
        }
    }

    pub(super) fn record_built(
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
        self.absorb_agg_counts(Some(&built.kind_counts), Some(&built.hour_counts));
        self.used_low_kinds |= built.low_kind_mask;
        for kid in built.high_kind_ids {
            self.used_high_kinds.insert(kid);
        }
        for fh in built.file_hashes {
            self.file_hashes.insert(fh);
        }
        self.ascii_chars[0] |= built.ascii_chars[0];
        self.ascii_chars[1] |= built.ascii_chars[1];
        self.fts_bloom.merge_or(&built.fts_bloom);
        self.sender_bloom.merge_or(&built.sender_bloom);
        self.parent_bloom.merge_or(&built.parent_bloom);
        self.fts_row_pairs.push_chunk(built.fts_row_pairs);
        self.fts_mg_pairs.push_chunk(built.fts_mg_pairs);
        self.fts_heavy_pairs.push_chunk(built.fts_heavy_pairs);
        self.sender_pairs.push_chunk(built.sender_pairs);
        self.parent_pairs.push_chunk(built.parent_pairs);
        for stride in built.seq_strides {
            self.seq_pairs.push(stride, built.meta.block_id);
        }
        self.ingested_rows.push_chunk(built.ingested_rows);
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
        self.key_range.record(&built.key_filter);
        self.key_filters.push(built.key_filter);
        self.blocks.push(built.meta);
    }
}

/// Writes a batch of stored events into a new immutable `ENOBLK` v2 segment file.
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

pub(super) fn write_segment_from_arc_slice(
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
    let mut tmp_stream_ids: HashMap<(&[u8], &[u8]), u32, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut stream_counts: Vec<u32> = Vec::new();
    let mut event_stream_ids: Vec<u32> = Vec::with_capacity(events.len());
    let mut intern_cache = InternCaches::default();
    for stored in events.iter() {
        let tmp_id = intern_temp_stream(
            &stored.event,
            &mut tmp_streams,
            &mut tmp_stream_ids,
            &mut stream_counts,
            &mut intern_cache,
            path,
        )?;
        event_stream_ids.push(tmp_id);
        intern_event_dicts(&mut acc.dicts, &stored.event, &mut intern_cache, path)?;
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
    write_segment_from_wal_chunks_staged(path, frozen, opts, inner_workers)?.publish()
}

pub(crate) fn write_segment_from_wal_chunks_staged(
    path: &Path,
    frozen: Arc<WalFrozen>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<StagedSegment, SegmentError> {
    let mut total_events = 0usize;
    for chunk in &frozen.chunks {
        let chunk_events = chunk.events();
        if chunk_events.len() > u32::MAX as usize {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "wal chunk exceeds u32 capacity",
            });
        }
        total_events = total_events
            .checked_add(chunk_events.len())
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

    let (stream_offsets, slots) =
        if total_events >= 16_384 && inner_workers > 1 && frozen.chunks.len() >= 4 {
            intern_and_partition_wal_parallel(path, &mut acc, &frozen, total_events, inner_workers)?
        } else {
            let mut tmp_streams: Vec<Option<StreamId>> = Vec::new();
            let mut tmp_stream_ids: HashMap<(&[u8], &[u8]), u32, FastBuildHasher> =
                HashMap::with_hasher(FastBuildHasher);
            let mut stream_counts: Vec<u32> = Vec::new();
            let mut event_stream_ids: Vec<u32> = Vec::with_capacity(total_events);
            let mut intern_cache = InternCaches::default();
            for chunk in &frozen.chunks {
                for ev in chunk.events() {
                    let tmp_id = intern_temp_stream(
                        ev,
                        &mut tmp_streams,
                        &mut tmp_stream_ids,
                        &mut stream_counts,
                        &mut intern_cache,
                        path,
                    )?;
                    event_stream_ids.push(tmp_id);
                    intern_event_dicts(&mut acc.dicts, ev, &mut intern_cache, path)?;
                }
            }
            let (remap, stream_offsets) =
                sort_and_install_streams(&mut acc, tmp_streams, &stream_counts);
            let slots = partition_chunk_slots(
                &frozen.chunks,
                total_events,
                &event_stream_ids,
                &remap,
                &stream_offsets,
            );
            (stream_offsets, slots)
        };
    let specs = build_work_specs(path, &stream_offsets, block_cap, max_blocks)?;
    let source = Arc::new(OwnedBlockSource::Chunks {
        frozen,
        slots: Arc::from(slots),
    });
    write_segment_from_source_staged(
        path,
        &mut acc,
        &source,
        &specs,
        row_bits,
        opts,
        inner_workers,
    )
}

struct LocalWalIntern {
    streams: Vec<StreamId>,
    offsets: Vec<usize>,
    slots: Vec<EventSlot>,
    first_keys: Vec<(i64, Sequence)>,
    last_keys: Vec<(i64, Sequence)>,
    needs_sort: Vec<bool>,
    kinds: Vec<Kind>,
    nodes: Vec<NodeId>,
}

fn split_wal_chunk_ranges(
    chunks: &[WalChunk],
    total_events: usize,
    max_parts: usize,
) -> Vec<Range<usize>> {
    let parts = max_parts.clamp(1, chunks.len().max(1));
    let target = total_events.div_ceil(parts).max(1);
    let mut ranges = Vec::with_capacity(parts);
    let mut start = 0usize;
    while start < chunks.len() {
        let mut acc = 0usize;
        let mut end = start;
        while end < chunks.len() && (end == start || acc + chunks[end].events().len() <= target) {
            acc += chunks[end].events().len();
            end += 1;
        }
        ranges.push(start..end);
        start = end;
    }
    ranges
}

fn intern_wal_chunk_range(
    chunks: &[WalChunk],
    range: Range<usize>,
    path: &Path,
) -> Result<LocalWalIntern, SegmentError> {
    let local_events: usize = chunks[range.clone()].iter().map(|c| c.events().len()).sum();
    let mut tmp_streams: Vec<Option<StreamId>> = Vec::new();
    let mut tmp_stream_ids: HashMap<(&[u8], &[u8]), u32, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut counts: Vec<u32> = Vec::new();
    let mut local_sids: Vec<u32> = Vec::with_capacity(local_events);
    let mut local_dicts = WriteDicts::new();
    let mut cache = InternCaches::default();

    for chunk in &chunks[range.clone()] {
        for ev in chunk.events() {
            let sid = intern_temp_stream(
                ev,
                &mut tmp_streams,
                &mut tmp_stream_ids,
                &mut counts,
                &mut cache,
                path,
            )?;
            local_sids.push(sid);
            intern_event_dicts(&mut local_dicts, ev, &mut cache, path)?;
        }
    }

    let num_streams = tmp_streams.len();
    let mut offsets = Vec::with_capacity(num_streams + 1);
    let mut acc_off = 0usize;
    offsets.push(0);
    for &c in &counts {
        acc_off += c as usize;
        offsets.push(acc_off);
    }

    let mut cursors = offsets[..num_streams].to_vec();
    let mut first_keys = vec![(i64::MIN, Sequence::FIRST); num_streams];
    let mut last_keys = vec![(i64::MIN, Sequence::FIRST); num_streams];
    let mut has_prev = vec![false; num_streams];
    let mut needs_sort = vec![false; num_streams];
    let mut slots = vec![
        EventSlot {
            at_ms: 0,
            chunk_idx: 0,
            row_idx: 0,
        };
        local_events
    ];

    let mut flat_idx = 0usize;
    for (rel_idx, chunk) in chunks[range.clone()].iter().enumerate() {
        let chunk_u32 = u32::try_from(range.start + rel_idx).unwrap_or(u32::MAX);
        for (row_idx, ev) in chunk.events().iter().enumerate() {
            let sid = local_sids[flat_idx] as usize;
            let at_ms = ev.at.as_millis();
            let seq = chunk.first_seq.plus(row_idx as u64);
            if has_prev[sid] {
                let (prev_at, prev_seq) = last_keys[sid];
                if at_ms < prev_at || (at_ms == prev_at && seq < prev_seq) {
                    needs_sort[sid] = true;
                }
            } else {
                has_prev[sid] = true;
                first_keys[sid] = (at_ms, seq);
            }
            last_keys[sid] = (at_ms, seq);
            let dst = cursors[sid];
            slots[dst] = EventSlot {
                at_ms,
                chunk_idx: chunk_u32,
                row_idx: u32::try_from(row_idx).unwrap_or(u32::MAX),
            };
            cursors[sid] = dst + 1;
            flat_idx += 1;
        }
    }

    let streams = tmp_streams.into_iter().flatten().collect();
    Ok(LocalWalIntern {
        streams,
        offsets,
        slots,
        first_keys,
        last_keys,
        needs_sort,
        kinds: local_dicts.kinds,
        nodes: local_dicts.nodes,
    })
}

fn intern_and_partition_wal_parallel(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    frozen: &Arc<WalFrozen>,
    total_events: usize,
    inner_workers: usize,
) -> Result<(Vec<usize>, Vec<EventSlot>), SegmentError> {
    let workers = inner_workers.clamp(1, 32);
    let ranges: Arc<[Range<usize>]> = Arc::from(split_wal_chunk_ranges(
        &frozen.chunks,
        total_events,
        workers,
    ));
    let num_parts = ranges.len();
    let frozen_ref = Arc::clone(frozen);
    let ranges_ref = Arc::clone(&ranges);
    let path_arc: Arc<Path> = Arc::from(path);
    let results = segment_pool()
        .run_collect(num_parts, num_parts, move |idx| {
            intern_wal_chunk_range(&frozen_ref.chunks, ranges_ref[idx].clone(), &path_arc)
        })
        .map_err(|err| pool_err(path, err))?;
    let mut locals = Vec::with_capacity(results.len());
    for res in results {
        locals.push(res?);
    }
    merge_parallel_wal_intern(path, acc, &frozen.chunks, total_events, &mut locals)
}

fn merge_parallel_wal_intern(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    chunks: &[WalChunk],
    total_events: usize,
    locals: &mut [LocalWalIntern],
) -> Result<(Vec<usize>, Vec<EventSlot>), SegmentError> {
    for local in locals.iter() {
        for kind in &local.kinds {
            let _ = acc.dicts.intern_kind(kind, path)?;
        }
        for &node in &local.nodes {
            let _ = acc.dicts.intern_node(node, path)?;
        }
    }

    let mut global_streams: Vec<Option<StreamId>> = Vec::new();
    let mut stream_ids: HashMap<(&str, &str), u32, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut stream_parts: Vec<Vec<(u16, u32)>> = Vec::new();
    for (w_idx, local) in locals.iter().enumerate() {
        let w_u16 = u16::try_from(w_idx).unwrap_or(u16::MAX);
        for (l_sid, stream) in local.streams.iter().enumerate() {
            let l_u32 = u32::try_from(l_sid).unwrap_or(u32::MAX);
            let key = (stream.source.as_ref(), stream.stream.as_ref());
            if let Some(&gid) = stream_ids.get(&key) {
                stream_parts[gid as usize].push((w_u16, l_u32));
            } else {
                let gid =
                    u32::try_from(global_streams.len()).map_err(|_| SegmentError::Corrupt {
                        path: path.to_path_buf(),
                        reason: "stream dictionary exceeded u32 capacity",
                    })?;
                global_streams.push(Some(stream.clone()));
                stream_ids.insert(key, gid);
                let mut parts = Vec::with_capacity(locals.len());
                parts.push((w_u16, l_u32));
                stream_parts.push(parts);
            }
        }
    }

    let num_streams = global_streams.len();
    let mut perm: Vec<u32> = (0..u32::try_from(num_streams).unwrap_or(u32::MAX)).collect();
    perm.sort_unstable_by(|&a, &b| global_streams[a as usize].cmp(&global_streams[b as usize]));

    let monotonic_chunks = chunks_have_monotonic_sequences(chunks);
    let mut stream_offsets = Vec::with_capacity(num_streams + 1);
    let mut slots = Vec::with_capacity(total_events);
    acc.dicts.streams.reserve(num_streams);
    stream_offsets.push(0);

    for &old_id in &perm {
        if let Some(sid) = global_streams[old_id as usize].take() {
            acc.dicts.streams.push(sid);
        }
        let start = slots.len();
        let mut prev_last: Option<(i64, Sequence)> = None;
        let mut needs_sort = false;
        for &(w_u16, l_u32) in &stream_parts[old_id as usize] {
            let local = &locals[usize::from(w_u16)];
            let ls = l_u32 as usize;
            let s = local.offsets[ls];
            let e = local.offsets[ls + 1];
            if s == e {
                continue;
            }
            if local.needs_sort[ls] {
                needs_sort = true;
            }
            if let Some((prev_at, prev_seq)) = prev_last {
                let (first_at, first_seq) = local.first_keys[ls];
                if first_at < prev_at || (first_at == prev_at && first_seq < prev_seq) {
                    needs_sort = true;
                }
            }
            prev_last = Some(local.last_keys[ls]);
            slots.extend_from_slice(&local.slots[s..e]);
        }
        if needs_sort {
            let slice = &mut slots[start..];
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
        stream_offsets.push(slots.len());
    }
    Ok((stream_offsets, slots))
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
        for (row_idx, ev) in chunk.events().iter().enumerate() {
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

#[derive(Default)]
struct InternCaches<'a> {
    stream: Option<(&'a [u8], &'a [u8], u32)>,
    kind: Option<&'a str>,
    origin_node: Option<NodeId>,
    parent_node: Option<NodeId>,
}

fn intern_temp_stream<'a>(
    ev: &'a Event,
    tmp_streams: &mut Vec<Option<StreamId>>,
    tmp_stream_ids: &mut HashMap<(&'a [u8], &'a [u8]), u32, FastBuildHasher>,
    stream_counts: &mut Vec<u32>,
    cache: &mut InternCaches<'a>,
    path: &Path,
) -> Result<u32, SegmentError> {
    let key = (ev.source.as_bytes(), ev.stream.as_bytes());
    if let Some((ls, lst, id)) = cache.stream
        && ls == key.0
        && lst == key.1
    {
        stream_counts[id as usize] = stream_counts[id as usize].saturating_add(1);
        return Ok(id);
    }
    if let Some(&id) = tmp_stream_ids.get(&key) {
        stream_counts[id as usize] = stream_counts[id as usize].saturating_add(1);
        cache.stream = Some((key.0, key.1, id));
        return Ok(id);
    }
    let id = u32::try_from(tmp_streams.len()).map_err(|_| SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "stream dictionary exceeded u32 capacity",
    })?;
    tmp_streams.push(Some(StreamId::of(ev)));
    tmp_stream_ids.insert(key, id);
    stream_counts.push(1);
    cache.stream = Some((key.0, key.1, id));
    Ok(id)
}

fn intern_event_dicts<'a>(
    dicts: &mut WriteDicts,
    ev: &'a Event,
    cache: &mut InternCaches<'a>,
    path: &Path,
) -> Result<(), SegmentError> {
    let kind_str = ev.kind.as_ref();
    if cache.kind != Some(kind_str) {
        let _ = dicts.intern_kind(&ev.kind, path)?;
        cache.kind = Some(kind_str);
    }
    if let Some(origin) = ev.origin
        && cache.origin_node != Some(origin.node)
    {
        let _ = dicts.intern_node(origin.node, path)?;
        cache.origin_node = Some(origin.node);
    }
    if let Some(parent) = ev.parent
        && cache.parent_node != Some(parent.node)
    {
        let _ = dicts.intern_node(parent.node, path)?;
        cache.parent_node = Some(parent.node);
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
        let Some(last_off) = chunk.events().len().checked_sub(1) else {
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
    write_segment_from_source_staged(path, acc, source, specs, row_bits, opts, inner_workers)?
        .publish()
}

fn write_segment_from_source_staged(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    source: &Arc<OwnedBlockSource>,
    specs: &[WorkSpanSpec],
    row_bits: u8,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<StagedSegment, SegmentError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let snap = Arc::new(acc.dicts.snapshot());
    let tmp_path = temp_path_for_boot(path, opts.boot_gen);
    let tmp_guard = TempPathGuard::new(tmp_path.clone());
    let mut out = HashedWriter::create(&tmp_path)?;
    out.write_all(SEGMENT_MAGIC)?;
    let mut bounds = empty_bounds();

    for wave in specs.chunks(PARALLEL_BLOCK_WAVE) {
        let built_wave = build_block_wave(
            path,
            source,
            wave,
            row_bits,
            &snap,
            opts,
            None,
            inner_workers,
        )?;
        for built in built_wave {
            let file_offset = out.cursor;
            out.write_all(&built.bytes)?;
            acc.record_built(built, file_offset, &mut bounds, None);
        }
    }

    let indexes = write_fresh_indexes_streaming(path, &mut out, acc, opts, inner_workers)?;
    let (file, summary) = finish_segment_file_staged(out, acc, &bounds, opts, indexes)?;
    trim_msd_sort_scratch();
    Ok(StagedSegment::new(
        file,
        tmp_path,
        path.to_path_buf(),
        tmp_guard,
        opts.sync_file,
        opts.sync_parent_dir,
        summary,
    ))
}

pub(super) fn default_inner_workers() -> usize {
    crate::pool::max_threads()
}

pub(super) fn empty_bounds() -> SegmentBounds {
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

pub(super) fn compute_row_bits(block_cap: usize) -> u8 {
    let bits = (usize::BITS - block_cap.saturating_sub(1).leading_zeros()).clamp(1, 16);
    u8::try_from(bits).unwrap_or(16)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_block_wave(
    path: &Path,
    source: &Arc<OwnedBlockSource>,
    wave: &[WorkSpanSpec],
    row_bits: u8,
    snap: &Arc<DictSnapshot>,
    opts: &Arc<OwnedWriteOptions>,
    seg_dict: Option<&Arc<zstd::dict::EncoderDictionary<'static>>>,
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
                seg_dict.map(Arc::as_ref),
            )?);
        }
        return Ok(out);
    }

    let specs_arc: Arc<[WorkSpanSpec]> = Arc::from(wave);
    let source_ref = Arc::clone(source);
    let snap_ref = Arc::clone(snap);
    let opts_ref = Arc::clone(opts);
    let dict_ref = seg_dict.cloned();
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
                dict_ref.as_deref(),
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
pub(super) fn build_single_block_tl(
    path: &Path,
    block_id: u32,
    stream_idx: u32,
    is_single_block_stream: bool,
    rows: BlockRows<'_>,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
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
    let mut unit_stride_seq = true;
    let mut prev_seq_check = first_seq;
    let mut times_monotonic = true;
    let mut times_gcd1000 = true;
    let mut prev_at_check = first_ev.at.as_millis();
    let mut ingested_monotonic = true;
    let mut ingested_gcd1000 = true;
    let mut prev_ing_check = first_ev.ingested_at.as_millis();
    let first_version = first_ev.version;
    let mut uniform_kind = true;
    let first_origin_node = first_ev.origin.map(|o| o.node);
    let mut uniform_origin_node = first_origin_node.is_some();
    let mut all_origins_none = first_origin_node.is_none();
    let mut all_keys_empty = first_ev.key.is_none();

    for pos in 1..rows.len() {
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
        if unit_stride_seq && prev_seq_check.get().checked_add(1) != Some(sequence.get()) {
            unit_stride_seq = false;
        }
        prev_seq_check = sequence;
        let at_ms = event.at.as_millis();
        if times_monotonic {
            match at_ms.checked_sub(prev_at_check) {
                Some(delta) if delta >= 0 => {
                    if times_gcd1000 && delta % 1_000 != 0 {
                        times_gcd1000 = false;
                    }
                }
                _ => {
                    times_monotonic = false;
                    times_gcd1000 = false;
                }
            }
        }
        prev_at_check = at_ms;
        earliest_at = earliest_at.min(event.at);
        latest_at = latest_at.max(event.at);
        let ing_ms = event.ingested_at.as_millis();
        if ingested_monotonic {
            match ing_ms.checked_sub(prev_ing_check) {
                Some(delta) if delta >= 0 => {
                    if ingested_gcd1000 && delta % 1_000 != 0 {
                        ingested_gcd1000 = false;
                    }
                }
                _ => {
                    ingested_monotonic = false;
                    ingested_gcd1000 = false;
                }
            }
        }
        prev_ing_check = ing_ms;
        earliest_ingested = earliest_ingested.min(event.ingested_at);
        latest_ingested = latest_ingested.max(event.ingested_at);
        if uniform_kind && (event.version != first_version || event.kind != first_ev.kind) {
            uniform_kind = false;
        }
        if uniform_origin_node && event.origin.map(|o| o.node) != first_origin_node {
            uniform_origin_node = false;
        }
        if all_origins_none && event.origin.is_some() {
            all_origins_none = false;
        }
        if all_keys_empty && event.key.is_some() {
            all_keys_empty = false;
        }
    }

    let times_const = earliest_at == latest_at;
    let ingested_const = earliest_ingested == latest_ingested;

    BLOCK_ENC_SCRATCH.with(|cell| {
        let scratch = &mut *cell.borrow_mut();
        scratch.clear_for_block();
        if unit_stride_seq {
            scratch.cols.col_flags |= RAW_FLAG_UNIT_STRIDE_SEQ;
        }
        if !times_const && times_monotonic {
            scratch.cols.col_flags |= RAW_FLAG_TIMES_UNSIGNED_DELTA;
            if times_gcd1000 {
                scratch.cols.col_flags |= RAW_FLAG_TIMES_GCD1000;
            }
        }
        if !ingested_const && ingested_monotonic {
            scratch.cols.col_flags |= RAW_FLAG_INGESTED_UNSIGNED_DELTA;
            if ingested_gcd1000 {
                scratch.cols.col_flags |= RAW_FLAG_INGESTED_GCD1000;
            }
        }
        let mut block_kind_counts: Vec<(u16, u32)> = Vec::new();
        let mut block_hour_counts: Vec<(i64, u32)> = Vec::new();
        let single_hour =
            time_bucket_start(earliest_at, 3_600_000) == time_bucket_start(latest_at, 3_600_000);
        if single_hour {
            block_hour_counts.push((
                time_bucket_start(earliest_at, 3_600_000),
                u32::try_from(rows.len()).unwrap_or(u32::MAX),
            ));
        }
        if uniform_kind {
            let first_kind = snap.kind_ids.get(&first_ev.kind).copied().unwrap_or(0);
            block_kind_counts.push((first_kind, u32::try_from(rows.len()).unwrap_or(u32::MAX)));
            scratch.cols.col_flags |= RAW_FLAG_KIND_CONSTANT;
            scratch
                .cols
                .kinds
                .extend_from_slice(&first_kind.to_be_bytes());
            scratch
                .cols
                .kinds
                .extend_from_slice(&first_version.to_be_bytes());
            scratch.cols.kind_mask = 1u64 << (first_kind % 64);
            if first_kind < 64 {
                scratch.cols.low_kind_mask = 1u64 << first_kind;
            } else {
                scratch.cols.high_kind_ids.push(first_kind);
            }
        }
        if uniform_origin_node && let Some(node) = first_origin_node {
            scratch.cols.col_flags |= RAW_FLAG_ORIGINS_DELTA;
            let nid = snap.node_ids.get(&node).copied().unwrap_or(0);
            scratch.cols.origins.extend_from_slice(&nid.to_be_bytes());
        }

        let mut fts_bloom = Bloom4096::default();
        let mut sender_bloom = Bloom2048::default();
        let mut parent_bloom = Bloom2048::default();
        let mut sender_pairs = if opts.index.sender_enabled {
            PostingPairsSoa::with_capacity(rows.len())
        } else {
            PostingPairsSoa::default()
        };
        let mut parent_pairs = PostingPairsSoa::default();
        let mut ingested_rows = PostingPairsSoa::with_capacity(rows.len());
        let mut any_heavy_fts = false;
        let mut track_key_counts = !is_single_block_stream;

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

            if !unit_stride_seq {
                encode_uvarint(
                    zigzag_encode(sequence.get().wrapping_sub(prev_seq).cast_signed()),
                    &mut scratch.cols.seq,
                );
                prev_seq = sequence.get();
            }
            scratch.seq_strides.push(sequence.get() / SEQUENCE_STRIDE);

            if !uniform_kind {
                let kind_id = snap.kind_ids.get(&event.kind).copied().unwrap_or(0);
                if let Some((_, c)) = block_kind_counts.iter_mut().find(|(k, _)| *k == kind_id) {
                    *c = c.saturating_add(1);
                } else {
                    block_kind_counts.push((kind_id, 1));
                }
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
            if !single_hour {
                let h = time_bucket_start(event.at, 3_600_000);
                if let Some((_, c)) = block_hour_counts.iter_mut().find(|(b, _)| *b == h) {
                    *c = c.saturating_add(1);
                } else {
                    block_hour_counts.push((h, 1));
                }
            }

            if !times_const {
                let at_ms = event.at.as_millis();
                if times_monotonic {
                    let delta = at_ms.wrapping_sub(prev_at).cast_unsigned();
                    let encoded = if times_gcd1000 { delta / 1_000 } else { delta };
                    encode_uvarint(encoded, &mut scratch.cols.times);
                } else {
                    encode_uvarint(
                        zigzag_encode(at_ms.wrapping_sub(prev_at)),
                        &mut scratch.cols.times,
                    );
                }
                prev_at = at_ms;
            }
            let ing_ms = event.ingested_at.as_millis();
            if !ingested_const {
                if ingested_monotonic {
                    let delta = ing_ms.wrapping_sub(prev_ingested).cast_unsigned();
                    let encoded = if ingested_gcd1000 {
                        delta / 1_000
                    } else {
                        delta
                    };
                    encode_uvarint(encoded, &mut scratch.cols.ingested);
                } else {
                    encode_uvarint(
                        zigzag_encode(ing_ms.wrapping_sub(prev_ingested)),
                        &mut scratch.cols.ingested,
                    );
                }
                prev_ingested = ing_ms;
            }
            ingested_rows.push_ingested(ing_ms, doc_id);

            if !all_keys_empty {
                record_row_key_fast(
                    row,
                    sequence,
                    event,
                    rows,
                    &mut track_key_counts,
                    &mut scratch.key_filter,
                    &mut scratch.cols.keys,
                    &mut scratch.key_counts,
                );
            }
            record_row_provenance_fast(
                row_u16,
                doc_id,
                event,
                snap,
                uniform_origin_node,
                all_origins_none,
                &mut prev_origin_seq,
                &mut scratch.cols.origins,
                &mut scratch.parent_items,
                &mut parent_pairs,
                &mut parent_bloom,
                &mut scratch.dedup_items,
            );
            record_row_payload_fast(
                row,
                row_u16,
                row_bits,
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

        if scratch.all_single_span {
            scratch.cols.col_flags |= RAW_FLAG_CUTS_SINGLE_SPAN_TRANSPOSED;
            let total_cuts =
                scratch.cuts_gaps.len() + scratch.cuts_tlens.len() + scratch.cuts_tails.len();
            scratch.cols.cuts.reserve(total_cuts);
            scratch.cols.cuts.extend_from_slice(&scratch.cuts_gaps);
            scratch.cols.cuts.extend_from_slice(&scratch.cuts_tlens);
            scratch.cols.cuts.extend_from_slice(&scratch.cuts_tails);
        }
        if !scratch.has_unshaped_or_dropped_rest_span {
            scratch.cols.col_flags |= RAW_FLAG_CUTS_NO_UNSHAPED_REST;
        }

        scratch.seq_strides.sort_unstable();
        scratch.seq_strides.dedup();
        let seq_strides = scratch.seq_strides.clone();
        let overlays = finalize_block_overlays(&mut scratch.key_counts, is_single_block_stream);

        let (mut fts_row_pairs, fts_mg_pairs, mut fts_heavy_pairs) = finalize_block_fts_pairs(
            block_id,
            row_bits,
            rows.len(),
            &scratch.block_fts_raw,
            &scratch.block_terms,
            any_heavy_fts,
        );
        if opts.index.fts_enabled {
            append_block_short_terms(
                block_id,
                row_bits,
                scratch,
                &mut fts_row_pairs,
                &mut fts_heavy_pairs,
                &mut fts_bloom,
            );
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

        let key_filter = scratch.key_filter.finish(rows);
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
        let file_hashes = if scratch.file_hashes.is_empty() {
            Vec::new()
        } else {
            scratch.file_hashes.sort_unstable();
            scratch.file_hashes.dedup();
            scratch.file_hashes.clone()
        };

        let frame_start = frame_block_columns_into(
            &scratch.cols,
            opts,
            seg_dict,
            &mut scratch.zstd_scratch,
            &mut scratch.frame_buf,
        );
        let bytes = scratch.frame_buf[frame_start..].to_vec();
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
            key_filter,
            fts_bloom,
            sender_bloom,
            parent_bloom,
            bytes,
            fts_row_pairs,
            fts_mg_pairs,
            fts_heavy_pairs,
            sender_pairs,
            parent_pairs,
            seq_strides,
            ingested_rows,
            overlays,
            low_kind_mask,
            high_kind_ids,
            kind_counts: block_kind_counts,
            hour_counts: block_hour_counts,
            file_hashes,
            ascii_chars,
        })
    })
}

fn finalize_block_fts_pairs(
    block_id: u32,
    row_bits: u8,
    row_count: usize,
    raw_pairs: &[(u32, u32)],
    block_terms: &[BlockTermEntry],
    any_heavy: bool,
) -> (PostingPairsSoa, PostingPairsSoa, PostingPairsSoa) {
    let mut mg_pairs = PostingPairsSoa::default();
    let mut heavy_pairs = PostingPairsSoa::default();
    if !any_heavy {
        let mut kept_rows = PostingPairsSoa::with_capacity(raw_pairs.len());
        for &(term_id, doc_id) in raw_pairs {
            kept_rows.push(block_terms[term_id as usize].key, doc_id);
        }
        return (kept_rows, mg_pairs, heavy_pairs);
    }
    let kept_cap: usize = block_terms
        .iter()
        .map(|entry| {
            let count = usize::from(entry.count);
            if count <= FTS_ROW_LEVEL_MAX { count } else { 0 }
        })
        .sum();
    let mut kept_rows = PostingPairsSoa::with_capacity(kept_cap);
    for &(term_id, doc_id) in raw_pairs {
        let entry = block_terms[term_id as usize];
        if usize::from(entry.count) <= FTS_ROW_LEVEL_MAX {
            kept_rows.push(entry.key, doc_id);
        }
    }
    let track_mg = row_bits > MINI_GROUP_BITS;
    let active_mg_count = if track_mg {
        row_count
            .div_ceil(1usize << (row_bits - MINI_GROUP_BITS))
            .min(16)
    } else {
        0
    };
    let full_mg_mask: u16 = if active_mg_count >= 16 {
        u16::MAX
    } else if active_mg_count == 0 {
        0
    } else {
        (1u16 << active_mg_count) - 1
    };
    let mg_base = block_id << MINI_GROUP_BITS;
    for entry in block_terms {
        if usize::from(entry.count) > FTS_ROW_LEVEL_MAX {
            if track_mg {
                let mut mask = entry.mg_mask;
                if active_mg_count <= 1 || (mask & full_mg_mask) == full_mg_mask {
                    heavy_pairs.push(entry.key, block_id);
                } else {
                    while mask != 0 {
                        let g = mask.trailing_zeros();
                        mask &= mask - 1;
                        mg_pairs.push(entry.key, mg_base | g);
                    }
                }
            } else {
                heavy_pairs.push(entry.key, block_id);
            }
        }
    }
    (kept_rows, mg_pairs, heavy_pairs)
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

fn insert_key_count(
    key: &Key,
    sequence: Sequence,
    event: &Event,
    key_counts: &mut HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
) {
    let deleted = event.kind.is_tombstone();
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
fn record_row_key_fast(
    row: usize,
    sequence: Sequence,
    event: &Event,
    rows: BlockRows<'_>,
    track_key_counts: &mut bool,
    key_filter: &mut BlockKeyFilterAcc,
    col_keys: &mut Vec<u8>,
    key_counts: &mut HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
) {
    let Some(key) = &event.key else {
        encode_uvarint(0, col_keys);
        return;
    };
    let kbytes = key.as_bytes();
    let strictly_greater = key_filter.record(kbytes);
    encode_uvarint(kbytes.len() as u64, col_keys);
    col_keys.extend_from_slice(kbytes);
    if !*track_key_counts {
        if strictly_greater && !event.kind.is_tombstone() {
            return;
        }
        *track_key_counts = true;
        for prev_row in 0..row {
            if let Some((prev_seq, prev_ev)) = rows.get(prev_row)
                && let Some(prev_key) = &prev_ev.key
            {
                insert_key_count(prev_key, prev_seq, prev_ev, key_counts);
            }
        }
    }
    insert_key_count(key, sequence, event, key_counts);
}

#[allow(clippy::too_many_arguments)]
fn record_row_provenance_fast(
    row: u16,
    doc_id: u32,
    event: &Event,
    snap: &DictSnapshot,
    uniform_origin_node: bool,
    all_origins_none: bool,
    prev_origin_seq: &mut u64,
    col_origins: &mut Vec<u8>,
    parent_items: &mut Vec<(u16, u16, u64)>,
    parent_pairs: &mut PostingPairsSoa,
    parent_bloom: &mut Bloom2048,
    dedup_items: &mut Vec<(u16, [u8; 16])>,
) {
    if !all_origins_none {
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
    packed: u64,
    keys: &mut [u64; 512],
    epochs: &mut [u32; 512],
    epoch: u32,
    row_trigrams: &mut Vec<u64>,
    overflowed: &mut bool,
) {
    if *overflowed {
        row_trigrams.push(packed);
        return;
    }
    let mut slot = usize::try_from(packed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 55).unwrap_or(0);
    loop {
        if epochs[slot] != epoch {
            if row_trigrams.len() < 256 {
                keys[slot] = packed;
                epochs[slot] = epoch;
                row_trigrams.push(packed);
            } else {
                *overflowed = true;
                row_trigrams.push(packed);
            }
            return;
        }
        if keys[slot] == packed {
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
fn record_ascii_bigram(scratch: &mut BlockEncoderScratch, a: u8, b: u8, row: u16) {
    let idx = (usize::from(a) << 7) | usize::from(b);
    let w = idx >> 6;
    let bit = 1u64 << (idx & 63);
    if (scratch.ascii_bigrams_multi[w] & bit) != 0 {
        return;
    }
    if (scratch.ascii_bigrams[w] & bit) == 0 {
        scratch.ascii_bigrams[w] |= bit;
        scratch.has_ascii_bigrams = true;
        scratch.bigram_row[idx] = row;
    } else if scratch.bigram_row[idx] != row {
        scratch.ascii_bigrams_multi[w] |= bit;
    }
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
    let shift = 64 - SHORT_TERM_EPOCH_SLOTS.trailing_zeros();
    let mut slot = usize::try_from(h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> shift).unwrap_or(0);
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
    row_bits: u8,
    scratch: &mut BlockEncoderScratch,
    row_pairs: &mut PostingPairsSoa,
    heavy_pairs: &mut PostingPairsSoa,
    fts_bloom: &mut Bloom4096,
) {
    scratch.folded_ascii_uni[0] |= scratch.ascii_chars[0];
    scratch.folded_ascii_uni[1] |= scratch.ascii_chars[1];
    scratch.ascii_chars = scratch.folded_ascii_uni;
    for word_idx in 0..2usize {
        let mut word = scratch.folded_ascii_uni[word_idx];
        while word != 0 {
            let bit = word.trailing_zeros() as usize;
            word &= word - 1;
            let b = u8::try_from((word_idx << 6) | bit).unwrap_or(0);
            let ch = char::from(b);
            fts_bloom.insert_bit_u64(pack_unigram(ch));
            heavy_pairs.push(pack_canonical_unigram(ch), block_id);
        }
    }
    if scratch.has_ascii_bigrams {
        let doc_base = block_id << row_bits;
        for word_idx in 0..256usize {
            let mut word = scratch.ascii_bigrams[word_idx];
            let multi = scratch.ascii_bigrams_multi[word_idx];
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let bit_mask = 1u64 << bit;
                word &= word - 1;
                let idx = (word_idx << 6) | bit;
                let a = char::from(u8::try_from(idx >> 7).unwrap_or(0));
                let b = char::from(u8::try_from(idx & 0x7f).unwrap_or(0));
                fts_bloom.insert_bit_u64(pack_bigram(a, b));
                let canonical = pack_canonical_bigram(a, b);
                if (multi & bit_mask) == 0 {
                    let doc_id = doc_base | u32::from(scratch.bigram_row[idx]);
                    row_pairs.push(canonical, doc_id);
                } else {
                    heavy_pairs.push(canonical, block_id);
                }
            }
        }
    }
    if !scratch.block_short_terms.is_empty() {
        if scratch.short_overflowed {
            scratch.block_short_terms.sort_unstable();
            scratch.block_short_terms.dedup();
        }
        for &canonical in &scratch.block_short_terms {
            fts_bloom.insert_bit_u64(canonical_fts_to_filter_hash(canonical));
            heavy_pairs.push(canonical, block_id);
        }
    }
}

#[inline]
fn record_folded_bigram(
    scratch: &mut BlockEncoderScratch,
    short_epoch: u32,
    row: u16,
    a: char,
    b: char,
) {
    if a.is_ascii() && b.is_ascii() {
        record_ascii_bigram(scratch, a as u8, b as u8, row);
    } else {
        push_short_epoch(
            pack_canonical_bigram(a, b),
            &mut scratch.short_keys,
            &mut scratch.short_epochs,
            short_epoch,
            &mut scratch.block_short_terms,
            &mut scratch.short_overflowed,
        );
    }
}

fn extract_raw_binary_ascii_terms_epoch(
    bytes: &[u8],
    row: u16,
    scratch: &mut BlockEncoderScratch,
    epoch: u32,
    overflowed: &mut bool,
) {
    let mut start = None;
    for (idx, &raw) in bytes.iter().enumerate() {
        if raw < 0x80 {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            extract_span_terms_epoch(&bytes[s..idx], true, row, scratch, epoch, overflowed);
        }
    }
    if let Some(s) = start {
        extract_span_terms_epoch(&bytes[s..], true, row, scratch, epoch, overflowed);
    }
}

fn extract_non_ascii_span_terms_epoch(
    text_slice: &[u8],
    row: u16,
    scratch: &mut BlockEncoderScratch,
    epoch: u32,
    overflowed: &mut bool,
) {
    let Ok(text_str) = std::str::from_utf8(text_slice) else {
        extract_raw_binary_ascii_terms_epoch(text_slice, row, scratch, epoch, overflowed);
        return;
    };
    for &raw in text_slice {
        if raw < 0x80 {
            set_ascii_bit(&mut scratch.ascii_chars, raw.to_ascii_lowercase());
        }
    }
    let short_epoch = scratch.short_epoch;
    let mut prev = '\0';
    let mut p = 0u64;
    let mut count = 0usize;
    for_each_folded_char(text_str, |ch| {
        if ch.is_ascii() {
            set_ascii_bit(&mut scratch.folded_ascii_uni, ch as u8);
        } else {
            push_short_epoch(
                pack_canonical_unigram(ch),
                &mut scratch.short_keys,
                &mut scratch.short_epochs,
                short_epoch,
                &mut scratch.block_short_terms,
                &mut scratch.short_overflowed,
            );
        }
        match count {
            0 => {
                p = (ch as u64) << 42;
                prev = ch;
            }
            1 => {
                record_folded_bigram(scratch, short_epoch, row, prev, ch);
                p = roll_trigram_raw(p, ch);
                prev = ch;
            }
            _ => {
                record_folded_bigram(scratch, short_epoch, row, prev, ch);
                p = roll_trigram_raw(p, ch);
                push_trigram_epoch(
                    p,
                    &mut scratch.trigram_keys,
                    &mut scratch.trigram_epochs,
                    epoch,
                    &mut scratch.row_trigrams,
                    overflowed,
                );
                prev = ch;
            }
        }
        count += 1;
    });
}

pub(super) fn extract_span_terms_epoch(
    text_slice: &[u8],
    is_ascii: bool,
    row: u16,
    scratch: &mut BlockEncoderScratch,
    epoch: u32,
    overflowed: &mut bool,
) {
    if !is_ascii {
        extract_non_ascii_span_terms_epoch(text_slice, row, scratch, epoch, overflowed);
        return;
    }
    if text_slice.is_empty() {
        return;
    }
    let a = text_slice[0].to_ascii_lowercase();
    set_ascii_bit(&mut scratch.ascii_chars, a);
    if text_slice.len() == 1 {
        return;
    }
    let mut b = text_slice[1].to_ascii_lowercase();
    set_ascii_bit(&mut scratch.ascii_chars, b);
    record_ascii_bigram(scratch, a, b, row);
    if text_slice.len() == 2 {
        return;
    }
    let c0 = text_slice[2].to_ascii_lowercase();
    set_ascii_bit(&mut scratch.ascii_chars, c0);
    record_ascii_bigram(scratch, b, c0, row);
    let mut p = pack_trigram_raw(char::from(a), char::from(b), char::from(c0));
    push_trigram_epoch(
        p,
        &mut scratch.trigram_keys,
        &mut scratch.trigram_epochs,
        epoch,
        &mut scratch.row_trigrams,
        overflowed,
    );
    b = c0;
    for &raw in &text_slice[3..] {
        let c = raw.to_ascii_lowercase();
        set_ascii_bit(&mut scratch.ascii_chars, c);
        record_ascii_bigram(scratch, b, c, row);
        p = roll_trigram_raw(p, char::from(c));
        push_trigram_epoch(
            p,
            &mut scratch.trigram_keys,
            &mut scratch.trigram_epochs,
            epoch,
            &mut scratch.row_trigrams,
            overflowed,
        );
        b = c;
    }
}

fn flush_single_span_cuts_to_legacy(prior_rows: usize, scratch: &mut BlockEncoderScratch) {
    let (mut ga, mut ta, mut ea) = (0usize, 0usize, 0usize);
    for _ in 0..prior_rows {
        let gap = decode_uvarint(&scratch.cuts_gaps, &mut ga).unwrap_or(0);
        let tlen = decode_uvarint(&scratch.cuts_tlens, &mut ta).unwrap_or(0);
        let tail = decode_uvarint(&scratch.cuts_tails, &mut ea).unwrap_or(0);
        let total = gap.saturating_add(tlen).saturating_add(tail);
        encode_uvarint(total, &mut scratch.cols.cuts);
        encode_uvarint(1, &mut scratch.cols.cuts);
        encode_uvarint(gap, &mut scratch.cols.cuts);
        encode_uvarint(tlen, &mut scratch.cols.cuts);
    }
    scratch.cuts_gaps.clear();
    scratch.cuts_tlens.clear();
    scratch.cuts_tails.clear();
}

#[allow(clippy::too_many_arguments)]
fn record_row_payload_fast(
    row: usize,
    row_u16: u16,
    row_bits: u8,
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
    if !scratch.extracted.file_hashes.is_empty() {
        scratch
            .file_hashes
            .extend_from_slice(&scratch.extracted.file_hashes);
    }
    if opts.index.sender_enabled
        && let Some(sender) = scratch.extracted.sender
    {
        sender_bloom.insert_u64(hash_i64_u64(sender));
        sender_pairs.push(ordered_i64_to_u64(sender), doc_id);
    }
    let dropped_span = normalize_spans_with_ascii(
        payload,
        &scratch.extracted.text_spans,
        matched_shape,
        &mut scratch.spans_norm,
    );
    if dropped_span || (!matched_shape && scratch.spans_norm.is_empty() && !payload.is_empty()) {
        scratch.has_unshaped_or_dropped_rest_span = true;
    }
    if scratch.all_single_span && scratch.spans_norm.len() != 1 {
        flush_single_span_cuts_to_legacy(row, scratch);
        scratch.all_single_span = false;
    }
    if !scratch.all_single_span {
        encode_uvarint(payload.len() as u64, &mut scratch.cols.cuts);
        encode_uvarint(scratch.spans_norm.len() as u64, &mut scratch.cols.cuts);
    }

    scratch.row_trigrams.clear();
    let mut overflowed = false;
    let index_raw_binary = opts.index.fts_enabled
        && !matched_shape
        && scratch.spans_norm.is_empty()
        && !payload.is_empty();
    let epoch = if opts.index.fts_enabled && (!scratch.spans_norm.is_empty() || index_raw_binary) {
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
            extract_span_terms_epoch(
                text_slice,
                is_ascii,
                row_u16,
                scratch,
                epoch,
                &mut overflowed,
            );
        }
        if scratch.all_single_span {
            encode_uvarint((span_start - prev_pos) as u64, &mut scratch.cuts_gaps);
            encode_uvarint((span_end - span_start) as u64, &mut scratch.cuts_tlens);
            encode_uvarint((payload.len() - span_end) as u64, &mut scratch.cuts_tails);
        } else {
            encode_uvarint((span_start - prev_pos) as u64, &mut scratch.cols.cuts);
            encode_uvarint((span_end - span_start) as u64, &mut scratch.cols.cuts);
        }
        prev_pos = span_end;
    }
    scratch.cols.rest.extend_from_slice(&payload[prev_pos..]);
    if index_raw_binary {
        extract_raw_binary_ascii_terms_epoch(payload, row_u16, scratch, epoch, &mut overflowed);
    }

    record_row_trigrams_into_block(
        row,
        row_bits,
        doc_id,
        overflowed,
        scratch,
        fts_bloom,
        any_heavy_fts,
    );
}

fn record_row_trigrams_into_block(
    row: usize,
    row_bits: u8,
    doc_id: u32,
    overflowed: bool,
    scratch: &mut BlockEncoderScratch,
    fts_bloom: &mut Bloom4096,
    any_heavy_fts: &mut bool,
) {
    if scratch.row_trigrams.is_empty() {
        return;
    }
    if overflowed {
        scratch.row_trigrams.sort_unstable();
        scratch.row_trigrams.dedup();
    }
    let mg_bit = if row_bits > MINI_GROUP_BITS {
        1u16 << ((row >> (row_bits - MINI_GROUP_BITS)) & 0xf)
    } else {
        0u16
    };
    for &packed in &scratch.row_trigrams {
        let Ok(next_id) = u32::try_from(scratch.block_terms.len()) else {
            continue;
        };
        match scratch.block_term_ids.get_or_insert(packed, next_id) {
            Ok(id) => {
                let entry = &mut scratch.block_terms[id as usize];
                entry.count = entry.count.saturating_add(1);
                entry.mg_mask |= mg_bit;
                if usize::from(entry.count) <= FTS_ROW_LEVEL_MAX {
                    scratch.block_fts_raw.push((id, doc_id));
                } else {
                    *any_heavy_fts = true;
                }
            }
            Err(id) => {
                fts_bloom.insert_bit_u64(splitmix64(packed));
                let key = pack_trigram_raw_to_canonical(packed);
                scratch.block_terms.push(BlockTermEntry {
                    key,
                    count: 1,
                    mg_mask: mg_bit,
                });
                scratch.block_fts_raw.push((id, doc_id));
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
) -> bool {
    out.clear();
    if !matched_shape {
        if !payload.is_empty()
            && let Some(is_ascii) = validate_utf8_ascii(payload)
        {
            out.push((0..payload.len(), is_ascii));
        }
        return false;
    }
    if raw_spans.len() == 1 {
        let r = raw_spans[0].clone();
        if r.start < r.end && r.end <= payload.len() {
            if let Some(is_ascii) = validate_utf8_ascii(&payload[r.start..r.end]) {
                out.push((r, is_ascii));
                return false;
            }
            return true;
        }
        return false;
    }
    let mut dropped = false;
    for r in raw_spans {
        if r.start < r.end && r.end <= payload.len() {
            if let Some(is_ascii) = validate_utf8_ascii(&payload[r.start..r.end]) {
                out.push((r.clone(), is_ascii));
            } else {
                dropped = true;
            }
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
        } else if out[read].0.end > cursor {
            dropped = true;
        }
    }
    out.truncate(write);
    dropped
}

pub(super) fn frame_block_columns_into(
    cols: &RawBlockColumns,
    opts: &OwnedWriteOptions,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
    zstd_scratch: &mut Vec<u8>,
    frame_buf: &mut Vec<u8>,
) -> usize {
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
    frame_buf.resize(MAX_COMPACT_BLOCK_HEADER_BYTES, 0);

    let kind_constant = cols.col_flags & RAW_FLAG_KIND_CONSTANT != 0;
    let origins_delta = cols.col_flags & RAW_FLAG_ORIGINS_DELTA != 0;
    let mut descs = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: FLAG_SPARSE_EMPTY,
        crc32c: 0,
    }; COLUMN_COUNT];

    for (idx, &raw) in raw_columns.iter().enumerate() {
        let is_text = idx == ColumnKind::Text as usize;
        let allow_seg_dict = idx == ColumnKind::Rest as usize || is_text;
        let skip_compress = (idx == ColumnKind::Kinds as usize && kind_constant) || raw.is_empty();
        let rel_offset = frame_buf.len() - MAX_COMPACT_BLOCK_HEADER_BYTES;
        let packed_start = frame_buf.len();
        let (codec_id, used_seg_dict) = if skip_compress {
            frame_buf.extend_from_slice(raw);
            (RAW_CODEC, false)
        } else {
            pack_column_into(
                raw,
                is_text,
                if allow_seg_dict { seg_dict } else { None },
                opts,
                zstd_scratch,
                frame_buf,
            )
        };
        let packed_len = frame_buf.len() - packed_start;

        let mut flags = if raw.is_empty() { FLAG_SPARSE_EMPTY } else { 0 };
        if used_seg_dict {
            flags |= FLAG_ZSTD_SEG_DICT;
        }
        if idx == ColumnKind::Sequences as usize && (cols.col_flags & RAW_FLAG_UNIT_STRIDE_SEQ != 0)
        {
            flags |= FLAG_UNIT_STRIDE_SEQ;
        }
        if idx == ColumnKind::Kinds as usize && kind_constant {
            flags |= FLAG_CONSTANT_KIND;
        }
        if idx == ColumnKind::Times as usize {
            if cols.col_flags & RAW_FLAG_TIMES_UNSIGNED_DELTA != 0 {
                flags |= FLAG_TIMES_UNSIGNED_DELTA;
            }
            if cols.col_flags & RAW_FLAG_TIMES_GCD1000 != 0 {
                flags |= FLAG_TIMES_GCD1000;
            }
        }
        if idx == ColumnKind::IngestedTimes as usize {
            if cols.col_flags & RAW_FLAG_INGESTED_UNSIGNED_DELTA != 0 {
                flags |= FLAG_TIMES_UNSIGNED_DELTA;
            }
            if cols.col_flags & RAW_FLAG_INGESTED_GCD1000 != 0 {
                flags |= FLAG_TIMES_GCD1000;
            }
        }
        if idx == ColumnKind::Origins as usize && origins_delta {
            flags |= FLAG_DELTA_ORIGINS;
        }
        if idx == ColumnKind::Cuts as usize {
            if cols.col_flags & RAW_FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0 {
                flags |= FLAG_CUTS_SINGLE_SPAN_TRANSPOSED;
            }
            if cols.col_flags & RAW_FLAG_CUTS_NO_UNSHAPED_REST != 0 {
                flags |= FLAG_CUTS_NO_UNSHAPED_REST;
            }
        }
        descs[idx] = ColumnDesc {
            rel_offset: u32::try_from(rel_offset).unwrap_or(u32::MAX),
            packed_len: u32::try_from(packed_len).unwrap_or(u32::MAX),
            raw_len: u32::try_from(raw.len()).unwrap_or(u32::MAX),
            codec: codec_id,
            flags,
            crc32c: 0,
        };
    }

    finalize_compact_block_in_place(&mut descs, 0, frame_buf)
}

pub(super) fn pack_column_into(
    raw: &[u8],
    is_text: bool,
    seg_dict: Option<&zstd::dict::EncoderDictionary<'static>>,
    opts: &OwnedWriteOptions,
    zstd_scratch: &mut Vec<u8>,
    frame_buf: &mut Vec<u8>,
) -> (CodecId, bool) {
    if is_text
        && let Some(name) = opts.text_codec.as_deref()
        && let Some(codec) = opts.codecs.named(name)
        && codec.id() != ZSTD_CODEC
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
            return (codec.id(), false);
        }
    }
    if raw.len() >= ZSTD_MIN_BYTES
        && raw.len() <= DICT_COL_MAX_BYTES
        && let Some(dict) = seg_dict
        && let Some(len) = zstd_compress_dict_scratch(raw, dict, zstd_scratch)
    {
        frame_buf.extend_from_slice(&zstd_scratch[..len]);
        return (ZSTD_CODEC, true);
    }
    if raw.len() >= ZSTD_MIN_BYTES
        && let Some(len) = zstd_compress_tl_scratch(raw, opts.zstd_level, zstd_scratch)
    {
        frame_buf.extend_from_slice(&zstd_scratch[..len]);
        return (ZSTD_CODEC, false);
    }
    frame_buf.extend_from_slice(raw);
    (RAW_CODEC, false)
}

pub(super) fn trim_vec<T>(v: &mut Vec<T>) {
    if v.capacity().saturating_mul(std::mem::size_of::<T>()) > SCRATCH_TRIM_BYTES {
        *v = Vec::new();
    }
}

pub(super) fn trim_msd_sort_scratch() {
    MSD_SORT_SCRATCH.with(|cell| {
        let (buf_k, buf_v) = &mut *cell.borrow_mut();
        trim_vec(buf_k);
        trim_vec(buf_v);
    });
}

pub(super) fn build_overlays_section(
    overlays: &[(u32, Key, OverlayEntry)],
    zstd_level: i32,
) -> Vec<u8> {
    let overlays_raw = encode_overlays(overlays);
    if overlays_raw.is_empty() {
        Vec::new()
    } else {
        compress_section(&overlays_raw, zstd_level)
    }
}

pub(super) fn pool_err(path: &Path, _err: PoolError) -> SegmentError {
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

fn sort_soa_msd(keys: &mut [u64], vals: &mut [u32], top_byte: usize) {
    let n = keys.len();
    if n <= 1 {
        return;
    }
    if n <= 48 {
        insertion_sort_soa(keys, vals);
        return;
    }
    let first_k = keys[0];
    let mut or_diff = 0u64;
    for &k in &keys[1..] {
        or_diff |= k ^ first_k;
    }
    if or_diff == 0 {
        return;
    }
    let high_byte = usize::try_from(or_diff.ilog2() / 8).unwrap_or(7);
    let start_byte = high_byte.min(top_byte.min(7));
    MSD_SORT_SCRATCH.with(|cell| {
        let (buf_k, buf_v) = &mut *cell.borrow_mut();
        if buf_k.len() < n {
            buf_k.resize(n, 0);
        }
        if buf_v.len() < n {
            buf_v.resize(n, 0);
        }
        msd_scatter_pass(
            keys,
            vals,
            &mut buf_k[..n],
            &mut buf_v[..n],
            start_byte,
            false,
        );
        trim_vec(buf_k);
        trim_vec(buf_v);
    });
}

fn msd_recurse(
    src_k: &mut [u64],
    src_v: &mut [u32],
    dst_k: &mut [u64],
    dst_v: &mut [u32],
    byte_idx: usize,
    in_scratch: bool,
) {
    let n = src_k.len();
    if n <= 1 {
        if in_scratch && n == 1 {
            dst_k[0] = src_k[0];
            dst_v[0] = src_v[0];
        }
        return;
    }
    if n <= 48 {
        insertion_sort_soa(src_k, src_v);
        if in_scratch {
            dst_k.copy_from_slice(src_k);
            dst_v.copy_from_slice(src_v);
        }
        return;
    }
    let first_k = src_k[0];
    let mut or_diff = 0u64;
    for &k in &src_k[1..] {
        or_diff |= k ^ first_k;
    }
    if or_diff == 0 {
        if in_scratch {
            dst_k.copy_from_slice(src_k);
            dst_v.copy_from_slice(src_v);
        }
        return;
    }
    let high_byte = usize::try_from(or_diff.ilog2() / 8).unwrap_or(7);
    let active_byte = high_byte.min(byte_idx);
    msd_scatter_pass(src_k, src_v, dst_k, dst_v, active_byte, in_scratch);
}

fn msd_scatter_pass(
    src_k: &mut [u64],
    src_v: &mut [u32],
    dst_k: &mut [u64],
    dst_v: &mut [u32],
    active_byte: usize,
    in_scratch: bool,
) {
    let shift = active_byte * 8;
    let mut counts = [0usize; 256];
    for &k in src_k.iter() {
        counts[((k >> shift) & 0xff) as usize] += 1;
    }
    msd_scatter_with_counts(src_k, src_v, dst_k, dst_v, &counts, active_byte, in_scratch);
}

fn msd_scatter_with_counts(
    src_k: &mut [u64],
    src_v: &mut [u32],
    dst_k: &mut [u64],
    dst_v: &mut [u32],
    counts: &[usize; 256],
    active_byte: usize,
    in_scratch: bool,
) {
    let n = src_k.len();
    let shift = active_byte * 8;
    let first_b = ((src_k[0] >> shift) & 0xff) as usize;
    if counts[first_b] == n {
        if active_byte == 0 {
            if in_scratch {
                dst_k.copy_from_slice(src_k);
                dst_v.copy_from_slice(src_v);
            }
        } else {
            msd_recurse(src_k, src_v, dst_k, dst_v, active_byte - 1, in_scratch);
        }
        return;
    }

    let mut write_pos = [0usize; 256];
    let mut sum = 0usize;
    for b in 0..256 {
        write_pos[b] = sum;
        sum += counts[b];
    }
    for i in 0..n {
        let k = src_k[i];
        let b = ((k >> shift) & 0xff) as usize;
        let pos = write_pos[b];
        write_pos[b] = pos + 1;
        dst_k[pos] = k;
        dst_v[pos] = src_v[i];
    }

    let next_in_scratch = !in_scratch;
    if active_byte == 0 {
        if next_in_scratch {
            src_k.copy_from_slice(dst_k);
            src_v.copy_from_slice(dst_v);
        }
        return;
    }

    let next_byte = active_byte - 1;
    let mut start = 0usize;
    for &cnt in counts {
        if cnt == 0 {
            continue;
        }
        let end = start + cnt;
        if cnt == 1 {
            if next_in_scratch {
                src_k[start] = dst_k[start];
                src_v[start] = dst_v[start];
            }
        } else if cnt <= 48 {
            insertion_sort_soa(&mut dst_k[start..end], &mut dst_v[start..end]);
            if next_in_scratch {
                src_k[start..end].copy_from_slice(&dst_k[start..end]);
                src_v[start..end].copy_from_slice(&dst_v[start..end]);
            }
        } else {
            msd_recurse(
                &mut dst_k[start..end],
                &mut dst_v[start..end],
                &mut src_k[start..end],
                &mut src_v[start..end],
                next_byte,
                next_in_scratch,
            );
        }
        start = end;
    }
}

fn encode_sorted_bucket_row(keys: &[u64], vals: &[u32]) -> BucketEncoded {
    let mut out = BucketEncoded::with_capacity(keys.len() / 2, keys.len().saturating_mul(2));
    let mut idx = 0usize;
    while idx < keys.len() {
        let key = keys[idx];
        let mut end = idx + 1;
        while end < keys.len() && keys[end] == key {
            end += 1;
        }
        out.push_delta_ids(key, PostingGranularity::Row, &vals[idx..end]);
        idx = end;
    }
    out
}

fn for_each_fts_key_run(
    bucket: &FtsSortedBucket,
    mut visit: impl FnMut(u64, &[u32], &[u32], &[u32]),
) {
    let (rk, rv) = (&bucket.rows.keys, &bucket.rows.vals);
    let (mk, mv) = (&bucket.mgs.keys, &bucket.mgs.vals);
    let (hk, hv) = (&bucket.heavies.keys, &bucket.heavies.vals);
    if mk.is_empty() && hk.is_empty() {
        let mut ri = 0usize;
        while ri < rk.len() {
            let key = rk[ri];
            let r_start = ri;
            ri += 1;
            while ri < rk.len() && rk[ri] == key {
                ri += 1;
            }
            visit(key, &rv[r_start..ri], &[], &[]);
        }
        return;
    }
    let (mut ri, mut mi, mut hi) = (0usize, 0usize, 0usize);
    while ri < rk.len() || mi < mk.len() || hi < hk.len() {
        let mut key = u64::MAX;
        if ri < rk.len() {
            key = key.min(rk[ri]);
        }
        if mi < mk.len() {
            key = key.min(mk[mi]);
        }
        if hi < hk.len() {
            key = key.min(hk[hi]);
        }
        let r_start = ri;
        while ri < rk.len() && rk[ri] == key {
            ri += 1;
        }
        let m_start = mi;
        while mi < mk.len() && mk[mi] == key {
            mi += 1;
        }
        let h_start = hi;
        while hi < hk.len() && hk[hi] == key {
            hi += 1;
        }
        visit(key, &rv[r_start..ri], &mv[m_start..mi], &hv[h_start..hi]);
    }
}

fn collect_term_block_ids(
    row_vals: &[u32],
    mg_vals: &[u32],
    heavy_vals: &[u32],
    row_bits: u8,
    out: &mut Vec<u32>,
) {
    out.clear();
    if mg_vals.is_empty() && heavy_vals.is_empty() {
        let mut prev = u32::MAX;
        for &d in row_vals {
            let b = d >> row_bits;
            if out.is_empty() || b != prev {
                out.push(b);
                prev = b;
            }
        }
        return;
    }
    if row_vals.is_empty() && mg_vals.is_empty() {
        let mut prev = u32::MAX;
        for &b in heavy_vals {
            if out.is_empty() || b != prev {
                out.push(b);
                prev = b;
            }
        }
        return;
    }
    let (mut ri, mut mi, mut hi) = (0usize, 0usize, 0usize);
    while ri < row_vals.len() || mi < mg_vals.len() || hi < heavy_vals.len() {
        let ra = row_vals.get(ri).map_or(u32::MAX, |&d| d >> row_bits);
        let ma = mg_vals.get(mi).map_or(u32::MAX, |&m| m >> MINI_GROUP_BITS);
        let ha = heavy_vals.get(hi).copied().unwrap_or(u32::MAX);
        let pick = ra.min(ma).min(ha);
        if ri < row_vals.len() && ra == pick {
            ri += 1;
        } else if mi < mg_vals.len() && ma == pick {
            mi += 1;
        } else {
            hi += 1;
        }
        if out.last() != Some(&pick) {
            out.push(pick);
        }
    }
}

fn collect_term_mg_ids(
    row_vals: &[u32],
    mg_vals: &[u32],
    heavy_vals: &[u32],
    row_bits: u8,
    out: &mut Vec<u32>,
) {
    out.clear();
    let mini_shift = row_bits.saturating_sub(MINI_GROUP_BITS);
    if mg_vals.is_empty() && heavy_vals.is_empty() {
        let mut prev = u32::MAX;
        for &d in row_vals {
            let m = d >> mini_shift;
            if out.is_empty() || m != prev {
                out.push(m);
                prev = m;
            }
        }
        return;
    }
    let (mut ri, mut mi, mut hi, mut hg) = (0usize, 0usize, 0usize, 0u32);
    while ri < row_vals.len() || mi < mg_vals.len() || hi < heavy_vals.len() {
        let ra = row_vals.get(ri).map_or(u32::MAX, |&d| d >> mini_shift);
        let ma = mg_vals.get(mi).copied().unwrap_or(u32::MAX);
        let ha = heavy_vals
            .get(hi)
            .map_or(u32::MAX, |&b| (b << MINI_GROUP_BITS) | hg);
        let pick = ra.min(ma).min(ha);
        if ri < row_vals.len() && ra == pick {
            ri += 1;
        } else if mi < mg_vals.len() && ma == pick {
            mi += 1;
        } else {
            hg += 1;
            if hg >= 16 {
                hg = 0;
                hi += 1;
            }
        }
        if out.last() != Some(&pick) {
            out.push(pick);
        }
    }
}

#[inline]
const fn is_universal_df(block_df: usize, total_blocks: usize) -> bool {
    total_blocks >= MULTIGRAN_MIN_BLOCKS
        && block_df.saturating_mul(UNIVERSAL_DF_DEN)
            >= total_blocks.saturating_mul(UNIVERSAL_DF_NUM)
}

pub(super) fn build_block_mini_group_counts(
    blocks: &[BlockMeta],
    row_bits: u8,
) -> (Arc<[u8]>, bool) {
    if row_bits <= MINI_GROUP_BITS {
        return (Arc::from([]), false);
    }
    let mg_size = 1u32 << (row_bits - MINI_GROUP_BITS);
    let any_multi = blocks.iter().any(|b| b.event_count > mg_size);
    if !any_multi {
        return (Arc::from([]), false);
    }
    let counts: Vec<u8> = blocks
        .iter()
        .map(|b| {
            u8::try_from(b.event_count.div_ceil(mg_size))
                .unwrap_or(16)
                .max(1)
        })
        .collect();
    (Arc::from(counts), true)
}

#[inline]
pub(super) fn active_mini_groups(block_ids: &[u32], block_mgs: &[u8]) -> usize {
    if block_mgs.is_empty() {
        return block_ids.len().saturating_mul(16);
    }
    block_ids
        .iter()
        .map(|&bid| usize::from(block_mgs.get(bid as usize).copied().unwrap_or(16)))
        .sum()
}

fn analyze_fts_bucket_multigran(
    bucket: &FtsSortedBucket,
    bucket_idx: u8,
    row_bits: u8,
    total_blocks: usize,
    block_mgs: &[u8],
    allow_mg: bool,
) -> (usize, usize, Vec<MultigranCandidate>) {
    let mut saved_raw = 0usize;
    let mut fts_raw = 0usize;
    let mut candidates = Vec::new();
    let mut block_ids = Vec::new();
    let mut mg_ids = Vec::new();
    let can_mg = allow_mg && row_bits > MINI_GROUP_BITS;
    let small_row_can_be_universal = is_universal_df(FTS_ROW_LEVEL_MAX, total_blocks);

    for_each_fts_key_run(bucket, |key, row_vals, mg_vals, heavy_vals| {
        let only_rows = mg_vals.is_empty() && heavy_vals.is_empty();
        if only_rows && row_vals.len() <= FTS_ROW_LEVEL_MAX {
            if small_row_can_be_universal && is_universal_df(row_vals.len(), total_blocks) {
                collect_term_block_ids(row_vals, &[], &[], row_bits, &mut block_ids);
                if is_universal_df(block_ids.len(), total_blocks) {
                    let b_bytes = delta_uvarint_byte_len(&block_ids);
                    saved_raw = saved_raw.saturating_add(b_bytes);
                    fts_raw = fts_raw.saturating_add(b_bytes);
                    return;
                }
            }
            fts_raw = fts_raw.saturating_add(delta_uvarint_byte_len(row_vals));
            return;
        }
        collect_term_block_ids(row_vals, mg_vals, heavy_vals, row_bits, &mut block_ids);
        let block_df = block_ids.len();
        if block_df == 0 {
            return;
        }
        let block_bytes = delta_uvarint_byte_len(&block_ids);
        if is_universal_df(block_df, total_blocks) {
            saved_raw = saved_raw.saturating_add(block_bytes);
            fts_raw = fts_raw.saturating_add(block_bytes);
            return;
        }
        if only_rows && row_vals.len() <= FTS_PROMOTE_ROW_MAX {
            if row_vals.len() <= block_df.saturating_mul(2) {
                fts_raw = fts_raw.saturating_add(delta_uvarint_byte_len(row_vals));
                return;
            }
            fts_raw = fts_raw.saturating_add(block_bytes);
            let row_bytes = delta_uvarint_byte_len(row_vals);
            let extra_cost = row_bytes.saturating_sub(block_bytes).max(1);
            candidates.push(MultigranCandidate {
                tier: 0,
                score: row_vals.len(),
                key,
                bucket_idx,
                extra_cost,
                target: PostingGranularity::Row,
            });
            return;
        }
        fts_raw = fts_raw.saturating_add(block_bytes);
        if can_mg && heavy_vals.len().saturating_mul(2) < block_df {
            collect_term_mg_ids(row_vals, mg_vals, heavy_vals, row_bits, &mut mg_ids);
            let mg_count = mg_ids.len();
            let active_mgs = active_mini_groups(&block_ids, block_mgs);
            if mg_count < active_mgs / 2 {
                let mg_bytes = delta_uvarint_byte_len(&mg_ids);
                let extra_cost = mg_bytes.saturating_sub(block_bytes).max(1);
                let score = mg_count.saturating_mul(100) / block_df;
                candidates.push(MultigranCandidate {
                    tier: 1,
                    score,
                    key,
                    bucket_idx,
                    extra_cost,
                    target: PostingGranularity::MiniGroup16,
                });
            }
        }
    });
    (saved_raw, fts_raw, candidates)
}

fn emit_fts_bucket_multigran(
    bucket: &FtsSortedBucket,
    promoted: &[(u64, PostingGranularity)],
    row_bits: u8,
    total_blocks: usize,
) -> BucketEncoded {
    let est_keys = (bucket.rows.len() / 2)
        .saturating_add(bucket.mgs.len() / 4)
        .saturating_add(bucket.heavies.len() / 4);
    let est_payload = bucket
        .rows
        .len()
        .saturating_mul(2)
        .saturating_add(bucket.mgs.len())
        .saturating_add(bucket.heavies.len());
    let mut out = BucketEncoded::with_capacity(est_keys, est_payload);
    let mut block_ids = Vec::new();
    let mut mg_ids = Vec::new();
    let mut p_idx = 0usize;
    let small_row_can_be_universal = is_universal_df(FTS_ROW_LEVEL_MAX, total_blocks);

    for_each_fts_key_run(bucket, |key, row_vals, mg_vals, heavy_vals| {
        while p_idx < promoted.len() && promoted[p_idx].0 < key {
            p_idx += 1;
        }
        if let Some(&(_, target)) = promoted.get(p_idx).filter(|&&(pk, _)| pk == key) {
            match target {
                PostingGranularity::Row => {
                    out.push_delta_ids(key, PostingGranularity::Row, row_vals);
                }
                PostingGranularity::MiniGroup16 => {
                    collect_term_mg_ids(row_vals, mg_vals, heavy_vals, row_bits, &mut mg_ids);
                    out.push_delta_ids(key, PostingGranularity::MiniGroup16, &mg_ids);
                }
                PostingGranularity::Block | PostingGranularity::Universal => {}
            }
            return;
        }
        let only_rows = mg_vals.is_empty() && heavy_vals.is_empty();
        if only_rows && row_vals.len() <= FTS_ROW_LEVEL_MAX {
            if small_row_can_be_universal && is_universal_df(row_vals.len(), total_blocks) {
                collect_term_block_ids(row_vals, &[], &[], row_bits, &mut block_ids);
                if is_universal_df(block_ids.len(), total_blocks) {
                    out.push_delta_ids(key, PostingGranularity::Universal, &[]);
                    return;
                }
            }
            out.push_delta_ids(key, PostingGranularity::Row, row_vals);
            return;
        }
        collect_term_block_ids(row_vals, mg_vals, heavy_vals, row_bits, &mut block_ids);
        if is_universal_df(block_ids.len(), total_blocks) {
            out.push_delta_ids(key, PostingGranularity::Universal, &[]);
        } else if only_rows
            && row_vals.len() <= FTS_PROMOTE_ROW_MAX
            && row_vals.len() <= block_ids.len().saturating_mul(2)
        {
            out.push_delta_ids(key, PostingGranularity::Row, row_vals);
        } else {
            out.push_delta_ids(key, PostingGranularity::Block, &block_ids);
        }
    });
    out
}

fn encode_fts_bucket_simple(
    bucket: &FtsSortedBucket,
    row_bits: u8,
    preserve_promotable: bool,
    block_mgs: &[u8],
    allow_mg: bool,
) -> BucketEncoded {
    let est_keys = (bucket.rows.len() / 2)
        .saturating_add(bucket.mgs.len() / 4)
        .saturating_add(bucket.heavies.len() / 4);
    let est_payload = bucket
        .rows
        .len()
        .saturating_mul(2)
        .saturating_add(bucket.mgs.len())
        .saturating_add(bucket.heavies.len());
    let mut out = BucketEncoded::with_capacity(est_keys, est_payload);
    let mut block_ids = Vec::new();
    let mut mg_ids = Vec::new();
    let can_mg = preserve_promotable && allow_mg && row_bits > MINI_GROUP_BITS;
    let row_cap = if preserve_promotable {
        FTS_PROMOTE_ROW_MAX
    } else {
        FTS_ROW_LEVEL_MAX
    };

    for_each_fts_key_run(bucket, |key, row_vals, mg_vals, heavy_vals| {
        let only_rows = mg_vals.is_empty() && heavy_vals.is_empty();
        if only_rows && row_vals.len() <= row_cap {
            out.push_delta_ids(key, PostingGranularity::Row, row_vals);
            return;
        }
        collect_term_block_ids(row_vals, mg_vals, heavy_vals, row_bits, &mut block_ids);
        if !preserve_promotable
            && only_rows
            && row_vals.len() <= FTS_PROMOTE_ROW_MAX
            && row_vals.len() <= block_ids.len().saturating_mul(2)
        {
            out.push_delta_ids(key, PostingGranularity::Row, row_vals);
            return;
        }
        if can_mg && heavy_vals.len().saturating_mul(2) < block_ids.len() {
            collect_term_mg_ids(row_vals, mg_vals, heavy_vals, row_bits, &mut mg_ids);
            let active_mgs = active_mini_groups(&block_ids, block_mgs);
            if mg_ids.len() < active_mgs / 2 {
                out.push_delta_ids(key, PostingGranularity::MiniGroup16, &mg_ids);
                return;
            }
        }
        out.push_delta_ids(key, PostingGranularity::Block, &block_ids);
    });
    out
}

fn select_multigran_promotions(
    saved_raw: usize,
    fts_raw_bytes: usize,
    mut candidates: Vec<MultigranCandidate>,
    num_buckets: usize,
) -> Vec<Vec<(u64, PostingGranularity)>> {
    let mut promoted = vec![Vec::new(); num_buckets];
    let saved_budget = saved_raw.saturating_mul(MULTIGRAN_BUDGET_NUM) / MULTIGRAN_BUDGET_DEN;
    let bounded_cap = fts_raw_bytes / 50;
    let budget = saved_budget.max(bounded_cap);
    if budget == 0 || candidates.is_empty() {
        return promoted;
    }
    candidates.sort_unstable_by_key(|c| (c.tier, c.score, c.key));
    let mut spent = 0usize;
    for cand in candidates {
        if spent.saturating_add(cand.extra_cost) <= budget {
            spent += cand.extra_cost;
            let b_idx = usize::from(cand.bucket_idx).min(num_buckets - 1);
            promoted[b_idx].push((cand.key, cand.target));
        }
    }
    for list in &mut promoted {
        list.sort_unstable_by_key(|&(k, _)| k);
    }
    promoted
}

/// Balanced 256-way quantile partitioner backed by a 1-indexed Eytzinger tree of 255 splitters.
struct QuantileSplitters256 {
    tree: [u64; 256],
}

impl QuantileSplitters256 {
    fn from_chunked_sources(sources: &[&ChunkedPairsSoa]) -> Self {
        let total: usize = sources.iter().map(|s| s.len()).sum();
        if total == 0 {
            return Self { tree: [0u64; 256] };
        }
        let target = total.min(QUANTILE_SAMPLE_SIZE);
        let stride = (total / target).max(1);
        let mut samples = Vec::with_capacity(target);
        let mut global_idx = 0usize;
        let mut next_pick = 0usize;
        'outer: for src in sources {
            for chunk in &src.chunks {
                let len = chunk.keys.len();
                let chunk_end = global_idx + len;
                while next_pick < chunk_end {
                    samples.push(chunk.keys[next_pick - global_idx]);
                    if samples.len() == target {
                        break 'outer;
                    }
                    next_pick += stride;
                }
                global_idx = chunk_end;
            }
        }
        samples.sort_unstable();
        let mut sorted = [0u64; 255];
        let n = samples.len();
        for (i, slot) in sorted.iter_mut().enumerate() {
            let pos = ((i + 1) * n / 256).min(n - 1);
            *slot = samples[pos];
        }
        Self::from_sorted_splitters(&sorted)
    }

    fn from_sorted_splitters(sorted: &[u64; 255]) -> Self {
        let mut tree = [0u64; 256];
        let mut cursor = 0usize;
        build_eytzinger_255(sorted, &mut tree, 1, &mut cursor);
        Self { tree }
    }

    #[inline]
    fn bucket_of(&self, key: u64) -> usize {
        let mut idx = 1usize;
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx = (idx << 1) | usize::from(self.tree[idx] < key);
        idx & 0xff
    }
}

fn build_eytzinger_255(
    sorted: &[u64; 255],
    tree: &mut [u64; 256],
    node: usize,
    cursor: &mut usize,
) {
    if node <= 255 {
        build_eytzinger_255(sorted, tree, node << 1, cursor);
        tree[node] = sorted[*cursor];
        *cursor += 1;
        build_eytzinger_255(sorted, tree, (node << 1) | 1, cursor);
    }
}

fn take_scatter_batches(
    chunks: Vec<PostingPairsSoa>,
    total_len: usize,
    workers: usize,
) -> Vec<Vec<PostingPairsSoa>> {
    let target_batches = workers.saturating_mul(8).max(8);
    let batch_target = total_len.div_ceil(target_batches).max(16_384);
    let mut batches: Vec<Vec<PostingPairsSoa>> = Vec::with_capacity(target_batches);
    let mut cur: Vec<PostingPairsSoa> = Vec::new();
    let mut cur_len = 0usize;
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        let clen = chunk.len();
        if !cur.is_empty() && cur_len.saturating_add(clen) > batch_target {
            batches.push(std::mem::take(&mut cur));
            cur_len = 0;
        }
        cur.push(chunk);
        cur_len = cur_len.saturating_add(clen);
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    batches
}

fn scatter_owned_chunks_256(
    chunks: Vec<PostingPairsSoa>,
    bucket_fn: &(impl Fn(u64) -> usize + ?Sized),
) -> ScatteredChunk256 {
    let mut counts = [0usize; 256];
    for chunk in &chunks {
        for &k in &chunk.keys {
            counts[bucket_fn(k)] += 1;
        }
    }
    let mut offsets = [0usize; 257];
    let mut total = 0usize;
    for b in 0..256 {
        offsets[b] = total;
        total += counts[b];
    }
    offsets[256] = total;
    let mut keys = vec![0u64; total];
    let mut vals = vec![0u32; total];
    let mut write_pos = [0usize; 256];
    write_pos.copy_from_slice(&offsets[..256]);
    for chunk in chunks {
        for (&k, &v) in chunk.keys.iter().zip(chunk.vals.iter()) {
            let b = bucket_fn(k);
            let pos = write_pos[b];
            write_pos[b] = pos + 1;
            keys[pos] = k;
            vals[pos] = v;
        }
        drop(chunk);
    }
    ScatteredChunk256 {
        keys,
        vals,
        offsets,
    }
}

fn parallel_partition_chunks_with<F>(
    path: &Path,
    chunked: ChunkedPairsSoa,
    inner_workers: usize,
    bucket_fn: &Arc<F>,
) -> Result<Arc<[ScatteredChunk256]>, SegmentError>
where
    F: Fn(u64) -> usize + Send + Sync + 'static,
{
    if chunked.is_empty() {
        return Ok(Arc::from(Vec::new()));
    }
    let total = chunked.len();
    let workers = inner_workers.clamp(1, 32);
    let mut batches = take_scatter_batches(chunked.chunks, total, workers);
    if workers <= 1 || total < RADIX_PARALLEL_MIN_LEN || batches.len() <= 1 {
        let mut out = Vec::with_capacity(batches.len());
        for batch in batches {
            out.push(scatter_owned_chunks_256(batch, bucket_fn.as_ref()));
        }
        return Ok(Arc::from(out));
    }
    let mut out = Vec::with_capacity(batches.len());
    let wave_size = workers.min(8);
    while !batches.is_empty() {
        let take_n = batches.len().min(wave_size);
        let wave_batches: Vec<parking_lot::Mutex<Vec<PostingPairsSoa>>> = batches
            .drain(..take_n)
            .map(parking_lot::Mutex::new)
            .collect();
        let wave_arc: Arc<[parking_lot::Mutex<Vec<PostingPairsSoa>>]> = Arc::from(wave_batches);
        let wave_ref = Arc::clone(&wave_arc);
        let fn_ref = Arc::clone(bucket_fn);
        let parts = segment_pool()
            .run_collect(take_n, take_n.min(workers), move |idx| {
                let owned = std::mem::take(&mut *wave_ref[idx].lock());
                scatter_owned_chunks_256(owned, fn_ref.as_ref())
            })
            .map_err(|err| pool_err(path, err))?;
        out.extend(parts);
    }
    Ok(Arc::from(out))
}

fn parallel_partition_chunks_256(
    path: &Path,
    chunked: ChunkedPairsSoa,
    inner_workers: usize,
) -> Result<Arc<[ScatteredChunk256]>, SegmentError> {
    let bucket_fn = Arc::new(|k: u64| (k >> 56) as usize);
    parallel_partition_chunks_with(path, chunked, inner_workers, &bucket_fn)
}

fn parallel_partition_chunks_quantile_256(
    path: &Path,
    chunked: ChunkedPairsSoa,
    splitters: &Arc<QuantileSplitters256>,
    inner_workers: usize,
) -> Result<Arc<[ScatteredChunk256]>, SegmentError> {
    let sp = Arc::clone(splitters);
    let bucket_fn = Arc::new(move |k: u64| sp.bucket_of(k));
    parallel_partition_chunks_with(path, chunked, inner_workers, &bucket_fn)
}

fn parallel_partition_chunks_range_256(
    path: &Path,
    chunked: ChunkedPairsSoa,
    min_k: u64,
    shift: u32,
    inner_workers: usize,
) -> Result<Arc<[ScatteredChunk256]>, SegmentError> {
    let bucket_fn = Arc::new(move |k: u64| (((k - min_k) >> shift) & 0xff) as usize);
    parallel_partition_chunks_with(path, chunked, inner_workers, &bucket_fn)
}

fn gather_and_sort_bucket_msd(chunks: &[ScatteredChunk256], bucket_idx: usize) -> PostingPairsSoa {
    let mut out = gather_bucket_from_scattered(chunks, bucket_idx);
    sort_soa_msd(&mut out.keys, &mut out.vals, 7);
    out
}

fn gather_and_sort_bucket_top6(chunks: &[ScatteredChunk256], bucket_idx: usize) -> PostingPairsSoa {
    let total: usize = chunks
        .iter()
        .map(|c| c.offsets[bucket_idx + 1] - c.offsets[bucket_idx])
        .sum();
    if total == 0 {
        return PostingPairsSoa::default();
    }
    if total <= 48 {
        let mut out = gather_bucket_from_scattered(chunks, bucket_idx);
        insertion_sort_soa(&mut out.keys, &mut out.vals);
        return out;
    }
    let mut out = PostingPairsSoa {
        keys: vec![0u64; total],
        vals: vec![0u32; total],
    };
    MSD_SORT_SCRATCH.with(|cell| {
        let (buf_k, buf_v) = &mut *cell.borrow_mut();
        if buf_k.len() < total {
            buf_k.resize(total, 0);
        }
        if buf_v.len() < total {
            buf_v.resize(total, 0);
        }
        let mut counts = [0usize; 256];
        let mut pos = 0usize;
        for chunk in chunks {
            let s = chunk.offsets[bucket_idx];
            let e = chunk.offsets[bucket_idx + 1];
            let len = e - s;
            if len > 0 {
                let src_k = &chunk.keys[s..e];
                buf_k[pos..pos + len].copy_from_slice(src_k);
                buf_v[pos..pos + len].copy_from_slice(&chunk.vals[s..e]);
                for &k in src_k {
                    counts[((k >> 48) & 0xff) as usize] += 1;
                }
                pos += len;
            }
        }
        msd_scatter_with_counts(
            &mut buf_k[..total],
            &mut buf_v[..total],
            &mut out.keys,
            &mut out.vals,
            &counts,
            6,
            true,
        );
        trim_vec(buf_k);
        trim_vec(buf_v);
    });
    out
}

fn gather_bucket_from_scattered(
    chunks: &[ScatteredChunk256],
    bucket_idx: usize,
) -> PostingPairsSoa {
    let total: usize = chunks
        .iter()
        .map(|c| c.offsets[bucket_idx + 1] - c.offsets[bucket_idx])
        .sum();
    if total == 0 {
        return PostingPairsSoa::default();
    }
    let mut out = PostingPairsSoa::with_capacity(total);
    for chunk in chunks {
        let s = chunk.offsets[bucket_idx];
        let e = chunk.offsets[bucket_idx + 1];
        if s < e {
            out.keys.extend_from_slice(&chunk.keys[s..e]);
            out.vals.extend_from_slice(&chunk.vals[s..e]);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sort_fts_postings_multigran(
    path: &Path,
    row_pairs: &mut ChunkedPairsSoa,
    mg_pairs: &mut ChunkedPairsSoa,
    heavy_pairs: &mut ChunkedPairsSoa,
    row_bits: u8,
    multigran_total_blocks: Option<usize>,
    block_mgs: Arc<[u8]>,
    allow_mg: bool,
    inner_workers: usize,
) -> Result<Option<SortedPostingBuckets>, SegmentError> {
    let rows_chunked = std::mem::take(row_pairs);
    let mgs_chunked = std::mem::take(mg_pairs);
    let heavies_chunked = std::mem::take(heavy_pairs);
    let total = rows_chunked.len() + mgs_chunked.len() + heavies_chunked.len();
    if total == 0 {
        return Ok(None);
    }
    let run_multigran = multigran_total_blocks.filter(|&tb| tb >= MULTIGRAN_MIN_BLOCKS);
    let preserve_promotable = multigran_total_blocks.is_none();

    let use_partitioned = total >= RADIX_PARTITION_SINGLE_MIN_LEN
        || (inner_workers > 1 && total >= RADIX_PARALLEL_MIN_LEN);
    if !use_partitioned {
        let mut rows = rows_chunked.into_flat();
        let mut mgs = mgs_chunked.into_flat();
        let mut heavies = heavies_chunked.into_flat();
        sort_fts_bucket_msd(&mut rows, &mut mgs, &mut heavies, 7);
        let sorted = FtsSortedBucket { rows, mgs, heavies };
        let encoded = if let Some(total_blocks) = run_multigran {
            let (saved_raw, fts_raw, candidates) = analyze_fts_bucket_multigran(
                &sorted,
                0,
                row_bits,
                total_blocks,
                &block_mgs,
                allow_mg,
            );
            let promoted = select_multigran_promotions(saved_raw, fts_raw, candidates, 1);
            emit_fts_bucket_multigran(&sorted, &promoted[0], row_bits, total_blocks)
        } else {
            encode_fts_bucket_simple(&sorted, row_bits, preserve_promotable, &block_mgs, allow_mg)
        };
        return Ok(Some(SortedPostingBuckets::Single(Arc::new(encoded))));
    }

    let splitters = Arc::new(QuantileSplitters256::from_chunked_sources(&[
        &rows_chunked,
        &mgs_chunked,
        &heavies_chunked,
    ]));
    let row_chunks =
        parallel_partition_chunks_quantile_256(path, rows_chunked, &splitters, inner_workers)?;
    let mg_chunks =
        parallel_partition_chunks_quantile_256(path, mgs_chunked, &splitters, inner_workers)?;
    let heavy_chunks =
        parallel_partition_chunks_quantile_256(path, heavies_chunked, &splitters, inner_workers)?;

    let vec_buckets = if let Some(total_blocks) = run_multigran {
        sort_fts_buckets_multigran_partitioned(
            path,
            row_chunks,
            mg_chunks,
            heavy_chunks,
            row_bits,
            total_blocks,
            block_mgs,
            allow_mg,
            inner_workers,
        )?
    } else {
        sort_fts_buckets_simple_partitioned(
            path,
            row_chunks,
            mg_chunks,
            heavy_chunks,
            row_bits,
            preserve_promotable,
            block_mgs,
            allow_mg,
            inner_workers,
        )?
    };
    let arr: [BucketEncoded; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
    Ok(Some(SortedPostingBuckets::Partitioned(Arc::new(arr))))
}

#[inline]
fn sort_fts_bucket_msd(
    rows: &mut PostingPairsSoa,
    mgs: &mut PostingPairsSoa,
    heavies: &mut PostingPairsSoa,
    byte_idx: usize,
) {
    sort_soa_msd(&mut rows.keys, &mut rows.vals, byte_idx);
    sort_soa_msd(&mut mgs.keys, &mut mgs.vals, byte_idx);
    sort_soa_msd(&mut heavies.keys, &mut heavies.vals, byte_idx);
}

#[allow(clippy::too_many_arguments)]
fn sort_fts_buckets_multigran_partitioned(
    path: &Path,
    row_chunks: Arc<[ScatteredChunk256]>,
    mg_chunks: Arc<[ScatteredChunk256]>,
    heavy_chunks: Arc<[ScatteredChunk256]>,
    row_bits: u8,
    total_blocks: usize,
    block_mgs: Arc<[u8]>,
    allow_mg: bool,
    inner_workers: usize,
) -> Result<Vec<BucketEncoded>, SegmentError> {
    let mut total_saved = 0usize;
    let mut total_fts_raw = 0usize;
    let mut all_cands = Vec::new();
    let mut raw_buckets = Vec::with_capacity(256);

    if inner_workers <= 1 {
        for b in 0..256 {
            let rows = gather_and_sort_bucket_msd(&row_chunks, b);
            let mgs = gather_and_sort_bucket_msd(&mg_chunks, b);
            let heavies = gather_and_sort_bucket_msd(&heavy_chunks, b);
            let bucket = FtsSortedBucket { rows, mgs, heavies };
            let (saved, fts_raw, cands) = analyze_fts_bucket_multigran(
                &bucket,
                u8::try_from(b).unwrap_or(0),
                row_bits,
                total_blocks,
                &block_mgs,
                allow_mg,
            );
            total_saved = total_saved.saturating_add(saved);
            total_fts_raw = total_fts_raw.saturating_add(fts_raw);
            all_cands.extend(cands);
            raw_buckets.push(bucket);
        }
        drop(row_chunks);
        drop(mg_chunks);
        drop(heavy_chunks);
        let promoted = select_multigran_promotions(total_saved, total_fts_raw, all_cands, 256);
        return Ok(raw_buckets
            .into_iter()
            .zip(promoted)
            .map(|(bucket, promo)| {
                emit_fts_bucket_multigran(&bucket, &promo, row_bits, total_blocks)
            })
            .collect());
    }

    let sorted_buckets: Vec<(FtsSortedBucket, usize, usize, Vec<MultigranCandidate>)> =
        segment_pool()
            .run_collect(256, inner_workers, move |b| {
                let rows = gather_and_sort_bucket_msd(&row_chunks, b);
                let mgs = gather_and_sort_bucket_msd(&mg_chunks, b);
                let heavies = gather_and_sort_bucket_msd(&heavy_chunks, b);
                let bucket = FtsSortedBucket { rows, mgs, heavies };
                let (saved, fts_raw, cands) = analyze_fts_bucket_multigran(
                    &bucket,
                    u8::try_from(b).unwrap_or(0),
                    row_bits,
                    total_blocks,
                    &block_mgs,
                    allow_mg,
                );
                (bucket, saved, fts_raw, cands)
            })
            .map_err(|err| pool_err(path, err))?;

    for (bucket, saved, fts_raw, cands) in sorted_buckets {
        total_saved = total_saved.saturating_add(saved);
        total_fts_raw = total_fts_raw.saturating_add(fts_raw);
        all_cands.extend(cands);
        raw_buckets.push(bucket);
    }
    let promoted = select_multigran_promotions(total_saved, total_fts_raw, all_cands, 256);

    let emit_slots: Arc<[MultigranEmitSlot]> = Arc::from(
        raw_buckets
            .into_iter()
            .zip(promoted)
            .map(|pair| parking_lot::Mutex::new(Some(pair)))
            .collect::<Vec<_>>(),
    );
    let emit_ref = Arc::clone(&emit_slots);
    segment_pool()
        .run_collect(256, inner_workers, move |b| {
            let Some((bucket, promo)) = emit_ref[b].lock().take() else {
                return BucketEncoded::default();
            };
            emit_fts_bucket_multigran(&bucket, &promo, row_bits, total_blocks)
        })
        .map_err(|err| pool_err(path, err))
}

#[allow(clippy::too_many_arguments)]
fn sort_fts_buckets_simple_partitioned(
    path: &Path,
    row_chunks: Arc<[ScatteredChunk256]>,
    mg_chunks: Arc<[ScatteredChunk256]>,
    heavy_chunks: Arc<[ScatteredChunk256]>,
    row_bits: u8,
    preserve_promotable: bool,
    block_mgs: Arc<[u8]>,
    allow_mg: bool,
    inner_workers: usize,
) -> Result<Vec<BucketEncoded>, SegmentError> {
    if inner_workers <= 1 {
        let mut out = Vec::with_capacity(256);
        for b in 0..256 {
            let rows = gather_and_sort_bucket_msd(&row_chunks, b);
            let mgs = gather_and_sort_bucket_msd(&mg_chunks, b);
            let heavies = gather_and_sort_bucket_msd(&heavy_chunks, b);
            let bucket = FtsSortedBucket { rows, mgs, heavies };
            out.push(encode_fts_bucket_simple(
                &bucket,
                row_bits,
                preserve_promotable,
                &block_mgs,
                allow_mg,
            ));
        }
        return Ok(out);
    }
    segment_pool()
        .run_collect(256, inner_workers, move |b| {
            let rows = gather_and_sort_bucket_msd(&row_chunks, b);
            let mgs = gather_and_sort_bucket_msd(&mg_chunks, b);
            let heavies = gather_and_sort_bucket_msd(&heavy_chunks, b);
            let bucket = FtsSortedBucket { rows, mgs, heavies };
            encode_fts_bucket_simple(&bucket, row_bits, preserve_promotable, &block_mgs, allow_mg)
        })
        .map_err(|err| pool_err(path, err))
}

fn encode_sorted_bucket_row_with_sender_topk(
    keys: &[u64],
    vals: &[u32],
) -> (BucketEncoded, TopKTracker<i64, TOPK_SUMMARY_SENDERS>) {
    let mut out = BucketEncoded::with_capacity(keys.len() / 2, keys.len().saturating_mul(2));
    let mut topk = TopKTracker::<i64, TOPK_SUMMARY_SENDERS>::new();
    let mut idx = 0usize;
    while idx < keys.len() {
        let key = keys[idx];
        let mut end = idx + 1;
        while end < keys.len() && keys[end] == key {
            end += 1;
        }
        let slice = &vals[idx..end];
        out.push_delta_ids(key, PostingGranularity::Row, slice);
        topk.push(unorder_u64_to_i64(key), slice.len() as u64);
        idx = end;
    }
    (out, topk)
}

pub(super) type SenderSortResult = (Option<SortedPostingBuckets>, (Box<[(i64, u64)]>, u64));

pub(super) fn sort_canonical_sender_postings_soa(
    path: &Path,
    row_pairs: &mut ChunkedPairsSoa,
    inner_workers: usize,
) -> Result<SenderSortResult, SegmentError> {
    let chunked = std::mem::take(row_pairs);
    let total = chunked.len();
    if total == 0 {
        return Ok((None, (Box::default(), 0)));
    }
    let use_partitioned = total >= RADIX_PARTITION_SINGLE_MIN_LEN
        || (inner_workers > 1 && total >= RADIX_PARALLEL_MIN_LEN);
    if !use_partitioned {
        let mut rows = chunked.into_flat();
        sort_soa_msd(&mut rows.keys, &mut rows.vals, 7);
        let (encoded, topk) = encode_sorted_bucket_row_with_sender_topk(&rows.keys, &rows.vals);
        return Ok((
            Some(SortedPostingBuckets::Single(Arc::new(encoded))),
            topk.finish(),
        ));
    }

    let splitters = Arc::new(QuantileSplitters256::from_chunked_sources(&[&chunked]));
    let row_chunks =
        parallel_partition_chunks_quantile_256(path, chunked, &splitters, inner_workers)?;
    let parts: Vec<(BucketEncoded, TopKTracker<i64, TOPK_SUMMARY_SENDERS>)> = if inner_workers <= 1
    {
        (0..256)
            .map(|b| {
                let bucket = gather_and_sort_bucket_msd(&row_chunks, b);
                encode_sorted_bucket_row_with_sender_topk(&bucket.keys, &bucket.vals)
            })
            .collect()
    } else {
        segment_pool()
            .run_collect(256, inner_workers, move |b| {
                let bucket = gather_and_sort_bucket_msd(&row_chunks, b);
                encode_sorted_bucket_row_with_sender_topk(&bucket.keys, &bucket.vals)
            })
            .map_err(|err| pool_err(path, err))?
    };
    let mut global_topk = TopKTracker::<i64, TOPK_SUMMARY_SENDERS>::new();
    let mut vec_buckets = Vec::with_capacity(256);
    for (bucket, local_topk) in parts {
        global_topk.merge(local_topk);
        vec_buckets.push(bucket);
    }
    let arr: [BucketEncoded; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
    Ok((
        Some(SortedPostingBuckets::Partitioned(Arc::new(arr))),
        global_topk.finish(),
    ))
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
        out.push_delta_ids(key, PostingGranularity::Block, &vals[idx..end]);
        idx = end;
    }
    out
}

pub(super) fn sort_row_postings_soa(
    path: &Path,
    row_pairs: &mut ChunkedPairsSoa,
    inner_workers: usize,
) -> Result<Option<SortedPostingBuckets>, SegmentError> {
    let chunked = std::mem::take(row_pairs);
    let total = chunked.len();
    if total == 0 {
        return Ok(None);
    }
    let use_partitioned = total >= RADIX_PARTITION_SINGLE_MIN_LEN
        || (inner_workers > 1 && total >= RADIX_PARALLEL_MIN_LEN);
    if !use_partitioned {
        let mut rows = chunked.into_flat();
        sort_soa_msd(&mut rows.keys, &mut rows.vals, 7);
        return Ok(Some(SortedPostingBuckets::Single(Arc::new(
            encode_sorted_bucket_row(&rows.keys, &rows.vals),
        ))));
    }

    let row_chunks = parallel_partition_chunks_256(path, chunked, inner_workers)?;
    let vec_buckets = if inner_workers <= 1 {
        (0..256)
            .map(|b| {
                let bucket = gather_and_sort_bucket_top6(&row_chunks, b);
                encode_sorted_bucket_row(&bucket.keys, &bucket.vals)
            })
            .collect()
    } else {
        segment_pool()
            .run_collect(256, inner_workers, move |b| {
                let bucket = gather_and_sort_bucket_top6(&row_chunks, b);
                encode_sorted_bucket_row(&bucket.keys, &bucket.vals)
            })
            .map_err(|err| pool_err(path, err))?
    };
    let arr: [BucketEncoded; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
    Ok(Some(SortedPostingBuckets::Partitioned(Arc::new(arr))))
}

pub(super) fn sort_block_postings_soa(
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
        bucket.push_delta_ids(min_k, PostingGranularity::Block, &pairs.vals);
        *pairs = PostingPairsSoa::default();
        return Ok(Some(SortedPostingBuckets::Single(Arc::new(bucket))));
    }
    let total = pairs.len();
    let use_partitioned = total >= RADIX_PARTITION_SINGLE_MIN_LEN
        || (inner_workers > 1 && total >= RADIX_PARALLEL_MIN_LEN);
    if !use_partitioned {
        sort_soa_msd(&mut pairs.keys, &mut pairs.vals, 7);
        let bucket = encode_sorted_bucket_block(&pairs.keys, &pairs.vals);
        *pairs = PostingPairsSoa::default();
        return Ok(Some(SortedPostingBuckets::Single(Arc::new(bucket))));
    }

    let shift = (64 - (max_k - min_k).leading_zeros()).saturating_sub(8);
    let taken = std::mem::take(pairs);
    let scattered =
        scatter_owned_chunks_256(vec![taken], &|k| (((k - min_k) >> shift) & 0xff) as usize);
    let vec_buckets = if inner_workers <= 1 {
        (0..256)
            .map(|b| {
                let mut p = gather_bucket_from_scattered(std::slice::from_ref(&scattered), b);
                sort_soa_msd(&mut p.keys, &mut p.vals, 7);
                encode_sorted_bucket_block(&p.keys, &p.vals)
            })
            .collect()
    } else {
        let scattered = Arc::new(scattered);
        segment_pool()
            .run_collect(256, inner_workers, move |b| {
                let mut p = gather_bucket_from_scattered(std::slice::from_ref(&*scattered), b);
                sort_soa_msd(&mut p.keys, &mut p.vals, 7);
                encode_sorted_bucket_block(&p.keys, &p.vals)
            })
            .map_err(|err| pool_err(path, err))?
    };
    let arr: [BucketEncoded; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
    Ok(Some(SortedPostingBuckets::Partitioned(Arc::new(arr))))
}

pub(super) fn sort_ingested_soa(
    path: &Path,
    rows: &mut ChunkedPairsSoa,
    inner_workers: usize,
) -> Result<Option<SortedIngestedBuckets>, SegmentError> {
    let chunked = std::mem::take(rows);
    if chunked.is_empty() {
        return Ok(None);
    }
    let mut min_u = u64::MAX;
    let mut max_u = 0u64;
    for chunk in &chunked.chunks {
        for &u in &chunk.keys {
            min_u = min_u.min(u);
            max_u = max_u.max(u);
        }
    }
    if min_u == max_u {
        let flat = chunked.into_flat();
        return Ok(Some(SortedIngestedBuckets::Single(IngestedBucket {
            times_u: flat.keys,
            docs: flat.vals,
        })));
    }
    let total = chunked.len();
    let use_partitioned = total >= RADIX_PARTITION_SINGLE_MIN_LEN
        || (inner_workers > 1 && total >= RADIX_PARALLEL_MIN_LEN);
    if !use_partitioned {
        let mut flat = chunked.into_flat();
        sort_soa_msd(&mut flat.keys, &mut flat.vals, 7);
        return Ok(Some(SortedIngestedBuckets::Single(IngestedBucket {
            times_u: flat.keys,
            docs: flat.vals,
        })));
    }

    let shift = (64 - (max_u - min_u).leading_zeros()).saturating_sub(8);
    let scattered =
        parallel_partition_chunks_range_256(path, chunked, min_u, shift, inner_workers)?;
    let vec_buckets = if inner_workers <= 1 {
        (0..256)
            .map(|b| {
                let mut p = gather_bucket_from_scattered(&scattered, b);
                sort_soa_msd(&mut p.keys, &mut p.vals, 7);
                IngestedBucket {
                    times_u: p.keys,
                    docs: p.vals,
                }
            })
            .collect()
    } else {
        segment_pool()
            .run_collect(256, inner_workers, move |b| {
                let mut p = gather_bucket_from_scattered(&scattered, b);
                sort_soa_msd(&mut p.keys, &mut p.vals, 7);
                IngestedBucket {
                    times_u: p.keys,
                    docs: p.vals,
                }
            })
            .map_err(|err| pool_err(path, err))?
    };
    let arr: [IngestedBucket; 256] = vec_buckets
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| IngestedBucket::default()));
    Ok(Some(SortedIngestedBuckets::Partitioned(Arc::new(arr))))
}

#[cfg(test)]
fn encode_sorted_posting_buckets(
    path: &Path,
    sorted: Option<SortedPostingBuckets>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(Vec<u8>, Vec<u8>), SegmentError> {
    match sorted {
        None => Ok((Vec::new(), Vec::new())),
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
                builder.push_sorted(unorder_u64_to_i64(ts_u));
            }
        }
        SortedIngestedBuckets::Partitioned(buckets) => {
            for bucket in buckets.iter() {
                for &ts_u in &bucket.times_u {
                    builder.push_sorted(unorder_u64_to_i64(ts_u));
                }
            }
        }
    }
    builder.finish()
}

#[cfg(test)]
fn encode_sorted_ingested_buckets(
    path: &Path,
    sorted: Option<SortedIngestedBuckets>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<EncodedIngestedParts, SegmentError> {
    let Some(sorted) = sorted else {
        return Ok(EncodedIngestedParts::default());
    };
    let (bloom, has_fine, has_coarse) = build_ingested_bloom_from_sorted(&sorted);
    let (dir, body) = match sorted {
        SortedIngestedBuckets::Single(bucket) => encode_single_ingested_bucket(&bucket, zstd_level),
        SortedIngestedBuckets::Partitioned(buckets) => {
            encode_ingested_buckets_parallel(buckets, zstd_level, inner_workers)
                .map_err(|err| pool_err(path, err))?
        }
    };
    Ok(EncodedIngestedParts {
        dir,
        body,
        bloom,
        has_fine,
        has_coarse,
    })
}

#[cfg(test)]
fn sorted_posting_key_count(sorted: Option<&SortedPostingBuckets>) -> usize {
    match sorted {
        None => 0,
        Some(SortedPostingBuckets::Single(bucket)) => bucket.keys.len(),
        Some(SortedPostingBuckets::Partitioned(buckets)) => {
            buckets.iter().map(|b| b.keys.len()).sum()
        }
    }
}

pub(super) fn build_fuse8_from_sorted(
    sorted: Option<&SortedPostingBuckets>,
    min_keys: usize,
    map: fn(u64) -> u64,
) -> Option<Fuse8> {
    let sorted = sorted?;
    match sorted {
        SortedPostingBuckets::Single(bucket) => {
            if bucket.keys.len() <= min_keys {
                return None;
            }
            Fuse8::build_unique_slices_mapped(&[bucket.keys.as_slice()], map)
        }
        SortedPostingBuckets::Partitioned(buckets) => {
            let total: usize = buckets.iter().map(|b| b.keys.len()).sum();
            if total <= min_keys {
                return None;
            }
            let slices: [&[u64]; 256] = std::array::from_fn(|i| buckets[i].keys.as_slice());
            Fuse8::build_unique_slices_mapped(&slices, map)
        }
    }
}

#[cfg(test)]
fn sort_fresh_index_buckets(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    multigran_total_blocks: Option<usize>,
    inner_workers: usize,
) -> Result<FreshSortedBuckets, SegmentError> {
    acc.flush_active_stream_overlays();
    let zstd_level = opts.zstd_level;
    let row_bits = acc.row_bits;
    let overlays = build_overlays_section(&acc.finished_overlays, zstd_level);

    let fts_sorted = if opts.index.fts_enabled {
        let (block_mgs, allow_mg) = build_block_mini_group_counts(&acc.blocks, row_bits);
        sort_fts_postings_multigran(
            path,
            &mut acc.fts_row_pairs,
            &mut acc.fts_mg_pairs,
            &mut acc.fts_heavy_pairs,
            row_bits,
            multigran_total_blocks,
            block_mgs,
            allow_mg,
            inner_workers,
        )?
    } else {
        None
    };
    let (sender_sorted, has_sender_topk, top_senders, sender_tail_max) =
        if opts.index.sender_enabled {
            let (sorted, (top, tail_max)) =
                sort_canonical_sender_postings_soa(path, &mut acc.sender_pairs, inner_workers)?;
            (sorted, true, top, tail_max)
        } else {
            (None, false, Box::default(), 0)
        };
    let parent_sorted = if acc.has_parents {
        sort_row_postings_soa(path, &mut acc.parent_pairs, inner_workers)?
    } else {
        None
    };
    let seq_sorted = sort_block_postings_soa(path, &mut acc.seq_pairs, inner_workers)?;
    let ing_sorted = sort_ingested_soa(path, &mut acc.ingested_rows, inner_workers)?;

    Ok(FreshSortedBuckets {
        overlays,
        fts_sorted,
        sender_sorted,
        has_sender_topk,
        top_senders,
        sender_tail_max,
        parent_sorted,
        seq_sorted,
        ing_sorted,
    })
}

#[cfg(test)]
struct BuiltFuse8Filters {
    fts: Option<Fuse8>,
    sender: Option<Fuse8>,
    parent: Option<Fuse8>,
}

#[cfg(test)]
type Fuse8BuildJob = (u8, SortedPostingBuckets, usize, fn(u64) -> u64);

#[cfg(test)]
fn build_fresh_fuse8_filters(
    path: &Path,
    sorted: &FreshSortedBuckets,
    inner_workers: usize,
) -> Result<BuiltFuse8Filters, SegmentError> {
    let needs_fts = sorted_posting_key_count(sorted.fts_sorted.as_ref()) > FUSE8_FTS_MIN_KEYS;
    let needs_sender =
        sorted_posting_key_count(sorted.sender_sorted.as_ref()) > FUSE8_SENDER_MIN_KEYS;
    let needs_parent =
        sorted_posting_key_count(sorted.parent_sorted.as_ref()) > FUSE8_PARENT_MIN_KEYS;
    let active = usize::from(needs_fts) + usize::from(needs_sender) + usize::from(needs_parent);
    if inner_workers <= 1 || active < 2 {
        return Ok(BuiltFuse8Filters {
            fts: build_fuse8_from_sorted(
                sorted.fts_sorted.as_ref(),
                FUSE8_FTS_MIN_KEYS,
                canonical_fts_to_filter_hash,
            ),
            sender: build_fuse8_from_sorted(
                sorted.sender_sorted.as_ref(),
                FUSE8_SENDER_MIN_KEYS,
                canonical_sender_to_filter_hash,
            ),
            parent: build_fuse8_from_sorted(
                sorted.parent_sorted.as_ref(),
                FUSE8_PARENT_MIN_KEYS,
                |k| k,
            ),
        });
    }

    let mut jobs: Vec<Fuse8BuildJob> = Vec::with_capacity(active);
    if needs_fts && let Some(b) = sorted.fts_sorted.clone() {
        jobs.push((0, b, FUSE8_FTS_MIN_KEYS, canonical_fts_to_filter_hash));
    }
    if needs_sender && let Some(b) = sorted.sender_sorted.clone() {
        jobs.push((1, b, FUSE8_SENDER_MIN_KEYS, canonical_sender_to_filter_hash));
    }
    if needs_parent && let Some(b) = sorted.parent_sorted.clone() {
        jobs.push((2, b, FUSE8_PARENT_MIN_KEYS, |k| k));
    }
    let count = jobs.len();
    let jobs_arc: Arc<[Fuse8BuildJob]> = Arc::from(jobs);
    let jobs_ref = Arc::clone(&jobs_arc);
    let built = segment_pool()
        .run_collect(count, inner_workers.min(count), move |idx| {
            let (tag, ref buckets, min_keys, map_fn) = jobs_ref[idx];
            (
                tag,
                build_fuse8_from_sorted(Some(buckets), min_keys, map_fn),
            )
        })
        .map_err(|err| pool_err(path, err))?;
    let mut out = BuiltFuse8Filters {
        fts: None,
        sender: None,
        parent: None,
    };
    for (tag, fuse) in built {
        match tag {
            0 => out.fts = fuse,
            1 => out.sender = fuse,
            _ => out.parent = fuse,
        }
    }
    Ok(out)
}

#[cfg(test)]
fn build_fresh_index_blobs(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
) -> Result<IndexBlobs, SegmentError> {
    let total_blocks = acc.blocks.len();
    let sorted = sort_fresh_index_buckets(path, acc, opts, Some(total_blocks), inner_workers)?;
    let zstd_level = opts.zstd_level;
    let fuses = build_fresh_fuse8_filters(path, &sorted, inner_workers)?;
    let (fts_fuse, sender_fuse, parent_fuse) = (fuses.fts, fuses.sender, fuses.parent);
    let (fts_dir, fts_body) =
        encode_sorted_posting_buckets(path, sorted.fts_sorted, zstd_level, inner_workers)?;
    let (senders_dir, senders_body) =
        encode_sorted_posting_buckets(path, sorted.sender_sorted, zstd_level, inner_workers)?;
    let (parents_dir, parents_body) =
        encode_sorted_posting_buckets(path, sorted.parent_sorted, zstd_level, inner_workers)?;
    let (seq_map_dir, seq_map_body) =
        encode_sorted_posting_buckets(path, sorted.seq_sorted, zstd_level, inner_workers)?;
    let ingested =
        encode_sorted_ingested_buckets(path, sorted.ing_sorted, zstd_level, inner_workers)?;
    Ok(IndexBlobs {
        overlays: sorted.overlays,
        fts_dir,
        fts_body,
        senders_dir,
        senders_body,
        parents_dir,
        parents_body,
        seq_map_dir,
        seq_map_body,
        ingested_dir: ingested.dir,
        ingested_body: ingested.body,
        ingested_bloom: ingested.bloom,
        has_ingested_fine: ingested.has_fine,
        has_ingested_coarse: ingested.has_coarse,
        fts_fuse,
        sender_fuse,
        parent_fuse,
        has_sender_topk: sorted.has_sender_topk,
        top_senders: sorted.top_senders,
        sender_tail_max: sorted.sender_tail_max,
    })
}

fn stream_sorted_posting_section(
    path: &Path,
    out: &mut HashedWriter,
    sorted: Option<SortedPostingBuckets>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(SectionRef, Vec<u8>), SegmentError> {
    let mut sec = out.begin_section();
    let overflow_err = || SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "index section exceeds 4 GiB u32 limit",
    };
    let dir = match sorted {
        None => Vec::new(),
        Some(SortedPostingBuckets::Single(bucket)) => stream_single_posting_bucket(
            &bucket,
            zstd_level,
            |chunk| out.write_section_chunk(&mut sec, chunk),
            overflow_err,
        )?,
        Some(SortedPostingBuckets::Partitioned(buckets)) => stream_posting_buckets(
            &buckets,
            zstd_level,
            inner_workers,
            |chunk| out.write_section_chunk(&mut sec, chunk),
            |err| pool_err(path, err),
            overflow_err,
        )?,
    };
    Ok((HashedWriter::finish_section(sec), dir))
}

fn stream_sorted_ingested_section(
    path: &Path,
    out: &mut HashedWriter,
    sorted: Option<SortedIngestedBuckets>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<StreamedIngestedSection, SegmentError> {
    let mut sec = out.begin_section();
    let Some(sorted) = sorted else {
        return Ok(StreamedIngestedSection {
            section: HashedWriter::finish_section(sec),
            dir: Vec::new(),
            bloom: None,
            has_fine: false,
            has_coarse: false,
        });
    };
    let (bloom, has_fine, has_coarse) = build_ingested_bloom_from_sorted(&sorted);
    let overflow_err = || SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "index section exceeds 4 GiB u32 limit",
    };
    let dir = match sorted {
        SortedIngestedBuckets::Single(bucket) => stream_single_ingested_bucket(
            &bucket,
            zstd_level,
            |chunk| out.write_section_chunk(&mut sec, chunk),
            overflow_err,
        )?,
        SortedIngestedBuckets::Partitioned(buckets) => stream_ingested_buckets(
            &buckets,
            zstd_level,
            inner_workers,
            |chunk| out.write_section_chunk(&mut sec, chunk),
            |err| pool_err(path, err),
            overflow_err,
        )?,
    };
    Ok(StreamedIngestedSection {
        section: HashedWriter::finish_section(sec),
        dir,
        bloom,
        has_fine,
        has_coarse,
    })
}

fn flush_raw_posting_pages_batch(
    path: &Path,
    out: &mut HashedWriter,
    sec: &mut StreamingSection,
    dir_builder: &mut PostingDirBuilder,
    pending: Vec<RawCompactPostingPage>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(), SegmentError> {
    if pending.is_empty() {
        return Ok(());
    }
    let batch = compress_raw_posting_pages_batch(pending, zstd_level, inner_workers)
        .map_err(|err| pool_err(path, err))?;
    for (first_key, meta, packed) in batch {
        out.write_section_chunk(sec, &packed)?;
        dir_builder
            .push_page(first_key, meta, packed.len())
            .map_err(|_| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "index section exceeds 4 GiB u32 limit",
            })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn analyze_fts_multigran_in_batches(
    path: &Path,
    row_chunks: &Arc<[ScatteredChunk256]>,
    mg_chunks: &Arc<[ScatteredChunk256]>,
    heavy_chunks: &Arc<[ScatteredChunk256]>,
    row_bits: u8,
    total_blocks: usize,
    block_mgs: &Arc<[u8]>,
    allow_mg: bool,
    batch_size: usize,
    inner_workers: usize,
) -> Result<Vec<Vec<(u64, PostingGranularity)>>, SegmentError> {
    let mut total_saved = 0usize;
    let mut total_fts_raw = 0usize;
    let mut all_cands = Vec::new();
    for batch_start in (0..256).step_by(batch_size) {
        let batch_end = (batch_start + batch_size).min(256);
        let batch_len = batch_end - batch_start;
        if inner_workers <= 1 || batch_len <= 1 {
            for b in batch_start..batch_end {
                let bucket = FtsSortedBucket {
                    rows: gather_and_sort_bucket_msd(row_chunks, b),
                    mgs: gather_and_sort_bucket_msd(mg_chunks, b),
                    heavies: gather_and_sort_bucket_msd(heavy_chunks, b),
                };
                let (saved, fts_raw, cands) = analyze_fts_bucket_multigran(
                    &bucket,
                    u8::try_from(b).unwrap_or(0),
                    row_bits,
                    total_blocks,
                    block_mgs,
                    allow_mg,
                );
                total_saved = total_saved.saturating_add(saved);
                total_fts_raw = total_fts_raw.saturating_add(fts_raw);
                all_cands.extend(cands);
            }
        } else {
            let rows_ref = Arc::clone(row_chunks);
            let mgs_ref = Arc::clone(mg_chunks);
            let heavies_ref = Arc::clone(heavy_chunks);
            let block_mgs_ref = Arc::clone(block_mgs);
            let results = segment_pool()
                .run_collect(batch_len, batch_len.min(inner_workers), move |offset| {
                    let b = batch_start + offset;
                    let bucket = FtsSortedBucket {
                        rows: gather_and_sort_bucket_msd(&rows_ref, b),
                        mgs: gather_and_sort_bucket_msd(&mgs_ref, b),
                        heavies: gather_and_sort_bucket_msd(&heavies_ref, b),
                    };
                    analyze_fts_bucket_multigran(
                        &bucket,
                        u8::try_from(b).unwrap_or(0),
                        row_bits,
                        total_blocks,
                        &block_mgs_ref,
                        allow_mg,
                    )
                })
                .map_err(|err| pool_err(path, err))?;
            for (saved, fts_raw, cands) in results {
                total_saved = total_saved.saturating_add(saved);
                total_fts_raw = total_fts_raw.saturating_add(fts_raw);
                all_cands.extend(cands);
            }
        }
    }
    Ok(select_multigran_promotions(
        total_saved,
        total_fts_raw,
        all_cands,
        256,
    ))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn stream_fresh_fts_section(
    path: &Path,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(SectionRef, Vec<u8>, Option<Fuse8>), SegmentError> {
    let rows_chunked = std::mem::take(&mut acc.fts_row_pairs);
    let mgs_chunked = std::mem::take(&mut acc.fts_mg_pairs);
    let heavies_chunked = std::mem::take(&mut acc.fts_heavy_pairs);
    let total = rows_chunked.len() + mgs_chunked.len() + heavies_chunked.len();
    if total == 0 {
        return Ok((out.write_section(&[])?, Vec::new(), None));
    }

    let total_blocks = acc.blocks.len();
    let row_bits = acc.row_bits;
    let (block_mgs, allow_mg) = build_block_mini_group_counts(&acc.blocks, row_bits);
    let run_multigran = (total_blocks >= MULTIGRAN_MIN_BLOCKS).then_some(total_blocks);

    let use_partitioned = total >= RADIX_PARTITION_SINGLE_MIN_LEN
        || (inner_workers > 1 && total >= RADIX_PARALLEL_MIN_LEN);
    if !use_partitioned {
        let mut rows = rows_chunked.into_flat();
        let mut mgs = mgs_chunked.into_flat();
        let mut heavies = heavies_chunked.into_flat();
        sort_fts_bucket_msd(&mut rows, &mut mgs, &mut heavies, 7);
        let sorted = FtsSortedBucket { rows, mgs, heavies };
        let encoded = if let Some(tb) = run_multigran {
            let (saved_raw, fts_raw, candidates) =
                analyze_fts_bucket_multigran(&sorted, 0, row_bits, tb, &block_mgs, allow_mg);
            let promoted = select_multigran_promotions(saved_raw, fts_raw, candidates, 1);
            emit_fts_bucket_multigran(&sorted, &promoted[0], row_bits, tb)
        } else {
            encode_fts_bucket_simple(&sorted, row_bits, false, &block_mgs, allow_mg)
        };
        drop(sorted);
        let single = Some(SortedPostingBuckets::Single(Arc::new(encoded)));
        let fuse = build_fuse8_from_sorted(
            single.as_ref(),
            FUSE8_FTS_MIN_KEYS,
            canonical_fts_to_filter_hash,
        );
        let (sec, dir) =
            stream_sorted_posting_section(path, out, single, zstd_level, inner_workers)?;
        return Ok((sec, dir, fuse));
    }

    let splitters = Arc::new(QuantileSplitters256::from_chunked_sources(&[
        &rows_chunked,
        &mgs_chunked,
        &heavies_chunked,
    ]));
    let row_chunks =
        parallel_partition_chunks_quantile_256(path, rows_chunked, &splitters, inner_workers)?;
    let mg_chunks =
        parallel_partition_chunks_quantile_256(path, mgs_chunked, &splitters, inner_workers)?;
    let heavy_chunks =
        parallel_partition_chunks_quantile_256(path, heavies_chunked, &splitters, inner_workers)?;

    let batch_size = inner_workers.clamp(1, FTS_FLUSH_BATCH_MAX);
    let promoted = match run_multigran {
        Some(tb) => Some(Arc::new(analyze_fts_multigran_in_batches(
            path,
            &row_chunks,
            &mg_chunks,
            &heavy_chunks,
            row_bits,
            tb,
            &block_mgs,
            allow_mg,
            batch_size,
            inner_workers,
        )?)),
        None => None,
    };

    let mut sec = out.begin_section();
    let mut dir_builder = PostingDirBuilder::default();
    let mut page_builder = RawPostingPageBuilder::new();
    let mut pending_raw_pages: Vec<RawCompactPostingPage> =
        Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);
    let mut unique_keys: Vec<u64> = Vec::new();

    for batch_start in (0..256).step_by(batch_size) {
        let batch_end = (batch_start + batch_size).min(256);
        let batch_len = batch_end - batch_start;
        let encoded_batch: Vec<BucketEncoded> = if inner_workers <= 1 || batch_len <= 1 {
            (batch_start..batch_end)
                .map(|b| {
                    let bucket = FtsSortedBucket {
                        rows: gather_and_sort_bucket_msd(&row_chunks, b),
                        mgs: gather_and_sort_bucket_msd(&mg_chunks, b),
                        heavies: gather_and_sort_bucket_msd(&heavy_chunks, b),
                    };
                    if let (Some(tb), Some(promo_all)) = (run_multigran, promoted.as_ref()) {
                        emit_fts_bucket_multigran(&bucket, &promo_all[b], row_bits, tb)
                    } else {
                        encode_fts_bucket_simple(&bucket, row_bits, false, &block_mgs, allow_mg)
                    }
                })
                .collect()
        } else {
            let rows_ref = Arc::clone(&row_chunks);
            let mgs_ref = Arc::clone(&mg_chunks);
            let heavies_ref = Arc::clone(&heavy_chunks);
            let block_mgs_ref = Arc::clone(&block_mgs);
            let promo_ref = promoted.clone();
            segment_pool()
                .run_collect(batch_len, batch_len.min(inner_workers), move |offset| {
                    let b = batch_start + offset;
                    let bucket = FtsSortedBucket {
                        rows: gather_and_sort_bucket_msd(&rows_ref, b),
                        mgs: gather_and_sort_bucket_msd(&mgs_ref, b),
                        heavies: gather_and_sort_bucket_msd(&heavies_ref, b),
                    };
                    if let (Some(tb), Some(promo_all)) = (run_multigran, promo_ref.as_ref()) {
                        emit_fts_bucket_multigran(&bucket, &promo_all[b], row_bits, tb)
                    } else {
                        encode_fts_bucket_simple(&bucket, row_bits, false, &block_mgs_ref, allow_mg)
                    }
                })
                .map_err(|err| pool_err(path, err))?
        };

        for bucket in encoded_batch {
            unique_keys.extend_from_slice(&bucket.keys);
            for i in 0..bucket.keys.len() {
                page_builder.push_raw_bytes(
                    bucket.keys[i],
                    bucket.granularities[i],
                    bucket.entry_bytes(i),
                );
                if page_builder.len() >= POSTING_PAGE_KEYS {
                    if let Some(raw) = page_builder.finish_raw_page() {
                        pending_raw_pages.push(raw);
                    }
                    if pending_raw_pages.len() >= STREAM_MERGE_PAGE_BATCH {
                        flush_raw_posting_pages_batch(
                            path,
                            out,
                            &mut sec,
                            &mut dir_builder,
                            std::mem::take(&mut pending_raw_pages),
                            zstd_level,
                            inner_workers,
                        )?;
                    }
                }
            }
            drop(bucket);
        }
        flush_raw_posting_pages_batch(
            path,
            out,
            &mut sec,
            &mut dir_builder,
            std::mem::take(&mut pending_raw_pages),
            zstd_level,
            inner_workers,
        )?;
    }

    drop(row_chunks);
    drop(mg_chunks);
    drop(heavy_chunks);
    drop(promoted);

    if !page_builder.is_empty()
        && let Some(raw) = page_builder.finish_raw_page()
    {
        pending_raw_pages.push(raw);
    }
    flush_raw_posting_pages_batch(
        path,
        out,
        &mut sec,
        &mut dir_builder,
        pending_raw_pages,
        zstd_level,
        inner_workers,
    )?;

    let fts_fuse = if unique_keys.len() > FUSE8_FTS_MIN_KEYS {
        Fuse8::build_unique_slices_mapped(&[&unique_keys], canonical_fts_to_filter_hash)
    } else {
        None
    };
    Ok((
        HashedWriter::finish_section(sec),
        dir_builder.finish(),
        fts_fuse,
    ))
}

/// Sorts, streams directly to `out`, and frees each index section one at a time
/// in exact file layout order (`overlays -> fts -> senders -> parents -> seq_map -> ingested`).
pub(super) fn write_fresh_indexes_streaming(
    path: &Path,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
) -> Result<StreamedIndexes, SegmentError> {
    let zstd_level = opts.zstd_level;

    acc.flush_active_stream_overlays();
    let overlays_bytes = build_overlays_section(&acc.finished_overlays, zstd_level);
    acc.finished_overlays = Vec::new();
    let overlays = out.write_section(&overlays_bytes)?;
    drop(overlays_bytes);

    let (fts, fts_dir, fts_fuse) = if opts.index.fts_enabled {
        stream_fresh_fts_section(path, out, acc, zstd_level, inner_workers)?
    } else {
        (out.write_section(&[])?, Vec::new(), None)
    };

    let (sender_sorted, has_sender_topk, top_senders, sender_tail_max) =
        if opts.index.sender_enabled {
            let (sorted, (top, tail_max)) =
                sort_canonical_sender_postings_soa(path, &mut acc.sender_pairs, inner_workers)?;
            (sorted, true, top, tail_max)
        } else {
            (None, false, Box::default(), 0)
        };
    let sender_fuse = build_fuse8_from_sorted(
        sender_sorted.as_ref(),
        FUSE8_SENDER_MIN_KEYS,
        canonical_sender_to_filter_hash,
    );
    let (senders, senders_dir) =
        stream_sorted_posting_section(path, out, sender_sorted, zstd_level, inner_workers)?;

    let parent_sorted = if acc.has_parents {
        sort_row_postings_soa(path, &mut acc.parent_pairs, inner_workers)?
    } else {
        None
    };
    let parent_fuse = build_fuse8_from_sorted(parent_sorted.as_ref(), FUSE8_PARENT_MIN_KEYS, |k| k);
    let (parents, parents_dir) =
        stream_sorted_posting_section(path, out, parent_sorted, zstd_level, inner_workers)?;

    let seq_sorted = sort_block_postings_soa(path, &mut acc.seq_pairs, inner_workers)?;
    let (seq_map, seq_map_dir) =
        stream_sorted_posting_section(path, out, seq_sorted, zstd_level, inner_workers)?;

    let ing_sorted = sort_ingested_soa(path, &mut acc.ingested_rows, inner_workers)?;
    let ingested =
        stream_sorted_ingested_section(path, out, ing_sorted, zstd_level, inner_workers)?;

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
fn write_segment_indexes(
    out: &mut HashedWriter,
    blobs: IndexBlobs,
) -> Result<StreamedIndexes, SegmentError> {
    let overlays = out.write_section(&blobs.overlays)?;
    let fts = out.write_section(&blobs.fts_body)?;
    let senders = out.write_section(&blobs.senders_body)?;
    let parents = out.write_section(&blobs.parents_body)?;
    let seq_map = out.write_section(&blobs.seq_map_body)?;
    let ingested_index = out.write_section(&blobs.ingested_body)?;

    Ok(StreamedIndexes {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
        fts_dir: blobs.fts_dir,
        senders_dir: blobs.senders_dir,
        parents_dir: blobs.parents_dir,
        seq_map_dir: blobs.seq_map_dir,
        ingested_dir: blobs.ingested_dir,
        ingested_bloom: blobs.ingested_bloom,
        has_ingested_fine: blobs.has_ingested_fine,
        has_ingested_coarse: blobs.has_ingested_coarse,
        fts_fuse: blobs.fts_fuse,
        sender_fuse: blobs.sender_fuse,
        parent_fuse: blobs.parent_fuse,
        has_sender_topk: blobs.has_sender_topk,
        top_senders: blobs.top_senders,
        sender_tail_max: blobs.sender_tail_max,
    })
}

fn compute_top_streams(blocks: &[BlockMeta]) -> (Box<[(u32, u64)]>, u64) {
    let mut tracker = TopKTracker::<u32, TOPK_SUMMARY_STREAMS>::new();
    let mut cur: Option<(u32, u64)> = None;
    for b in blocks {
        match cur {
            Some((sid, ref mut cnt)) if sid == b.stream_idx => {
                *cnt = cnt.saturating_add(u64::from(b.event_count));
            }
            Some((sid, cnt)) => {
                tracker.push(sid, cnt);
                cur = Some((b.stream_idx, u64::from(b.event_count)));
            }
            None => {
                cur = Some((b.stream_idx, u64::from(b.event_count)));
            }
        }
    }
    if let Some((sid, cnt)) = cur {
        tracker.push(sid, cnt);
    }
    tracker.finish()
}

#[cfg(test)]
fn finish_segment_file(
    mut out: HashedWriter,
    acc: &SegmentIndexAcc,
    bounds: &SegmentBounds,
    opts: &OwnedWriteOptions,
    blobs: IndexBlobs,
) -> Result<SegmentSummary, SegmentError> {
    let indexes = write_segment_indexes(&mut out, blobs)?;
    let (file, summary) = finish_segment_file_staged(out, acc, bounds, opts, indexes)?;
    if opts.sync_file {
        file.sync_all()?;
    }
    Ok(summary)
}

#[allow(clippy::too_many_lines)]
pub(super) fn finish_segment_file_staged(
    mut out: HashedWriter,
    acc: &SegmentIndexAcc,
    bounds: &SegmentBounds,
    opts: &OwnedWriteOptions,
    indexes: StreamedIndexes,
) -> Result<(File, SegmentSummary), SegmentError> {
    let raw_hot_index_dirs = encode_hot_index_dirs([
        &indexes.fts_dir,
        &indexes.senders_dir,
        &indexes.parents_dir,
        &indexes.seq_map_dir,
        &indexes.ingested_dir,
    ]);
    let page_count = acc.blocks.len().div_ceil(PAGE_BLOCKS);

    let mut raw_key_filters = Vec::with_capacity(page_count);
    for kf_chunk in acc.key_filters.chunks(PAGE_BLOCKS) {
        raw_key_filters.push(encode_adaptive_key_filter_page(kf_chunk));
    }
    let mut raw_block_pages = Vec::with_capacity(page_count);
    for page_slice in acc.blocks.chunks(PAGE_BLOCKS) {
        raw_block_pages.push(encode_block_page_columnar(page_slice));
    }
    let raw_dicts = encode_dicts_compact(&acc.dicts.streams, &acc.dicts.kinds, &acc.dicts.nodes);

    let raw_meta_total: usize = raw_dicts.len()
        + raw_hot_index_dirs.len()
        + raw_block_pages.iter().map(Vec::len).sum::<usize>()
        + raw_key_filters.iter().map(Vec::len).sum::<usize>();
    let comp_key_filters: Vec<Vec<u8>> = raw_key_filters
        .iter()
        .map(|kf| {
            if kf.is_empty() {
                Vec::new()
            } else {
                compress_section(kf, opts.zstd_level)
            }
        })
        .collect();
    let comp_block_pages: Vec<Vec<u8>> = raw_block_pages
        .iter()
        .map(|bp| compress_section(bp, opts.zstd_level))
        .collect();
    let comp_hot_index_dirs = if raw_hot_index_dirs.is_empty() {
        Vec::new()
    } else {
        compress_section(&raw_hot_index_dirs, opts.zstd_level)
    };
    let comp_dicts = compress_section(&raw_dicts, opts.zstd_level);
    let comp_meta_total: usize = comp_dicts.len()
        + comp_hot_index_dirs.len()
        + comp_block_pages.iter().map(Vec::len).sum::<usize>()
        + comp_key_filters.iter().map(Vec::len).sum::<usize>();
    let compress_meta = comp_meta_total < raw_meta_total;

    let kf_to_write = if compress_meta {
        &comp_key_filters
    } else {
        &raw_key_filters
    };
    let mut key_filter_refs = Vec::with_capacity(kf_to_write.len());
    for kf in kf_to_write {
        key_filter_refs.push(out.write_section(kf)?);
    }

    let bp_to_write = if compress_meta {
        &comp_block_pages
    } else {
        &raw_block_pages
    };
    let mut pages = Vec::with_capacity(bp_to_write.len());
    for (page_idx, (page_slice, bp_bytes)) in acc
        .blocks
        .chunks(PAGE_BLOCKS)
        .zip(bp_to_write.iter())
        .enumerate()
    {
        let section = out.write_section(bp_bytes)?;
        if let (Some(first), Some(last)) = (page_slice.first(), page_slice.last()) {
            pages.push(IndexPageRef {
                first_stream: first.stream_idx,
                last_stream: last.stream_idx,
                first_block: first.block_id,
                last_block: last.block_id,
                section,
                key_filters: key_filter_refs[page_idx],
            });
        }
    }

    let kinds =
        build_kinds_label_filter(&acc.dicts.kinds, acc.used_low_kinds, &acc.used_high_kinds);
    let sources = build_sources_label_filter(&acc.dicts.streams);
    let streams = build_streams_label_filter(&acc.dicts.streams);
    let has_fts = indexes.fts.len > 0;
    let has_senders = indexes.senders.len > 0;
    let fts = if let Some(fuse) = indexes.fts_fuse {
        TermFilter4096::Fuse(fuse)
    } else if has_fts {
        TermFilter4096::Bloom(Box::new(acc.fts_bloom))
    } else {
        TermFilter4096::None
    };
    let senders = if let Some(fuse) = indexes.sender_fuse {
        TermFilter2048::Fuse(fuse)
    } else if has_senders {
        TermFilter2048::Bloom(Box::new(acc.sender_bloom))
    } else {
        TermFilter2048::None
    };
    let parents = if let Some(fuse) = indexes.parent_fuse {
        TermFilter2048::Fuse(fuse)
    } else if acc.has_parents {
        TermFilter2048::Bloom(Box::new(acc.parent_bloom))
    } else {
        TermFilter2048::None
    };
    let filter = SegmentFilter {
        has_parents: acc.has_parents,
        has_fts,
        has_senders,
        has_ingested_fine: indexes.has_ingested_fine,
        has_ingested_coarse: indexes.has_ingested_coarse,
        fts,
        senders,
        parents,
        ingested_bloom: indexes.ingested_bloom.map(Box::new),
        kinds,
        sources,
        streams,
        has_short_text: opts.index.fts_enabled,
        ascii_chars: if opts.index.fts_enabled {
            acc.ascii_chars
        } else {
            [0, 0]
        },
        key_range: acc.key_range.finish(),
    };
    let filter_blob = filter.encode();
    let filter_ref = out.write_section(&filter_blob)?;
    let rest_dict_ref = if let Some(raw_dict) = &acc.rest_dict_raw {
        let comp_dict = compress_section(raw_dict, opts.zstd_level);
        out.write_section(&comp_dict)?
    } else {
        SectionRef {
            offset: 0,
            len: 0,
            crc32c: 0,
        }
    };

    let tail_start = out.cursor;
    let index_dirs_ref = out.write_section(if compress_meta {
        &comp_hot_index_dirs
    } else {
        &raw_hot_index_dirs
    })?;
    let dicts_ref = out.write_section(if compress_meta {
        &comp_dicts
    } else {
        &raw_dicts
    })?;

    let mut trailer_flags = expected_trailer_flags(opts.index)
        | TRAILER_FLAG_ADAPTIVE_KEY_FILTERS
        | TRAILER_FLAG_DETACHED_FILTER
        | TRAILER_FLAG_COMPACT_BLOCKS
        | TRAILER_FLAG_COLUMNAR_META
        | TRAILER_FLAG_TOPK_SUMMARY;
    if compress_meta {
        trailer_flags |= TRAILER_FLAG_COMPRESSED_META;
    }
    let (top_streams, stream_tail_max) = compute_top_streams(&acc.blocks);
    let kind_counts_out: Box<[u64]> = if acc.kind_counts_valid && !acc.dicts.kinds.is_empty() {
        let mut kc = acc.kind_counts.clone();
        kc.resize(acc.dicts.kinds.len(), 0);
        kc.into_boxed_slice()
    } else {
        Box::default()
    };
    let hour_counts_out: Box<[(i64, u64)]> = if acc.hour_counts_valid && !acc.hour_counts.is_empty()
    {
        acc.hour_counts.iter().map(|(&h, &c)| (h, c)).collect()
    } else {
        Box::default()
    };
    if !kind_counts_out.is_empty() || !hour_counts_out.is_empty() {
        trailer_flags |= TRAILER_FLAG_AGG_SUMMARY;
    }
    if rest_dict_ref.len > 0 {
        trailer_flags |= TRAILER_FLAG_REST_DICT;
    }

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
        filter_span: (filter_ref.offset, filter_ref.len),
        filter_crc32c: filter_ref.crc32c,
        has_short_text: filter.has_short_text,
        ascii_chars: filter.ascii_chars,
        pages,
        dicts: dicts_ref,
        overlays: indexes.overlays,
        fts: indexes.fts,
        senders: indexes.senders,
        parents: indexes.parents,
        seq_map: indexes.seq_map,
        ingested_index: indexes.ingested_index,
        index_dirs: index_dirs_ref,
        rest_dict: rest_dict_ref,
        kind_counts: kind_counts_out,
        hour_counts: hour_counts_out,
        has_stream_topk: true,
        top_streams,
        stream_tail_max,
        has_sender_topk: indexes.has_sender_topk,
        top_senders: indexes.top_senders,
        sender_tail_max: indexes.sender_tail_max,
    };
    let dir_ref = out.write_section(&encode_directory(&dir, &[]))?;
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
    let (file, size_bytes, sha256) = out.finish_flushed()?;

    let mut referenced_file_hashes: Vec<FileHash> = acc.file_hashes.iter().copied().collect();
    referenced_file_hashes.sort_unstable();

    Ok((
        file,
        SegmentSummary {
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
            filter,
            filter_blob,
            referenced_file_hashes,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_msd_matches_stable_reference(mut pairs: Vec<(u64, u32)>, top_byte: usize) {
        let mut expected = pairs.clone();
        expected.sort_by_key(|&(k, _)| k);

        let mut keys: Vec<u64> = pairs.iter().map(|&(k, _)| k).collect();
        let mut vals: Vec<u32> = pairs.iter().map(|&(_, v)| v).collect();
        sort_soa_msd(&mut keys, &mut vals, top_byte);

        pairs.clear();
        pairs.extend(keys.into_iter().zip(vals));
        assert_eq!(pairs, expected);
    }

    #[test]
    fn msd_radix_sort_is_strictly_stable_and_matches_reference() {
        for n in [0usize, 1, 2, 17, 48, 49, 255, 256, 500, 5_000, 65_000] {
            let pairs: Vec<(u64, u32)> = (0..n)
                .map(|i| {
                    (
                        splitmix64(i as u64 ^ 0xdead_beef),
                        u32::try_from(i).unwrap(),
                    )
                })
                .collect();
            assert_msd_matches_stable_reference(pairs, 7);
        }

        // All equal keys -> O(N) early exit preserving exact val order.
        let all_equal: Vec<(u64, u32)> =
            (0..10_000u32).map(|i| (0x1234_5678_9abc_def0, i)).collect();
        assert_msd_matches_stable_reference(all_equal, 7);

        // Heavy duplicates across multiple bytes -> verifies strict stability across deep recursion and insertion cutoffs.
        let heavy_dups: Vec<(u64, u32)> = (0..12_000u32)
            .map(|i| {
                let k = match i % 7 {
                    0 | 3 => 0x0102_0304_0506_0708,
                    1 => 0x0102_0304_0506_0709,
                    2 => 0x0102_0304_0507_0000,
                    4 => 0xff00_0000_0000_0001,
                    5 => 0x0000_0000_0000_0000,
                    _ => 0xffff_ffff_ffff_ffff,
                };
                (k, i)
            })
            .collect();
        assert_msd_matches_stable_reference(heavy_dups, 7);

        // Keys differing only in a single byte (byte 0, byte 3, byte 7).
        for byte in [0usize, 3, 7] {
            let single_byte: Vec<(u64, u32)> = (0..4_000u32)
                .map(|i| {
                    let b = u64::from((i.wrapping_mul(73) ^ (i >> 3)) & 0xff);
                    (0xaa00_0000_0000_0000u64 ^ (b << (byte * 8)), i)
                })
                .collect();
            assert_msd_matches_stable_reference(single_byte, 7);
        }

        // Pre-bucketed (identical MSB byte 7) sorted with `top_byte = 6`.
        let pre_bucketed: Vec<(u64, u32)> = (0..10_000u32)
            .map(|i| {
                let low = splitmix64(u64::from(i)) & 0x00ff_ffff_ffff_ffff;
                ((0x42u64 << 56) | low, i)
            })
            .collect();
        assert_msd_matches_stable_reference(pre_bucketed, 6);

        // Parallel 256-bucket partition + fused gather/sort preserves sorted posting order and strict stability.
        let mut chunked = ChunkedPairsSoa::default();
        let mut reference = Vec::new();
        for batch_idx in 0..20u32 {
            let mut soa = PostingPairsSoa::default();
            for j in 0..300u32 {
                let doc = batch_idx * 300 + j;
                let k = splitmix64(u64::from(doc % 500));
                soa.push(k, doc);
                reference.push((k, doc));
            }
            chunked.push_chunk(soa);
        }
        reference.sort_by_key(|&(k, _)| k);
        let chunks = parallel_partition_chunks_256(Path::new("test"), chunked, 4).unwrap();
        let mut flattened = Vec::with_capacity(reference.len());
        for b in 0..256 {
            let bucket = gather_and_sort_bucket_top6(&chunks, b);
            flattened.extend(bucket.keys.iter().copied().zip(bucket.vals.iter().copied()));
        }
        assert_eq!(flattened, reference);
    }

    #[test]
    fn pack_column_into_zstd_text_fast_path_round_trips() {
        use kernel::{InstanceName, Origin, Payload, Stream};

        use crate::segment::reader::{LazyBlock, SegmentReader};

        let codecs = Arc::new(Codecs::default());
        let opts = OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: Some(Arc::from("zstd")),
            fast_text_codec: false,
            zstd_level: 3,
            shapes: Arc::from([]),
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
            boot_gen: 0,
        };

        let mut scratch = Vec::new();
        let mut frame = Vec::new();

        // Compressible text >= ZSTD_MIN_BYTES uses ZSTD_CODEC directly.
        let repeated = b"enola streaming text payload repeated phrase ".repeat(20);
        let (id, _) = pack_column_into(&repeated, true, None, &opts, &mut scratch, &mut frame);
        assert_eq!(id, ZSTD_CODEC);
        assert!(frame.len() < repeated.len());

        // Tiny text < ZSTD_MIN_BYTES falls back to RAW_CODEC.
        frame.clear();
        let tiny = b"tiny text";
        let (tiny_id, _) = pack_column_into(tiny, true, None, &opts, &mut scratch, &mut frame);
        assert_eq!(tiny_id, RAW_CODEC);
        assert_eq!(frame.as_slice(), tiny);

        // Full segment write + read round-trip with text_codec = Some("zstd").
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("zstd_text_fast_path.eblk");
        let source = InstanceName::try_from("src").unwrap();
        let stream = Stream::try_from("chat").unwrap();
        let kind = Kind::try_from("msg").unwrap();
        let node = NodeId::from_public_key(b"zstd-text-node");
        let events: Vec<StoredEvent> = (0..32u64)
            .map(|i| {
                let ts = Timestamp::from_millis(1_700_000_000_000 + i.cast_signed() * 10);
                let text = format!(
                    "repeated message body for zstd text column validation index={i} repeated repeated repeated"
                );
                StoredEvent {
                    sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                    event: Event {
                        source: source.clone(),
                        kind: kind.clone(),
                        version: 1,
                        stream: stream.clone(),
                        key: None,
                        at: ts,
                        ingested_at: ts,
                        origin: Some(Origin {
                            node,
                            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                        }),
                        parent: None,
                        dedup_key: None,
                        payload: Payload::from(text.as_bytes()),
                    },
                }
            })
            .collect();
        let write_opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: Some("zstd"),
            fast_text_codec: false,
            zstd_level: 3,
            shapes: &[],
            block_events: 16,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        let _ = write_segment(&seg_path, events.clone(), &write_opts).unwrap();
        let reader = SegmentReader::open(&seg_path, codecs).unwrap();
        let metas = reader.all_blocks().unwrap();
        assert_eq!(metas.len(), 2);

        let mut decoded = Vec::new();
        for meta in &metas {
            decoded.extend(reader.read_block(meta).unwrap());
        }
        assert_eq!(decoded.len(), events.len());
        for (got, want) in decoded.iter().zip(events.iter()) {
            assert_eq!(got.sequence, want.sequence);
            assert_eq!(got.event.payload.as_ref(), want.event.payload.as_ref());
        }

        // Prefix text decode exercises unpack_column_prefix_into with ZSTD_CODEC.
        let mut lazy = LazyBlock::open(&reader, &metas[0]).unwrap();
        let prefix = lazy.ensure_col_prefix(ColumnKind::Text, 40).unwrap();
        assert_eq!(prefix.len(), 40);
        assert_eq!(&prefix[..40], &events[0].event.payload.as_ref()[..40]);
    }

    fn flatten_sorted_posting(
        sorted: Option<SortedPostingBuckets>,
    ) -> Vec<(u64, PostingGranularity, Vec<u8>)> {
        let mut out = Vec::new();
        match sorted {
            None => {}
            Some(SortedPostingBuckets::Single(b)) => {
                for i in 0..b.keys.len() {
                    out.push((b.keys[i], b.granularities[i], b.entry_bytes(i).to_vec()));
                }
            }
            Some(SortedPostingBuckets::Partitioned(arr)) => {
                for b in arr.iter() {
                    for i in 0..b.keys.len() {
                        out.push((b.keys[i], b.granularities[i], b.entry_bytes(i).to_vec()));
                    }
                }
            }
        }
        out
    }

    fn make_chunked_test_pairs(chunks: u32, per_chunk: u32) -> ChunkedPairsSoa {
        let mut chunked = ChunkedPairsSoa::default();
        for c in 0..chunks {
            let mut soa = PostingPairsSoa::with_capacity(per_chunk as usize);
            for j in 0..per_chunk {
                let doc = c * per_chunk + j;
                let key = splitmix64(u64::from(doc % 8_000));
                soa.push(key, doc);
            }
            chunked.push_chunk(soa);
        }
        chunked
    }

    #[test]
    fn single_worker_partitioned_posting_and_fts_sorts_match_parallel() {
        let path = Path::new("radix_posting_test");

        let mut row_input_single = make_chunked_test_pairs(70, 1_000);
        let mut row_input_parallel = make_chunked_test_pairs(70, 1_000);
        let row_single = sort_row_postings_soa(path, &mut row_input_single, 1).unwrap();
        let row_parallel = sort_row_postings_soa(path, &mut row_input_parallel, 4).unwrap();
        assert!(matches!(
            row_single,
            Some(SortedPostingBuckets::Partitioned(_))
        ));
        assert_eq!(
            flatten_sorted_posting(row_single),
            flatten_sorted_posting(row_parallel)
        );

        let make_block_pairs = || -> PostingPairsSoa {
            let mut soa = PostingPairsSoa::with_capacity(70_000);
            for i in 0..70_000u32 {
                let key = 1_000_000 + (splitmix64(u64::from(i % 4_000)) & 0x0fff_ffff);
                soa.push(key, i);
            }
            soa
        };
        let mut block_input_single = make_block_pairs();
        let mut block_input_parallel = make_block_pairs();
        let block_single = sort_block_postings_soa(path, &mut block_input_single, 1).unwrap();
        let block_parallel = sort_block_postings_soa(path, &mut block_input_parallel, 4).unwrap();
        assert!(matches!(
            block_single,
            Some(SortedPostingBuckets::Partitioned(_))
        ));
        assert_eq!(
            flatten_sorted_posting(block_single),
            flatten_sorted_posting(block_parallel)
        );

        for multigran in [Some(64usize), None] {
            let mut fts_row_single = make_chunked_test_pairs(70, 1_000);
            let mut fts_mg_single = ChunkedPairsSoa::default();
            let mut fts_heavy_single = ChunkedPairsSoa::default();
            let mut fts_row_parallel = make_chunked_test_pairs(70, 1_000);
            let mut fts_mg_parallel = ChunkedPairsSoa::default();
            let mut fts_heavy_parallel = ChunkedPairsSoa::default();
            let fts_single = sort_fts_postings_multigran(
                path,
                &mut fts_row_single,
                &mut fts_mg_single,
                &mut fts_heavy_single,
                9,
                multigran,
                Arc::from([]),
                true,
                1,
            )
            .unwrap();
            let fts_parallel = sort_fts_postings_multigran(
                path,
                &mut fts_row_parallel,
                &mut fts_mg_parallel,
                &mut fts_heavy_parallel,
                9,
                multigran,
                Arc::from([]),
                true,
                4,
            )
            .unwrap();
            assert!(matches!(
                fts_single,
                Some(SortedPostingBuckets::Partitioned(_))
            ));
            assert_eq!(
                flatten_sorted_posting(fts_single),
                flatten_sorted_posting(fts_parallel)
            );
        }
    }

    #[test]
    fn single_worker_partitioned_ingested_sort_matches_parallel_and_is_stable() {
        let path = Path::new("radix_ingested_test");
        let make_ingested_pairs = || -> ChunkedPairsSoa {
            let mut chunked = ChunkedPairsSoa::default();
            for c in 0..70u32 {
                let mut soa = PostingPairsSoa::with_capacity(1_000);
                for j in 0..1_000u32 {
                    let doc = c * 1_000 + j;
                    let ts = 1_700_000_000_000i64 + i64::from((doc * 37) % 10_000);
                    soa.push(ordered_i64_to_u64(ts), doc);
                }
                chunked.push_chunk(soa);
            }
            chunked
        };
        let flatten_ingested = |sorted: Option<SortedIngestedBuckets>| -> Vec<(u64, u32)> {
            let mut out = Vec::with_capacity(70_000);
            match sorted {
                None => {}
                Some(SortedIngestedBuckets::Single(b)) => {
                    out.extend(b.times_u.into_iter().zip(b.docs));
                }
                Some(SortedIngestedBuckets::Partitioned(arr)) => {
                    for b in arr.iter() {
                        out.extend(b.times_u.iter().copied().zip(b.docs.iter().copied()));
                    }
                }
            }
            out
        };

        let mut ing_input_single = make_ingested_pairs();
        let mut ing_input_parallel = make_ingested_pairs();
        let ing_single = sort_ingested_soa(path, &mut ing_input_single, 1).unwrap();
        let ing_parallel = sort_ingested_soa(path, &mut ing_input_parallel, 4).unwrap();
        assert!(matches!(
            ing_single,
            Some(SortedIngestedBuckets::Partitioned(_))
        ));
        let flat_single = flatten_ingested(ing_single);
        let flat_parallel = flatten_ingested(ing_parallel);
        assert_eq!(flat_single, flat_parallel);
        assert!(
            flat_single
                .windows(2)
                .all(|w| w[0].0 < w[1].0 || (w[0].0 == w[1].0 && w[0].1 < w[1].1))
        );
    }

    fn write_segment_with_emission_mode(
        file_path: &Path,
        events_arc: &Arc<[StoredEvent]>,
        opts: &Arc<OwnedWriteOptions>,
        streaming: bool,
    ) -> SegmentSummary {
        let row_bits = compute_row_bits(opts.block_events);
        let mut acc = SegmentIndexAcc::new(row_bits);
        let mut specs = Vec::new();
        let total_chunks = events_arc.len().div_ceil(opts.block_events);
        for (block_idx, chunk) in events_arc.chunks(opts.block_events).enumerate() {
            let s_idx = acc.dicts.intern_stream(StreamId::of(&chunk[0].event));
            for ev in chunk {
                let _ = acc.dicts.intern_kind(&ev.event.kind, file_path).unwrap();
                if let Some(o) = ev.event.origin {
                    let _ = acc.dicts.intern_node(o.node, file_path).unwrap();
                }
                if let Some(p) = ev.event.parent {
                    let _ = acc.dicts.intern_node(p.node, file_path).unwrap();
                }
            }
            let start = block_idx * opts.block_events;
            specs.push(WorkSpanSpec {
                block_id: u32::try_from(block_idx).unwrap(),
                stream_idx: s_idx,
                is_single_block_stream: total_chunks == 1,
                start,
                end: start + chunk.len(),
            });
        }
        let snap = Arc::new(acc.dicts.snapshot());
        let source = Arc::new(OwnedBlockSource::Slice(Arc::clone(events_arc)));
        let mut out = HashedWriter::create(file_path).unwrap();
        out.write_all(SEGMENT_MAGIC).unwrap();
        let mut bounds = empty_bounds();
        for wave in specs.chunks(PARALLEL_BLOCK_WAVE) {
            let built_wave =
                build_block_wave(file_path, &source, wave, row_bits, &snap, opts, None, 2).unwrap();
            for built in built_wave {
                let file_offset = out.cursor;
                out.write_all(&built.bytes).unwrap();
                acc.record_built(built, file_offset, &mut bounds, None);
            }
        }
        if streaming {
            let indexes =
                write_fresh_indexes_streaming(file_path, &mut out, &mut acc, opts, 2).unwrap();
            let (_file, summary) =
                finish_segment_file_staged(out, &acc, &bounds, opts, indexes).unwrap();
            summary
        } else {
            let blobs = build_fresh_index_blobs(file_path, &mut acc, opts, 2).unwrap();
            finish_segment_file(out, &acc, &bounds, opts, blobs).unwrap()
        }
    }

    #[test]
    fn streaming_index_emission_matches_buffered_segment_bytes_and_crcs() {
        use kernel::{InstanceName, Origin, Payload, Stream};

        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let source_name = InstanceName::try_from("src").unwrap();
        let stream_name = Stream::try_from("stream-cmp").unwrap();
        let kind = Kind::try_from("msg").unwrap();
        let node = NodeId::from_public_key(b"stream-cmp-node");

        for (label, count, fts_enabled) in [
            ("empty_fts", 8usize, false),
            ("multi_page", 4_000usize, true),
        ] {
            let events: Vec<StoredEvent> = (0..count)
                .map(|i| {
                    let seq = Sequence::new(NonZeroU64::new(i as u64 + 1).unwrap());
                    let ts =
                        Timestamp::from_millis(1_700_000_000_000 + i64::try_from(i).unwrap() * 3);
                    let text = format!("w{i:06} a{i:05} b{i:05} c{i:05} d{i:05} e{i:05} f{i:05}");
                    StoredEvent {
                        sequence: seq,
                        event: Event {
                            source: source_name.clone(),
                            kind: kind.clone(),
                            version: 1,
                            stream: stream_name.clone(),
                            key: None,
                            at: ts,
                            ingested_at: ts,
                            origin: Some(Origin {
                                node,
                                sequence: Sequence::new(NonZeroU64::new(i as u64 + 1).unwrap()),
                            }),
                            parent: (i > 0).then(|| Origin {
                                node,
                                sequence: Sequence::new(NonZeroU64::new(i as u64).unwrap()),
                            }),
                            dedup_key: None,
                            payload: Payload::from(text.as_bytes()),
                        },
                    }
                })
                .collect();

            let opts = Arc::new(OwnedWriteOptions {
                codecs: Arc::clone(&codecs),
                text_codec: None,
                fast_text_codec: false,
                zstd_level: 1,
                shapes: Arc::from([]),
                block_events: 32,
                index: IndexConfig {
                    fts_enabled,
                    sender_enabled: fts_enabled,
                },
                sync_file: false,
                sync_parent_dir: false,
                boot_gen: 0,
            });
            let events_arc: Arc<[StoredEvent]> = Arc::from(events);
            let streamed_path = dir.path().join(format!("{label}_streamed.eblk"));
            let buffered_path = dir.path().join(format!("{label}_buffered.eblk"));
            let s_sum = write_segment_with_emission_mode(&streamed_path, &events_arc, &opts, true);
            let b_sum = write_segment_with_emission_mode(&buffered_path, &events_arc, &opts, false);

            assert_eq!(
                s_sum.size_bytes, b_sum.size_bytes,
                "size mismatch for {label}"
            );
            assert_eq!(s_sum.sha256, b_sum.sha256, "sha256 mismatch for {label}");
            assert_eq!(
                fs::read(&streamed_path).unwrap(),
                fs::read(&buffered_path).unwrap(),
                "raw segment bytes mismatch for {label}"
            );
        }
    }

    #[test]
    fn write_section_chunk_rejects_u32_length_overflow_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overflow.eblk");
        let mut writer = HashedWriter::create(&path).unwrap();
        let mut sec = StreamingSection {
            offset: 0,
            len: u32::MAX - 4,
            crc32c: 0,
        };

        let err = writer.write_section_chunk(&mut sec, b"12345").unwrap_err();
        assert!(matches!(err, SegmentError::Corrupt { .. }));
        assert_eq!(writer.cursor, 0);
        assert_eq!(sec.len, u32::MAX - 4);

        writer.write_section_chunk(&mut sec, b"1234").unwrap();
        assert_eq!(writer.cursor, 4);
        assert_eq!(sec.len, u32::MAX);

        let err = writer.write_section_chunk(&mut sec, b"x").unwrap_err();
        assert!(matches!(err, SegmentError::Corrupt { .. }));
        assert_eq!(writer.cursor, 4);
        assert_eq!(sec.len, u32::MAX);
    }

    #[test]
    fn quantile_splitters_match_partition_point_and_balance_canonical_keys() {
        // 1. Exact equivalence to `partition_point(|&s| s < k)` across distinct, duplicated,
        //    and extreme splitters.
        let mut distinct = [0u64; 255];
        for (i, slot) in distinct.iter_mut().enumerate() {
            *slot = (i as u64 + 1) * 1_000;
        }
        let mut duped = [0u64; 255];
        for (i, slot) in duped.iter_mut().enumerate() {
            *slot = match i {
                0..=50 => 0,
                51..=150 => 500,
                151..=220 => 10_000,
                _ => u64::MAX,
            };
        }
        for sorted in [&distinct, &duped] {
            let tree = QuantileSplitters256::from_sorted_splitters(sorted);
            let mut probes = vec![
                0u64,
                1,
                499,
                500,
                501,
                999,
                1_000,
                1_001,
                u64::MAX - 1,
                u64::MAX,
            ];
            for &s in sorted {
                probes.push(s);
                probes.push(s.saturating_sub(1));
                probes.push(s.saturating_add(1));
            }
            for k in probes {
                assert_eq!(
                    tree.bucket_of(k),
                    sorted.partition_point(|&s| s < k),
                    "bucket mismatch for key {k}"
                );
            }
        }

        // 2. Canonical ASCII trigrams (0..2^21) and positive senders (~1<<63) scatter across
        //    many balanced buckets with strictly ascending bucket key ranges.
        let mut ascii_chunked = ChunkedPairsSoa::default();
        let mut sender_chunked = ChunkedPairsSoa::default();
        for c in 0..32u32 {
            let mut ascii_soa = PostingPairsSoa::with_capacity(2_500);
            let mut sender_soa = PostingPairsSoa::with_capacity(2_500);
            for j in 0..2_500u32 {
                let id = c * 2_500 + j;
                let a = char::from(b'a' + u8::try_from(id % 26).unwrap());
                let b = char::from(b'a' + u8::try_from((id / 26) % 26).unwrap());
                let ch = char::from(b'a' + u8::try_from((id / 676) % 26).unwrap());
                let key = crate::index::pack_canonical_trigram(a, b, ch);
                ascii_soa.push(key, id);
                sender_soa.push(ordered_i64_to_u64(1_000_000 + i64::from(id % 20_000)), id);
            }
            ascii_chunked.push_chunk(ascii_soa);
            sender_chunked.push_chunk(sender_soa);
        }

        for (label, chunked) in [
            ("ascii_fts", ascii_chunked),
            ("canonical_senders", sender_chunked),
        ] {
            let splitters = Arc::new(QuantileSplitters256::from_chunked_sources(&[&chunked]));
            let scattered =
                parallel_partition_chunks_quantile_256(Path::new(label), chunked, &splitters, 4)
                    .unwrap();
            let mut non_empty = 0usize;
            let mut prev_max: Option<u64> = None;
            let mut max_bucket = 0usize;
            for b in 0..256 {
                let bucket = gather_and_sort_bucket_msd(&scattered, b);
                if bucket.is_empty() {
                    continue;
                }
                non_empty += 1;
                max_bucket = max_bucket.max(bucket.len());
                if let Some(pm) = prev_max {
                    assert!(
                        bucket.keys[0] > pm,
                        "{label}: bucket {b} first key {} not > previous max {pm}",
                        bucket.keys[0]
                    );
                }
                prev_max = bucket.keys.last().copied();
            }
            assert!(
                non_empty >= 128,
                "{label}: expected well-spread buckets, got only {non_empty}"
            );
            assert!(
                max_bucket < 4_000,
                "{label}: bucket skew too high ({max_bucket} items)"
            );
        }
    }

    #[test]
    fn bounded_batch_fts_streaming_matches_single_worker_bit_for_bit() {
        use kernel::{InstanceName, Origin, Payload, Stream};

        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(Codecs::default());
        let source_name = InstanceName::try_from("src").unwrap();
        let stream_name = Stream::try_from("fts-stream-parity").unwrap();
        let kind = Kind::try_from("msg").unwrap();
        let node = NodeId::from_public_key(b"fts-stream-node");

        // Build enough events (> 65,536 FTS pairs across > 16 blocks) so BOTH single-worker and
        // multi-worker execute the partitioned quantile scatter + multigran + bounded-batch flush.
        let mut events = Vec::with_capacity(2_400);
        for i in 0..2_400u64 {
            let seq = Sequence::new(NonZeroU64::new(i + 1).unwrap());
            let ts = Timestamp::from_millis(1_700_000_000_000 + i.cast_signed() * 11);
            let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
            let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
            let heavy = if i % 2 == 0 { " frequentcommon" } else { "" };
            let text = format!(
                "universalword tok{a}{b}{i:04} alpha{i:04} beta{i:04} gamma{i:04} привет{i:03} 你好{i:03}{heavy}"
            );
            events.push(StoredEvent {
                sequence: seq,
                event: Event {
                    source: source_name.clone(),
                    kind: kind.clone(),
                    version: 1,
                    stream: stream_name.clone(),
                    key: None,
                    at: ts,
                    ingested_at: ts,
                    origin: Some(Origin {
                        node,
                        sequence: seq,
                    }),
                    parent: None,
                    dedup_key: None,
                    payload: Payload::from(text.as_bytes()),
                },
            });
        }
        let shared: Arc<[StoredEvent]> = Arc::from(events);
        let opts = Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: Arc::from([]),
            block_events: 100,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
            boot_gen: 0,
        });

        let p1 = dir.path().join("fts_batch_w1.eblk");
        let p8 = dir.path().join("fts_batch_w8.eblk");
        let s1 = write_segment_from_arc_slice(&p1, Arc::clone(&shared), &opts, 1).unwrap();
        let s8 = write_segment_from_arc_slice(&p8, shared, &opts, 8).unwrap();
        assert_eq!(s1.sha256, s8.sha256);
        assert_eq!(s1.size_bytes, s8.size_bytes);
        assert_eq!(fs::read(&p1).unwrap(), fs::read(&p8).unwrap());
    }
}
