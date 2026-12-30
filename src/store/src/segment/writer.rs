//! Fresh segment writer, columnar block encoding, term extraction, radix sort, and index finalization.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::num::NonZeroU64;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::{
    CodecId, Codecs, Event, Extracted, Key, Kind, NodeId, Sequence, Shape, StoredEvent, StreamId,
    Timestamp,
};
#[cfg(not(feature = "mesh"))]
use sha2::{Digest, Sha256};

use crate::engine::{WalChunk, WalFrozen};
use crate::index::{
    Bloom2048, Bloom4096, FastBuildHasher, Fuse8, INGESTED_BLOOM_MAX_BUCKETS,
    INGESTED_SHIFT_COARSE, INGESTED_SHIFT_FINE, decode_uvarint, encode_uvarint,
    for_each_folded_char, hash_i64_u64, hash_origin, ingested_coarse_hash, ingested_fine_hash,
    pack_bigram, pack_trigram, pack_unigram, shortlex_cmp, zigzag_encode,
};
use crate::pool::{PoolError, segment_pool};
use crate::postings::{
    BucketEncoded, IngestedBucket, encode_ingested_buckets_parallel,
    encode_posting_buckets_parallel, encode_single_ingested_bucket, encode_single_posting_bucket,
    ordered_i64_to_u64, ordered_u64_to_i64, zstd_compress_tl_scratch,
};
use crate::wal::sync_dir;

use super::format::{
    BLOCK_HEADER_BYTES, BlockKeyFilter, BlockMeta, COLUMN_COUNT, ColumnKind, Directory,
    FLAG_CONSTANT_KIND, FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, FLAG_DELTA_ORIGINS, FLAG_SPARSE_EMPTY,
    FLAG_TIMES_GCD1000, FLAG_TIMES_UNSIGNED_DELTA, FLAG_UNIT_STRIDE_SEQ, FTS_ROW_LEVEL_MAX,
    FUSE8_FTS_MIN_KEYS, FUSE8_PARENT_MIN_KEYS, FUSE8_SENDER_MIN_KEYS, IndexConfig, IndexPageRef,
    KEY_RANGE_MAX_BYTES, OverlayEntry, PAGE_BLOCKS, PARALLEL_BLOCK_WAVE, RADIX_PARALLEL_MIN_LEN,
    RAW_CODEC, RAW_FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, RAW_FLAG_HAS_DEDUPS, RAW_FLAG_HAS_PARENTS,
    RAW_FLAG_INGESTED_GCD1000, RAW_FLAG_INGESTED_UNSIGNED_DELTA, RAW_FLAG_KIND_CONSTANT,
    RAW_FLAG_ORIGINS_DELTA, RAW_FLAG_TIMES_GCD1000, RAW_FLAG_TIMES_UNSIGNED_DELTA,
    RAW_FLAG_UNIT_STRIDE_SEQ, SCRATCH_TRIM_BYTES, SEGMENT_MAGIC, SEQUENCE_STRIDE,
    SHORT_TERM_EPOCH_MAX_UNIQUE, SHORT_TERM_EPOCH_SLOTS, SectionRef, SegmentError, SegmentFilter,
    SegmentKeyRange, SegmentSummary, TRAILER_BYTES, TRAILER_FLAG_ADAPTIVE_KEY_FILTERS,
    TRAILER_FLAG_COMPRESSED_META, WRITE_BUF_BYTES, ZSTD_CODEC, ZSTD_MIN_BYTES,
    build_kinds_label_filter, build_sources_label_filter, compress_section,
    encode_adaptive_key_filter_page, encode_block_page, encode_dicts, encode_directory,
    encode_overlays, encode_sparse_dedups, encode_sparse_parents, expected_trailer_flags,
    temp_path_for_boot,
};

thread_local! {
    static BLOCK_ENC_SCRATCH: RefCell<BlockEncoderScratch> = RefCell::new(BlockEncoderScratch::new());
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

pub(super) enum AdaptivePairs {
    Flat(PostingPairsSoa),
    Bucketed(Box<[PostingPairsSoa; 256]>),
}

impl Default for AdaptivePairs {
    fn default() -> Self {
        Self::Flat(PostingPairsSoa::default())
    }
}

#[derive(Default)]
pub(super) struct IngestedSoa {
    pub(super) times_u: Vec<u64>,
    pub(super) docs: Vec<u32>,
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
    bloom: Bloom4096,
}

pub(super) struct SegmentIndexAcc {
    pub(super) dicts: WriteDicts,
    pub(super) blocks: Vec<BlockMeta>,
    pub(super) key_filters: Vec<BlockKeyFilter>,
    pub(super) key_range: SegmentKeyRangeAcc,
    pub(super) active_overlay_stream: Option<u32>,
    pub(super) active_stream_overlays: HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    pub(super) finished_overlays: Vec<(u32, Key, OverlayEntry)>,
    pub(super) fts_row_pairs: AdaptivePairs,
    pub(super) fts_heavy_pairs: AdaptivePairs,
    pub(super) sender_pairs: AdaptivePairs,
    pub(super) parent_pairs: AdaptivePairs,
    pub(super) seq_pairs: PostingPairsSoa,
    pub(super) ingested_rows: IngestedSoa,
    pub(super) has_parents: bool,
    pub(super) fts_bloom: Bloom4096,
    pub(super) sender_bloom: Bloom2048,
    pub(super) parent_bloom: Bloom2048,
    pub(super) used_low_kinds: u64,
    pub(super) used_high_kinds: HashSet<u16, FastBuildHasher>,
    pub(super) ascii_chars: [u64; 2],
    pub(super) row_bits: u8,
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
    pub(super) fts_heavy_pairs: PostingPairsSoa,
    pub(super) sender_pairs: PostingPairsSoa,
    pub(super) parent_pairs: PostingPairsSoa,
    pub(super) seq_strides: Vec<u64>,
    pub(super) ingested_rows: IngestedSoa,
    pub(super) overlays: Vec<(Key, u32, OverlayEntry)>,
    pub(super) low_kind_mask: u64,
    pub(super) high_kind_ids: Vec<u16>,
    pub(super) ascii_chars: [u64; 2],
}

pub(super) struct BlockEncoderScratch {
    pub(super) cols: RawBlockColumns,
    pub(super) key_filter: BlockKeyFilterAcc,
    pub(super) all_single_span: bool,
    pub(super) cuts_gaps: Vec<u8>,
    pub(super) cuts_tlens: Vec<u8>,
    pub(super) cuts_tails: Vec<u8>,
    pub(super) parent_items: Vec<(u16, u16, u64)>,
    pub(super) dedup_items: Vec<(u16, [u8; 16])>,
    pub(super) seq_strides: Vec<u64>,
    pub(super) extracted: Extracted,
    pub(super) spans_norm: Vec<(Range<usize>, bool)>,
    pub(super) key_counts: HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
    pub(super) trigram_keys: [u64; 512],
    pub(super) trigram_epochs: [u32; 512],
    pub(super) trigram_epoch: u32,
    pub(super) row_trigrams: Vec<u64>,
    pub(super) ascii_chars: [u64; 2],
    pub(super) folded_ascii_uni: [u64; 2],
    pub(super) ascii_bigrams: Box<[u64; 256]>,
    pub(super) has_ascii_bigrams: bool,
    pub(super) short_keys: Box<[u64; SHORT_TERM_EPOCH_SLOTS]>,
    pub(super) short_epochs: Box<[u32; SHORT_TERM_EPOCH_SLOTS]>,
    pub(super) short_epoch: u32,
    pub(super) block_short_terms: Vec<u64>,
    pub(super) short_overflowed: bool,
    pub(super) block_term_counts: HashMap<u64, u16, FastBuildHasher>,
    pub(super) block_fts_raw: Vec<(u64, u32)>,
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

type AdaptiveBucketSlot = parking_lot::Mutex<Option<(PostingPairsSoa, PostingPairsSoa)>>;

struct WrittenIndexes {
    overlays: SectionRef,
    fts: SectionRef,
    senders: SectionRef,
    parents: SectionRef,
    seq_map: SectionRef,
    ingested_index: SectionRef,
    ingested_bloom: Option<Bloom4096>,
    has_ingested_fine: bool,
    has_ingested_coarse: bool,
    fts_fuse: Option<Fuse8>,
    sender_fuse: Option<Fuse8>,
    parent_fuse: Option<Fuse8>,
}

pub(super) struct IndexBlobs {
    pub(super) overlays: Vec<u8>,
    pub(super) fts: Vec<u8>,
    pub(super) senders: Vec<u8>,
    pub(super) parents: Vec<u8>,
    pub(super) seq_map: Vec<u8>,
    pub(super) ingested: Vec<u8>,
    pub(super) ingested_bloom: Option<Bloom4096>,
    pub(super) has_ingested_fine: bool,
    pub(super) has_ingested_coarse: bool,
    pub(super) fts_fuse: Option<Fuse8>,
    pub(super) sender_fuse: Option<Fuse8>,
    pub(super) parent_fuse: Option<Fuse8>,
}

pub(super) enum SortedPostingBuckets {
    Single(BucketEncoded),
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
    pub(super) writer: BufWriter<File>,
    hasher: FastSha256,
    pub(super) cursor: u64,
}

pub(super) struct FreshSortedBuckets {
    pub(super) overlays: Vec<u8>,
    pub(super) fts_sorted: Option<SortedPostingBuckets>,
    pub(super) sender_sorted: Option<SortedPostingBuckets>,
    pub(super) parent_sorted: Option<SortedPostingBuckets>,
    pub(super) seq_sorted: Option<SortedPostingBuckets>,
    pub(super) ing_sorted: Option<SortedIngestedBuckets>,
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

impl AdaptivePairs {
    fn len(&self) -> usize {
        match self {
            Self::Flat(p) => p.len(),
            Self::Bucketed(buckets) => buckets.iter().map(PostingPairsSoa::len).sum(),
        }
    }

    fn extend_from_soa(&mut self, other: &PostingPairsSoa) {
        if other.is_empty() {
            return;
        }
        match self {
            Self::Flat(flat) => {
                if flat.len().saturating_add(other.len()) > RADIX_PARALLEL_MIN_LEN {
                    let mut counts = [0usize; 256];
                    for &k in &flat.keys {
                        counts[(k >> 56) as usize] += 1;
                    }
                    for &k in &other.keys {
                        counts[(k >> 56) as usize] += 1;
                    }
                    let mut buckets = alloc_256_pairs(&counts);
                    for (&k, &v) in flat.keys.iter().zip(flat.vals.iter()) {
                        buckets[(k >> 56) as usize].push(k, v);
                    }
                    for (&k, &v) in other.keys.iter().zip(other.vals.iter()) {
                        buckets[(k >> 56) as usize].push(k, v);
                    }
                    *self = Self::Bucketed(buckets);
                } else {
                    flat.extend_from_soa(other);
                }
            }
            Self::Bucketed(buckets) => {
                for (&k, &v) in other.keys.iter().zip(other.vals.iter()) {
                    buckets[(k >> 56) as usize].push(k, v);
                }
            }
        }
    }

    fn into_buckets(self) -> Box<[PostingPairsSoa; 256]> {
        match self {
            Self::Bucketed(buckets) => buckets,
            Self::Flat(flat) => {
                let mut counts = [0usize; 256];
                for &k in &flat.keys {
                    counts[(k >> 56) as usize] += 1;
                }
                let mut buckets = alloc_256_pairs(&counts);
                for (&k, &v) in flat.keys.iter().zip(flat.vals.iter()) {
                    buckets[(k >> 56) as usize].push(k, v);
                }
                buckets
            }
        }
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
        self.bloom = Bloom4096::default();
    }

    fn trim(&mut self) {
        trim_vec(&mut self.min_key);
        trim_vec(&mut self.max_key);
        trim_vec(&mut self.prev_key);
    }

    fn record(&mut self, kbytes: &[u8]) {
        if self.key_count == 0 {
            self.min_key.extend_from_slice(kbytes);
            self.max_key.extend_from_slice(kbytes);
            self.prev_key.extend_from_slice(kbytes);
        } else {
            if shortlex_cmp(kbytes, &self.min_key) == Ordering::Less {
                self.min_key.clear();
                self.min_key.extend_from_slice(kbytes);
            }
            if shortlex_cmp(kbytes, &self.max_key) == Ordering::Greater {
                self.max_key.clear();
                self.max_key.extend_from_slice(kbytes);
            }
            if shortlex_cmp(kbytes, &self.prev_key) == Ordering::Less {
                self.inversions = self.inversions.saturating_add(1);
            }
            self.prev_key.clear();
            self.prev_key.extend_from_slice(kbytes);
        }
        self.key_count = self.key_count.saturating_add(1);
        self.bloom.insert_bytes(kbytes);
    }

    fn finish(&self) -> BlockKeyFilter {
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
        BlockKeyFilter::Bloom(Box::new(self.bloom))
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
            cuts_gaps: Vec::new(),
            cuts_tlens: Vec::new(),
            cuts_tails: Vec::new(),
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

    pub(super) fn clear_for_block(&mut self) {
        self.cols.clear();
        self.key_filter.clear();
        self.all_single_span = true;
        self.cuts_gaps.clear();
        self.cuts_tlens.clear();
        self.cuts_tails.clear();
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

    pub(super) fn finish(mut self, sync_file: bool) -> Result<(u64, [u8; 32]), SegmentError> {
        self.writer.flush()?;
        let file = self.writer.into_inner().map_err(io::Error::from)?;
        if sync_file {
            file.sync_all()?;
        }
        Ok((self.cursor, self.hasher.finalize()))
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
            fts_row_pairs: AdaptivePairs::default(),
            fts_heavy_pairs: AdaptivePairs::default(),
            sender_pairs: AdaptivePairs::default(),
            parent_pairs: AdaptivePairs::default(),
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

    pub(super) fn record_passthrough(
        &mut self,
        mut meta: BlockMeta,
        key_filter: BlockKeyFilter,
        file_offset: u64,
        bounds: &mut SegmentBounds,
        input_ascii_chars: [u64; 2],
        kind_info: PassthroughKindInfo,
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

    let mut tmp_streams: Vec<Option<StreamId>> = Vec::new();
    let mut tmp_stream_ids: HashMap<(&[u8], &[u8]), u32, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut stream_counts: Vec<u32> = Vec::new();
    let mut event_stream_ids: Vec<u32> = Vec::with_capacity(total_events);
    for chunk in &frozen.chunks {
        for ev in chunk.events() {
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

fn intern_temp_stream<'a>(
    ev: &'a Event,
    tmp_streams: &mut Vec<Option<StreamId>>,
    tmp_stream_ids: &mut HashMap<(&'a [u8], &'a [u8]), u32, FastBuildHasher>,
    stream_counts: &mut Vec<u32>,
    path: &Path,
) -> Result<u32, SegmentError> {
    let key = (ev.source.as_bytes(), ev.stream.as_bytes());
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let snap = Arc::new(acc.dicts.snapshot());
    let tmp_path = temp_path_for_boot(path, opts.boot_gen);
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

    let blobs = build_fresh_index_blobs(path, acc, opts, inner_workers)?;
    let summary = finish_segment_file(out, acc, &bounds, opts, blobs)?;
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

pub(super) fn build_block_wave(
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
pub(super) fn build_single_block_tl(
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
        if uniform_kind {
            let first_kind = snap.kind_ids.get(&first_ev.kind).copied().unwrap_or(0);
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
            ingested_rows.push(ing_ms, doc_id);

            if !all_keys_empty {
                record_row_key_fast(
                    sequence,
                    event,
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

        let key_filter = scratch.key_filter.finish();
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
            key_filter,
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
    key_filter: &mut BlockKeyFilterAcc,
    col_keys: &mut Vec<u8>,
    key_counts: &mut HashMap<Key, (u32, OverlayEntry), FastBuildHasher>,
) {
    let Some(key) = &event.key else {
        encode_uvarint(0, col_keys);
        return;
    };
    let kbytes = key.as_bytes();
    key_filter.record(kbytes);
    encode_uvarint(kbytes.len() as u64, col_keys);
    col_keys.extend_from_slice(kbytes);
    let deleted = event.kind.as_bytes().ends_with(b"deleted");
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

pub(super) fn extract_span_terms_epoch(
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

pub(super) fn frame_block_columns_into(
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
        if idx == ColumnKind::Cuts as usize
            && (cols.col_flags & RAW_FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0)
        {
            flags |= FLAG_CUTS_SINGLE_SPAN_TRANSPOSED;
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

pub(super) fn pack_column_into(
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
    if raw.len() >= ZSTD_MIN_BYTES
        && let Some(len) = zstd_compress_tl_scratch(raw, opts.zstd_level, zstd_scratch)
    {
        frame_buf.extend_from_slice(&zstd_scratch[..len]);
        return ZSTD_CODEC;
    }
    frame_buf.extend_from_slice(raw);
    RAW_CODEC
}

pub(super) fn trim_vec<T>(v: &mut Vec<T>) {
    if v.capacity().saturating_mul(std::mem::size_of::<T>()) > SCRATCH_TRIM_BYTES {
        *v = Vec::new();
    }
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

fn alloc_256_pairs(counts: &[usize; 256]) -> Box<[PostingPairsSoa; 256]> {
    let mut vec = Vec::with_capacity(256);
    for &c in counts {
        vec.push(PostingPairsSoa {
            keys: Vec::with_capacity(c),
            vals: Vec::with_capacity(c),
        });
    }
    vec.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| Box::new(std::array::from_fn(|_| PostingPairsSoa::default())))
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
    let mut buf_k = vec![0u64; n];
    let mut buf_v = vec![0u32; n];
    msd_scatter_pass(keys, vals, &mut buf_k, &mut buf_v, start_byte, false);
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
    let n = src_k.len();
    let shift = active_byte * 8;
    let mut counts = [0usize; 256];
    for &k in src_k.iter() {
        counts[((k >> shift) & 0xff) as usize] += 1;
    }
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
    for &cnt in &counts {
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
    row_pairs: &mut AdaptivePairs,
    heavy_pairs: Option<&mut AdaptivePairs>,
    row_bits: u8,
    adaptive: bool,
    inner_workers: usize,
) -> Result<Option<SortedPostingBuckets>, SegmentError> {
    let taken_rows = std::mem::take(row_pairs);
    let taken_heavy = heavy_pairs.map(std::mem::take).unwrap_or_default();
    let total = taken_rows.len() + taken_heavy.len();
    if total == 0 {
        return Ok(None);
    }
    let any_bucketed = matches!(taken_rows, AdaptivePairs::Bucketed(_))
        || matches!(taken_heavy, AdaptivePairs::Bucketed(_));
    if !any_bucketed && (total < RADIX_PARALLEL_MIN_LEN || inner_workers <= 1) {
        let (AdaptivePairs::Flat(mut rows), AdaptivePairs::Flat(mut heavy)) =
            (taken_rows, taken_heavy)
        else {
            return Ok(None);
        };
        sort_soa_msd(&mut rows.keys, &mut rows.vals, 7);
        sort_soa_msd(&mut heavy.keys, &mut heavy.vals, 7);
        let bucket = encode_sorted_bucket_adaptive(
            &rows.keys,
            &rows.vals,
            &heavy.keys,
            &heavy.vals,
            row_bits,
            adaptive,
        );
        return Ok(Some(SortedPostingBuckets::Single(bucket)));
    }

    let row_parts = taken_rows.into_buckets();
    let heavy_parts = taken_heavy.into_buckets();
    let row_slice: Box<[PostingPairsSoa]> = row_parts;
    let heavy_slice: Box<[PostingPairsSoa]> = heavy_parts;
    if inner_workers <= 1 {
        let mut encoded = Vec::with_capacity(256);
        for (mut rows, mut heavy) in row_slice.into_iter().zip(heavy_slice) {
            sort_soa_msd(&mut rows.keys, &mut rows.vals, 6);
            sort_soa_msd(&mut heavy.keys, &mut heavy.vals, 6);
            encoded.push(encode_sorted_bucket_adaptive(
                &rows.keys,
                &rows.vals,
                &heavy.keys,
                &heavy.vals,
                row_bits,
                adaptive,
            ));
        }
        let arr: [BucketEncoded; 256] = encoded
            .try_into()
            .unwrap_or_else(|_| std::array::from_fn(|_| BucketEncoded::default()));
        return Ok(Some(SortedPostingBuckets::Partitioned(Arc::new(arr))));
    }

    let parts: Arc<[AdaptiveBucketSlot]> = Arc::from(
        row_slice
            .into_iter()
            .zip(heavy_slice)
            .map(|pair| parking_lot::Mutex::new(Some(pair)))
            .collect::<Vec<_>>(),
    );
    let parts_ref = Arc::clone(&parts);
    let vec_buckets = segment_pool()
        .run_collect(256, inner_workers, move |b| {
            let Some((mut rows, mut heavy)) = parts_ref[b].lock().take() else {
                return BucketEncoded::default();
            };
            sort_soa_msd(&mut rows.keys, &mut rows.vals, 6);
            sort_soa_msd(&mut heavy.keys, &mut heavy.vals, 6);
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
        sort_soa_msd(&mut pairs.keys, &mut pairs.vals, 7);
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
            sort_soa_msd(&mut p.keys, &mut p.vals, 7);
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
        sort_soa_msd(&mut rows.times_u, &mut rows.docs, 7);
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
            sort_soa_msd(&mut p.keys, &mut p.vals, 7);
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

pub(super) fn build_fuse8_from_sorted(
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

pub(super) fn sort_fresh_index_buckets(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
) -> Result<FreshSortedBuckets, SegmentError> {
    acc.flush_active_stream_overlays();
    let zstd_level = opts.zstd_level;
    let row_bits = acc.row_bits;
    let overlays = build_overlays_section(&acc.finished_overlays, zstd_level);

    let fts_sorted = if opts.index.fts_enabled {
        sort_adaptive_postings_soa(
            path,
            &mut acc.fts_row_pairs,
            Some(&mut acc.fts_heavy_pairs),
            row_bits,
            true,
            inner_workers,
        )?
    } else {
        None
    };
    let sender_sorted = if opts.index.sender_enabled {
        sort_adaptive_postings_soa(
            path,
            &mut acc.sender_pairs,
            None,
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
            None,
            row_bits,
            false,
            inner_workers,
        )?
    } else {
        None
    };
    let seq_sorted = sort_block_postings_soa(path, &mut acc.seq_pairs, inner_workers)?;
    let ing_sorted = sort_ingested_soa(path, &mut acc.ingested_rows, inner_workers)?;

    Ok(FreshSortedBuckets {
        overlays,
        fts_sorted,
        sender_sorted,
        parent_sorted,
        seq_sorted,
        ing_sorted,
    })
}

pub(super) fn build_fresh_index_blobs(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
) -> Result<IndexBlobs, SegmentError> {
    let sorted = sort_fresh_index_buckets(path, acc, opts, inner_workers)?;
    let zstd_level = opts.zstd_level;
    let fts_fuse = build_fuse8_from_sorted(sorted.fts_sorted.as_ref(), FUSE8_FTS_MIN_KEYS);
    let sender_fuse = build_fuse8_from_sorted(sorted.sender_sorted.as_ref(), FUSE8_SENDER_MIN_KEYS);
    let parent_fuse = build_fuse8_from_sorted(sorted.parent_sorted.as_ref(), FUSE8_PARENT_MIN_KEYS);
    let fts = encode_sorted_posting_buckets(path, sorted.fts_sorted, zstd_level, inner_workers)?;
    let senders =
        encode_sorted_posting_buckets(path, sorted.sender_sorted, zstd_level, inner_workers)?;
    let parents =
        encode_sorted_posting_buckets(path, sorted.parent_sorted, zstd_level, inner_workers)?;
    let seq_map =
        encode_sorted_posting_buckets(path, sorted.seq_sorted, zstd_level, inner_workers)?;
    let (ingested, ingested_bloom, has_ingested_fine, has_ingested_coarse) =
        encode_sorted_ingested_buckets(path, sorted.ing_sorted, zstd_level, inner_workers)?;
    Ok(IndexBlobs {
        overlays: sorted.overlays,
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
    out: &mut HashedWriter,
    blobs: IndexBlobs,
) -> Result<WrittenIndexes, SegmentError> {
    let overlays = out.write_section(&blobs.overlays)?;
    let fts = out.write_section(&blobs.fts)?;
    let senders = out.write_section(&blobs.senders)?;
    let parents = out.write_section(&blobs.parents)?;
    let seq_map = out.write_section(&blobs.seq_map)?;
    let ingested_index = out.write_section(&blobs.ingested)?;

    Ok(WrittenIndexes {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
        ingested_bloom: blobs.ingested_bloom,
        has_ingested_fine: blobs.has_ingested_fine,
        has_ingested_coarse: blobs.has_ingested_coarse,
        fts_fuse: blobs.fts_fuse,
        sender_fuse: blobs.sender_fuse,
        parent_fuse: blobs.parent_fuse,
    })
}

#[allow(clippy::too_many_lines)]
pub(super) fn finish_segment_file(
    mut out: HashedWriter,
    acc: &SegmentIndexAcc,
    bounds: &SegmentBounds,
    opts: &OwnedWriteOptions,
    blobs: IndexBlobs,
) -> Result<SegmentSummary, SegmentError> {
    let indexes = write_segment_indexes(&mut out, blobs)?;
    let page_count = acc.blocks.len().div_ceil(PAGE_BLOCKS);

    let mut raw_key_filters = Vec::with_capacity(page_count);
    for kf_chunk in acc.key_filters.chunks(PAGE_BLOCKS) {
        raw_key_filters.push(encode_adaptive_key_filter_page(kf_chunk));
    }
    let mut raw_block_pages = Vec::with_capacity(page_count);
    for page_slice in acc.blocks.chunks(PAGE_BLOCKS) {
        raw_block_pages.push(encode_block_page(page_slice));
    }
    let raw_dicts = encode_dicts(&acc.dicts.streams, &acc.dicts.kinds, &acc.dicts.nodes);

    let raw_meta_total: usize = raw_dicts.len()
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
    let comp_dicts = compress_section(&raw_dicts, opts.zstd_level);
    let comp_meta_total: usize = comp_dicts.len()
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

    let tail_start = out.cursor;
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
    let dicts_ref = out.write_section(if compress_meta {
        &comp_dicts
    } else {
        &raw_dicts
    })?;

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
        key_range: acc.key_range.finish(),
    };
    let filter_blob = filter.encode();
    let mut trailer_flags = expected_trailer_flags(opts.index) | TRAILER_FLAG_ADAPTIVE_KEY_FILTERS;
    if compress_meta {
        trailer_flags |= TRAILER_FLAG_COMPRESSED_META;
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
        filter_span: (0, 0),
        filter_crc32c: 0,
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
        filter,
        filter_blob,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::splitmix64;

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

        // AdaptivePairs promotion from Flat -> Bucketed preserves sorted posting order and stability.
        let mut adaptive = AdaptivePairs::default();
        let mut reference = Vec::new();
        for batch_idx in 0..20u32 {
            let mut soa = PostingPairsSoa::default();
            for j in 0..300u32 {
                let doc = batch_idx * 300 + j;
                let k = splitmix64(u64::from(doc % 500));
                soa.push(k, doc);
                reference.push((k, doc));
            }
            adaptive.extend_from_soa(&soa);
        }
        assert!(matches!(adaptive, AdaptivePairs::Bucketed(_)));
        reference.sort_by_key(|&(k, _)| k);
        let mut buckets = adaptive.into_buckets();
        let mut flattened = Vec::with_capacity(reference.len());
        for b in buckets.iter_mut() {
            sort_soa_msd(&mut b.keys, &mut b.vals, 6);
            flattened.extend(b.keys.iter().copied().zip(b.vals.iter().copied()));
        }
        assert_eq!(flattened, reference);
    }
}
