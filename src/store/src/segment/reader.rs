//! Segment reader, block caching, lazy column decoding, and coalesced disk I/O.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::num::NonZeroU64;
use std::ops::{Deref, Range};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "mesh")]
use std::time::Duration;

use kernel::{
    CodecError, CodecId, Codecs, Cursor, DedupKey, Event, InstanceName, Key, Kind, NodeId, Origin,
    Payload, Sequence, StoredEvent, StoredEventRef, StreamId, Timestamp,
};
use parking_lot::Mutex;

use crate::index::{
    BlockBloomProbe, Bloom4096, FastBuildHasher, TextMatcher, decode_uvarint, encode_uvarint,
    hash_bytes_u64, shortlex_cmp, shortlex_contains, splitmix64, zigzag_decode,
};
use crate::manifest::SegmentLease;
#[cfg(feature = "mesh")]
use crate::object::{ObjectBackendError, ObjectKey};
#[cfg(feature = "mesh")]
use crate::placement::{DistributedStorage, run_sync_bridge};
use crate::postings::{
    ColdPostingLookup, DecodedIngestedPage, DecodedPostingPage, IngestedDir, IngestedPageMeta,
    PACKED_LEN_MASK, PostingDir, PostingPageMeta, decode_ingested_dir, decode_ingested_page,
    decode_posting_dir, decode_posting_page, lookup_cold_posting_entry, zstd_decompress_dict_into,
    zstd_decompress_dict_prefix_into, zstd_decompress_prefix_tl_into, zstd_decompress_tl_into,
};

use super::format::{
    BLOCK_HEADER_BYTES, BlockKeyFilter, BlockMeta, COALESCE_GAP_BYTES, COALESCE_MAX_SPAN_BYTES,
    COLUMN_COUNT, ColumnDesc, ColumnKind, Dictionaries, Directory, FLAG_CONSTANT_KIND,
    FLAG_CUTS_NO_UNSHAPED_REST, FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, FLAG_DELTA_ORIGINS,
    FLAG_SPARSE_EMPTY, FLAG_TIMES_GCD1000, FLAG_TIMES_UNSIGNED_DELTA, FLAG_UNIT_STRIDE_SEQ,
    FLAG_ZSTD_SEG_DICT, HOT_INDEX_DIR_INGESTED, HotIndexDirs, IndexPageRef, KEY_FILTER_TAG_BLOOM,
    KEY_FILTER_TAG_EMPTY, KEY_FILTER_TAG_RANGE, KEY_FILTER_TAG_SINGLE, KEY_RANGE_MAX_BYTES,
    LAZY_METADATA_PREFIX_BYTES, LAZY_SINGLE_READ_MAX_BYTES, MAX_COLUMN_RAW_BYTES,
    MAX_COMPACT_BLOCK_HEADER_BYTES, MAX_POSTING_PAGE_BYTES, OverlayEntry, PAGE_BLOCKS,
    ParsedBlockHeader, PostingSectionKind, RAW_CODEC, ReaderOverlaysMap, SEGMENT_MAGIC,
    SEQUENCE_STRIDE, SLAB_PAYLOAD_MAX, SPECULATIVE_DIR_READ_BYTES, SectionRef, SegmentError,
    SegmentFilter, StreamTable, TAIL_READ_BYTES, TRAILER_BYTES, TRAILER_FLAG_ADAPTIVE_KEY_FILTERS,
    TRAILER_FLAG_BLOCKED_BLOOM2, TRAILER_FLAG_CANONICAL_POSTING_KEYS, TRAILER_FLAG_COLUMNAR_META,
    TRAILER_FLAG_COMPACT_BLOCKS, TRAILER_FLAG_COMPRESSED_META, TRAILER_FLAG_DETACHED_FILTER,
    TRAILER_FLAG_REST_DICT, TRAILER_FLAG_SHORT_TEXT, ZSTD_CODEC, decode_block_page,
    decode_block_page_columnar, decode_dicts, decode_dicts_compact, decode_directory,
    decode_hot_index_dirs, decode_overlays_grouped, decode_sparse_dedups, decode_sparse_parents,
    decompress_section, find_overlay_in_raw, parse_and_validate_block_header, slice_in_tail, take,
};

#[cfg(feature = "mesh")]
const REMOTE_RANGE_TIMEOUT: Duration = Duration::from_secs(30);
const PREFETCH_CHUNK_BYTES: usize = 2 << 20;
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_OPEN_SEGMENT_FILES: usize = 256;
#[cfg(not(target_os = "linux"))]
pub(crate) const DEFAULT_OPEN_SEGMENT_FILES: usize = 48;
const MIN_OPEN_SEGMENT_FILES: usize = 8;
const FILE_POOL_SHARDS: usize = 8;
const REST_DECODER_DICT_APPROX_BYTES: usize = 128 << 10;
const UNLOADED_BLOCK_META_APPROX_BYTES: usize = 96;

struct FdSlot {
    key: u64,
    file: Arc<File>,
    referenced: bool,
}

struct FdShard {
    slots: Vec<FdSlot>,
    cap: usize,
    clock_hand: usize,
}

impl FdShard {
    fn evict_one(&mut self) -> Option<Arc<File>> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let mut hand = self.clock_hand % len;
        for _ in 0..=len {
            if self.slots[hand].referenced {
                self.slots[hand].referenced = false;
                hand = (hand + 1) % len;
            } else {
                let removed = self.slots.swap_remove(hand);
                self.clock_hand = if self.slots.is_empty() {
                    0
                } else {
                    hand % self.slots.len()
                };
                return Some(removed.file);
            }
        }
        let removed = self.slots.swap_remove(hand);
        self.clock_hand = if self.slots.is_empty() {
            0
        } else {
            hand % self.slots.len()
        };
        Some(removed.file)
    }
}

#[repr(align(128))]
struct FdShardBucket {
    mu: Mutex<FdShard>,
}

/// Strictly bounded sharded CLOCK pool of open segment [`File`] descriptors shared across cached
/// [`SegmentReader`]s.
pub(crate) struct SegmentFilePool {
    shards: Box<[FdShardBucket]>,
}

impl SegmentFilePool {
    pub(crate) fn new(max_open_files: usize) -> Self {
        let cap = max_open_files.max(MIN_OPEN_SEGMENT_FILES);
        let num_shards = FILE_POOL_SHARDS.min(max_open_files.max(1));
        let base = cap / num_shards;
        let rem = cap % num_shards;
        let mut shards = Vec::with_capacity(num_shards);
        for i in 0..num_shards {
            let shard_cap = base + usize::from(i < rem);
            shards.push(FdShardBucket {
                mu: Mutex::new(FdShard {
                    slots: Vec::with_capacity(shard_cap),
                    cap: shard_cap,
                    clock_hand: 0,
                }),
            });
        }
        Self {
            shards: shards.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard_for(&self, key: u64) -> &FdShardBucket {
        let shard_count = u64::try_from(self.shards.len()).unwrap_or(1);
        let idx = usize::try_from(splitmix64(key) % shard_count).unwrap_or(0);
        &self.shards[idx]
    }

    pub(crate) fn get_or_open(&self, key: u64, path: &Path) -> io::Result<Arc<File>> {
        let shard_bucket = self.shard_for(key);
        let pre_evicted = {
            let mut shard = shard_bucket.mu.lock();
            if let Some(slot) = shard.slots.iter_mut().find(|s| s.key == key) {
                slot.referenced = true;
                return Ok(Arc::clone(&slot.file));
            }
            if shard.slots.len() >= shard.cap {
                shard.evict_one()
            } else {
                None
            }
        };
        drop(pre_evicted);

        let file = Arc::new(File::open(path)?);

        let mut drop_after_unlock: Option<Arc<File>> = None;
        let result = {
            let mut shard = shard_bucket.mu.lock();
            if let Some(slot) = shard.slots.iter_mut().find(|s| s.key == key) {
                slot.referenced = true;
                let existing = Arc::clone(&slot.file);
                drop_after_unlock = Some(file);
                existing
            } else {
                if shard.slots.len() >= shard.cap {
                    drop_after_unlock = shard.evict_one();
                }
                shard.slots.push(FdSlot {
                    key,
                    file: Arc::clone(&file),
                    referenced: true,
                });
                file
            }
        };
        drop(drop_after_unlock);
        Ok(result)
    }

    pub(crate) fn remove(&self, key: u64) {
        let removed = {
            let mut shard = self.shard_for(key).mu.lock();
            if let Some(pos) = shard.slots.iter().position(|s| s.key == key) {
                let slot = shard.slots.swap_remove(pos);
                if shard.slots.is_empty() {
                    shard.clock_hand = 0;
                } else if shard.clock_hand >= shard.slots.len() {
                    shard.clock_hand %= shard.slots.len();
                }
                Some(slot.file)
            } else {
                None
            }
        };
        drop(removed);
    }

    #[cfg(test)]
    pub(crate) fn open_count(&self) -> usize {
        self.shards.iter().map(|s| s.mu.lock().slots.len()).sum()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.shards.iter().map(|s| s.mu.lock().cap).sum()
    }
}

pub(super) enum SegmentSource {
    Local(File),
    PooledLocal {
        pool: Arc<SegmentFilePool>,
        pool_key: u64,
        path: PathBuf,
        _lease: Option<SegmentLease>,
    },
    #[cfg(feature = "mesh")]
    Remote {
        key: ObjectKey,
        size: u64,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
        fetch_sem: Option<Arc<tokio::sync::Semaphore>>,
    },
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

/// Result of a pure RAM-only cache probe on [`SegmentReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CachedLookup<T> {
    /// Entry is present and resident in memory.
    Hit(T),
    /// Confirmed absent without I/O (empty section or out-of-range id).
    Absent,
    /// Backing metadata page or directory has not been loaded yet.
    Unloaded,
}

/// Prefetch strategy for opening a [`LazyBlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockReadHint {
    /// Prefetch full blocks up to 256 KiB (otherwise 16 KiB metadata prefix).
    FullOrText,
    /// Prefetch metadata, `Cuts`, and `Text` (skipping `Rest` on blocks `> 16 KiB`).
    TextOnly,
    /// Prefetch only the 16 KiB metadata prefix (or full block when `<= 16 KiB`).
    MetadataPrefix,
}

#[derive(Clone, Copy)]
enum RowSelection<'a> {
    All,
    Sparse(&'a [usize]),
    Range { start: usize, end: usize },
}

/// Reusable raw-block and unpacked-column scratch buffers borrowed by [`LazyBlock`].
pub(crate) struct LazyScratch {
    raw_block: Vec<u8>,
    cols: [Vec<u8>; COLUMN_COUNT],
    loaded_mask: u16,
}

enum ScratchStorage<'s> {
    Owned(Box<LazyScratch>),
    Borrowed(&'s mut LazyScratch),
}

enum RawPrefetch {
    None,
    Prefix(usize),
    Full(usize),
    SharedFull { buf: Arc<[u8]>, range: Range<usize> },
}

enum TimeMode {
    Const,
    UnsignedDelta { gcd1000: bool },
    ZigzagDelta,
}

struct TimeColCursor<'a> {
    raw: &'a [u8],
    at: usize,
    prev: i64,
    mode: TimeMode,
}

struct SeqColCursor<'a> {
    raw: &'a [u8],
    at: usize,
    prev: u64,
    unit_stride: bool,
    next_row: u64,
}

struct TransposedCuts {
    gaps: Vec<u32>,
    tlens: Vec<u32>,
    tails: Vec<u32>,
}

#[derive(Debug)]
enum PayloadCols {
    /// All payload bytes live directly in `text` (`rest` column was empty).
    SingleSlab {
        text: Arc<[u8]>,
        offsets: Box<[u32]>,
    },
    /// Every row has at most one text span and `prefix_len <= u16::MAX`.
    SplitSingleSpan {
        text: Box<[u8]>,
        text_offsets: Box<[u32]>,
        rest: Box<[u8]>,
        rest_offsets: Box<[u32]>,
        prefix_lens: Box<[u16]>,
    },
    /// General multi-span or wide-gap rows reconstructed on demand from `cuts`.
    SplitMultiSpan {
        text: Box<[u8]>,
        text_offsets: Box<[u32]>,
        rest: Box<[u8]>,
        rest_offsets: Box<[u32]>,
        cuts: Box<[u8]>,
        cut_offsets: Box<[u32]>,
    },
}

#[derive(Debug)]
pub(crate) enum SeqCol {
    UnitStride { start: u64, len: u32 },
    Explicit(Box<[u64]>),
}

pub(crate) enum SeqColIter<'a> {
    UnitStride { cur: u64, rem: usize },
    Explicit(std::slice::Iter<'a, u64>),
}

impl Iterator for SeqColIter<'_> {
    type Item = u64;

    #[inline]
    fn next(&mut self) -> Option<u64> {
        match self {
            Self::UnitStride { cur, rem } => {
                if *rem == 0 {
                    return None;
                }
                let val = *cur;
                *cur = cur.wrapping_add(1);
                *rem -= 1;
                Some(val)
            }
            Self::Explicit(iter) => iter.next().copied(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::UnitStride { rem, .. } => (*rem, Some(*rem)),
            Self::Explicit(iter) => iter.size_hint(),
        }
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<u64> {
        match self {
            Self::UnitStride { cur, rem } => {
                if n >= *rem {
                    *rem = 0;
                    return None;
                }
                let val = cur.wrapping_add(n as u64);
                *cur = val.wrapping_add(1);
                *rem -= n + 1;
                Some(val)
            }
            Self::Explicit(iter) => iter.nth(n).copied(),
        }
    }
}

impl ExactSizeIterator for SeqColIter<'_> {}

impl SeqCol {
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        match self {
            Self::UnitStride { len, .. } => *len as usize,
            Self::Explicit(slice) => slice.len(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, row: usize) -> Option<u64> {
        match self {
            Self::UnitStride { start, len } => {
                if row < *len as usize {
                    start.checked_add(u64::try_from(row).ok()?)
                } else {
                    None
                }
            }
            Self::Explicit(slice) => slice.get(row).copied(),
        }
    }

    #[inline]
    pub(crate) fn partition_point(&self, mut pred: impl FnMut(u64) -> bool) -> usize {
        match self {
            Self::UnitStride { start, len } => {
                let mut lo = 0usize;
                let mut hi = *len as usize;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if pred(start.wrapping_add(mid as u64)) {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                lo
            }
            Self::Explicit(slice) => slice.partition_point(|&v| pred(v)),
        }
    }

    #[inline]
    pub(crate) fn as_iter(&self) -> SeqColIter<'_> {
        match self {
            Self::UnitStride { start, len } => SeqColIter::UnitStride {
                cur: *start,
                rem: *len as usize,
            },
            Self::Explicit(slice) => SeqColIter::Explicit(slice.iter()),
        }
    }

    #[inline]
    pub(crate) const fn approx_bytes(&self) -> usize {
        match self {
            Self::UnitStride { .. } => 0,
            Self::Explicit(slice) => slice.len() * std::mem::size_of::<u64>(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum TimeCol {
    Const { value: i64, len: u32 },
    Explicit(Box<[i64]>),
}

pub(crate) enum TimeColIter<'a> {
    Const { value: i64, rem: usize },
    Explicit(std::slice::Iter<'a, i64>),
}

impl Iterator for TimeColIter<'_> {
    type Item = i64;

    #[inline]
    fn next(&mut self) -> Option<i64> {
        match self {
            Self::Const { value, rem } => {
                if *rem == 0 {
                    return None;
                }
                *rem -= 1;
                Some(*value)
            }
            Self::Explicit(iter) => iter.next().copied(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Const { rem, .. } => (*rem, Some(*rem)),
            Self::Explicit(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for TimeColIter<'_> {}

impl TimeCol {
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        match self {
            Self::Const { len, .. } => *len as usize,
            Self::Explicit(slice) => slice.len(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, row: usize) -> Option<i64> {
        match self {
            Self::Const { value, len } => (row < *len as usize).then_some(*value),
            Self::Explicit(slice) => slice.get(row).copied(),
        }
    }

    #[inline]
    pub(crate) fn partition_point(&self, mut pred: impl FnMut(i64) -> bool) -> usize {
        match self {
            Self::Const { value, len } => {
                if *len > 0 && pred(*value) {
                    *len as usize
                } else {
                    0
                }
            }
            Self::Explicit(slice) => slice.partition_point(|&v| pred(v)),
        }
    }

    #[inline]
    pub(crate) fn as_iter(&self) -> TimeColIter<'_> {
        match self {
            Self::Const { value, len } => TimeColIter::Const {
                value: *value,
                rem: *len as usize,
            },
            Self::Explicit(slice) => TimeColIter::Explicit(slice.iter()),
        }
    }

    #[inline]
    pub(crate) const fn approx_bytes(&self) -> usize {
        match self {
            Self::Const { .. } => 0,
            Self::Explicit(slice) => slice.len() * std::mem::size_of::<i64>(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct CachedBlock {
    stream: StreamId,
    len: u32,
    sequences: SeqCol,
    times: TimeCol,
    ingested_times: TimeCol,
    kinds: KindCol,
    origins: OriginCol,
    parents: Box<[(u16, Origin)]>,
    dedups: Box<[(u16, DedupKey)]>,
    key_offsets: Box<[u32]>,
    key_arena: Box<str>,
    payloads: PayloadCols,
    single_span_rows: bool,
    has_unshaped_rest_rows: bool,
    key_hashes: OnceLock<Box<[(u64, u32)]>>,
}

pub(crate) struct LazyBlock<'a, 's> {
    reader: &'a SegmentReader,
    meta: &'a BlockMeta,
    descs: [ColumnDesc; COLUMN_COUNT],
    header_len: usize,
    whole_block_crc: Option<u32>,
    prefetch: RawPrefetch,
    scratch: ScratchStorage<'s>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CoalescedSpan {
    pub start_idx: usize,
    pub end_idx: usize,
    pub file_offset: u64,
    pub span_len: usize,
}

/// Column-projected metadata row decoded without loading payload columns (`Cuts`/`Text`/`Rest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockMetadataRow {
    pub sequence: Sequence,
    pub source: InstanceName,
    pub stream: kernel::Stream,
    pub kind: Kind,
    pub version: u16,
    pub key: Option<Key>,
    pub at: Timestamp,
    pub ingested_at: Timestamp,
    pub origin: Option<Origin>,
    pub parent: Option<Origin>,
}

/// Key/sequence/tombstone projection for bi-temporal `FINAL` resolution without payload decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BitemporalKeyRow {
    pub row: usize,
    pub key: Key,
    pub sequence: Sequence,
    pub deleted: bool,
}

enum PageSlice<'a> {
    Borrowed(&'a [BlockMeta]),
    Shared(Arc<[BlockMeta]>),
}

impl Deref for PageSlice<'_> {
    type Target = [BlockMeta];

    #[inline]
    fn deref(&self) -> &[BlockMeta] {
        match self {
            Self::Borrowed(s) => s,
            Self::Shared(b) => b,
        }
    }
}

/// Thread-safe reader for immutable `ENOBLK` v2 segment files with lazy page and index caches.
pub struct SegmentReader {
    path: PathBuf,
    source: SegmentSource,
    pub(super) dir: Directory,
    dicts: Dictionaries,
    codecs: Arc<Codecs>,
    cache_pages: bool,
    filter: OnceLock<SegmentFilter>,
    hot_index_dirs: OnceLock<HotIndexDirs>,
    pages_cache: Box<[OnceLock<Box<[BlockMeta]>>]>,
    stream_page_cache: Mutex<Option<(usize, Arc<[BlockMeta]>)>>,
    fts_dir: OnceLock<CachedPostingDir>,
    senders_dir: OnceLock<CachedPostingDir>,
    parents_dir: OnceLock<CachedPostingDir>,
    seq_map_dir: OnceLock<CachedPostingDir>,
    ingested_dir: OnceLock<CachedIngestedDir>,
    rest_dict: OnceLock<Option<Arc<zstd::dict::DecoderDictionary<'static>>>>,
}

/// Decoded page of per-block adaptive key filters in word-major `SoA` layout.
#[derive(Debug)]
pub(crate) struct KeyFilterPage {
    tags: Box<[u8]>,
    slot_to_sub: Box<[u8]>,
    range_offsets: Box<[u32]>,
    range_arena: Box<[u8]>,
    bloom_count: u8,
    blocked_bloom2: bool,
    bloom_words: Box<[u64]>,
}

pub(super) type KeyFilterPageCache = Vec<OnceLock<KeyFilterPage>>;

impl SegmentSource {
    fn read_exact_at(
        &self,
        offset: u64,
        buf: &mut [u8],
        expected_crc32c: Option<u32>,
    ) -> io::Result<()> {
        self.read_exact_at_checked(offset, buf, move |bytes| {
            expected_crc32c.is_none_or(|crc| crc32c::crc32c(bytes) == crc)
        })
    }

    fn read_exact_at_checked<F>(&self, offset: u64, buf: &mut [u8], check: F) -> io::Result<()>
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        if buf.is_empty() {
            return Ok(());
        }
        match self {
            Self::Local(file) => {
                let _ = check;
                super::format::read_exact_at(file, offset, buf)
            }
            Self::PooledLocal {
                pool,
                pool_key,
                path,
                ..
            } => {
                let _ = check;
                let file = pool.get_or_open(*pool_key, path)?;
                super::format::read_exact_at(&file, offset, buf)
            }
            #[cfg(feature = "mesh")]
            Self::Remote {
                key,
                size,
                storage,
                runtime,
                fetch_sem,
            } => {
                let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "remote segment range offset overflow",
                    )
                })?;
                if end > *size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "remote segment range exceeds object size",
                    ));
                }
                let expected_len = buf.len();
                let len_u32 = u32::try_from(expected_len).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "remote segment range exceeds u32 length",
                    )
                })?;
                let key = key.clone();
                let storage = Arc::clone(storage);
                let fetch_sem = fetch_sem.clone();
                let bytes = run_sync_bridge(runtime, async move {
                    tokio::time::timeout(REMOTE_RANGE_TIMEOUT, async move {
                        let _permit = match fetch_sem {
                            Some(sem) => Some(sem.acquire_owned().await.map_err(|_| {
                                ObjectBackendError::Io(io::Error::other("remote reader closed"))
                            })?),
                            None => None,
                        };
                        storage
                            .get_range_checked(&key, offset, len_u32, move |bytes| {
                                bytes.len() == expected_len && check(bytes)
                            })
                            .await
                    })
                    .await
                })?
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "remote segment range read timed out",
                    )
                })?
                .map_err(|err| match err {
                    ObjectBackendError::Io(io_err) => io_err,
                    ObjectBackendError::Timeout => {
                        io::Error::new(io::ErrorKind::TimedOut, "remote range read timed out")
                    }
                    ObjectBackendError::NotFound(msg) => {
                        io::Error::new(io::ErrorKind::NotFound, msg)
                    }
                    ObjectBackendError::ChecksumMismatch => {
                        io::Error::new(io::ErrorKind::InvalidData, "remote range checksum mismatch")
                    }
                    ObjectBackendError::Protocol(msg) => {
                        io::Error::new(io::ErrorKind::InvalidData, msg)
                    }
                    other => io::Error::other(other.to_string()),
                })?;
                if bytes.len() != expected_len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "short remote segment range read: expected {expected_len} bytes, got {}",
                            bytes.len()
                        ),
                    ));
                }
                buf.copy_from_slice(&bytes);
                Ok(())
            }
        }
    }

    fn invalidate_range_cache(&self, offset: u64, len: u32) {
        match self {
            Self::Local(_) | Self::PooledLocal { .. } => {
                let _ = (offset, len);
            }
            #[cfg(feature = "mesh")]
            Self::Remote { key, storage, .. } => {
                storage.invalidate_range_cache(key, offset, len);
            }
        }
    }

    fn read_section(&self, path: &Path, section: SectionRef) -> Result<Vec<u8>, SegmentError> {
        if section.len == 0 {
            return Ok(Vec::new());
        }
        if (section.len as usize) > MAX_COLUMN_RAW_BYTES {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "section exceeds maximum size",
            });
        }
        let mut buf = vec![0u8; section.len as usize];
        self.read_exact_at(section.offset, &mut buf, Some(section.crc32c))?;
        if crc32c::crc32c(&buf) != section.crc32c {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "section checksum mismatch",
            });
        }
        Ok(buf)
    }
}

impl LazyScratch {
    pub(crate) fn new() -> Self {
        Self {
            raw_block: Vec::new(),
            cols: std::array::from_fn(|_| Vec::new()),
            loaded_mask: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.loaded_mask = 0;
    }

    pub(crate) fn clear_and_trim(&mut self, max_bytes: usize) {
        self.loaded_mask = 0;
        if self.raw_block.capacity() > max_bytes {
            self.raw_block = Vec::new();
        }
        for col in &mut self.cols {
            col.clear();
            if col.capacity() > max_bytes {
                *col = Vec::new();
            }
        }
    }
}

impl ScratchStorage<'_> {
    #[inline]
    fn as_ref(&self) -> &LazyScratch {
        match self {
            Self::Owned(boxed) => boxed,
            Self::Borrowed(s) => s,
        }
    }

    #[inline]
    fn as_mut(&mut self) -> &mut LazyScratch {
        match self {
            Self::Owned(boxed) => boxed,
            Self::Borrowed(s) => s,
        }
    }
}

impl<'a> TimeColCursor<'a> {
    fn new(raw: &'a [u8], flags: u16, earliest: Timestamp, latest: Timestamp) -> Option<Self> {
        let is_const = flags & FLAG_SPARSE_EMPTY != 0;
        let unsigned = flags & FLAG_TIMES_UNSIGNED_DELTA != 0;
        let gcd1000 = flags & FLAG_TIMES_GCD1000 != 0;
        let mode = if is_const {
            if !raw.is_empty() || earliest != latest || unsigned || gcd1000 {
                return None;
            }
            TimeMode::Const
        } else if unsigned {
            TimeMode::UnsignedDelta { gcd1000 }
        } else if gcd1000 {
            return None;
        } else {
            TimeMode::ZigzagDelta
        };
        Some(Self {
            raw,
            at: 0,
            prev: earliest.as_millis(),
            mode,
        })
    }

    #[inline]
    fn next(&mut self) -> Option<i64> {
        match self.mode {
            TimeMode::Const => Some(self.prev),
            TimeMode::UnsignedDelta { gcd1000 } => {
                let raw_delta = decode_uvarint(self.raw, &mut self.at)?;
                let scaled = if gcd1000 {
                    raw_delta.checked_mul(1_000)?
                } else {
                    raw_delta
                };
                let delta = i64::try_from(scaled).ok()?;
                self.prev = self.prev.checked_add(delta)?;
                Some(self.prev)
            }
            TimeMode::ZigzagDelta => {
                let delta = zigzag_decode(decode_uvarint(self.raw, &mut self.at)?);
                self.prev = self.prev.wrapping_add(delta);
                Some(self.prev)
            }
        }
    }

    #[inline]
    const fn is_eof(&self) -> bool {
        self.at == self.raw.len()
    }
}

impl<'a> SeqColCursor<'a> {
    fn new(raw: &'a [u8], flags: u16, meta: &BlockMeta) -> Option<Self> {
        let unit_stride = flags & FLAG_UNIT_STRIDE_SEQ != 0;
        if unit_stride {
            if !raw.is_empty() {
                return None;
            }
            let count = u64::from(meta.event_count);
            if count > 0 && meta.min_seq.get().checked_add(count - 1) != Some(meta.max_seq.get()) {
                return None;
            }
        } else if flags & FLAG_SPARSE_EMPTY != 0 {
            return None;
        }
        Some(Self {
            raw,
            at: 0,
            prev: meta.min_seq.get(),
            unit_stride,
            next_row: 0,
        })
    }

    #[inline]
    const fn is_unit_stride(&self) -> bool {
        self.unit_stride
    }

    #[inline]
    fn at_row_unit_stride(&self, row: usize) -> Option<u64> {
        if !self.unit_stride {
            return None;
        }
        let seq = self.prev.checked_add(u64::try_from(row).ok()?)?;
        let _ = NonZeroU64::new(seq)?;
        Some(seq)
    }

    #[inline]
    fn next(&mut self) -> Option<u64> {
        if self.unit_stride {
            let seq = self.prev.checked_add(self.next_row)?;
            self.next_row += 1;
            let _ = NonZeroU64::new(seq)?;
            return Some(seq);
        }
        let seq_delta = zigzag_decode(decode_uvarint(self.raw, &mut self.at)?);
        self.prev = self.prev.wrapping_add(seq_delta.cast_unsigned());
        let _ = NonZeroU64::new(self.prev)?;
        Some(self.prev)
    }

    #[inline]
    const fn is_eof(&self) -> bool {
        self.at == self.raw.len()
    }
}

impl KeyFilterPage {
    fn empty_unfiltered() -> Self {
        Self {
            tags: Box::default(),
            slot_to_sub: Box::default(),
            range_offsets: Box::default(),
            range_arena: Box::default(),
            bloom_count: 0,
            blocked_bloom2: false,
            bloom_words: Box::default(),
        }
    }

    fn all_empty(page_len: usize) -> Self {
        Self {
            tags: vec![KEY_FILTER_TAG_EMPTY; page_len].into_boxed_slice(),
            slot_to_sub: vec![0u8; page_len].into_boxed_slice(),
            range_offsets: Box::default(),
            range_arena: Box::default(),
            bloom_count: 0,
            blocked_bloom2: false,
            bloom_words: Box::default(),
        }
    }

    pub(super) fn decode_adaptive(
        bytes: &[u8],
        expected_blocks: usize,
        blocked_bloom2: bool,
    ) -> Option<Self> {
        if bytes.len() < 2 {
            return None;
        }
        let page_len = usize::from(bytes[0]);
        let bloom_count = usize::from(bytes[1]);
        if page_len == 0 || page_len > PAGE_BLOCKS || bloom_count > page_len {
            return None;
        }
        if expected_blocks > 0 && page_len != expected_blocks {
            return None;
        }
        let mut at = 2usize;
        let tags_slice = take(bytes, &mut at, page_len)?;
        let mut slot_to_sub = vec![0u8; page_len];
        let mut range_count = 0usize;
        let mut actual_blooms = 0usize;
        for (slot, &tag) in tags_slice.iter().enumerate() {
            match tag {
                KEY_FILTER_TAG_EMPTY => {}
                KEY_FILTER_TAG_RANGE | KEY_FILTER_TAG_SINGLE => {
                    slot_to_sub[slot] = u8::try_from(range_count).ok()?;
                    range_count += 1;
                }
                KEY_FILTER_TAG_BLOOM => {
                    slot_to_sub[slot] = u8::try_from(actual_blooms).ok()?;
                    actual_blooms += 1;
                }
                _ => return None,
            }
        }
        if actual_blooms != bloom_count {
            return None;
        }

        let mut range_offsets = if range_count > 0 {
            let mut offs = Vec::with_capacity(range_count * 2 + 1);
            offs.push(0u32);
            offs
        } else {
            Vec::new()
        };
        let mut range_arena = Vec::new();
        for &tag in tags_slice {
            match tag {
                KEY_FILTER_TAG_RANGE => {
                    let min_len = usize::from(*bytes.get(at)?);
                    at += 1;
                    if !(1..=KEY_RANGE_MAX_BYTES).contains(&min_len) {
                        return None;
                    }
                    let min = take(bytes, &mut at, min_len)?;
                    let max_len = usize::from(*bytes.get(at)?);
                    at += 1;
                    if !(1..=KEY_RANGE_MAX_BYTES).contains(&max_len) {
                        return None;
                    }
                    let max = take(bytes, &mut at, max_len)?;
                    if shortlex_cmp(min, max) == Ordering::Greater {
                        return None;
                    }
                    range_arena.extend_from_slice(min);
                    range_offsets.push(u32::try_from(range_arena.len()).ok()?);
                    range_arena.extend_from_slice(max);
                    range_offsets.push(u32::try_from(range_arena.len()).ok()?);
                }
                KEY_FILTER_TAG_SINGLE => {
                    let key_len = usize::from(*bytes.get(at)?);
                    at += 1;
                    if !(1..=KEY_RANGE_MAX_BYTES).contains(&key_len) {
                        return None;
                    }
                    let key = take(bytes, &mut at, key_len)?;
                    range_arena.extend_from_slice(key);
                    let end = u32::try_from(range_arena.len()).ok()?;
                    range_offsets.push(end);
                    range_offsets.push(end);
                }
                _ => {}
            }
        }

        let word_count = bloom_count.checked_mul(64)?;
        let bloom_bytes = word_count.checked_mul(8)?;
        if bytes.len().checked_sub(at) != Some(bloom_bytes) {
            return None;
        }
        let mut bloom_words = Vec::with_capacity(word_count);
        for chunk in bytes[at..].chunks_exact(8) {
            bloom_words.push(u64::from_le_bytes(chunk.try_into().ok()?));
        }

        Some(Self {
            tags: tags_slice.to_vec().into_boxed_slice(),
            slot_to_sub: slot_to_sub.into_boxed_slice(),
            range_offsets: range_offsets.into_boxed_slice(),
            range_arena: range_arena.into_boxed_slice(),
            bloom_count: u8::try_from(bloom_count).ok()?,
            blocked_bloom2,
            bloom_words: bloom_words.into_boxed_slice(),
        })
    }

    pub(super) fn decode_legacy(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::empty_unfiltered());
        }
        if !bytes.len().is_multiple_of(Bloom4096::BYTE_LEN) {
            return None;
        }
        let page_len = bytes.len() / Bloom4096::BYTE_LEN;
        if page_len > PAGE_BLOCKS {
            return None;
        }
        let mut tags = vec![KEY_FILTER_TAG_EMPTY; page_len];
        let mut slot_to_sub = vec![0u8; page_len];
        let mut non_empty_slots = Vec::with_capacity(page_len);
        for (slot, chunk) in bytes.chunks_exact(Bloom4096::BYTE_LEN).enumerate() {
            if chunk.iter().any(|&b| b != 0) {
                let bloom_idx = u8::try_from(non_empty_slots.len()).ok()?;
                tags[slot] = KEY_FILTER_TAG_BLOOM;
                slot_to_sub[slot] = bloom_idx;
                non_empty_slots.push(slot);
            }
        }
        let bloom_count = non_empty_slots.len();
        let mut bloom_words = vec![0u64; bloom_count.checked_mul(64)?];
        for (b_idx, &slot) in non_empty_slots.iter().enumerate() {
            let base = slot * Bloom4096::BYTE_LEN;
            let block_bytes = &bytes[base..base + Bloom4096::BYTE_LEN];
            for (word_idx, wchunk) in block_bytes.chunks_exact(8).enumerate() {
                bloom_words[word_idx * bloom_count + b_idx] =
                    u64::from_le_bytes(wchunk.try_into().ok()?);
            }
        }
        Some(Self {
            tags: tags.into_boxed_slice(),
            slot_to_sub: slot_to_sub.into_boxed_slice(),
            range_offsets: Box::default(),
            range_arena: Box::default(),
            bloom_count: u8::try_from(bloom_count).ok()?,
            blocked_bloom2: false,
            bloom_words: bloom_words.into_boxed_slice(),
        })
    }

    #[inline]
    fn range_slice(&self, range_idx: usize) -> Option<(&[u8], &[u8])> {
        let base = range_idx.checked_mul(2)?;
        let min_s = *self.range_offsets.get(base)? as usize;
        let min_e = *self.range_offsets.get(base + 1)? as usize;
        let max_e = *self.range_offsets.get(base + 2)? as usize;
        Some((
            self.range_arena.get(min_s..min_e)?,
            self.range_arena.get(min_e..max_e)?,
        ))
    }

    pub(crate) fn block_filter(&self, slot: usize) -> Option<BlockKeyFilter> {
        let &tag = self.tags.get(slot)?;
        let sub = usize::from(*self.slot_to_sub.get(slot)?);
        match tag {
            KEY_FILTER_TAG_EMPTY => Some(BlockKeyFilter::Empty),
            KEY_FILTER_TAG_RANGE => {
                let (min, max) = self.range_slice(sub)?;
                Some(BlockKeyFilter::ShortlexRange {
                    min: min.into(),
                    max: max.into(),
                })
            }
            KEY_FILTER_TAG_SINGLE => {
                let (key, _) = self.range_slice(sub)?;
                Some(BlockKeyFilter::ShortlexRange {
                    min: key.into(),
                    max: key.into(),
                })
            }
            KEY_FILTER_TAG_BLOOM => {
                let bc = usize::from(self.bloom_count);
                if sub >= bc {
                    return None;
                }
                let mut words = [0u64; 64];
                for (w, dst) in words.iter_mut().enumerate() {
                    *dst = *self.bloom_words.get(w * bc + sub)?;
                }
                Some(BlockKeyFilter::Bloom(Box::new(Bloom4096::from_words(
                    &words,
                ))))
            }
            _ => None,
        }
    }

    #[inline]
    fn probe_bloom_slice(&self, probe: BlockBloomProbe, lo: usize, hi: usize) -> u128 {
        let bc = usize::from(self.bloom_count);
        if bc == 0 || lo >= hi {
            return 0;
        }
        if self.blocked_bloom2 {
            let w0_off = probe.w0 * bc;
            let m0 = store_simd::probe_u64_mask_128(
                &self.bloom_words[w0_off + lo..w0_off + hi],
                probe.m0,
            );
            if m0 == 0 {
                return 0;
            }
            let w1_off = probe.w1 * bc;
            m0 & store_simd::probe_u64_mask_128(
                &self.bloom_words[w1_off + lo..w1_off + hi],
                probe.m1,
            )
        } else {
            let word_off = probe.word_idx * bc;
            store_simd::probe_u64_mask_128(
                &self.bloom_words[word_off + lo..word_off + hi],
                probe.mask,
            )
        }
    }

    /// Probes blocks `slot_start..slot_end`, returning bit `slot - slot_start = 1` iff
    /// block `slot` may contain `key_bytes`.
    pub(crate) fn probe_page_mask(
        &self,
        key_bytes: &[u8],
        probe: BlockBloomProbe,
        slot_start: usize,
        slot_end: usize,
    ) -> u128 {
        let page_len = self.tags.len();
        if page_len == 0 {
            let count = slot_end.saturating_sub(slot_start).min(PAGE_BLOCKS);
            return if count == 128 {
                u128::MAX
            } else {
                (1u128 << count) - 1
            };
        }
        let start = slot_start.min(page_len);
        let end = slot_end.min(page_len);
        if start >= end {
            return 0;
        }
        let bc = usize::from(self.bloom_count);
        if bc == page_len {
            return self.probe_bloom_slice(probe, start, end);
        }
        let mut bloom_mask: Option<u128> = None;
        let mut out = 0u128;
        for slot in start..end {
            let hit = match self.tags[slot] {
                KEY_FILTER_TAG_EMPTY => false,
                KEY_FILTER_TAG_RANGE => {
                    let r = usize::from(self.slot_to_sub[slot]);
                    self.range_slice(r)
                        .is_none_or(|(min, max)| shortlex_contains(key_bytes, min, max))
                }
                KEY_FILTER_TAG_SINGLE => {
                    let r = usize::from(self.slot_to_sub[slot]);
                    self.range_slice(r).is_none_or(|(key, _)| key_bytes == key)
                }
                KEY_FILTER_TAG_BLOOM => {
                    let mask =
                        *bloom_mask.get_or_insert_with(|| self.probe_bloom_slice(probe, 0, bc));
                    let b = usize::from(self.slot_to_sub[slot]);
                    ((mask >> b) & 1) != 0
                }
                _ => true,
            };
            if hit {
                out |= 1u128 << (slot - start);
            }
        }
        out
    }

    /// Returns the approximate in-memory footprint of this key filter page in bytes.
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.tags.len()
            + self.slot_to_sub.len()
            + self.range_offsets.len() * std::mem::size_of::<u32>()
            + self.range_arena.len()
            + self.bloom_words.len() * std::mem::size_of::<u64>()
    }
}

impl PayloadCols {
    #[inline]
    fn payload_ref_into<'a>(&'a self, row: usize, scratch: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        match self {
            Self::SingleSlab { text, offsets } => {
                let start = *offsets.get(row)? as usize;
                let end = *offsets.get(row + 1)? as usize;
                text.get(start..end)
            }
            Self::SplitSingleSpan {
                text,
                text_offsets,
                rest,
                rest_offsets,
                prefix_lens,
            } => {
                let t_s = *text_offsets.get(row)? as usize;
                let t_e = *text_offsets.get(row + 1)? as usize;
                let r_s = *rest_offsets.get(row)? as usize;
                let r_e = *rest_offsets.get(row + 1)? as usize;
                if t_s == t_e {
                    return rest.get(r_s..r_e);
                }
                if r_s == r_e {
                    return text.get(t_s..t_e);
                }
                let pref = usize::from(*prefix_lens.get(row)?);
                let rest_slice = rest.get(r_s..r_e)?;
                let text_slice = text.get(t_s..t_e)?;
                if pref > rest_slice.len() {
                    return None;
                }
                scratch.clear();
                scratch.reserve(rest_slice.len().saturating_add(text_slice.len()));
                scratch.extend_from_slice(&rest_slice[..pref]);
                scratch.extend_from_slice(text_slice);
                scratch.extend_from_slice(&rest_slice[pref..]);
                Some(scratch.as_slice())
            }
            Self::SplitMultiSpan {
                text,
                text_offsets,
                rest,
                rest_offsets,
                cuts,
                cut_offsets,
            } => {
                let t_s = *text_offsets.get(row)? as usize;
                let t_e = *text_offsets.get(row + 1)? as usize;
                let r_s = *rest_offsets.get(row)? as usize;
                let r_e = *rest_offsets.get(row + 1)? as usize;
                if t_s == t_e {
                    return rest.get(r_s..r_e);
                }
                if r_s == r_e {
                    return text.get(t_s..t_e);
                }
                let c_s = *cut_offsets.get(row)? as usize;
                let c_e = *cut_offsets.get(row + 1)? as usize;
                let row_cuts = cuts.get(c_s..c_e)?;
                let text_slice = text.get(t_s..t_e)?;
                let rest_slice = rest.get(r_s..r_e)?;
                let mut c_at = 0usize;
                let total = usize::try_from(decode_uvarint(row_cuts, &mut c_at)?).ok()?;
                let spans = usize::try_from(decode_uvarint(row_cuts, &mut c_at)?).ok()?;
                scratch.clear();
                scratch.reserve(total);
                let mut r_pos = 0usize;
                let mut t_pos = 0usize;
                for _ in 0..spans {
                    let gap = usize::try_from(decode_uvarint(row_cuts, &mut c_at)?).ok()?;
                    let tlen = usize::try_from(decode_uvarint(row_cuts, &mut c_at)?).ok()?;
                    scratch.extend_from_slice(take(rest_slice, &mut r_pos, gap)?);
                    scratch.extend_from_slice(take(text_slice, &mut t_pos, tlen)?);
                }
                let rem = total.checked_sub(scratch.len())?;
                scratch.extend_from_slice(take(rest_slice, &mut r_pos, rem)?);
                Some(scratch.as_slice())
            }
        }
    }

    fn payload_owned_with_scratch(&self, row: usize, scratch: &mut Vec<u8>) -> Option<Payload> {
        match self {
            Self::SingleSlab { text, offsets } => {
                let start = *offsets.get(row)? as usize;
                let end = *offsets.get(row + 1)? as usize;
                Payload::from_shared_slice(Arc::clone(text), start, end.checked_sub(start)?)
            }
            Self::SplitSingleSpan { .. } | Self::SplitMultiSpan { .. } => {
                let slice = self.payload_ref_into(row, scratch)?;
                Some(Payload::from(slice))
            }
        }
    }

    fn payload_owned(&self, row: usize) -> Option<Payload> {
        match self {
            Self::SingleSlab { text, offsets } => {
                let start = *offsets.get(row)? as usize;
                let end = *offsets.get(row + 1)? as usize;
                Payload::from_shared_slice(Arc::clone(text), start, end.checked_sub(start)?)
            }
            Self::SplitSingleSpan {
                text,
                text_offsets,
                rest,
                rest_offsets,
                ..
            }
            | Self::SplitMultiSpan {
                text,
                text_offsets,
                rest,
                rest_offsets,
                ..
            } => {
                let t_s = *text_offsets.get(row)? as usize;
                let t_e = *text_offsets.get(row + 1)? as usize;
                let r_s = *rest_offsets.get(row)? as usize;
                let r_e = *rest_offsets.get(row + 1)? as usize;
                if t_s == t_e {
                    return Some(Payload::from(rest.get(r_s..r_e)?));
                }
                if r_s == r_e {
                    return Some(Payload::from(text.get(t_s..t_e)?));
                }
                let mut buf = Vec::new();
                let slice = self.payload_ref_into(row, &mut buf)?;
                Some(Payload::from(slice))
            }
        }
    }

    #[inline]
    fn text_scan_slab(&self) -> (&[u8], &[u32], bool) {
        match self {
            Self::SingleSlab { text, offsets } => (text, offsets, false),
            Self::SplitSingleSpan {
                text, text_offsets, ..
            }
            | Self::SplitMultiSpan {
                text, text_offsets, ..
            } => (text, text_offsets, true),
        }
    }

    #[inline]
    fn separated_text_at(&self, row: usize) -> Option<&[u8]> {
        match self {
            Self::SingleSlab { .. } => None,
            Self::SplitSingleSpan {
                text, text_offsets, ..
            }
            | Self::SplitMultiSpan {
                text, text_offsets, ..
            } => {
                let start = *text_offsets.get(row)? as usize;
                let end = *text_offsets.get(row + 1)? as usize;
                text.get(start..end)
            }
        }
    }

    fn approx_heap_bytes(&self) -> usize {
        match self {
            Self::SingleSlab { text, offsets } => {
                text.len() + offsets.len() * std::mem::size_of::<u32>()
            }
            Self::SplitSingleSpan {
                text,
                text_offsets,
                rest,
                rest_offsets,
                prefix_lens,
            } => {
                text.len()
                    + text_offsets.len() * std::mem::size_of::<u32>()
                    + rest.len()
                    + rest_offsets.len() * std::mem::size_of::<u32>()
                    + prefix_lens.len() * std::mem::size_of::<u16>()
            }
            Self::SplitMultiSpan {
                text,
                text_offsets,
                rest,
                rest_offsets,
                cuts,
                cut_offsets,
            } => {
                text.len()
                    + text_offsets.len() * std::mem::size_of::<u32>()
                    + rest.len()
                    + rest_offsets.len() * std::mem::size_of::<u32>()
                    + cuts.len()
                    + cut_offsets.len() * std::mem::size_of::<u32>()
            }
        }
    }
}

impl CachedBlock {
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub(crate) const fn sequences(&self) -> &SeqCol {
        &self.sequences
    }

    #[inline]
    pub(crate) const fn times(&self) -> &TimeCol {
        &self.times
    }

    #[inline]
    pub(crate) const fn ingested_times(&self) -> &TimeCol {
        &self.ingested_times
    }

    #[inline]
    pub(crate) fn sequence_at(&self, row: usize) -> Option<Sequence> {
        let raw = self.sequences.get(row)?;
        NonZeroU64::new(raw).map(Sequence::new)
    }

    #[inline]
    pub(crate) fn cursor_at(&self, row: usize) -> Option<Cursor> {
        let at = Timestamp::from_millis(self.times.get(row)?);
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
    pub(crate) fn key_str_at(&self, row: usize) -> Option<&str> {
        let start = *self.key_offsets.get(row)? as usize;
        let end = *self.key_offsets.get(row + 1)? as usize;
        if start == end {
            return None;
        }
        self.key_arena.get(start..end)
    }

    #[inline]
    pub(crate) fn key_bytes_at(&self, row: usize) -> Option<&[u8]> {
        self.key_str_at(row).map(str::as_bytes)
    }

    /// Borrows the reconstructed payload for `row`, stitching split rows into `scratch` without allocating.
    #[inline]
    pub(crate) fn payload_ref_into<'a>(
        &'a self,
        row: usize,
        scratch: &'a mut Vec<u8>,
    ) -> Option<&'a [u8]> {
        self.payloads.payload_ref_into(row, scratch)
    }

    #[inline]
    pub(crate) fn text_scan_slab(&self) -> (&[u8], &[u32], bool) {
        self.payloads.text_scan_slab()
    }

    #[inline]
    pub(crate) const fn has_single_span_rows(&self) -> bool {
        self.single_span_rows
    }

    #[inline]
    pub(crate) const fn has_unshaped_rest_rows(&self) -> bool {
        self.has_unshaped_rest_rows
    }

    #[cfg(test)]
    pub(super) const fn sequences_col(&self) -> &SeqCol {
        &self.sequences
    }

    #[cfg(test)]
    pub(super) const fn times_col(&self) -> &TimeCol {
        &self.times
    }

    #[cfg(test)]
    pub(super) const fn ingested_times_col(&self) -> &TimeCol {
        &self.ingested_times
    }

    #[inline]
    pub(crate) fn single_span_text_at(&self, row: usize) -> Option<&[u8]> {
        if !self.single_span_rows {
            return None;
        }
        self.payloads.separated_text_at(row)
    }

    #[inline]
    pub(crate) fn row_for_offset(offsets: &[u32], lo: usize, hi: usize, offset: usize) -> usize {
        if lo >= hi || (offsets[lo + 1] as usize) > offset {
            return lo;
        }
        if lo + 1 >= hi || (offsets[lo + 2] as usize) > offset {
            return lo + 1;
        }
        let mut low = lo + 1;
        let mut step = 2usize;
        while low.saturating_add(step) < hi && (offsets[low + step + 1] as usize) <= offset {
            low += step;
            step <<= 1;
        }
        let high = low.saturating_add(step).min(hi);
        low + offsets[low + 1..=high].partition_point(|&end| (end as usize) <= offset)
    }

    #[inline]
    pub(crate) fn row_ref<'a>(
        &'a self,
        row: usize,
        payload_buf: &'a mut Vec<u8>,
    ) -> Option<StoredEventRef<'a>> {
        let sequence = self.sequence_at(row)?;
        let at = Timestamp::from_millis(self.times.get(row)?);
        let ingested_at = Timestamp::from_millis(self.ingested_times.get(row)?);
        let (kind, version) = self.kind_at(row)?;
        let payload = self.payload_ref_into(row, payload_buf)?;
        Some(StoredEventRef {
            sequence,
            source: &self.stream.source,
            kind,
            version,
            stream: &self.stream.stream,
            key: self.key_str_at(row),
            at,
            ingested_at,
            origin: self.origin_at(row),
            parent: self.parent_at(row),
            dedup_key: self.dedup_at(row),
            payload,
        })
    }

    pub(crate) fn materialize_row_with_scratch(
        &self,
        row: usize,
        payload_buf: &mut Vec<u8>,
    ) -> Option<StoredEvent> {
        let sequence = self.sequence_at(row)?;
        let at = Timestamp::from_millis(self.times.get(row)?);
        let ingested_at = Timestamp::from_millis(self.ingested_times.get(row)?);
        let (kind, version) = self.kind_at(row)?;
        let key = match self.key_str_at(row) {
            Some(text) => Some(Key::try_from(text).ok()?),
            None => None,
        };
        let payload = self.payloads.payload_owned_with_scratch(row, payload_buf)?;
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

    pub(crate) fn materialize_row(&self, row: usize) -> Option<StoredEvent> {
        let sequence = self.sequence_at(row)?;
        let at = Timestamp::from_millis(self.times.get(row)?);
        let ingested_at = Timestamp::from_millis(self.ingested_times.get(row)?);
        let (kind, version) = self.kind_at(row)?;
        let key = match self.key_str_at(row) {
            Some(text) => Some(Key::try_from(text).ok()?),
            None => None,
        };
        let payload = self.payloads.payload_owned(row)?;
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
        payload_buf: &mut Vec<u8>,
        mut visit: impl FnMut(StoredEventRef<'_>) -> bool,
    ) -> bool {
        let hashes = self.key_hashes();
        let target = key.as_ref();
        let start = hashes.partition_point(|&(h, _)| h < key_hash);
        for &(h, idx) in &hashes[start..] {
            if h != key_hash {
                break;
            }
            let row = idx as usize;
            if self.key_str_at(row) == Some(target)
                && let Some(stored) = self.row_ref(row, payload_buf)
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
        let mut hi = self.times.len().min(self.sequences.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.times.get(mid).unwrap_or(i64::MAX);
            let seq = self.sequences.get(mid).unwrap_or(u64::MAX);
            if at < target_at || (at == target_at && seq < target_seq) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    pub(crate) fn partition_point_cursor_le(&self, after: Cursor) -> usize {
        let target_at = after.at.as_millis();
        let target_seq = after.sequence.get();
        let mut lo = 0usize;
        let mut hi = self.times.len().min(self.sequences.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.times.get(mid).unwrap_or(i64::MAX);
            let seq = self.sequences.get(mid).unwrap_or(u64::MAX);
            if at < target_at || (at == target_at && seq <= target_seq) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Returns the approximate heap bytes held by this cached columnar block.
    pub(crate) fn approx_heap_bytes(&self) -> usize {
        let base = self.sequences.approx_bytes()
            + self.times.approx_bytes()
            + self.ingested_times.approx_bytes()
            + self.parents.len() * std::mem::size_of::<(u16, Origin)>()
            + self.dedups.len() * std::mem::size_of::<(u16, DedupKey)>()
            + self.key_offsets.len() * std::mem::size_of::<u32>()
            + self.key_arena.len()
            + self.payloads.approx_heap_bytes();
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

    pub(crate) fn key_hashes_bytes(&self) -> usize {
        self.key_hashes
            .get()
            .map_or(0, |h| h.len() * std::mem::size_of::<(u64, u32)>())
    }
}

impl Drop for LazyBlock<'_, '_> {
    fn drop(&mut self) {
        self.scratch.as_mut().loaded_mask = 0;
    }
}

impl<'a> LazyBlock<'a, 'static> {
    #[cfg(test)]
    pub(crate) fn open(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
    ) -> Result<Self, SegmentError> {
        Self::open_with_hint(reader, meta, BlockReadHint::FullOrText)
    }

    pub(crate) fn open_with_hint(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
        hint: BlockReadHint,
    ) -> Result<Self, SegmentError> {
        Self::open_into_storage(
            reader,
            meta,
            hint,
            ScratchStorage::Owned(Box::new(LazyScratch::new())),
        )
    }

    pub(crate) fn open_with_preloaded_text(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
        hint: BlockReadHint,
        text: Box<[u8]>,
    ) -> Result<Self, SegmentError> {
        let mut lazy = Self::open_with_hint(reader, meta, hint)?;
        lazy.preload_text_col(text);
        Ok(lazy)
    }
}

impl<'a, 's> LazyBlock<'a, 's> {
    pub(crate) fn open_with_scratch(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
        hint: BlockReadHint,
        scratch: &'s mut LazyScratch,
    ) -> Result<Self, SegmentError> {
        Self::open_into_storage(reader, meta, hint, ScratchStorage::Borrowed(scratch))
    }

    pub(crate) fn open_with_preloaded_text_scratch(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
        hint: BlockReadHint,
        text: Box<[u8]>,
        scratch: &'s mut LazyScratch,
    ) -> Result<Self, SegmentError> {
        let mut lazy = Self::open_with_scratch(reader, meta, hint, scratch)?;
        lazy.preload_text_col(text);
        Ok(lazy)
    }

    pub(crate) fn open_from_shared_scratch(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
        buf: Arc<[u8]>,
        range: Range<usize>,
        scratch: &'s mut LazyScratch,
    ) -> Result<Self, SegmentError> {
        let slice = buf
            .get(range.clone())
            .ok_or_else(|| SegmentError::Corrupt {
                path: reader.path.clone(),
                reason: "coalesced block slice out of bounds",
            })?;
        let hdr =
            parse_and_validate_block_header(slice, slice.len() as u64, reader.has_compact_blocks())
                .ok_or_else(|| SegmentError::Corrupt {
                    path: reader.path.clone(),
                    reason: "malformed block header",
                })?;
        if let Some(expected_crc) = hdr.whole_block_crc
            && crc32c::crc32c(&slice[hdr.header_len..]) != expected_crc
        {
            return Err(SegmentError::Corrupt {
                path: reader.path.clone(),
                reason: "block checksum mismatch",
            });
        }
        scratch.reset();
        Ok(Self {
            reader,
            meta,
            descs: hdr.descs,
            header_len: hdr.header_len,
            whole_block_crc: hdr.whole_block_crc,
            prefetch: RawPrefetch::SharedFull { buf, range },
            scratch: ScratchStorage::Borrowed(scratch),
        })
    }

    #[allow(clippy::too_many_lines)]
    fn open_into_storage(
        reader: &'a SegmentReader,
        meta: &'a BlockMeta,
        hint: BlockReadHint,
        mut storage: ScratchStorage<'s>,
    ) -> Result<Self, SegmentError> {
        let compact = reader.has_compact_blocks();
        let total_block_len = u64::from(meta.block_len);
        let min_header = if compact {
            2u64
        } else {
            BLOCK_HEADER_BYTES as u64
        };
        if total_block_len < min_header {
            return Err(SegmentError::Corrupt {
                path: reader.path.clone(),
                reason: "block shorter than header",
            });
        }
        let full_threshold = match hint {
            BlockReadHint::FullOrText => LAZY_SINGLE_READ_MAX_BYTES,
            BlockReadHint::TextOnly | BlockReadHint::MetadataPrefix => LAZY_METADATA_PREFIX_BYTES,
        };
        let scratch = storage.as_mut();
        scratch.reset();
        let (hdr, prefetch) = if meta.block_len <= full_threshold {
            let need = meta.block_len as usize;
            if scratch.raw_block.len() < need {
                scratch.raw_block.resize(need, 0);
            }
            let raw = &mut scratch.raw_block[..need];
            reader
                .source
                .read_exact_at_checked(meta.file_offset, raw, move |bytes| {
                    validate_raw_block_bytes_for(bytes, compact)
                })?;
            let parsed = parse_and_validate_block_header(raw, total_block_len, compact)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: reader.path.clone(),
                    reason: "malformed block header",
                })?;
            if let Some(expected_crc) = parsed.whole_block_crc
                && crc32c::crc32c(&raw[parsed.header_len..]) != expected_crc
            {
                return Err(SegmentError::Corrupt {
                    path: reader.path.clone(),
                    reason: "block checksum mismatch",
                });
            }
            (parsed, RawPrefetch::Full(need))
        } else {
            let prefix_len = meta.block_len.min(LAZY_METADATA_PREFIX_BYTES) as usize;
            if scratch.raw_block.len() < prefix_len {
                scratch.raw_block.resize(prefix_len, 0);
            }
            let raw = &mut scratch.raw_block[..prefix_len];
            reader
                .source
                .read_exact_at_checked(meta.file_offset, raw, move |bytes| {
                    validate_block_prefix_bytes_for(bytes, total_block_len, compact)
                })?;
            let parsed = parse_and_validate_block_header(raw, total_block_len, compact)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: reader.path.clone(),
                    reason: "malformed block header",
                })?;
            let prefetch = if hint == BlockReadHint::TextOnly {
                let rest_desc = parsed.descs[ColumnKind::Rest as usize];
                let cuts_desc = parsed.descs[ColumnKind::Cuts as usize];
                let text_desc = parsed.descs[ColumnKind::Text as usize];
                let rest_abs_start = parsed
                    .header_len
                    .saturating_add(rest_desc.rel_offset as usize);
                let cuts_end = parsed
                    .header_len
                    .saturating_add(cuts_desc.rel_offset as usize)
                    .saturating_add(cuts_desc.packed_len as usize);
                let text_end = parsed
                    .header_len
                    .saturating_add(text_desc.rel_offset as usize)
                    .saturating_add(text_desc.packed_len as usize);
                let block_len_usize = meta.block_len as usize;
                let target_end = if rest_desc.packed_len == 0 {
                    cuts_end.max(text_end)
                } else if cuts_end <= rest_abs_start && text_end <= rest_abs_start {
                    rest_abs_start
                } else {
                    0
                };
                if target_end > prefix_len
                    && target_end <= block_len_usize
                    && target_end <= LAZY_SINGLE_READ_MAX_BYTES as usize
                {
                    if scratch.raw_block.len() < target_end {
                        scratch.raw_block.resize(target_end, 0);
                    }
                    let delta_offset =
                        meta.file_offset
                            .checked_add(prefix_len as u64)
                            .ok_or_else(|| SegmentError::Corrupt {
                                path: reader.path.clone(),
                                reason: "block offset overflow",
                            })?;
                    let mut col_checks = Vec::new();
                    for desc in &parsed.descs[..ColumnKind::Rest as usize] {
                        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                            continue;
                        }
                        let col_s = parsed.header_len.saturating_add(desc.rel_offset as usize);
                        let col_e = col_s.saturating_add(desc.packed_len as usize);
                        if col_s >= prefix_len && col_e <= target_end {
                            col_checks.push((col_s - prefix_len, col_e - prefix_len, desc.crc32c));
                        }
                    }
                    reader.source.read_exact_at_checked(
                        delta_offset,
                        &mut scratch.raw_block[prefix_len..target_end],
                        move |bytes| {
                            col_checks.iter().all(|&(s, e, crc)| {
                                bytes
                                    .get(s..e)
                                    .is_some_and(|slice| crc32c::crc32c(slice) == crc)
                            })
                        },
                    )?;
                    if target_end == block_len_usize {
                        RawPrefetch::Full(target_end)
                    } else {
                        RawPrefetch::Prefix(target_end)
                    }
                } else {
                    RawPrefetch::Prefix(prefix_len)
                }
            } else {
                RawPrefetch::Prefix(prefix_len)
            };
            (parsed, prefetch)
        };
        Ok(Self {
            reader,
            meta,
            descs: hdr.descs,
            header_len: hdr.header_len,
            whole_block_crc: hdr.whole_block_crc,
            prefetch,
            scratch: storage,
        })
    }

    fn preload_text_col(&mut self, text: Box<[u8]>) {
        let idx = ColumnKind::Text as usize;
        let scratch = self.scratch.as_mut();
        scratch.cols[idx] = text.into_vec();
        scratch.loaded_mask |= 1u16 << idx;
    }

    pub(crate) fn take_text_col(&mut self) -> Option<Box<[u8]>> {
        let idx = ColumnKind::Text as usize;
        let bit = 1u16 << idx;
        let scratch = self.scratch.as_mut();
        if (scratch.loaded_mask & bit) == 0 {
            return None;
        }
        scratch.loaded_mask &= !bit;
        Some(std::mem::take(&mut scratch.cols[idx]).into_boxed_slice())
    }

    #[cfg(test)]
    pub(crate) fn is_col_loaded(&self, col: ColumnKind) -> bool {
        (self.scratch.as_ref().loaded_mask & (1u16 << (col as usize))) != 0
    }

    #[cfg(test)]
    pub(crate) const fn is_full_prefetch(&self) -> bool {
        matches!(self.prefetch, RawPrefetch::Full(_))
    }

    #[cfg(test)]
    pub(crate) const fn is_prefix_prefetch(&self) -> bool {
        matches!(self.prefetch, RawPrefetch::Prefix(_))
    }

    #[cfg(test)]
    pub(crate) const fn prefetched_bytes(&self) -> usize {
        match &self.prefetch {
            RawPrefetch::None => 0,
            RawPrefetch::Prefix(n) | RawPrefetch::Full(n) => *n,
            RawPrefetch::SharedFull { range, .. } => range.end - range.start,
        }
    }

    pub(crate) fn ensure_col(&mut self, col: ColumnKind) -> Result<&[u8], SegmentError> {
        let idx = col as usize;
        let bit = 1u16 << idx;
        if (self.scratch.as_ref().loaded_mask & bit) == 0 {
            let desc = self.descs[idx];
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                let scratch = self.scratch.as_mut();
                scratch.cols[idx].clear();
                scratch.loaded_mask |= bit;
            } else {
                let unpacked_from_prefetch =
                    self.unpack_col_from_prefetch(idx, desc, desc.raw_len as usize)?;
                if !unpacked_from_prefetch {
                    let col_out = &mut self.scratch.as_mut().cols[idx];
                    read_col_from_disk_into(
                        self.reader,
                        self.meta,
                        self.header_len,
                        desc,
                        col_out,
                    )?;
                }
                self.scratch.as_mut().loaded_mask |= bit;
            }
        }
        Ok(self.scratch.as_ref().cols[idx].as_slice())
    }

    fn unpack_col_from_prefetch(
        &mut self,
        idx: usize,
        desc: ColumnDesc,
        prefix_len: usize,
    ) -> Result<bool, SegmentError> {
        let header_len = self.header_len;
        let scratch = self.scratch.as_mut();
        let raw_block = &scratch.raw_block;
        let col_out = &mut scratch.cols[idx];
        let prefetched_slice: Option<&[u8]> = match &self.prefetch {
            RawPrefetch::Full(len) => {
                let body = &raw_block[header_len..*len];
                let start = desc.rel_offset as usize;
                let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    }
                })?;
                Some(body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                })?)
            }
            RawPrefetch::SharedFull { buf, range } => {
                let body = &buf[range.start + header_len..range.end];
                let start = desc.rel_offset as usize;
                let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    }
                })?;
                Some(body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                    path: self.reader.path.clone(),
                    reason: "column slice out of bounds",
                })?)
            }
            RawPrefetch::Prefix(len) => {
                let body = &raw_block[header_len..*len];
                let start = desc.rel_offset as usize;
                start
                    .checked_add(desc.packed_len as usize)
                    .and_then(|end| body.get(start..end))
            }
            RawPrefetch::None => None,
        };
        let Some(packed) = prefetched_slice else {
            return Ok(false);
        };
        if self.whole_block_crc.is_none() && crc32c::crc32c(packed) != desc.crc32c {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "column checksum mismatch",
            });
        }
        let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
            self.reader.rest_decoder_dict()?
        } else {
            None
        };
        unpack_column_prefix_into(
            desc.codec,
            desc.flags,
            packed,
            desc.raw_len as usize,
            prefix_len,
            &self.reader.codecs,
            dict,
            col_out,
        )?;
        Ok(true)
    }
}

pub(crate) type BlockTimesAndSeqs = (Box<[i64]>, Box<[u64]>);

fn prefix_bounds_transposed(
    cuts_col: &[u8],
    count: usize,
    last_row: usize,
    path: &Path,
) -> Result<(usize, usize), SegmentError> {
    let decoded = decode_transposed_cuts(cuts_col, count).ok_or_else(|| SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "malformed transposed cuts column",
    })?;
    let (mut need_text, mut need_rest) = (0usize, 0usize);
    for row in 0..=last_row {
        let gap = decoded.gaps[row] as usize;
        let tlen = decoded.tlens[row] as usize;
        let tail = decoded.tails[row] as usize;
        let _total = gap
            .checked_add(tlen)
            .and_then(|v| v.checked_add(tail))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "transposed cuts length overflow",
            })?;
        need_text = need_text
            .checked_add(tlen)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "text column offset overflow",
            })?;
        need_rest = need_rest
            .checked_add(gap)
            .and_then(|v| v.checked_add(tail))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "rest column offset overflow",
            })?;
    }
    Ok((need_text, need_rest))
}

fn prefix_bounds_general(
    cuts_col: &[u8],
    last_row: usize,
    path: &Path,
) -> Result<(usize, usize), SegmentError> {
    let read_usize = |at: &mut usize, reason: &'static str| -> Result<usize, SegmentError> {
        let raw = decode_uvarint(cuts_col, at).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed cuts column",
        })?;
        usize::try_from(raw).map_err(|_| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason,
        })
    };
    let (mut need_text, mut need_rest, mut c_at) = (0usize, 0usize, 0usize);
    for _ in 0..=last_row {
        let total = read_usize(&mut c_at, "cuts total length overflow")?;
        let spans = read_usize(&mut c_at, "cuts span count overflow")?;
        let mut consumed = 0usize;
        for _ in 0..spans {
            let gap = read_usize(&mut c_at, "cuts gap length overflow")?;
            let tlen = read_usize(&mut c_at, "cuts span length overflow")?;
            need_rest = need_rest
                .checked_add(gap)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "rest column offset overflow",
                })?;
            need_text = need_text
                .checked_add(tlen)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "text column offset overflow",
                })?;
            consumed = consumed
                .checked_add(gap)
                .and_then(|v| v.checked_add(tlen))
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "cuts length overflow",
                })?;
        }
        let rem = total
            .checked_sub(consumed)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed cuts column",
            })?;
        need_rest = need_rest
            .checked_add(rem)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "rest column offset overflow",
            })?;
    }
    Ok((need_text, need_rest))
}

impl LazyBlock<'_, '_> {
    pub(crate) fn compute_prefix_byte_bounds(
        &mut self,
        last_row: usize,
    ) -> Result<(usize, usize), SegmentError> {
        let count = self.meta.event_count as usize;
        if last_row >= count {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "row index out of block bounds",
            });
        }
        let _ = self.ensure_col(ColumnKind::Cuts)?;
        let cuts_col = self.scratch.as_ref().cols[ColumnKind::Cuts as usize].as_slice();
        let path = &self.reader.path;
        let text_raw_len = self.descs[ColumnKind::Text as usize].raw_len as usize;
        let rest_raw_len = self.descs[ColumnKind::Rest as usize].raw_len as usize;
        let transposed =
            self.descs[ColumnKind::Cuts as usize].flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0;
        let (need_text, need_rest) = if transposed {
            prefix_bounds_transposed(cuts_col, count, last_row, path)?
        } else {
            prefix_bounds_general(cuts_col, last_row, path)?
        };
        if need_text > text_raw_len || need_rest > rest_raw_len {
            return Err(SegmentError::Corrupt {
                path: path.clone(),
                reason: "cuts prefix exceeds column length",
            });
        }
        Ok((need_text, need_rest))
    }

    pub(crate) fn ensure_col_prefix(
        &mut self,
        col: ColumnKind,
        need_bytes: usize,
    ) -> Result<&[u8], SegmentError> {
        let idx = col as usize;
        let bit = 1u16 << idx;
        if (self.scratch.as_ref().loaded_mask & bit) != 0 {
            return Ok(self.scratch.as_ref().cols[idx].as_slice());
        }
        let desc = self.descs[idx];
        let raw_len = desc.raw_len as usize;
        if need_bytes >= raw_len || (desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0) {
            return self.ensure_col(col);
        }
        // Always verify full `ColumnDesc::crc32c` on `packed` before prefix decoding, and
        // never mark `loaded_mask` for a truncated prefix so a later full decode never reads
        // partial bytes.
        let unpacked_from_prefetch = self.unpack_col_from_prefetch(idx, desc, need_bytes)?;
        if !unpacked_from_prefetch {
            let col_out = &mut self.scratch.as_mut().cols[idx];
            read_col_prefix_from_disk_into(
                self.reader,
                self.meta,
                self.header_len,
                desc,
                need_bytes,
                col_out,
            )?;
        }
        Ok(self.scratch.as_ref().cols[idx].as_slice())
    }

    fn load_cols_for_last_row(&mut self, last_row: usize) -> Result<(), SegmentError> {
        const META_COLS: [ColumnKind; 8] = [
            ColumnKind::Sequences,
            ColumnKind::Kinds,
            ColumnKind::Times,
            ColumnKind::IngestedTimes,
            ColumnKind::Keys,
            ColumnKind::Origins,
            ColumnKind::Parents,
            ColumnKind::DedupKeys,
        ];
        let (need_text, need_rest) = self.compute_prefix_byte_bounds(last_row)?;
        for col in META_COLS {
            let _ = self.ensure_col(col)?;
        }
        let _ = self.ensure_col_prefix(ColumnKind::Text, need_text)?;
        let _ = self.ensure_col_prefix(ColumnKind::Rest, need_rest)?;
        Ok(())
    }

    pub(crate) fn decode_times_and_sequences(&mut self) -> Result<BlockTimesAndSeqs, SegmentError> {
        let count = self.meta.event_count as usize;
        let path = self.reader.path.clone();
        let meta = *self.meta;
        let times_flags = self.descs[ColumnKind::Times as usize].flags;
        let seq_flags = self.descs[ColumnKind::Sequences as usize].flags;
        let times_raw = self.ensure_col(ColumnKind::Times)?;
        let times = decode_time_col_bulk(
            times_raw,
            times_flags,
            meta.earliest_at,
            meta.latest_at,
            count,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: path.clone(),
            reason: "malformed time column",
        })?;
        let seq_raw = self.ensure_col(ColumnKind::Sequences)?;
        let sequences =
            decode_seq_col_bulk(seq_raw, seq_flags, &meta, count).ok_or(SegmentError::Corrupt {
                path,
                reason: "malformed sequence column",
            })?;
        Ok((times.into_boxed_slice(), sequences.into_boxed_slice()))
    }

    pub(crate) fn partition_point_cursor_lt(
        &mut self,
        before: Cursor,
    ) -> Result<usize, SegmentError> {
        let (times, sequences) = self.decode_times_and_sequences()?;
        Ok(partition_point_times_seqs_lt(&times, &sequences, before))
    }

    /// Decodes only [`ColumnKind::Times`] for columnar time-histogram pushdown.
    pub(crate) fn decode_times_only(&mut self) -> Result<Vec<i64>, SegmentError> {
        let count = self.meta.event_count as usize;
        let path = self.reader.path.clone();
        let meta = *self.meta;
        let flags = self.descs[ColumnKind::Times as usize].flags;
        let raw = self.ensure_col(ColumnKind::Times)?;
        decode_time_col_bulk(raw, flags, meta.earliest_at, meta.latest_at, count).ok_or(
            SegmentError::Corrupt {
                path,
                reason: "malformed time column",
            },
        )
    }

    /// Decodes only [`ColumnKind::IngestedTimes`] for epoch-boundary splitting.
    pub(crate) fn decode_ingested_times_only(&mut self) -> Result<Vec<i64>, SegmentError> {
        let count = self.meta.event_count as usize;
        let path = self.reader.path.clone();
        let meta = *self.meta;
        let flags = self.descs[ColumnKind::IngestedTimes as usize].flags;
        let raw = self.ensure_col(ColumnKind::IngestedTimes)?;
        decode_time_col_bulk(
            raw,
            flags,
            meta.earliest_ingested_at,
            meta.latest_ingested_at,
            count,
        )
        .ok_or(SegmentError::Corrupt {
            path,
            reason: "malformed ingested time column",
        })
    }

    /// Accumulates per-kind row counts by decoding only [`ColumnKind::Kinds`].
    pub(crate) fn decode_kind_counts(
        &mut self,
        out: &mut HashMap<u16, u64, FastBuildHasher>,
    ) -> Result<(), SegmentError> {
        let count = self.meta.event_count as usize;
        let constant = self.descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
        let path = self.reader.path.clone();
        let raw = self.ensure_col(ColumnKind::Kinds)?;
        if constant {
            if raw.len() != 4 {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "malformed constant kind column",
                });
            }
            let kid = u16::from_be_bytes([raw[0], raw[1]]);
            *out.entry(kid).or_insert(0) += u64::from(self.meta.event_count);
            return Ok(());
        }
        if raw.len() != count.saturating_mul(4) {
            return Err(SegmentError::Corrupt {
                path,
                reason: "truncated kinds column",
            });
        }
        for chunk in raw.chunks_exact(4) {
            let kid = u16::from_be_bytes([chunk[0], chunk[1]]);
            *out.entry(kid).or_insert(0) += 1;
        }
        Ok(())
    }

    /// Scans only [`ColumnKind::Origins`] and returns row indices whose origin equals `target`.
    pub(crate) fn scan_origins_for_target(
        &mut self,
        target: Origin,
    ) -> Result<Vec<usize>, SegmentError> {
        let flags = self.descs[ColumnKind::Origins as usize].flags;
        if flags & FLAG_SPARSE_EMPTY != 0 {
            return Ok(Vec::new());
        }
        let Some(target_nid) = self
            .reader
            .dicts
            .nodes
            .iter()
            .position(|node| *node == target.node)
            .and_then(|idx| u16::try_from(idx).ok())
        else {
            return Ok(Vec::new());
        };
        let count = self.meta.event_count as usize;
        let path = self.reader.path.clone();
        let raw = self.ensure_col(ColumnKind::Origins)?;
        let wanted_seq = target.sequence.get();
        let mut hits = Vec::new();
        if flags & FLAG_DELTA_ORIGINS != 0 {
            if raw.len() < 2 {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "malformed delta origins column",
                });
            }
            let nid = u16::from_be_bytes([raw[0], raw[1]]);
            if nid != target_nid {
                return Ok(Vec::new());
            }
            let mut seqs = vec![0u64; count];
            let used = store_simd::decode_zigzag_u64_delta_nonzero(&raw[2..], 0, &mut seqs)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed delta origins column",
                })?;
            if 2 + used != raw.len() {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "trailing bytes in delta origins column",
                });
            }
            for (row, &seq) in seqs.iter().enumerate() {
                if seq == wanted_seq {
                    hits.push(row);
                }
            }
            return Ok(hits);
        }
        let mut at = 0usize;
        for row in 0..count {
            let tag = *raw.get(at).ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "truncated origins column",
            })?;
            at += 1;
            match tag {
                0 => {}
                1 => {
                    let nid_bytes = take(raw, &mut at, 2).ok_or_else(|| SegmentError::Corrupt {
                        path: path.clone(),
                        reason: "truncated origin node id",
                    })?;
                    let nid = u16::from_be_bytes([nid_bytes[0], nid_bytes[1]]);
                    let oseq =
                        decode_uvarint(raw, &mut at).ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "malformed origin sequence",
                        })?;
                    if nid == target_nid && oseq == wanted_seq {
                        hits.push(row);
                    }
                }
                _ => {
                    return Err(SegmentError::Corrupt {
                        path,
                        reason: "invalid origin tag",
                    });
                }
            }
        }
        Ok(hits)
    }

    /// Decodes metadata columns for a single row without reading `Cuts`, `Text`, or `Rest`.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn decode_metadata_row(
        &mut self,
        row: usize,
    ) -> Result<Option<BlockMetadataRow>, SegmentError> {
        let count = self.meta.event_count as usize;
        if row >= count {
            return Ok(None);
        }
        let path = self.reader.path.clone();
        let meta = *self.meta;
        let stream = self
            .reader
            .dicts
            .streams
            .get_owned(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "invalid stream index",
            })?;

        let seq_flags = self.descs[ColumnKind::Sequences as usize].flags;
        let seq_raw = self.ensure_col(ColumnKind::Sequences)?;
        let sequences = decode_seq_col_bulk(seq_raw, seq_flags, &meta, count).ok_or_else(|| {
            SegmentError::Corrupt {
                path: path.clone(),
                reason: "malformed sequence column",
            }
        })?;
        let sequence = NonZeroU64::new(sequences[row])
            .map(Sequence::new)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "zero sequence in block",
            })?;

        let times_flags = self.descs[ColumnKind::Times as usize].flags;
        let times_raw = self.ensure_col(ColumnKind::Times)?;
        let times = decode_time_col_bulk(
            times_raw,
            times_flags,
            meta.earliest_at,
            meta.latest_at,
            count,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: path.clone(),
            reason: "malformed time column",
        })?;
        let at = Timestamp::from_millis(times[row]);

        let ing_flags = self.descs[ColumnKind::IngestedTimes as usize].flags;
        let ing_raw = self.ensure_col(ColumnKind::IngestedTimes)?;
        let ing_times = decode_time_col_bulk(
            ing_raw,
            ing_flags,
            meta.earliest_ingested_at,
            meta.latest_ingested_at,
            count,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: path.clone(),
            reason: "malformed ingested time column",
        })?;
        let ingested_at = Timestamp::from_millis(ing_times[row]);

        let kind_const = self.descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
        let kinds_raw = self.ensure_col(ColumnKind::Kinds)?;
        let (kind_idx, version) = if kind_const {
            if kinds_raw.len() != 4 {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "malformed constant kind column",
                });
            }
            (
                u16::from_be_bytes([kinds_raw[0], kinds_raw[1]]),
                u16::from_be_bytes([kinds_raw[2], kinds_raw[3]]),
            )
        } else {
            let base = row * 4;
            let slice = kinds_raw
                .get(base..base + 4)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "truncated kinds column",
                })?;
            (
                u16::from_be_bytes([slice[0], slice[1]]),
                u16::from_be_bytes([slice[2], slice[3]]),
            )
        };
        let kind = self
            .reader
            .dicts
            .kinds
            .get(usize::from(kind_idx))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "invalid kind id",
            })?
            .clone();

        let keys_empty = self.descs[ColumnKind::Keys as usize].flags & FLAG_SPARSE_EMPTY != 0;
        let key = if keys_empty {
            None
        } else {
            let keys_raw = self.ensure_col(ColumnKind::Keys)?;
            extract_single_key_at(keys_raw, row, &path)?
        };

        let orig_flags = self.descs[ColumnKind::Origins as usize].flags;
        let origin = if orig_flags & FLAG_SPARSE_EMPTY != 0 {
            None
        } else {
            let _ = self.ensure_col(ColumnKind::Origins)?;
            let orig_raw = self.scratch.as_ref().cols[ColumnKind::Origins as usize].as_slice();
            extract_single_origin_at(orig_raw, orig_flags, count, row, &self.reader.dicts, &path)?
        };

        let parent =
            if meta.has_parents {
                let parents_raw = self.ensure_col(ColumnKind::Parents)?;
                let parents =
                    decode_sparse_parents(parents_raw).ok_or_else(|| SegmentError::Corrupt {
                        path: path.clone(),
                        reason: "malformed parents column",
                    })?;
                let row_u16 = u16::try_from(row).ok();
                let mut found = None;
                if let Some(target_row) = row_u16 {
                    for (r, nid, pseq) in parents {
                        if r == target_row {
                            let node = *self.reader.dicts.nodes.get(usize::from(nid)).ok_or_else(
                                || SegmentError::Corrupt {
                                    path: path.clone(),
                                    reason: "invalid parent node id",
                                },
                            )?;
                            let sequence =
                                NonZeroU64::new(pseq).map(Sequence::new).ok_or_else(|| {
                                    SegmentError::Corrupt {
                                        path: path.clone(),
                                        reason: "zero parent sequence",
                                    }
                                })?;
                            found = Some(Origin { node, sequence });
                            break;
                        }
                    }
                }
                found
            } else {
                None
            };

        Ok(Some(BlockMetadataRow {
            sequence,
            source: stream.source,
            stream: stream.stream,
            kind,
            version,
            key,
            at,
            ingested_at,
            origin,
            parent,
        }))
    }

    /// Scans only `Keys`, `Sequences`, `Kinds`, and (on straddling blocks) `IngestedTimes`
    /// to resolve keyed rows (and optionally unkeyed rows) visible as of `as_of_ingested`
    /// without touching payload columns.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn scan_bitemporal_keys(
        &mut self,
        as_of_ingested: Option<Timestamp>,
        wanted_keys: Option<&HashSet<&[u8], FastBuildHasher>>,
        out: &mut Vec<BitemporalKeyRow>,
        mut unkeyed_out: Option<&mut Vec<(usize, Sequence)>>,
    ) -> Result<(), SegmentError> {
        if let Some(as_of) = as_of_ingested
            && self.meta.earliest_ingested_at > as_of
        {
            return Ok(());
        }
        let keys_empty = self.descs[ColumnKind::Keys as usize].flags & FLAG_SPARSE_EMPTY != 0;
        if keys_empty && unkeyed_out.is_none() {
            return Ok(());
        }
        let count = self.meta.event_count as usize;
        let path = self.reader.path.clone();
        let meta = *self.meta;
        let need_ingested = as_of_ingested.is_some_and(|t| meta.latest_ingested_at > t);

        if !keys_empty {
            let _ = self.ensure_col(ColumnKind::Keys)?;
            let _ = self.ensure_col(ColumnKind::Kinds)?;
        }
        let _ = self.ensure_col(ColumnKind::Sequences)?;
        if need_ingested {
            let _ = self.ensure_col(ColumnKind::IngestedTimes)?;
        }

        let scratch_ref = self.scratch.as_ref();
        let seq_raw = scratch_ref.cols[ColumnKind::Sequences as usize].as_slice();
        let seq_flags = self.descs[ColumnKind::Sequences as usize].flags;
        let sequences = decode_seq_col_bulk(seq_raw, seq_flags, &meta, count).ok_or_else(|| {
            SegmentError::Corrupt {
                path: path.clone(),
                reason: "malformed sequence column",
            }
        })?;

        let ing_times = if need_ingested {
            let ing_flags = self.descs[ColumnKind::IngestedTimes as usize].flags;
            let ing_raw = scratch_ref.cols[ColumnKind::IngestedTimes as usize].as_slice();
            Some(
                decode_time_col_bulk(
                    ing_raw,
                    ing_flags,
                    meta.earliest_ingested_at,
                    meta.latest_ingested_at,
                    count,
                )
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed ingested time column",
                })?,
            )
        } else {
            None
        };

        let as_of_ms = as_of_ingested.map(Timestamp::as_millis);
        if keys_empty {
            if let Some(unkeyed) = unkeyed_out.as_deref_mut() {
                for (row, &raw_seq) in sequences.iter().enumerate() {
                    if let (Some(limit_ms), Some(times)) = (as_of_ms, ing_times.as_ref())
                        && times[row] > limit_ms
                    {
                        continue;
                    }
                    let sequence =
                        NonZeroU64::new(raw_seq).map(Sequence::new).ok_or_else(|| {
                            SegmentError::Corrupt {
                                path: path.clone(),
                                reason: "zero sequence in block",
                            }
                        })?;
                    unkeyed.push((row, sequence));
                }
            }
            return Ok(());
        }

        let keys_raw = scratch_ref.cols[ColumnKind::Keys as usize].as_slice();
        let kinds_raw = scratch_ref.cols[ColumnKind::Kinds as usize].as_slice();
        let kind_const = self.descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
        let const_deleted = if kind_const {
            if kinds_raw.len() != 4 {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "malformed constant kind column",
                });
            }
            let kid = u16::from_be_bytes([kinds_raw[0], kinds_raw[1]]) as usize;
            self.reader
                .dicts
                .kinds
                .get(kid)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "invalid kind id",
                })?
                .is_tombstone()
        } else {
            if kinds_raw.len() != count.saturating_mul(4) {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "truncated kinds column",
                });
            }
            false
        };

        let mut at = 0usize;
        for (row, &raw_seq) in sequences.iter().enumerate() {
            let key_len = usize::try_from(decode_uvarint(keys_raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed keys column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "key length overflow",
            })?;
            if key_len == 0 {
                if let Some(unkeyed) = unkeyed_out.as_deref_mut() {
                    if let (Some(limit_ms), Some(times)) = (as_of_ms, ing_times.as_ref())
                        && times[row] > limit_ms
                    {
                        continue;
                    }
                    let sequence =
                        NonZeroU64::new(raw_seq).map(Sequence::new).ok_or_else(|| {
                            SegmentError::Corrupt {
                                path: path.clone(),
                                reason: "zero sequence in block",
                            }
                        })?;
                    unkeyed.push((row, sequence));
                }
                continue;
            }
            let slice = take(keys_raw, &mut at, key_len).ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "truncated key slice",
            })?;
            if let Some(filter) = wanted_keys
                && !filter.contains(slice)
            {
                continue;
            }
            if let (Some(limit_ms), Some(times)) = (as_of_ms, ing_times.as_ref())
                && times[row] > limit_ms
            {
                continue;
            }
            let key_str = std::str::from_utf8(slice).map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "non-utf8 key in block",
            })?;
            let key = Key::try_from(key_str).map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "invalid key in block",
            })?;
            let sequence = NonZeroU64::new(raw_seq).map(Sequence::new).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "zero sequence in block",
                }
            })?;
            let deleted =
                self.reader
                    .row_kind_is_deleted(kind_const, const_deleted, kinds_raw, row)?;
            out.push(BitemporalKeyRow {
                row,
                key,
                sequence,
                deleted,
            });
        }
        Ok(())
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
        let (earliest, latest) = match col {
            ColumnKind::Times => (self.meta.earliest_at, self.meta.latest_at),
            ColumnKind::IngestedTimes => {
                (self.meta.earliest_ingested_at, self.meta.latest_ingested_at)
            }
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
        let flags = self.descs[col as usize].flags;
        let path = self.reader.path.clone();
        let raw = self.ensure_col(col)?;
        let is_const = flags & FLAG_SPARSE_EMPTY != 0;
        let unsigned = flags & FLAG_TIMES_UNSIGNED_DELTA != 0;
        let gcd1000 = flags & FLAG_TIMES_GCD1000 != 0;
        if is_const {
            if !raw.is_empty() || earliest != latest || unsigned || gcd1000 {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "malformed time column",
                });
            }
            if since.is_some_and(|s| earliest < s) || until.is_some_and(|u| earliest > u) {
                rows.clear();
            }
            return Ok(());
        }
        if !unsigned && gcd1000 {
            return Err(SegmentError::Corrupt {
                path,
                reason: "malformed time column",
            });
        }
        let scale = if unsigned && gcd1000 { 1_000 } else { 1 };
        let mut buf = [0i64; 512];
        let mut prev = earliest.as_millis();
        let mut at = 0usize;
        let mut row_base = 0usize;
        let mut r_cursor = 0usize;
        let mut write = 0usize;
        let needed = last_row + 1;
        while row_base < needed {
            let chunk_len = (needed - row_base).min(buf.len());
            let used = store_simd::decode_uvarint_u64_delta_i64(
                &raw[at..],
                prev,
                scale,
                unsigned,
                &mut buf[..chunk_len],
            )
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "malformed time column",
            })?;
            at += used;
            prev = buf[chunk_len - 1];
            let chunk_end = row_base + chunk_len;
            while r_cursor < rows.len() && rows[r_cursor] < chunk_end {
                let row = rows[r_cursor];
                r_cursor += 1;
                if let Some(&ms) = buf.get(row.wrapping_sub(row_base)) {
                    let ts = Timestamp::from_millis(ms);
                    if since.is_none_or(|s| ts >= s) && until.is_none_or(|u| ts <= u) {
                        rows[write] = row;
                        write += 1;
                    }
                }
            }
            row_base = chunk_end;
        }
        rows.truncate(write);
        Ok(())
    }

    /// Returns `true` when this block may contain unshaped binary rows (`spans == 0 && total > 0`)
    /// stored solely in `Rest`, using only cached column descriptors with zero extra I/O.
    #[inline]
    pub(crate) const fn may_have_unshaped_rest_rows(&self, shapes_empty: bool) -> bool {
        self.descs[ColumnKind::Rest as usize].raw_len > 0
            && (shapes_empty
                || (self.descs[ColumnKind::Cuts as usize].flags
                    & (FLAG_CUTS_SINGLE_SPAN_TRANSPOSED | FLAG_CUTS_NO_UNSHAPED_REST))
                    == 0)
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

    /// Pre-filters `rows` by unpacking only `Cuts` and `Text` before loading the remaining columns.
    ///
    /// Preserves unshaped binary rows (`spans == 0 && total > 0`) whenever `needle_is_ascii` is
    /// `true` so raw-binary ASCII substring queries retain exact parity with full payload extraction.
    /// Returns `true` when every surviving row's extracted text spans were directly verified here,
    /// allowing callers to skip redundant shape extraction for text verification.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn filter_rows_by_text_cuts(
        &mut self,
        matcher: &TextMatcher,
        needle_is_ascii: bool,
        shapes_empty: bool,
        rows: &mut Vec<usize>,
        lower_scratch: &mut String,
    ) -> Result<bool, SegmentError> {
        if rows.is_empty() {
            return Ok(true);
        }
        let Some(&last_row) = rows.last() else {
            return Ok(true);
        };
        let count = self.meta.event_count as usize;
        if last_row >= count {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "row index out of block bounds",
            });
        }
        let _ = self.ensure_col(ColumnKind::Text)?;
        let _ = self.ensure_col(ColumnKind::Cuts)?;
        let scratch_ref = self.scratch.as_ref();
        let cuts_col = scratch_ref.cols[ColumnKind::Cuts as usize].as_slice();
        let text_col = scratch_ref.cols[ColumnKind::Text as usize].as_slice();
        let path = &self.reader.path;
        let fixed_len = matcher.byte_len();
        let mut next_hit_abs = if fixed_len.is_some() {
            matcher.find_byte_offset(text_col).unwrap_or(usize::MAX)
        } else {
            0
        };
        let transposed =
            self.descs[ColumnKind::Cuts as usize].flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0;
        if transposed {
            let decoded =
                decode_transposed_cuts(cuts_col, count).ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed transposed cuts column",
                })?;
            let mut txt_at = 0usize;
            let mut r_cursor = 0usize;
            let mut write = 0usize;
            let mut all_spans_verified = true;
            for row in 0..=last_row {
                let gap = decoded.gaps[row] as usize;
                let tlen = decoded.tlens[row] as usize;
                let tail = decoded.tails[row] as usize;
                let _total = gap
                    .checked_add(tlen)
                    .and_then(|v| v.checked_add(tail))
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: path.clone(),
                        reason: "transposed cuts length overflow",
                    })?;
                let span_start = txt_at;
                let span_end =
                    span_start
                        .checked_add(tlen)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "text column offset overflow",
                        })?;
                let span_slice =
                    text_col
                        .get(span_start..span_end)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "truncated text column",
                        })?;
                txt_at = span_end;
                if r_cursor >= rows.len() || rows[r_cursor] != row {
                    continue;
                }
                r_cursor += 1;
                let row_hit = if let Some(nlen) = fixed_len {
                    if tlen < nlen {
                        false
                    } else {
                        if next_hit_abs < span_start {
                            next_hit_abs = matcher
                                .find_byte_offset(&text_col[span_start..])
                                .map_or(usize::MAX, |rel| span_start + rel);
                        }
                        next_hit_abs.saturating_add(nlen) <= span_end
                    }
                } else {
                    matcher.matches_bytes(span_slice, lower_scratch)
                };
                if row_hit {
                    let row_separated = gap > 0 || tail > 0;
                    if !row_separated && !shapes_empty {
                        all_spans_verified = false;
                    }
                    rows[write] = row;
                    write += 1;
                }
            }
            rows.truncate(write);
            return Ok(all_spans_verified);
        }

        let cuts_no_unshaped =
            self.descs[ColumnKind::Cuts as usize].flags & FLAG_CUTS_NO_UNSHAPED_REST != 0;
        let mut c_at = 0usize;
        let mut txt_at = 0usize;
        let mut r_cursor = 0usize;
        let mut write = 0usize;
        let mut all_spans_verified = true;

        for row in 0..=last_row {
            let total = usize::try_from(decode_uvarint(cuts_col, &mut c_at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed cuts column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "cuts total length overflow",
            })?;
            let spans = usize::try_from(decode_uvarint(cuts_col, &mut c_at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed cuts column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: path.clone(),
                reason: "cuts span count overflow",
            })?;

            let wanted = r_cursor < rows.len() && rows[r_cursor] == row;
            if !wanted {
                for _ in 0..spans {
                    let _gap = decode_uvarint(cuts_col, &mut c_at).ok_or_else(|| {
                        SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "malformed cuts column",
                        }
                    })?;
                    let tlen =
                        usize::try_from(decode_uvarint(cuts_col, &mut c_at).ok_or_else(|| {
                            SegmentError::Corrupt {
                                path: path.clone(),
                                reason: "malformed cuts column",
                            }
                        })?)
                        .map_err(|_| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "cuts span length overflow",
                        })?;
                    txt_at = txt_at
                        .checked_add(tlen)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "text column offset overflow",
                        })?;
                    if txt_at > text_col.len() {
                        return Err(SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "truncated text column",
                        });
                    }
                }
                continue;
            }

            r_cursor += 1;
            if spans == 0 {
                if total > 0 && needle_is_ascii && (shapes_empty || !cuts_no_unshaped) {
                    rows[write] = row;
                    write += 1;
                    all_spans_verified = false;
                }
                continue;
            }

            let mut row_hit = false;
            let mut row_separated = false;
            for _ in 0..spans {
                let gap =
                    decode_uvarint(cuts_col, &mut c_at).ok_or_else(|| SegmentError::Corrupt {
                        path: path.clone(),
                        reason: "malformed cuts column",
                    })?;
                let tlen =
                    usize::try_from(decode_uvarint(cuts_col, &mut c_at).ok_or_else(|| {
                        SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "malformed cuts column",
                        }
                    })?)
                    .map_err(|_| SegmentError::Corrupt {
                        path: path.clone(),
                        reason: "cuts span length overflow",
                    })?;
                if gap > 0 || tlen < total {
                    row_separated = true;
                }
                let span_start = txt_at;
                let span_end =
                    span_start
                        .checked_add(tlen)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "text column offset overflow",
                        })?;
                let span_slice =
                    text_col
                        .get(span_start..span_end)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "truncated text column",
                        })?;
                txt_at = span_end;
                if row_hit {
                    continue;
                }
                if let Some(nlen) = fixed_len {
                    if tlen < nlen {
                        continue;
                    }
                    if next_hit_abs < span_start {
                        next_hit_abs = matcher
                            .find_byte_offset(&text_col[span_start..])
                            .map_or(usize::MAX, |rel| span_start + rel);
                    }
                    if next_hit_abs.saturating_add(nlen) <= span_end {
                        row_hit = true;
                    }
                } else if matcher.matches_bytes(span_slice, lower_scratch) {
                    row_hit = true;
                }
            }
            if row_hit {
                if !row_separated && !shapes_empty {
                    all_spans_verified = false;
                }
                rows[write] = row;
                write += 1;
            }
        }
        rows.truncate(write);
        Ok(all_spans_verified)
    }

    pub(crate) fn scan_key_rows(
        &mut self,
        wanted: &Key,
        out: &mut Vec<usize>,
    ) -> Result<(), SegmentError> {
        out.clear();
        let path = self.reader.path.clone();
        let count = self.meta.event_count as usize;
        let keys_empty = self.descs[ColumnKind::Keys as usize].flags & FLAG_SPARSE_EMPTY != 0;
        let target = wanted.as_ref().as_bytes();
        let raw = self.ensure_col(ColumnKind::Keys)?;
        if keys_empty {
            if !raw.is_empty() {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "non-empty sparse keys column",
                });
            }
            return Ok(());
        }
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
        let path = self.reader.path.clone();
        let count = self.meta.event_count as usize;
        let keys_empty = self.descs[ColumnKind::Keys as usize].flags & FLAG_SPARSE_EMPTY != 0;
        let raw = self.ensure_col(ColumnKind::Keys)?;
        if keys_empty {
            if !raw.is_empty() {
                return Err(SegmentError::Corrupt {
                    path,
                    reason: "non-empty sparse keys column",
                });
            }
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
        let meta = *self.meta;
        let seq_flags = self.descs[ColumnKind::Sequences as usize].flags;
        let raw = self.ensure_col(ColumnKind::Sequences)?;
        let mut seq_cursor =
            SeqColCursor::new(raw, seq_flags, &meta).ok_or_else(|| SegmentError::Corrupt {
                path: path.clone(),
                reason: "malformed sequence column",
            })?;
        let mut best: Vec<Option<(Sequence, Option<usize>)>> = min_seqs
            .iter()
            .map(|opt| opt.map(|seq| (seq, None)))
            .collect();
        if seq_cursor.is_unit_stride() {
            for &(row, slot) in candidates {
                let raw_seq =
                    seq_cursor
                        .at_row_unit_stride(row)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.clone(),
                            reason: "sequence overflow in block",
                        })?;
                let nz = NonZeroU64::new(raw_seq).ok_or_else(|| SegmentError::Corrupt {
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
        } else {
            let mut c_cursor = 0usize;
            for row in 0..=last_row {
                let raw_seq = seq_cursor.next().ok_or_else(|| SegmentError::Corrupt {
                    path: path.clone(),
                    reason: "malformed sequence column",
                })?;
                if c_cursor < candidates.len() && candidates[c_cursor].0 == row {
                    let slot = candidates[c_cursor].1;
                    c_cursor += 1;
                    let nz = NonZeroU64::new(raw_seq).ok_or_else(|| SegmentError::Corrupt {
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
        let Some(&last_row) = wanted_rows.last() else {
            return Ok(());
        };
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
        self.load_cols_for_last_row(last_row)?;
        let stream = self
            .reader
            .dicts
            .streams
            .get_owned(self.meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(
            self.meta,
            &self.descs,
            &stream,
            &self.reader.dicts,
            &self.scratch.as_ref().cols,
            RowSelection::Sparse(wanted_rows),
            out,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.reader.path.clone(),
            reason: "malformed column data",
        })
    }

    pub(crate) fn decode_row_range(
        &mut self,
        start_row: usize,
        end_row: usize,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), SegmentError> {
        let count = self.meta.event_count as usize;
        if start_row > end_row || end_row > count {
            return Err(SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid row range",
            });
        }
        if start_row == end_row {
            return Ok(());
        }
        self.load_cols_for_last_row(end_row - 1)?;
        let stream = self
            .reader
            .dicts
            .streams
            .get_owned(self.meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(
            self.meta,
            &self.descs,
            &stream,
            &self.reader.dicts,
            &self.scratch.as_ref().cols,
            RowSelection::Range {
                start: start_row,
                end: end_row,
            },
            out,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.reader.path.clone(),
            reason: "malformed column data",
        })
    }

    pub(crate) fn into_cached_block(mut self) -> Result<CachedBlock, SegmentError> {
        self.load_remaining_cols()?;
        let stream = self
            .reader
            .dicts
            .streams
            .get_owned(self.meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_columns_to_soa(
            self.meta,
            &self.descs,
            &stream,
            &self.reader.dicts,
            &mut self.scratch.as_mut().cols,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.reader.path.clone(),
            reason: "malformed column data",
        })
    }

    fn load_remaining_cols(&mut self) -> Result<(), SegmentError> {
        let header_len = self.header_len;
        let verify_col_crcs = self.whole_block_crc.is_none();
        match std::mem::replace(&mut self.prefetch, RawPrefetch::None) {
            RawPrefetch::Full(len) => {
                let scratch = self.scratch.as_mut();
                let body = &scratch.raw_block[header_len..len];
                unpack_remaining_cols_from_body(
                    self.reader,
                    &self.descs,
                    body,
                    verify_col_crcs,
                    &mut scratch.cols,
                    &mut scratch.loaded_mask,
                )?;
            }
            RawPrefetch::SharedFull { buf, range } => {
                let scratch = self.scratch.as_mut();
                let body = &buf[range.start + header_len..range.end];
                unpack_remaining_cols_from_body(
                    self.reader,
                    &self.descs,
                    body,
                    verify_col_crcs,
                    &mut scratch.cols,
                    &mut scratch.loaded_mask,
                )?;
            }
            RawPrefetch::Prefix(len) => {
                {
                    let scratch = self.scratch.as_mut();
                    let body = &scratch.raw_block[header_len..len];
                    for idx in 0..COLUMN_COUNT {
                        let bit = 1u16 << idx;
                        if (scratch.loaded_mask & bit) != 0 {
                            continue;
                        }
                        let desc = self.descs[idx];
                        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                            scratch.cols[idx].clear();
                            scratch.loaded_mask |= bit;
                            continue;
                        }
                        let start = desc.rel_offset as usize;
                        let Some(end) = start.checked_add(desc.packed_len as usize) else {
                            continue;
                        };
                        let Some(packed) = body.get(start..end) else {
                            continue;
                        };
                        if verify_col_crcs && crc32c::crc32c(packed) != desc.crc32c {
                            return Err(SegmentError::Corrupt {
                                path: self.reader.path.clone(),
                                reason: "column checksum mismatch",
                            });
                        }
                        let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
                            self.reader.rest_decoder_dict()?
                        } else {
                            None
                        };
                        unpack_column_into(
                            desc.codec,
                            desc.flags,
                            packed,
                            desc.raw_len as usize,
                            &self.reader.codecs,
                            dict,
                            &mut scratch.cols[idx],
                        )?;
                        scratch.loaded_mask |= bit;
                    }
                }
                self.load_remaining_cols_coalesced()?;
            }
            RawPrefetch::None => {
                self.load_remaining_cols_coalesced()?;
            }
        }
        Ok(())
    }

    fn load_remaining_cols_coalesced(&mut self) -> Result<(), SegmentError> {
        let pending = self.collect_pending_cols()?;
        if pending.is_empty() {
            return Ok(());
        }
        let body_base = self
            .meta
            .file_offset
            .checked_add(self.header_len as u64)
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
            let mut col_checks = Vec::with_capacity(j - i);
            for &(idx, start, end) in &pending[i..j] {
                let rel_s =
                    usize::try_from(start - group_start).map_err(|_| SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    })?;
                let rel_e =
                    usize::try_from(end - group_start).map_err(|_| SegmentError::Corrupt {
                        path: self.reader.path.clone(),
                        reason: "column slice out of bounds",
                    })?;
                col_checks.push((rel_s, rel_e, self.descs[idx].crc32c));
            }
            buf.resize(span_len, 0);
            if let Err(err) =
                self.reader
                    .source
                    .read_exact_at_checked(read_offset, &mut buf, move |bytes| {
                        col_checks.iter().all(|&(rel_s, rel_e, expected_crc)| {
                            bytes
                                .get(rel_s..rel_e)
                                .is_some_and(|slice| crc32c::crc32c(slice) == expected_crc)
                        })
                    })
            {
                if err.kind() == io::ErrorKind::InvalidData {
                    self.reader.source.invalidate_range_cache(
                        self.meta.file_offset,
                        u32::try_from(self.header_len).unwrap_or(0),
                    );
                }
                return Err(SegmentError::Io(err));
            }
            self.unpack_coalesced_col_group(&pending[i..j], group_start, &buf)?;
            i = j;
        }
        Ok(())
    }

    fn collect_pending_cols(&mut self) -> Result<Vec<(usize, u64, u64)>, SegmentError> {
        let body_len = u64::from(self.meta.block_len)
            .checked_sub(self.header_len as u64)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.reader.path.clone(),
                reason: "block shorter than header",
            })?;
        let mut pending: Vec<(usize, u64, u64)> = Vec::with_capacity(COLUMN_COUNT);
        let scratch = self.scratch.as_mut();
        for idx in 0..COLUMN_COUNT {
            let bit = 1u16 << idx;
            if (scratch.loaded_mask & bit) != 0 {
                continue;
            }
            let desc = self.descs[idx];
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                scratch.cols[idx].clear();
                scratch.loaded_mask |= bit;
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
        let scratch = self.scratch.as_mut();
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
            let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
                self.reader.rest_decoder_dict()?
            } else {
                None
            };
            unpack_column_into(
                desc.codec,
                desc.flags,
                packed,
                desc.raw_len as usize,
                &self.reader.codecs,
                dict,
                &mut scratch.cols[idx],
            )?;
            scratch.loaded_mask |= 1u16 << idx;
        }
        Ok(())
    }
}

fn read_col_from_disk_into(
    reader: &SegmentReader,
    meta: &BlockMeta,
    header_len: usize,
    desc: ColumnDesc,
    out: &mut Vec<u8>,
) -> Result<(), SegmentError> {
    read_col_prefix_from_disk_into(reader, meta, header_len, desc, desc.raw_len as usize, out)
}

fn read_col_prefix_from_disk_into(
    reader: &SegmentReader,
    meta: &BlockMeta,
    header_len: usize,
    desc: ColumnDesc,
    prefix_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), SegmentError> {
    let body_len = u64::from(meta.block_len)
        .checked_sub(header_len as u64)
        .ok_or_else(|| SegmentError::Corrupt {
            path: reader.path.clone(),
            reason: "block shorter than header",
        })?;
    let end = u64::from(desc.rel_offset)
        .checked_add(u64::from(desc.packed_len))
        .ok_or_else(|| SegmentError::Corrupt {
            path: reader.path.clone(),
            reason: "column slice out of bounds",
        })?;
    if end > body_len || (desc.packed_len as usize) > MAX_COLUMN_RAW_BYTES {
        return Err(SegmentError::Corrupt {
            path: reader.path.clone(),
            reason: "column slice out of bounds",
        });
    }
    let col_offset = meta
        .file_offset
        .checked_add(header_len as u64)
        .and_then(|base| base.checked_add(u64::from(desc.rel_offset)))
        .ok_or_else(|| SegmentError::Corrupt {
            path: reader.path.clone(),
            reason: "column offset overflow",
        })?;
    let mut packed = vec![0u8; desc.packed_len as usize];
    if let Err(err) = reader
        .source
        .read_exact_at(col_offset, &mut packed, Some(desc.crc32c))
    {
        if err.kind() == io::ErrorKind::InvalidData {
            reader
                .source
                .invalidate_range_cache(meta.file_offset, u32::try_from(header_len).unwrap_or(0));
        }
        return Err(SegmentError::Io(err));
    }
    if crc32c::crc32c(&packed) != desc.crc32c {
        reader
            .source
            .invalidate_range_cache(meta.file_offset, u32::try_from(header_len).unwrap_or(0));
        return Err(SegmentError::Corrupt {
            path: reader.path.clone(),
            reason: "column checksum mismatch",
        });
    }
    let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
        reader.rest_decoder_dict()?
    } else {
        None
    };
    unpack_column_prefix_into(
        desc.codec,
        desc.flags,
        &packed,
        desc.raw_len as usize,
        prefix_len,
        &reader.codecs,
        dict,
        out,
    )
}

fn unpack_remaining_cols_from_body(
    reader: &SegmentReader,
    descs: &[ColumnDesc; COLUMN_COUNT],
    body: &[u8],
    verify_col_crcs: bool,
    cols: &mut [Vec<u8>; COLUMN_COUNT],
    loaded_mask: &mut u16,
) -> Result<(), SegmentError> {
    for idx in 0..COLUMN_COUNT {
        let bit = 1u16 << idx;
        if (*loaded_mask & bit) != 0 {
            continue;
        }
        let desc = descs[idx];
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            cols[idx].clear();
            *loaded_mask |= bit;
            continue;
        }
        let start = desc.rel_offset as usize;
        let end =
            start
                .checked_add(desc.packed_len as usize)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: reader.path.clone(),
                    reason: "column slice out of bounds",
                })?;
        let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
            path: reader.path.clone(),
            reason: "column slice out of bounds",
        })?;
        if verify_col_crcs && crc32c::crc32c(packed) != desc.crc32c {
            return Err(SegmentError::Corrupt {
                path: reader.path.clone(),
                reason: "column checksum mismatch",
            });
        }
        let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
            reader.rest_decoder_dict()?
        } else {
            None
        };
        unpack_column_into(
            desc.codec,
            desc.flags,
            packed,
            desc.raw_len as usize,
            &reader.codecs,
            dict,
            &mut cols[idx],
        )?;
        *loaded_mask |= bit;
    }
    Ok(())
}

impl SegmentReader {
    pub fn open(path: &Path, codecs: Arc<Codecs>) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Self::open_source_with_size(path, SegmentSource::Local(file), len, codecs, true)
    }

    pub fn open_with_size(
        path: &Path,
        size_bytes: u64,
        codecs: Arc<Codecs>,
    ) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        Self::open_source_with_size(path, SegmentSource::Local(file), size_bytes, codecs, true)
    }

    pub(crate) fn open_pooled_with_size(
        path: &Path,
        size_bytes: u64,
        codecs: Arc<Codecs>,
        pool: Arc<SegmentFilePool>,
        pool_key: u64,
        lease: SegmentLease,
    ) -> Result<Self, SegmentError> {
        let pool_clone = Arc::clone(&pool);
        let source = SegmentSource::PooledLocal {
            pool,
            pool_key,
            path: path.to_path_buf(),
            _lease: Some(lease),
        };
        let result = Self::open_source_with_size(path, source, size_bytes, codecs, true);
        if result.is_err() {
            pool_clone.remove(pool_key);
        }
        result
    }

    /// Opens a local segment for compaction with streaming page reads (no retained block-meta page cache).
    pub(crate) fn open_for_compaction(
        path: &Path,
        size_bytes: u64,
        codecs: Arc<Codecs>,
    ) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        Self::open_source_with_size(path, SegmentSource::Local(file), size_bytes, codecs, false)
    }

    /// Opens an immutable remote segment backed by verified range reads over [`DistributedStorage`].
    #[cfg(feature = "mesh")]
    pub(crate) fn open_remote(
        key: ObjectKey,
        size_bytes: u64,
        storage: Arc<DistributedStorage>,
        runtime: tokio::runtime::Handle,
        codecs: Arc<Codecs>,
        fetch_sem: Option<Arc<tokio::sync::Semaphore>>,
    ) -> Result<Self, SegmentError> {
        let path = PathBuf::from(key.as_str());
        let source = SegmentSource::Remote {
            key,
            size: size_bytes,
            storage,
            runtime,
            fetch_sem,
        };
        Self::open_source_with_size(&path, source, size_bytes, codecs, true)
    }

    pub(crate) const fn is_local(&self) -> bool {
        matches!(
            self.source,
            SegmentSource::Local(_) | SegmentSource::PooledLocal { .. }
        )
    }

    fn open_source_with_size(
        path: &Path,
        source: SegmentSource,
        len: u64,
        codecs: Arc<Codecs>,
        cache_pages: bool,
    ) -> Result<Self, SegmentError> {
        if len < (SEGMENT_MAGIC.len() + TRAILER_BYTES) as u64 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "segment file is too short",
            });
        }
        let tail_read = len.min(TAIL_READ_BYTES);
        let tail_start = len - tail_read;
        let mut tail_buf = vec![0u8; tail_read as usize];
        source.read_exact_at_checked(tail_start, &mut tail_buf, move |bytes| {
            validate_trailer_bytes(bytes, len, tail_start)
        })?;
        let trailer = verify_segment_magic(path, tail_start, &tail_buf)?;
        let dir_ref = SectionRef {
            offset: u64::from_be_bytes(trailer[0..8].try_into().unwrap_or([0; 8])),
            len: u32::from_be_bytes(trailer[8..12].try_into().unwrap_or([0; 4])),
            crc32c: u32::from_be_bytes(trailer[12..16].try_into().unwrap_or([0; 4])),
        };
        let trailer_flags = u32::from_be_bytes(trailer[20..24].try_into().unwrap_or([0; 4]));
        let dir_bytes = read_section_cow_from_tail(&source, path, dir_ref, tail_start, &tail_buf)?;
        let dir = decode_directory(&dir_bytes, dir_ref.offset, trailer_flags).ok_or_else(|| {
            SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed top-level directory",
            }
        })?;
        if !validate_directory_sections(&dir, len) {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "directory section out of file bounds",
            });
        }
        let dicts_bytes =
            read_section_cow_from_tail(&source, path, dir.dicts, tail_start, &tail_buf)?;
        let dicts_raw: Cow<'_, [u8]> = if (dir.trailer_flags & TRAILER_FLAG_COMPRESSED_META) != 0 {
            let decompressed =
                decompress_section(&dicts_bytes).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "malformed compressed segment dictionaries",
                })?;
            Cow::Owned(decompressed)
        } else {
            dicts_bytes
        };
        let dicts = if (dir.trailer_flags & TRAILER_FLAG_COLUMNAR_META) != 0 {
            decode_dicts_compact(&dicts_raw)
        } else {
            decode_dicts(&dicts_raw)
        }
        .ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed segment dictionaries",
        })?;

        let max_expected_blocks = dir.pages.len().saturating_mul(PAGE_BLOCKS);
        if (dir.block_count as usize) > max_expected_blocks {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block_count exceeds directory pages",
            });
        }
        validate_directory_topk_against_dicts(path, &dir, &dicts)?;
        let pages_cache: Box<[OnceLock<Box<[BlockMeta]>>]> = if cache_pages {
            (0..dir.pages.len())
                .map(|_| OnceLock::new())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        } else {
            Box::default()
        };

        let reader = Self {
            path: path.to_path_buf(),
            source,
            dir,
            dicts,
            codecs,
            cache_pages,
            filter: OnceLock::new(),
            hot_index_dirs: OnceLock::new(),
            pages_cache,
            stream_page_cache: Mutex::new(None),
            fts_dir: OnceLock::new(),
            senders_dir: OnceLock::new(),
            parents_dir: OnceLock::new(),
            seq_map_dir: OnceLock::new(),
            ingested_dir: OnceLock::new(),
            rest_dict: OnceLock::new(),
        };
        reader.populate_hot_index_dirs_from_tail(tail_start, &tail_buf)?;
        Ok(reader)
    }

    pub const fn event_count(&self) -> u64 {
        self.dir.event_count
    }

    pub(crate) fn kind_counts(&self) -> Option<&[u64]> {
        if !self.dir.kind_counts.is_empty() && self.dir.kind_counts.len() == self.dicts.kinds.len()
        {
            Some(&self.dir.kind_counts)
        } else {
            None
        }
    }

    pub(crate) fn hour_counts(&self) -> Option<&[(i64, u64)]> {
        if self.dir.hour_counts.is_empty() {
            None
        } else {
            Some(&self.dir.hour_counts)
        }
    }

    #[allow(dead_code)]
    pub(crate) fn top_streams(&self) -> Option<(&[(u32, u64)], u64)> {
        self.dir
            .has_stream_topk
            .then_some((&self.dir.top_streams, self.dir.stream_tail_max))
    }

    #[allow(dead_code)]
    pub(crate) fn top_senders(&self) -> Option<(&[(i64, u64)], u64)> {
        self.dir
            .has_sender_topk
            .then_some((&self.dir.top_senders, self.dir.sender_tail_max))
    }

    #[inline]
    pub(super) const fn has_rest_dict(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_REST_DICT) != 0 && self.dir.rest_dict.len > 0
    }

    fn rest_decoder_dict(
        &self,
    ) -> Result<Option<&zstd::dict::DecoderDictionary<'static>>, SegmentError> {
        if !self.has_rest_dict() {
            return Ok(None);
        }
        if let Some(cached) = self.rest_dict.get() {
            return Ok(cached.as_deref());
        }
        let packed = self.source.read_section(&self.path, self.dir.rest_dict)?;
        let raw = decompress_section(&packed).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "corrupt segment dictionary",
        })?;
        let dict = Arc::new(zstd::dict::DecoderDictionary::copy(&raw));
        let _ = self.rest_dict.set(Some(dict));
        Ok(self.rest_dict.get().and_then(|opt| opt.as_deref()))
    }

    pub const fn block_count(&self) -> u32 {
        self.dir.block_count
    }

    pub(super) const fn page_count(&self) -> usize {
        self.dir.pages.len()
    }

    /// Returns a conservative in-memory footprint estimate for this reader, including lazy metadata.
    pub(crate) fn approx_bytes(&self) -> usize {
        let dir_pages = self.dir.pages.len() * std::mem::size_of::<IndexPageRef>();
        let kind_counts_bytes = self.dir.kind_counts.len() * std::mem::size_of::<u64>();
        let hour_counts_bytes = self.dir.hour_counts.len() * std::mem::size_of::<(i64, u64)>();
        let top_streams_bytes = self.dir.top_streams.len() * std::mem::size_of::<(u32, u64)>();
        let top_senders_bytes = self.dir.top_senders.len() * std::mem::size_of::<(i64, u64)>();
        let rest_dict_bytes = if self.has_rest_dict() {
            REST_DECODER_DICT_APPROX_BYTES
        } else {
            0
        };
        let filter_bytes = self.filter.get().map_or(0, |filter| {
            filter.fts.encoded_len()
                + filter.senders.encoded_len()
                + filter.parents.encoded_len()
                + if filter.ingested_bloom.is_some() {
                    Bloom4096::BYTE_LEN
                } else {
                    0
                }
        });
        let total_blocks = self.dir.block_count as usize;
        let pages_cache_bytes = if self.cache_pages {
            let mut loaded_meta_blocks = 0usize;
            let mut initialized_block_metas = 0usize;
            for page in self.pages_cache.iter().filter_map(OnceLock::get) {
                loaded_meta_blocks = loaded_meta_blocks.saturating_add(page.len());
                initialized_block_metas = initialized_block_metas
                    .saturating_add(page.len().saturating_mul(std::mem::size_of::<BlockMeta>()));
            }
            let unloaded_meta_blocks = total_blocks.saturating_sub(loaded_meta_blocks);
            self.pages_cache
                .len()
                .saturating_mul(std::mem::size_of::<OnceLock<Box<[BlockMeta]>>>())
                .saturating_add(initialized_block_metas)
                .saturating_add(
                    unloaded_meta_blocks.saturating_mul(UNLOADED_BLOCK_META_APPROX_BYTES),
                )
        } else {
            0
        };
        std::mem::size_of::<Self>()
            .saturating_add(self.path.capacity())
            .saturating_add(dir_pages)
            .saturating_add(kind_counts_bytes)
            .saturating_add(hour_counts_bytes)
            .saturating_add(top_streams_bytes)
            .saturating_add(top_senders_bytes)
            .saturating_add(rest_dict_bytes)
            .saturating_add(filter_bytes)
            .saturating_add(
                self.hot_index_dirs
                    .get()
                    .map_or(0, HotIndexDirs::approx_bytes),
            )
            .saturating_add(dicts_bytes(&self.dicts))
            .saturating_add(pages_cache_bytes)
            .saturating_add(posting_dir_approx_bytes(self.dir.fts, &self.fts_dir))
            .saturating_add(posting_dir_approx_bytes(
                self.dir.senders,
                &self.senders_dir,
            ))
            .saturating_add(posting_dir_approx_bytes(
                self.dir.parents,
                &self.parents_dir,
            ))
            .saturating_add(posting_dir_approx_bytes(
                self.dir.seq_map,
                &self.seq_map_dir,
            ))
            .saturating_add(ingested_dir_approx_bytes(
                self.dir.ingested_index,
                &self.ingested_dir,
            ))
    }

    #[cfg(test)]
    pub(super) fn read_raw_overlays_section(&self) -> Result<Vec<u8>, SegmentError> {
        self.source.read_section(&self.path, self.dir.overlays)
    }

    #[cfg(test)]
    pub(super) fn corrupt_first_page_block_range(&mut self, first_block: u32, last_block: u32) {
        self.dir.pages[0].first_block = first_block;
        self.dir.pages[0].last_block = last_block;
    }

    #[cfg(test)]
    pub(super) fn has_inline_fts_dir(&self) -> bool {
        self.fts_dir
            .get()
            .is_some_and(|cached| cached.inline.is_some())
    }

    #[cfg(test)]
    pub(super) fn has_inline_ingested_dir(&self) -> bool {
        self.ingested_dir
            .get()
            .is_some_and(|cached| cached.inline.is_some())
    }

    #[cfg(test)]
    pub(super) fn has_hot_index_dirs_loaded(&self) -> bool {
        self.hot_index_dirs.get().is_some()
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

    #[inline]
    pub(crate) const fn has_overlays(&self) -> bool {
        self.dir.overlays.len > 0
    }

    #[inline]
    pub(crate) const fn has_adaptive_key_filters(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_ADAPTIVE_KEY_FILTERS) != 0
    }

    #[inline]
    pub(crate) const fn has_detached_filter(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_DETACHED_FILTER) != 0
    }

    #[inline]
    pub(crate) const fn has_blocked_bloom2(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_BLOCKED_BLOOM2) != 0
    }

    #[inline]
    pub(crate) const fn has_compact_blocks(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_COMPACT_BLOCKS) != 0
    }

    #[inline]
    pub(crate) const fn has_columnar_meta(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_COLUMNAR_META) != 0
    }

    #[inline]
    pub(crate) const fn has_canonical_posting_keys(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_CANONICAL_POSTING_KEYS) != 0
    }

    fn populate_hot_index_dirs_from_tail(
        &self,
        tail_start: u64,
        tail_buf: &[u8],
    ) -> Result<(), SegmentError> {
        if !self.has_detached_filter() {
            return Ok(());
        }
        if self.dir.index_dirs.len == 0 {
            let _ = self.hot_index_dirs.set(HotIndexDirs::empty());
            return Ok(());
        }
        let Some(idx_slice) = slice_in_tail(self.dir.index_dirs, tail_start, tail_buf) else {
            return Ok(());
        };
        if crc32c::crc32c(idx_slice) != self.dir.index_dirs.crc32c {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "hot index directories checksum mismatch",
            });
        }
        let decoded = decode_hot_index_dirs_section(&self.path, self.dir.trailer_flags, idx_slice)?;
        let _ = self.hot_index_dirs.set(decoded);
        let Some(hot) = self.hot_index_dirs.get() else {
            return Ok(());
        };
        for (slot, section, cell) in [
            (
                PostingSectionKind::Fts as usize,
                self.dir.fts,
                &self.fts_dir,
            ),
            (
                PostingSectionKind::Senders as usize,
                self.dir.senders,
                &self.senders_dir,
            ),
            (
                PostingSectionKind::Parents as usize,
                self.dir.parents,
                &self.parents_dir,
            ),
            (
                PostingSectionKind::SeqMap as usize,
                self.dir.seq_map,
                &self.seq_map_dir,
            ),
        ] {
            if section.len > 0
                && let Some(body_slice) = slice_in_tail(section, tail_start, tail_buf)
                && crc32c::crc32c(body_slice) == section.crc32c
                && let Ok(parsed) =
                    parse_detached_posting_dir(&self.path, hot.slice(slot), section.len)
            {
                let _ = cell.set(CachedPostingDir {
                    dir: parsed,
                    inline: Some(body_slice.into()),
                });
            }
        }
        if self.dir.ingested_index.len > 0
            && let Some(body_slice) = slice_in_tail(self.dir.ingested_index, tail_start, tail_buf)
            && crc32c::crc32c(body_slice) == self.dir.ingested_index.crc32c
            && let Ok(parsed) = parse_detached_ingested_dir(
                &self.path,
                hot.slice(HOT_INDEX_DIR_INGESTED),
                self.dir.ingested_index.len,
            )
        {
            let _ = self.ingested_dir.set(CachedIngestedDir {
                dir: parsed,
                inline: Some(body_slice.into()),
            });
        }
        Ok(())
    }

    fn ensure_hot_index_dirs(&self) -> Result<&HotIndexDirs, SegmentError> {
        if let Some(hot) = self.hot_index_dirs.get() {
            return Ok(hot);
        }
        let decoded = if self.dir.index_dirs.len == 0 {
            HotIndexDirs::empty()
        } else {
            let bytes = self.source.read_section(&self.path, self.dir.index_dirs)?;
            decode_hot_index_dirs_section(&self.path, self.dir.trailer_flags, &bytes)?
        };
        let _ = self.hot_index_dirs.set(decoded);
        self.hot_index_dirs
            .get()
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "hot index directories unavailable",
            })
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

    pub fn streams(&self) -> Vec<StreamId> {
        self.dicts.streams.to_vec()
    }

    pub fn stream_at(&self, stream_idx: u32) -> Option<StreamId> {
        self.dicts.streams.get_owned(stream_idx as usize)
    }

    #[inline]
    pub(crate) const fn stream_table(&self) -> &StreamTable {
        &self.dicts.streams
    }

    #[inline]
    pub(crate) fn stream_count(&self) -> usize {
        self.dicts.streams.len()
    }

    #[inline]
    pub(crate) fn stream_parts(&self, stream_idx: u32) -> Option<(&InstanceName, &str)> {
        self.dicts.streams.get_parts(stream_idx as usize)
    }

    #[inline]
    pub(crate) fn sources(&self) -> &[InstanceName] {
        self.dicts.streams.sources()
    }

    pub fn has_source(&self, source: &InstanceName) -> bool {
        self.dicts.streams.has_source(source)
    }

    /// Returns the inclusive stream-index range `(lo_idx, hi_idx)` for `source`, if present.
    pub(crate) fn source_stream_idx_range(&self, source: &InstanceName) -> Option<(u32, u32)> {
        let range = self.dicts.streams.source_stream_range(source);
        if range.is_empty() {
            return None;
        }
        let lo = u32::try_from(range.start).ok()?;
        let hi = u32::try_from(range.end - 1).ok()?;
        Some((lo, hi))
    }

    pub fn kind_index(&self, kind: &Kind) -> Option<u16> {
        self.dicts
            .kinds
            .iter()
            .position(|k| k == kind)
            .and_then(|idx| u16::try_from(idx).ok())
    }

    /// Lazily loads and caches the segment-level filter from disk on first access.
    pub fn filter(&self) -> Result<&SegmentFilter, SegmentError> {
        if let Some(filter) = self.filter.get() {
            return Ok(filter);
        }
        let (offset, len) = self.dir.filter_span;
        let expected_crc = self.dir.filter_crc32c;
        if (len as usize) > MAX_COLUMN_RAW_BYTES {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "segment filter exceeds maximum size",
            });
        }
        let mut buf = vec![0u8; len as usize];
        self.source
            .read_exact_at_checked(offset, &mut buf, move |bytes| {
                crc32c::crc32c(bytes) == expected_crc
            })?;
        if crc32c::crc32c(&buf) != expected_crc {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "segment filter checksum mismatch",
            });
        }
        let decoded = SegmentFilter::decode(&buf).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed segment filter",
        })?;
        let _ = self.filter.set(decoded);
        self.filter.get().ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "segment filter unavailable",
        })
    }

    pub(crate) const fn ascii_chars(&self) -> [u64; 2] {
        self.dir.ascii_chars
    }

    pub const fn has_short_text(&self) -> bool {
        (self.dir.trailer_flags & TRAILER_FLAG_SHORT_TEXT) != 0 && self.dir.has_short_text
    }

    #[inline]
    pub fn stream_index(&self, stream: &StreamId) -> Option<u32> {
        self.dicts
            .streams
            .binary_search(stream)
            .ok()
            .and_then(|idx| u32::try_from(idx).ok())
    }

    /// Binary-searches the sorted stream dictionary for all streams in `source` matching `prefix`.
    pub(crate) fn stream_prefix_indices(
        &self,
        source: &InstanceName,
        prefix: &str,
    ) -> Range<usize> {
        self.dicts.streams.prefix_range(source, prefix)
    }

    /// Returns the inclusive block-id range `[lo_bid, hi_bid]` covering `stream_idx`, if present.
    pub(crate) fn stream_idx_block_id_range(
        &self,
        idx: u32,
    ) -> Result<Option<(u32, u32)>, SegmentError> {
        self.stream_idx_range_block_id_range(idx, idx)
    }

    /// Returns the inclusive block-id range `[lo_bid, hi_bid]` covering `lo_idx..=hi_idx`, if present.
    pub(crate) fn stream_idx_range_block_id_range(
        &self,
        lo_idx: u32,
        hi_idx: u32,
    ) -> Result<Option<(u32, u32)>, SegmentError> {
        if lo_idx > hi_idx {
            return Ok(None);
        }
        let page_range = self.stream_range_page_range(lo_idx, hi_idx);
        if page_range.is_empty() {
            return Ok(None);
        }
        let first_p = page_range.start;
        let last_p = page_range.end - 1;
        let first_page = self.read_page(first_p)?;
        let lo_pos = first_page.partition_point(|m| m.stream_idx < lo_idx);
        let Some(first_meta) = first_page.get(lo_pos).filter(|m| m.stream_idx <= hi_idx) else {
            return Ok(None);
        };
        let lo_bid = first_meta.block_id;
        if last_p == first_p {
            let hi_end = lo_pos + first_page[lo_pos..].partition_point(|m| m.stream_idx <= hi_idx);
            let hi_bid = first_page[hi_end - 1].block_id;
            return Ok(Some((lo_bid, hi_bid)));
        }
        let last_page = self.read_page(last_p)?;
        let hi_start = last_page.partition_point(|m| m.stream_idx < lo_idx);
        let hi_end = hi_start + last_page[hi_start..].partition_point(|m| m.stream_idx <= hi_idx);
        if hi_end == hi_start {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "stream missing from directory tail page",
            });
        }
        let hi_bid = last_page[hi_end - 1].block_id;
        Ok(Some((lo_bid, hi_bid)))
    }

    pub fn all_blocks(&self) -> Result<Vec<BlockMeta>, SegmentError> {
        let cap =
            (self.dir.block_count as usize).min(self.dir.pages.len().saturating_mul(PAGE_BLOCKS));
        let mut all = Vec::with_capacity(cap);
        for page_idx in 0..self.dir.pages.len() {
            all.extend_from_slice(&self.read_page(page_idx)?);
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

    #[inline]
    pub(crate) fn page_cached(&self, page_idx: usize) -> Option<&[BlockMeta]> {
        self.pages_cache.get(page_idx)?.get().map(AsRef::as_ref)
    }

    #[inline]
    pub(crate) fn page_has_key_filters(&self, page_idx: usize) -> bool {
        self.dir
            .pages
            .get(page_idx)
            .is_some_and(|page| page.key_filters.len > 0)
    }

    #[inline]
    pub(crate) fn page_key_filters_all_empty(&self, page_idx: usize) -> bool {
        self.has_adaptive_key_filters()
            && self
                .dir
                .pages
                .get(page_idx)
                .is_some_and(|page| page.key_filters.len == 0)
    }

    pub fn block_meta_by_id(&self, block_id: u32) -> Result<Option<BlockMeta>, SegmentError> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        if page_idx >= self.dir.pages.len() {
            return Ok(None);
        }
        let page = self.read_page(page_idx)?;
        let Some(offset) =
            (block_id as usize).checked_sub(self.dir.pages[page_idx].first_block as usize)
        else {
            return Ok(None);
        };
        Ok(page.get(offset).copied().filter(|m| m.block_id == block_id))
    }

    /// Returns cached block metadata without performing I/O.
    pub(crate) fn block_meta_by_id_cached(&self, block_id: u32) -> CachedLookup<BlockMeta> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        let Some(page_ref) = self.dir.pages.get(page_idx) else {
            return CachedLookup::Absent;
        };
        let Some(page) = self.page_cached(page_idx) else {
            return CachedLookup::Unloaded;
        };
        let Some(offset) = (block_id as usize).checked_sub(page_ref.first_block as usize) else {
            return CachedLookup::Absent;
        };
        match page.get(offset).copied().filter(|m| m.block_id == block_id) {
            Some(meta) => CachedLookup::Hit(meta),
            None => CachedLookup::Absent,
        }
    }

    #[cfg(test)]
    pub(crate) fn loaded_page_count(&self) -> usize {
        self.pages_cache
            .iter()
            .filter(|cell| cell.get().is_some())
            .count()
    }

    #[inline]
    fn stream_page_range(&self, idx: u32) -> Range<usize> {
        self.stream_range_page_range(idx, idx)
    }

    #[inline]
    fn stream_range_page_range(&self, lo_idx: u32, hi_idx: u32) -> Range<usize> {
        let first_p = self.dir.pages.partition_point(|p| p.last_stream < lo_idx);
        let end_p = self.dir.pages.partition_point(|p| p.first_stream <= hi_idx);
        first_p..end_p
    }

    #[inline]
    pub(crate) fn stream_page_range_for(&self, stream: &StreamId) -> Option<(u32, Range<usize>)> {
        let stream_idx = self.stream_index(stream)?;
        let range = self.stream_page_range(stream_idx);
        (!range.is_empty()).then_some((stream_idx, range))
    }

    pub(crate) fn stream_blocks_on_page(
        &self,
        page_idx: usize,
        stream_idx: u32,
    ) -> Result<&[BlockMeta], SegmentError> {
        let page_blocks = self.read_page_cached(page_idx)?;
        let start = page_blocks.partition_point(|m| m.stream_idx < stream_idx);
        let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == stream_idx);
        Ok(&page_blocks[start..end])
    }

    pub(crate) fn stream_blocks_on_page_cached(
        &self,
        page_idx: usize,
        stream_idx: u32,
    ) -> Option<&[BlockMeta]> {
        let page_blocks = self.page_cached(page_idx)?;
        let start = page_blocks.partition_point(|m| m.stream_idx < stream_idx);
        let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == stream_idx);
        Some(&page_blocks[start..end])
    }

    pub(crate) fn read_block_times_and_sequences(
        &self,
        meta: &BlockMeta,
        scratch: &mut LazyScratch,
    ) -> Result<BlockTimesAndSeqs, SegmentError> {
        let mut lazy =
            LazyBlock::open_with_scratch(self, meta, BlockReadHint::MetadataPrefix, scratch)?;
        lazy.decode_times_and_sequences()
    }

    pub(crate) fn stream_block_id_range(
        &self,
        stream: &StreamId,
    ) -> Result<Option<(u32, u32)>, SegmentError> {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(None);
        };
        self.stream_idx_block_id_range(idx)
    }

    /// Returns cached inclusive block-id bounds for `stream` without performing I/O.
    pub(crate) fn stream_block_id_range_cached(
        &self,
        stream: &StreamId,
    ) -> CachedLookup<(u32, u32)> {
        let Some(idx) = self.stream_index(stream) else {
            return CachedLookup::Absent;
        };
        let page_range = self.stream_page_range(idx);
        if page_range.is_empty() {
            return CachedLookup::Absent;
        }
        let first_p = page_range.start;
        let last_p = page_range.end - 1;
        let Some(first_page) = self.page_cached(first_p) else {
            return CachedLookup::Unloaded;
        };
        let lo_pos = first_page.partition_point(|m| m.stream_idx < idx);
        let Some(first_meta) = first_page.get(lo_pos).filter(|m| m.stream_idx == idx) else {
            return CachedLookup::Absent;
        };
        let lo_bid = first_meta.block_id;
        if last_p == first_p {
            let hi_end = lo_pos + first_page[lo_pos..].partition_point(|m| m.stream_idx == idx);
            let hi_bid = first_page[hi_end - 1].block_id;
            return CachedLookup::Hit((lo_bid, hi_bid));
        }
        let Some(last_page) = self.page_cached(last_p) else {
            return CachedLookup::Unloaded;
        };
        let hi_start = last_page.partition_point(|m| m.stream_idx < idx);
        let hi_end = hi_start + last_page[hi_start..].partition_point(|m| m.stream_idx == idx);
        if hi_end == hi_start {
            return CachedLookup::Unloaded;
        }
        let hi_bid = last_page[hi_end - 1].block_id;
        CachedLookup::Hit((lo_bid, hi_bid))
    }

    /// Visits cached blocks for `stream` in forward order without performing I/O.
    pub(crate) fn for_each_stream_block_cached(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(&BlockMeta) -> Option<bool>,
    ) -> Option<bool> {
        let Some(idx) = self.stream_index(stream) else {
            return Some(true);
        };
        for page_idx in self.stream_page_range(idx) {
            let page_blocks = self.page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            for meta in &page_blocks[start..] {
                if meta.stream_idx != idx {
                    break;
                }
                if !visit(meta)? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// Visits cached blocks for `stream` in reverse order without performing I/O.
    pub(crate) fn for_each_stream_block_rev_cached(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(&BlockMeta) -> Option<bool>,
    ) -> Option<bool> {
        let Some(idx) = self.stream_index(stream) else {
            return Some(true);
        };
        for page_idx in self.stream_page_range(idx).rev() {
            let page_blocks = self.page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            for meta in page_blocks[start..end].iter().rev() {
                if !visit(meta)? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// Visits cached block slices for `stream` grouped by directory page without performing I/O.
    pub(crate) fn for_each_stream_page_cached(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(usize, usize, &[BlockMeta]) -> Option<bool>,
    ) -> Option<bool> {
        let Some(idx) = self.stream_index(stream) else {
            return Some(true);
        };
        for page_idx in self.stream_page_range(idx) {
            let page_blocks = self.page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            if start < end && !visit(page_idx, start, &page_blocks[start..end])? {
                return Some(false);
            }
        }
        Some(true)
    }

    /// Visits all cached blocks in forward order without performing I/O.
    pub(crate) fn for_each_all_blocks_cached(
        &self,
        mut visit: impl FnMut(&BlockMeta) -> Option<bool>,
    ) -> Option<bool> {
        for page_idx in 0..self.dir.pages.len() {
            let page_blocks = self.page_cached(page_idx)?;
            for meta in page_blocks {
                if !visit(meta)? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    pub(crate) fn for_each_block_meta<E>(
        &self,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        for page_idx in 0..self.page_count() {
            let page_blocks = self.read_page(page_idx)?;
            for meta in &*page_blocks {
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn for_each_stream_idx_block<E>(
        &self,
        idx: u32,
        visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        self.for_each_stream_idx_range_block(idx, idx, visit)
    }

    pub(crate) fn for_each_stream_idx_range_block<E>(
        &self,
        lo_idx: u32,
        hi_idx: u32,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        if lo_idx > hi_idx {
            return Ok(());
        }
        for page_idx in self.stream_range_page_range(lo_idx, hi_idx) {
            let page_blocks = self.read_page(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < lo_idx);
            for meta in &page_blocks[start..] {
                if meta.stream_idx > hi_idx {
                    break;
                }
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_stream_block<E>(
        &self,
        stream: &StreamId,
        visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        self.for_each_stream_idx_block(idx, visit)
    }

    pub(crate) fn for_each_stream_page<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(usize, usize, &[BlockMeta]) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for page_idx in self.stream_page_range(idx) {
            let page_blocks = self.read_page(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            if start < end && !visit(page_idx, start, &page_blocks[start..end])? {
                return Ok(());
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
            let page_blocks = self.read_page(page_idx)?;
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

    pub(crate) fn for_each_stream_page_rev<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(usize, usize, &[BlockMeta]) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for page_idx in self.stream_page_range(idx).rev() {
            let page_blocks = self.read_page(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            if start < end && !visit(page_idx, start, &page_blocks[start..end])? {
                return Ok(());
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
            let page_blocks = self.read_page(page_idx)?;
            for meta in &*page_blocks {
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
            let page_blocks = self.read_page(page_idx)?;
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
    ) -> Result<KeyFilterPage, SegmentError> {
        let Some(page) = self.dir.pages.get(page_idx) else {
            return Ok(KeyFilterPage::empty_unfiltered());
        };
        let expected_blocks = page
            .last_block
            .checked_sub(page.first_block)
            .and_then(|d| usize::try_from(d).ok())
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid page block range",
            })?;
        if expected_blocks > PAGE_BLOCKS {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "page block range exceeds page capacity",
            });
        }
        if page.key_filters.len == 0 {
            if self.has_adaptive_key_filters() {
                return Ok(KeyFilterPage::all_empty(expected_blocks));
            }
            return Ok(KeyFilterPage::empty_unfiltered());
        }
        let bytes = self.source.read_section(&self.path, page.key_filters)?;
        let raw_bytes = if (self.dir.trailer_flags & TRAILER_FLAG_COMPRESSED_META) != 0 {
            decompress_section(&bytes).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed compressed key filter page",
            })?
        } else {
            bytes
        };
        if self.has_adaptive_key_filters() {
            KeyFilterPage::decode_adaptive(&raw_bytes, expected_blocks, self.has_blocked_bloom2())
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed adaptive key filter page",
                })
        } else {
            KeyFilterPage::decode_legacy(&raw_bytes).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed key filter page",
            })
        }
    }

    fn read_section_speculative_prefix<F>(
        &self,
        section: SectionRef,
        crc_reason: &'static str,
        validate: F,
    ) -> Result<Vec<u8>, SegmentError>
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        let section_len = section.len as usize;
        let spec_len = section_len.min(SPECULATIVE_DIR_READ_BYTES);
        let mut spec_buf = vec![0u8; spec_len];
        if spec_len == section_len {
            self.source
                .read_exact_at(section.offset, &mut spec_buf, Some(section.crc32c))?;
            if crc32c::crc32c(&spec_buf) != section.crc32c {
                self.source
                    .invalidate_range_cache(section.offset, section.len);
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: crc_reason,
                });
            }
        } else {
            self.source
                .read_exact_at_checked(section.offset, &mut spec_buf, validate)?;
        }
        Ok(spec_buf)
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
        if self.has_detached_filter() {
            let hot = self.ensure_hot_index_dirs()?;
            let parsed =
                parse_detached_posting_dir(&self.path, hot.slice(kind as usize), section.len)?;
            let _ = cell.set(CachedPostingDir {
                dir: parsed,
                inline: None,
            });
            return Ok(cell.get());
        }
        let cached = self.load_legacy_posting_dir_entry(section)?;
        let _ = cell.set(cached);
        Ok(cell.get())
    }

    fn load_legacy_posting_dir_entry(
        &self,
        section: SectionRef,
    ) -> Result<CachedPostingDir, SegmentError> {
        let section_len = section.len as usize;
        if section_len < 4 {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting section shorter than header",
            });
        }
        let mut spec_buf = self.read_section_speculative_prefix(
            section,
            "posting section checksum mismatch",
            move |bytes| validate_posting_dir_bytes(bytes, section_len),
        )?;
        let spec_len = spec_buf.len();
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
            self.source
                .invalidate_range_cache(section.offset, u32::try_from(spec_len).unwrap_or(0));
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir exceeds section",
            });
        }
        let keep_inline = if dir_bytes_len > spec_len {
            let prefix_for_check = if self.is_local() {
                Vec::new()
            } else {
                spec_buf.clone()
            };
            spec_buf.resize(dir_bytes_len, 0);
            if let Err(err) = self.source.read_exact_at_checked(
                section.offset + spec_len as u64,
                &mut spec_buf[spec_len..],
                move |tail| {
                    let mut combined = Vec::with_capacity(prefix_for_check.len() + tail.len());
                    combined.extend_from_slice(&prefix_for_check);
                    combined.extend_from_slice(tail);
                    validate_posting_dir_bytes(&combined, section_len)
                },
            ) {
                self.source
                    .invalidate_range_cache(section.offset, u32::try_from(spec_len).unwrap_or(0));
                return Err(SegmentError::Io(err));
            }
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
            let packed_len = page.packed_len();
            let end = u64::from(page.rel_offset).checked_add(u64::from(packed_len));
            if end.is_none_or(|e| e > u64::from(section.len))
                || (packed_len as usize) > MAX_POSTING_PAGE_BYTES
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "posting page out of section bounds",
                });
            }
        }
        let inline = keep_inline.then(|| spec_buf.into_boxed_slice());
        Ok(CachedPostingDir {
            dir: parsed,
            inline,
        })
    }

    pub(crate) fn posting_dir(
        &self,
        kind: PostingSectionKind,
    ) -> Result<Option<&PostingDir>, SegmentError> {
        Ok(self.load_posting_dir_entry(kind)?.map(|entry| &entry.dir))
    }

    /// Returns a cached posting directory without performing I/O.
    pub(crate) fn posting_dir_cached(&self, kind: PostingSectionKind) -> CachedLookup<&PostingDir> {
        let (section, cell) = match kind {
            PostingSectionKind::Fts => (self.dir.fts, &self.fts_dir),
            PostingSectionKind::Senders => (self.dir.senders, &self.senders_dir),
            PostingSectionKind::Parents => (self.dir.parents, &self.parents_dir),
            PostingSectionKind::SeqMap => (self.dir.seq_map, &self.seq_map_dir),
        };
        if section.len == 0 {
            return CachedLookup::Absent;
        }
        match cell.get() {
            Some(entry) => CachedLookup::Hit(&entry.dir),
            None => CachedLookup::Unloaded,
        }
    }

    pub(super) fn posting_inline_bytes(&self, kind: PostingSectionKind) -> Option<&[u8]> {
        let cell = match kind {
            PostingSectionKind::Fts => &self.fts_dir,
            PostingSectionKind::Senders => &self.senders_dir,
            PostingSectionKind::Parents => &self.parents_dir,
            PostingSectionKind::SeqMap => &self.seq_map_dir,
        };
        cell.get().and_then(|entry| entry.inline.as_deref())
    }

    pub(super) fn ingested_inline_bytes(&self) -> Option<&[u8]> {
        self.ingested_dir
            .get()
            .and_then(|entry| entry.inline.as_deref())
    }

    /// Reads a contiguous run of on-disk posting pages into `chunk_buf` (up to 2 MiB),
    /// stopping at the first non-contiguous offset and returning the number of pages loaded.
    pub(super) fn read_posting_pages_chunk(
        &self,
        kind: PostingSectionKind,
        pages: &[PostingPageMeta],
        chunk_buf: &mut Vec<u8>,
    ) -> Result<usize, SegmentError> {
        let section = match kind {
            PostingSectionKind::Fts => self.dir.fts,
            PostingSectionKind::Senders => self.dir.senders,
            PostingSectionKind::Parents => self.dir.parents,
            PostingSectionKind::SeqMap => self.dir.seq_map,
        };
        self.read_contiguous_pages_chunk(
            section,
            pages,
            |p| (p.rel_offset, p.packed_len()),
            chunk_buf,
            PREFETCH_CHUNK_BYTES,
            "posting page exceeds section",
        )
    }

    /// Reads a contiguous run of on-disk ingested-time pages into `chunk_buf` (up to 2 MiB),
    /// stopping at the first non-contiguous offset and returning the number of pages loaded.
    pub(super) fn read_ingested_pages_chunk(
        &self,
        pages: &[IngestedPageMeta],
        chunk_buf: &mut Vec<u8>,
    ) -> Result<usize, SegmentError> {
        self.read_contiguous_pages_chunk(
            self.dir.ingested_index,
            pages,
            |p| (p.rel_offset, p.packed_len()),
            chunk_buf,
            PREFETCH_CHUNK_BYTES,
            "ingested page exceeds section",
        )
    }

    fn read_contiguous_pages_chunk<R: Copy>(
        &self,
        section: SectionRef,
        pages: &[R],
        meta_of: impl Fn(R) -> (u32, u32),
        chunk_buf: &mut Vec<u8>,
        max_chunk_bytes: usize,
        bounds_reason: &'static str,
    ) -> Result<usize, SegmentError> {
        chunk_buf.clear();
        let Some(&first) = pages.first() else {
            return Ok(0);
        };
        let (start_rel, first_len) = meta_of(first);
        let first_end = u64::from(start_rel).checked_add(u64::from(first_len));
        if (first_len as usize) > MAX_POSTING_PAGE_BYTES
            || first_end.is_none_or(|e| e > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: bounds_reason,
            });
        }
        let mut end_rel = u64::from(start_rel) + u64::from(first_len);
        let mut count = 1usize;
        for &page in &pages[1..] {
            let (rel_offset, packed_len) = meta_of(page);
            if u64::from(rel_offset) != end_rel {
                break;
            }
            let Some(next_end) = u64::from(rel_offset).checked_add(u64::from(packed_len)) else {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: bounds_reason,
                });
            };
            let next_span = next_end - u64::from(start_rel);
            if next_span > max_chunk_bytes as u64 {
                break;
            }
            if (packed_len as usize) > MAX_POSTING_PAGE_BYTES || next_end > u64::from(section.len) {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: bounds_reason,
                });
            }
            end_rel = next_end;
            count += 1;
        }
        let total_len = usize::try_from(end_rel - u64::from(start_rel)).unwrap_or(0);
        chunk_buf.resize(total_len, 0);
        self.source
            .read_exact_at(section.offset + u64::from(start_rel), chunk_buf, None)?;
        Ok(count)
    }

    pub(crate) fn read_posting_page(
        &self,
        kind: PostingSectionKind,
        page_ref: PostingPageMeta,
    ) -> Result<DecodedPostingPage, SegmentError> {
        let (section, cell) = match kind {
            PostingSectionKind::Fts => (self.dir.fts, &self.fts_dir),
            PostingSectionKind::Senders => (self.dir.senders, &self.senders_dir),
            PostingSectionKind::Parents => (self.dir.parents, &self.parents_dir),
            PostingSectionKind::SeqMap => (self.dir.seq_map, &self.seq_map_dir),
        };
        let packed_len = page_ref.packed_len();
        if (packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(packed_len))
                .is_none_or(|end| end > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting page exceeds section",
            });
        }
        if let Some(inline) = cell.get().and_then(|entry| entry.inline.as_deref()) {
            let start = page_ref.rel_offset as usize;
            if let Some(end) = start.checked_add(packed_len as usize)
                && let Some(slice) = inline.get(start..end)
            {
                return decode_posting_page(slice, page_ref).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed posting page",
                });
            }
        }
        let abs_offset = section.offset + u64::from(page_ref.rel_offset);
        let mut packed = vec![0u8; packed_len as usize];
        self.source
            .read_exact_at(abs_offset, &mut packed, Some(page_ref.crc32c))?;
        decode_posting_page(&packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed posting page",
        })
    }

    pub(crate) fn lookup_posting_entry_cold(
        &self,
        kind: PostingSectionKind,
        page_ref: PostingPageMeta,
        target: u64,
    ) -> Result<ColdPostingLookup, SegmentError> {
        let (section, cell) = match kind {
            PostingSectionKind::Fts => (self.dir.fts, &self.fts_dir),
            PostingSectionKind::Senders => (self.dir.senders, &self.senders_dir),
            PostingSectionKind::Parents => (self.dir.parents, &self.parents_dir),
            PostingSectionKind::SeqMap => (self.dir.seq_map, &self.seq_map_dir),
        };
        let packed_len = page_ref.packed_len();
        if (packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(packed_len))
                .is_none_or(|end| end > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting page exceeds section",
            });
        }
        if let Some(inline) = cell.get().and_then(|entry| entry.inline.as_deref()) {
            let start = page_ref.rel_offset as usize;
            if let Some(end) = start.checked_add(packed_len as usize)
                && let Some(slice) = inline.get(start..end)
            {
                return lookup_cold_posting_entry(slice, page_ref, target).ok_or_else(|| {
                    SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "malformed posting page",
                    }
                });
            }
        }
        let abs_offset = section.offset + u64::from(page_ref.rel_offset);
        let mut packed = vec![0u8; packed_len as usize];
        self.source
            .read_exact_at(abs_offset, &mut packed, Some(page_ref.crc32c))?;
        lookup_cold_posting_entry(&packed, page_ref, target).ok_or_else(|| SegmentError::Corrupt {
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
        if self.has_detached_filter() {
            let hot = self.ensure_hot_index_dirs()?;
            let parsed = parse_detached_ingested_dir(
                &self.path,
                hot.slice(HOT_INDEX_DIR_INGESTED),
                section.len,
            )?;
            let _ = self.ingested_dir.set(CachedIngestedDir {
                dir: parsed,
                inline: None,
            });
            return Ok(self.ingested_dir.get());
        }
        let cached = self.load_legacy_ingested_dir_entry(section)?;
        let _ = self.ingested_dir.set(cached);
        Ok(self.ingested_dir.get())
    }

    fn load_legacy_ingested_dir_entry(
        &self,
        section: SectionRef,
    ) -> Result<CachedIngestedDir, SegmentError> {
        let section_len = section.len as usize;
        if section_len < 4 {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested section shorter than header",
            });
        }
        let mut spec_buf = self.read_section_speculative_prefix(
            section,
            "ingested section checksum mismatch",
            move |bytes| validate_ingested_dir_bytes(bytes, section_len),
        )?;
        let spec_len = spec_buf.len();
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
            self.source
                .invalidate_range_cache(section.offset, u32::try_from(spec_len).unwrap_or(0));
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir exceeds section",
            });
        }
        let keep_inline = if dir_bytes_len > spec_len {
            let prefix_for_check = if self.is_local() {
                Vec::new()
            } else {
                spec_buf.clone()
            };
            spec_buf.resize(dir_bytes_len, 0);
            if let Err(err) = self.source.read_exact_at_checked(
                section.offset + spec_len as u64,
                &mut spec_buf[spec_len..],
                move |tail| {
                    let mut combined = Vec::with_capacity(prefix_for_check.len() + tail.len());
                    combined.extend_from_slice(&prefix_for_check);
                    combined.extend_from_slice(tail);
                    validate_ingested_dir_bytes(&combined, section_len)
                },
            ) {
                self.source
                    .invalidate_range_cache(section.offset, u32::try_from(spec_len).unwrap_or(0));
                return Err(SegmentError::Io(err));
            }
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
            let packed_len = page.packed_len();
            let end = u64::from(page.rel_offset).checked_add(u64::from(packed_len));
            if end.is_none_or(|e| e > u64::from(section.len))
                || (packed_len as usize) > MAX_POSTING_PAGE_BYTES
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "ingested page out of section bounds",
                });
            }
        }
        let inline = keep_inline.then(|| spec_buf.into_boxed_slice());
        Ok(CachedIngestedDir {
            dir: parsed,
            inline,
        })
    }

    pub(crate) fn ingested_dir(&self) -> Result<Option<&IngestedDir>, SegmentError> {
        Ok(self.load_ingested_dir_entry()?.map(|entry| &entry.dir))
    }

    /// Returns a cached ingested-time directory without performing I/O.
    pub(crate) fn ingested_dir_cached(&self) -> CachedLookup<&IngestedDir> {
        if self.dir.ingested_index.len == 0 {
            return CachedLookup::Absent;
        }
        match self.ingested_dir.get() {
            Some(entry) => CachedLookup::Hit(&entry.dir),
            None => CachedLookup::Unloaded,
        }
    }

    pub(crate) fn read_ingested_page(
        &self,
        page_ref: IngestedPageMeta,
    ) -> Result<DecodedIngestedPage, SegmentError> {
        let section = self.dir.ingested_index;
        let packed_len = page_ref.packed_len();
        if (packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(packed_len))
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
            if let Some(end) = start.checked_add(packed_len as usize)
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
        let mut packed = vec![0u8; packed_len as usize];
        self.source
            .read_exact_at(abs_offset, &mut packed, Some(page_ref.crc32c))?;
        decode_ingested_page(&packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed ingested page",
        })
    }

    /// Reads and decodes multiple ingested-time index pages, serving inline pages without I/O and
    /// coalescing contiguous on-disk runs up to [`COALESCE_MAX_SPAN_BYTES`] into single `pread` calls.
    pub(crate) fn read_ingested_pages_coalesced(
        &self,
        page_refs: &[IngestedPageMeta],
    ) -> Result<Vec<DecodedIngestedPage>, SegmentError> {
        let inline = self
            .ingested_dir
            .get()
            .and_then(|entry| entry.inline.as_deref());
        self.read_section_pages_coalesced(
            self.dir.ingested_index,
            inline,
            page_refs,
            |pref| (pref.rel_offset, pref.packed_len(), pref.crc32c),
            decode_ingested_page,
            "ingested page exceeds section",
            "malformed ingested page",
        )
    }

    /// Reads and decodes multiple `SeqMap` posting pages, serving inline pages without I/O and
    /// coalescing contiguous on-disk runs up to [`COALESCE_MAX_SPAN_BYTES`] into single `pread` calls.
    pub(crate) fn read_seq_map_pages_coalesced(
        &self,
        page_refs: &[PostingPageMeta],
    ) -> Result<Vec<DecodedPostingPage>, SegmentError> {
        let inline = self
            .seq_map_dir
            .get()
            .and_then(|entry| entry.inline.as_deref());
        self.read_section_pages_coalesced(
            self.dir.seq_map,
            inline,
            page_refs,
            |pref| (pref.rel_offset, pref.packed_len(), pref.crc32c),
            decode_posting_page,
            "posting page exceeds section",
            "malformed posting page",
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn read_section_pages_coalesced<R: Copy, P>(
        &self,
        section: SectionRef,
        inline: Option<&[u8]>,
        page_refs: &[R],
        meta_of: impl Fn(R) -> (u32, u32, u32),
        decode: impl Fn(&[u8], R) -> Option<P>,
        bounds_reason: &'static str,
        decode_reason: &'static str,
    ) -> Result<Vec<P>, SegmentError> {
        if page_refs.is_empty() {
            return Ok(Vec::new());
        }
        let mut out: Vec<Option<P>> = (0..page_refs.len()).map(|_| None).collect();
        let mut disk_reqs: Vec<(usize, R, u32, u32, u32)> = Vec::new();

        for (out_idx, &page_ref) in page_refs.iter().enumerate() {
            let (rel_offset, packed_len, crc32c) = meta_of(page_ref);
            if (packed_len as usize) > MAX_POSTING_PAGE_BYTES
                || u64::from(rel_offset)
                    .checked_add(u64::from(packed_len))
                    .is_none_or(|end| end > u64::from(section.len))
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: bounds_reason,
                });
            }
            if let Some(inline_buf) = inline {
                let start = rel_offset as usize;
                if let Some(end) = start.checked_add(packed_len as usize)
                    && let Some(slice) = inline_buf.get(start..end)
                {
                    let decoded = decode(slice, page_ref).ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: decode_reason,
                    })?;
                    out[out_idx] = Some(decoded);
                    continue;
                }
            }
            disk_reqs.push((out_idx, page_ref, rel_offset, packed_len, crc32c));
        }

        if !disk_reqs.is_empty() {
            disk_reqs.sort_unstable_by_key(|&(_, _, rel_offset, _, _)| rel_offset);
            let mut buf = Vec::new();
            let mut i = 0usize;
            while i < disk_reqs.len() {
                let group_start = u64::from(disk_reqs[i].2);
                let mut group_end = group_start + u64::from(disk_reqs[i].3);
                let mut j = i + 1;
                while j < disk_reqs.len() {
                    let next_start = u64::from(disk_reqs[j].2);
                    let next_end = next_start + u64::from(disk_reqs[j].3);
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
                let span_len = usize::try_from(group_end - group_start).map_err(|_| {
                    SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "coalesced page span overflow",
                    }
                })?;
                let mut checks = Vec::with_capacity(j - i);
                for &(_, _, rel_offset, packed_len, crc32c) in &disk_reqs[i..j] {
                    let rel_s =
                        usize::try_from(u64::from(rel_offset) - group_start).map_err(|_| {
                            SegmentError::Corrupt {
                                path: self.path.clone(),
                                reason: bounds_reason,
                            }
                        })?;
                    let rel_e = rel_s.checked_add(packed_len as usize).ok_or_else(|| {
                        SegmentError::Corrupt {
                            path: self.path.clone(),
                            reason: bounds_reason,
                        }
                    })?;
                    checks.push((rel_s, rel_e, crc32c));
                }
                buf.resize(span_len, 0);
                self.source.read_exact_at_checked(
                    section.offset + group_start,
                    &mut buf,
                    move |bytes| {
                        checks.iter().all(|&(rel_s, rel_e, expected_crc)| {
                            bytes
                                .get(rel_s..rel_e)
                                .is_some_and(|slice| crc32c::crc32c(slice) == expected_crc)
                        })
                    },
                )?;
                for &(out_idx, page_ref, rel_offset, packed_len, _) in &disk_reqs[i..j] {
                    let rel_s =
                        usize::try_from(u64::from(rel_offset) - group_start).map_err(|_| {
                            SegmentError::Corrupt {
                                path: self.path.clone(),
                                reason: bounds_reason,
                            }
                        })?;
                    let rel_e = rel_s.checked_add(packed_len as usize).ok_or_else(|| {
                        SegmentError::Corrupt {
                            path: self.path.clone(),
                            reason: bounds_reason,
                        }
                    })?;
                    let slice = buf.get(rel_s..rel_e).ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: bounds_reason,
                    })?;
                    let decoded = decode(slice, page_ref).ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: decode_reason,
                    })?;
                    out[out_idx] = Some(decoded);
                }
                i = j;
            }
        }

        let mut pages = Vec::with_capacity(out.len());
        for slot in out {
            let page = slot.ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: decode_reason,
            })?;
            pages.push(page);
        }
        Ok(pages)
    }

    /// Reads a coalesced byte span covering `blocks` into a shared buffer for parallel wave decoding.
    pub(crate) fn read_coalesced_blocks_raw(
        &self,
        span_offset: u64,
        span_len: usize,
        blocks: &[BlockMeta],
    ) -> Result<Arc<[u8]>, SegmentError> {
        let mut block_slices = Vec::with_capacity(blocks.len());
        for meta in blocks {
            let rel_start = meta
                .file_offset
                .checked_sub(span_offset)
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
            block_slices.push((rel_start, rel_end));
        }
        let mut raw = vec![0u8; span_len];
        let compact = self.has_compact_blocks();
        self.source
            .read_exact_at_checked(span_offset, &mut raw, move |bytes| {
                block_slices.iter().all(|&(rel_start, rel_end)| {
                    bytes
                        .get(rel_start..rel_end)
                        .is_some_and(|slice| validate_raw_block_bytes_for(slice, compact))
                })
            })?;
        Ok(Arc::from(raw))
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
        let end_page = start_page
            + dir.first_keys[start_page..].partition_point(|&first_key| first_key <= max_stride);
        let pages = self.read_seq_map_pages_coalesced(&dir.pages[start_page..end_page])?;
        let mut ids = Vec::new();
        for page in pages {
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
        let bytes = self.source.read_section(&self.path, self.dir.overlays)?;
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
        let bytes = self.source.read_section(&self.path, self.dir.overlays)?;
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
        let descs = self.read_block_header(meta)?;
        let keys_desc = descs[ColumnKind::Keys as usize];
        if keys_desc.flags & FLAG_SPARSE_EMPTY != 0 {
            if keys_desc.raw_len != 0 {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "non-empty sparse keys column",
                });
            }
            return Ok(Vec::new());
        }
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
        Ok(entry_kind.is_tombstone())
    }

    pub(super) fn scan_block_all_keys(
        &self,
        meta: &BlockMeta,
        out: &mut Vec<(usize, Key)>,
    ) -> Result<(), SegmentError> {
        out.clear();
        let descs = self.read_block_header(meta)?;
        let keys_desc = descs[ColumnKind::Keys as usize];
        if keys_desc.flags & FLAG_SPARSE_EMPTY != 0 {
            if keys_desc.raw_len != 0 {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "non-empty sparse keys column",
                });
            }
            return Ok(());
        }
        let keys_raw = self.read_column(meta, ColumnKind::Keys)?;
        if keys_raw.is_empty() {
            return Ok(());
        }
        let mut at = 0usize;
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
            let text = std::str::from_utf8(slice).map_err(|_| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid utf-8 key slice",
            })?;
            let key = Key::try_from(text).map_err(|_| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid key slice",
            })?;
            out.push((row, key));
        }
        Ok(())
    }

    pub(super) fn resolve_block_key_overlays(
        &self,
        meta: &BlockMeta,
        target_rows: &[(usize, Key)],
        check_deleted: bool,
        mut sink: impl FnMut(&Key, OverlayEntry),
    ) -> Result<(), SegmentError> {
        let Some(&(last_row, _)) = target_rows.last() else {
            return Ok(());
        };
        let descs = self.read_block_header(meta)?;
        let seq_col = self.read_column(meta, ColumnKind::Sequences)?;
        let times_col = self.read_column(meta, ColumnKind::Times)?;
        let mut seq_cursor =
            SeqColCursor::new(&seq_col, descs[ColumnKind::Sequences as usize].flags, meta)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed sequence column",
                })?;
        let mut times_cursor = TimeColCursor::new(
            &times_col,
            descs[ColumnKind::Times as usize].flags,
            meta.earliest_at,
            meta.latest_at,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed time column",
        })?;
        let (constant_kind, const_deleted, kinds_col) = if check_deleted {
            let constant = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
            let col = self.read_column(meta, ColumnKind::Kinds)?;
            let c_del = if constant {
                if col.len() != 4 {
                    return Err(SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "malformed constant kind column",
                    });
                }
                let kind_idx = u16::from_be_bytes([col[0], col[1]]) as usize;
                let entry_kind =
                    self.dicts
                        .kinds
                        .get(kind_idx)
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: self.path.clone(),
                            reason: "invalid kind id",
                        })?;
                entry_kind.is_tombstone()
            } else {
                false
            };
            (constant, c_del, col)
        } else {
            (true, false, Vec::new())
        };

        let mut cursor = 0usize;
        for row in 0..=last_row {
            let raw_seq = seq_cursor.next().ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed sequence column",
            })?;
            let at_ms = times_cursor.next().ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed time column",
            })?;

            if cursor < target_rows.len() && target_rows[cursor].0 == row {
                let nz = NonZeroU64::new(raw_seq).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "zero sequence in block",
                })?;
                let deleted = if check_deleted {
                    self.row_kind_is_deleted(constant_kind, const_deleted, &kinds_col, row)?
                } else {
                    false
                };
                sink(
                    &target_rows[cursor].1,
                    OverlayEntry {
                        latest_seq: Sequence::new(nz),
                        latest_at: Timestamp::from_millis(at_ms),
                        deleted,
                    },
                );
                cursor += 1;
            }
        }
        Ok(())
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
        let mut seq_cursor =
            SeqColCursor::new(&seq_col, descs[ColumnKind::Sequences as usize].flags, meta)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed sequence column",
                })?;
        let mut times_cursor = TimeColCursor::new(
            &times_col,
            descs[ColumnKind::Times as usize].flags,
            meta.earliest_at,
            meta.latest_at,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed time column",
        })?;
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
            entry_kind.is_tombstone()
        } else {
            false
        };

        let last_row = matched_rows[matched_rows.len() - 1];
        let mut m_cursor = 0usize;
        let mut best: Option<OverlayEntry> = None;

        for row in 0..=last_row {
            let raw_seq = seq_cursor.next().ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed sequence column",
            })?;
            let at_ms = times_cursor.next().ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed time column",
            })?;

            if m_cursor < matched_rows.len() && matched_rows[m_cursor] == row {
                m_cursor += 1;
                let nz = NonZeroU64::new(raw_seq).ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "zero sequence in block",
                })?;
                let deleted =
                    self.row_kind_is_deleted(constant_kind, const_deleted, &kinds_col, row)?;
                let entry = OverlayEntry {
                    latest_seq: Sequence::new(nz),
                    latest_at: Timestamp::from_millis(at_ms),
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
        if self.has_compact_blocks() && meta.block_len <= LAZY_METADATA_PREFIX_BYTES {
            let mut raw_buf = Vec::new();
            let hdr = self.read_raw_block_parsed_into(meta, &mut raw_buf)?;
            let mut out = Vec::new();
            self.unpack_single_column_from_body(
                hdr.descs[col as usize],
                &raw_buf[hdr.header_len..],
                &mut out,
            )?;
            return Ok(out);
        }
        let hdr = self.read_block_header_parsed(meta)?;
        let desc = hdr.descs[col as usize];
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            return Ok(Vec::new());
        }
        let body_len = u64::from(meta.block_len)
            .checked_sub(hdr.header_len as u64)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "block shorter than header",
            })?;
        let end = u64::from(desc.rel_offset)
            .checked_add(u64::from(desc.packed_len))
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column slice out of bounds",
            })?;
        if end > body_len || (desc.packed_len as usize) > MAX_COLUMN_RAW_BYTES {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column slice out of bounds",
            });
        }
        let col_offset = meta
            .file_offset
            .checked_add(hdr.header_len as u64)
            .and_then(|base| base.checked_add(u64::from(desc.rel_offset)))
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column offset overflow",
            })?;
        let mut packed = vec![0u8; desc.packed_len as usize];
        if let Err(err) = self
            .source
            .read_exact_at(col_offset, &mut packed, Some(desc.crc32c))
        {
            if err.kind() == io::ErrorKind::InvalidData {
                self.source.invalidate_range_cache(
                    meta.file_offset,
                    u32::try_from(hdr.header_len).unwrap_or(0),
                );
            }
            return Err(SegmentError::Io(err));
        }
        if crc32c::crc32c(&packed) != desc.crc32c {
            self.source.invalidate_range_cache(
                meta.file_offset,
                u32::try_from(hdr.header_len).unwrap_or(0),
            );
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column checksum mismatch",
            });
        }
        let mut out = Vec::new();
        let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
            self.rest_decoder_dict()?
        } else {
            None
        };
        unpack_column_into(
            desc.codec,
            desc.flags,
            &packed,
            desc.raw_len as usize,
            &self.codecs,
            dict,
            &mut out,
        )?;
        Ok(out)
    }

    pub fn read_block(&self, meta: &BlockMeta) -> Result<Vec<StoredEvent>, SegmentError> {
        let mut raw_buf = Vec::new();
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        let mut out = Vec::with_capacity((meta.event_count as usize).min(65_536));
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
            .get_owned(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_columns_to_soa(meta, &descs, &stream, &self.dicts, &mut cols).ok_or_else(|| {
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
        let compact = self.has_compact_blocks();
        for span in spans {
            let mut block_slices = Vec::with_capacity(span.end_idx - span.start_idx);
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
                block_slices.push((rel_start, rel_end));
            }
            raw_buf.resize(span.span_len, 0);
            self.source
                .read_exact_at_checked(span.file_offset, raw_buf, move |bytes| {
                    block_slices.iter().all(|&(rel_start, rel_end)| {
                        bytes
                            .get(rel_start..rel_end)
                            .is_some_and(|slice| validate_raw_block_bytes_for(slice, compact))
                    })
                })
                .map_err(SegmentError::Io)?;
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
                let hdr = self.validate_raw_block_slice(block_slice)?;
                tmp.clear();
                self.decode_block_from_raw_buf(meta, &hdr, block_slice, cols, tmp)?;
                if !visit_block(meta, tmp)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub(super) fn read_block_into_with_scratch(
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
            .get_owned(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(
            meta,
            &descs,
            &stream,
            &self.dicts,
            cols,
            RowSelection::All,
            out,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed column data",
        })
    }

    fn validate_raw_block_slice(
        &self,
        raw_slice: &[u8],
    ) -> Result<ParsedBlockHeader, SegmentError> {
        let hdr = parse_and_validate_block_header(
            raw_slice,
            raw_slice.len() as u64,
            self.has_compact_blocks(),
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed block header",
        })?;
        let body = &raw_slice[hdr.header_len..];
        if let Some(expected_crc) = hdr.whole_block_crc {
            if crc32c::crc32c(body) != expected_crc {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "column checksum mismatch",
                });
            }
            return Ok(hdr);
        }
        for desc in &hdr.descs {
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
        Ok(hdr)
    }

    pub(super) fn read_raw_block_parsed_into(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
    ) -> Result<ParsedBlockHeader, SegmentError> {
        raw_buf.resize(meta.block_len as usize, 0);
        let compact = self.has_compact_blocks();
        self.source
            .read_exact_at_checked(meta.file_offset, raw_buf, move |bytes| {
                validate_raw_block_bytes_for(bytes, compact)
            })?;
        self.validate_raw_block_slice(raw_buf)
    }

    pub(super) fn unpack_single_column_from_body(
        &self,
        desc: ColumnDesc,
        body: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SegmentError> {
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            out.clear();
            return Ok(());
        }
        let start = desc.rel_offset as usize;
        let end =
            start
                .checked_add(desc.packed_len as usize)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "column slice out of bounds",
                })?;
        let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "column slice out of bounds",
        })?;
        let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
            self.rest_decoder_dict()?
        } else {
            None
        };
        unpack_column_into(
            desc.codec,
            desc.flags,
            packed,
            desc.raw_len as usize,
            &self.codecs,
            dict,
            out,
        )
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
            let dict = if (desc.flags & FLAG_ZSTD_SEG_DICT) != 0 {
                self.rest_decoder_dict()?
            } else {
                None
            };
            unpack_column_into(
                desc.codec,
                desc.flags,
                packed,
                desc.raw_len as usize,
                &self.codecs,
                dict,
                &mut cols[idx],
            )?;
        }
        Ok(())
    }

    pub(super) fn decode_block_from_raw_buf(
        &self,
        meta: &BlockMeta,
        hdr: &ParsedBlockHeader,
        raw_buf: &[u8],
        cols: &mut [Vec<u8>; COLUMN_COUNT],
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), SegmentError> {
        self.unpack_columns_from_body(&hdr.descs, &raw_buf[hdr.header_len..], cols)?;
        let stream = self
            .dicts
            .streams
            .get_owned(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(
            meta,
            &hdr.descs,
            &stream,
            &self.dicts,
            cols,
            RowSelection::All,
            out,
        )
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed column data",
        })
    }

    fn unpack_all_columns_into(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
        cols: &mut [Vec<u8>; COLUMN_COUNT],
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        let hdr = self.read_raw_block_parsed_into(meta, raw_buf)?;
        self.unpack_columns_from_body(&hdr.descs, &raw_buf[hdr.header_len..], cols)?;
        Ok(hdr.descs)
    }

    pub(super) fn read_key_filter_cached(
        &self,
        cache: &[OnceLock<KeyFilterPage>],
        block_id: u32,
    ) -> Result<BlockKeyFilter, SegmentError> {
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
                    .block_filter(slot)
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: self.path.clone(),
                        reason: "key filter slot out of bounds",
                    });
            }
            let loaded = self.read_key_filter_page(page_idx)?;
            let filter = loaded
                .block_filter(slot)
                .ok_or_else(|| SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "key filter slot out of bounds",
                })?;
            let _ = cell.set(loaded);
            return Ok(filter);
        }
        let loaded = self.read_key_filter_page(page_idx)?;
        loaded
            .block_filter(slot)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "key filter slot out of bounds",
            })
    }

    pub(super) fn read_block_header_parsed(
        &self,
        meta: &BlockMeta,
    ) -> Result<ParsedBlockHeader, SegmentError> {
        let compact = self.has_compact_blocks();
        let total_block_len = u64::from(meta.block_len);
        let read_len = if compact {
            (meta.block_len as usize).min(MAX_COMPACT_BLOCK_HEADER_BYTES)
        } else {
            if (meta.block_len as usize) < BLOCK_HEADER_BYTES {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "block shorter than header",
                });
            }
            BLOCK_HEADER_BYTES
        };
        let mut header = [0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        let header_slice = &mut header[..read_len];
        self.source
            .read_exact_at_checked(meta.file_offset, header_slice, move |bytes| {
                parse_and_validate_block_header(bytes, total_block_len, compact).is_some()
            })?;
        parse_and_validate_block_header(header_slice, total_block_len, compact).ok_or_else(|| {
            SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed block header",
            }
        })
    }

    pub(super) fn read_block_header(
        &self,
        meta: &BlockMeta,
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        self.read_block_header_parsed(meta).map(|hdr| hdr.descs)
    }

    fn read_page_uncached(&self, page_idx: usize) -> Result<Vec<BlockMeta>, SegmentError> {
        let section = self.dir.pages[page_idx].section;
        let bytes = self.source.read_section(&self.path, section)?;
        let raw_bytes = if (self.dir.trailer_flags & TRAILER_FLAG_COMPRESSED_META) != 0 {
            decompress_section(&bytes).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed compressed block index page",
            })?
        } else {
            bytes
        };
        let decoded = if self.has_columnar_meta() {
            decode_block_page_columnar(&raw_bytes)
        } else {
            decode_block_page(&raw_bytes)
        }
        .ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed block index page",
        })?;
        let max_rows = 1u32 << self.dir.row_bits;
        if decoded
            .iter()
            .any(|meta| meta.event_count == 0 || meta.event_count > max_rows)
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "block event count out of bounds",
            });
        }
        Ok(decoded)
    }

    fn read_page(&self, page_idx: usize) -> Result<PageSlice<'_>, SegmentError> {
        if self.cache_pages {
            return self.read_page_cached(page_idx).map(PageSlice::Borrowed);
        }
        if let Some((cached_idx, ref page)) = *self.stream_page_cache.lock()
            && cached_idx == page_idx
        {
            return Ok(PageSlice::Shared(Arc::clone(page)));
        }
        let decoded: Arc<[BlockMeta]> = Arc::from(self.read_page_uncached(page_idx)?);
        *self.stream_page_cache.lock() = Some((page_idx, Arc::clone(&decoded)));
        Ok(PageSlice::Shared(decoded))
    }

    fn read_page_cached(&self, page_idx: usize) -> Result<&[BlockMeta], SegmentError> {
        if !self.cache_pages {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "cached page lookup on streaming reader",
            });
        }
        if let Some(cached) = self.pages_cache[page_idx].get() {
            return Ok(cached);
        }
        let decoded = self.read_page_uncached(page_idx)?;
        let _ = self.pages_cache[page_idx].set(decoded.into_boxed_slice());
        Ok(self.pages_cache[page_idx]
            .get()
            .map_or(&[], |boxed| boxed.as_ref()))
    }
}

fn read_section_cow_from_tail<'a>(
    source: &SegmentSource,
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
    Ok(Cow::Owned(source.read_section(path, section)?))
}

fn verify_segment_magic<'a>(
    path: &Path,
    tail_start: u64,
    tail_buf: &'a [u8],
) -> Result<&'a [u8], SegmentError> {
    let trailer = &tail_buf[tail_buf.len() - TRAILER_BYTES..];
    if &trailer[24..32] != SEGMENT_MAGIC {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad segment trailer magic",
        });
    }
    if tail_start == 0 && &tail_buf[..SEGMENT_MAGIC.len()] != SEGMENT_MAGIC {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad segment header magic",
        });
    }
    Ok(trailer)
}

fn validate_trailer_bytes(bytes: &[u8], file_len: u64, tail_start: u64) -> bool {
    if bytes.len() < TRAILER_BYTES {
        return false;
    }
    let trailer = &bytes[bytes.len() - TRAILER_BYTES..];
    if &trailer[24..32] != SEGMENT_MAGIC {
        return false;
    }
    let Ok(off_arr) = <[u8; 8]>::try_from(&trailer[0..8]) else {
        return false;
    };
    let Ok(len_arr) = <[u8; 4]>::try_from(&trailer[8..12]) else {
        return false;
    };
    let Ok(crc_arr) = <[u8; 4]>::try_from(&trailer[12..16]) else {
        return false;
    };
    let Ok(flags_arr) = <[u8; 4]>::try_from(&trailer[20..24]) else {
        return false;
    };
    let trailer_flags = u32::from_be_bytes(flags_arr);
    let dir_ref = SectionRef {
        offset: u64::from_be_bytes(off_arr),
        len: u32::from_be_bytes(len_arr),
        crc32c: u32::from_be_bytes(crc_arr),
    };
    if dir_ref.len == 0 {
        return false;
    }
    let max_end = file_len.saturating_sub(TRAILER_BYTES as u64);
    if dir_ref
        .offset
        .checked_add(u64::from(dir_ref.len))
        .is_none_or(|end| end > max_end)
    {
        return false;
    }
    if let Some(dir_slice) = slice_in_tail(dir_ref, tail_start, bytes) {
        if crc32c::crc32c(dir_slice) != dir_ref.crc32c {
            return false;
        }
        let Some(dir) = decode_directory(dir_slice, dir_ref.offset, trailer_flags) else {
            return false;
        };
        if let Some(dicts_slice) = slice_in_tail(dir.dicts, tail_start, bytes)
            && crc32c::crc32c(dicts_slice) != dir.dicts.crc32c
        {
            return false;
        }
        if let Some(idx_slice) = slice_in_tail(dir.index_dirs, tail_start, bytes)
            && crc32c::crc32c(idx_slice) != dir.index_dirs.crc32c
        {
            return false;
        }
    }
    true
}

fn validate_directory_topk_against_dicts(
    path: &Path,
    dir: &Directory,
    dicts: &Dictionaries,
) -> Result<(), SegmentError> {
    if dir
        .top_streams
        .iter()
        .any(|&(sid, _)| (sid as usize) >= dicts.streams.len())
    {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "top-k stream summary index out of range",
        });
    }
    if dir.has_stream_topk {
        let invalid_tail = dir.stream_tail_max > 0 && dicts.streams.len() <= dir.top_streams.len();
        let invalid_exact =
            dir.stream_tail_max == 0 && dir.top_streams.len() != dicts.streams.len();
        if invalid_tail || invalid_exact {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "top-k stream summary inconsistent with stream dictionary",
            });
        }
    }
    if dir.has_sender_topk && !dir.top_senders.is_empty() && dir.senders.len == 0 {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "top-k sender summary non-empty with empty sender index",
        });
    }
    Ok(())
}

fn validate_directory_sections(dir: &Directory, file_len: u64) -> bool {
    let valid = |sec: SectionRef| -> bool {
        (sec.len as usize) <= MAX_COLUMN_RAW_BYTES
            && sec
                .offset
                .checked_add(u64::from(sec.len))
                .is_some_and(|end| end <= file_len)
    };
    let (filter_off, filter_len) = dir.filter_span;
    let filter_valid = filter_len > 0
        && (filter_len as usize) <= MAX_COLUMN_RAW_BYTES
        && filter_off
            .checked_add(u64::from(filter_len))
            .is_some_and(|end| end <= file_len);
    filter_valid
        && valid(dir.dicts)
        && valid(dir.overlays)
        && valid(dir.fts)
        && valid(dir.senders)
        && valid(dir.parents)
        && valid(dir.seq_map)
        && valid(dir.ingested_index)
        && valid(dir.index_dirs)
        && valid(dir.rest_dict)
        && dir
            .pages
            .iter()
            .all(|page| valid(page.section) && valid(page.key_filters))
}

fn decode_hot_index_dirs_section(
    path: &Path,
    trailer_flags: u32,
    bytes: &[u8],
) -> Result<HotIndexDirs, SegmentError> {
    let raw = if (trailer_flags & TRAILER_FLAG_COMPRESSED_META) != 0 && !bytes.is_empty() {
        decompress_section(bytes).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed compressed hot index directories",
        })?
    } else {
        bytes.to_vec()
    };
    decode_hot_index_dirs(raw).ok_or_else(|| SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "malformed hot index directories",
    })
}

fn parse_detached_posting_dir(
    path: &Path,
    dir_bytes: &[u8],
    section_len: u32,
) -> Result<PostingDir, SegmentError> {
    if dir_bytes.len() < 4 {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed detached posting directory",
        });
    }
    let count =
        u32::from_le_bytes([dir_bytes[0], dir_bytes[1], dir_bytes[2], dir_bytes[3]]) as usize;
    let expected_len = count
        .checked_mul(24)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "posting dir overflow",
        })?;
    if dir_bytes.len() != expected_len {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed detached posting directory",
        });
    }
    let parsed = decode_posting_dir(dir_bytes).ok_or_else(|| SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "malformed detached posting directory",
    })?;
    let mut cursor = 0u64;
    let mut prev_key: Option<u64> = None;
    for (&first_key, page) in parsed.first_keys.iter().zip(parsed.pages.iter()) {
        if prev_key.is_some_and(|prev| first_key < prev) {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "unsorted detached posting directory",
            });
        }
        prev_key = Some(first_key);
        let packed_len = page.packed_len();
        if u64::from(page.rel_offset) != cursor || (packed_len as usize) > MAX_POSTING_PAGE_BYTES {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "posting page out of section bounds",
            });
        }
        cursor =
            cursor
                .checked_add(u64::from(packed_len))
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "posting page out of section bounds",
                })?;
    }
    if cursor != u64::from(section_len) {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "posting page out of section bounds",
        });
    }
    Ok(parsed)
}

fn parse_detached_ingested_dir(
    path: &Path,
    dir_bytes: &[u8],
    section_len: u32,
) -> Result<IngestedDir, SegmentError> {
    if dir_bytes.len() < 4 {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed detached ingested directory",
        });
    }
    let count =
        u32::from_le_bytes([dir_bytes[0], dir_bytes[1], dir_bytes[2], dir_bytes[3]]) as usize;
    let expected_len = count
        .checked_mul(32)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "ingested dir overflow",
        })?;
    if dir_bytes.len() != expected_len {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed detached ingested directory",
        });
    }
    let parsed = decode_ingested_dir(dir_bytes).ok_or_else(|| SegmentError::Corrupt {
        path: path.to_path_buf(),
        reason: "malformed detached ingested directory",
    })?;
    let mut cursor = 0u64;
    let mut prev_ts: Option<i64> = None;
    for page in &parsed.pages {
        if page.first_ts > page.last_ts || prev_ts.is_some_and(|prev| page.first_ts < prev) {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "unsorted detached ingested directory",
            });
        }
        prev_ts = Some(page.first_ts);
        let packed_len = page.packed_len();
        if u64::from(page.rel_offset) != cursor || (packed_len as usize) > MAX_POSTING_PAGE_BYTES {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "ingested page out of section bounds",
            });
        }
        cursor =
            cursor
                .checked_add(u64::from(packed_len))
                .ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "ingested page out of section bounds",
                })?;
    }
    if cursor != u64::from(section_len) {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "ingested page out of section bounds",
        });
    }
    Ok(parsed)
}

fn validate_block_prefix_bytes_for(raw: &[u8], total_block_len: u64, compact: bool) -> bool {
    let Some(hdr) = parse_and_validate_block_header(raw, total_block_len, compact) else {
        return false;
    };
    let body = &raw[hdr.header_len..];
    if let Some(expected_crc) = hdr.whole_block_crc {
        return (raw.len() as u64) == total_block_len && crc32c::crc32c(body) == expected_crc;
    }
    for desc in &hdr.descs {
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            continue;
        }
        let start = desc.rel_offset as usize;
        let Some(end) = start.checked_add(desc.packed_len as usize) else {
            return false;
        };
        if let Some(packed) = body.get(start..end)
            && crc32c::crc32c(packed) != desc.crc32c
        {
            return false;
        }
    }
    true
}

fn validate_raw_block_bytes_for(raw: &[u8], compact: bool) -> bool {
    let Some(hdr) = parse_and_validate_block_header(raw, raw.len() as u64, compact) else {
        return false;
    };
    let body = &raw[hdr.header_len..];
    if let Some(expected_crc) = hdr.whole_block_crc {
        return crc32c::crc32c(body) == expected_crc;
    }
    for desc in &hdr.descs {
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            continue;
        }
        let start = desc.rel_offset as usize;
        let Some(end) = start.checked_add(desc.packed_len as usize) else {
            return false;
        };
        let Some(packed) = body.get(start..end) else {
            return false;
        };
        if crc32c::crc32c(packed) != desc.crc32c {
            return false;
        }
    }
    true
}

fn validate_posting_dir_bytes(bytes: &[u8], section_len: usize) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let Some(dir_end) = count.checked_mul(24).and_then(|n| n.checked_add(4)) else {
        return false;
    };
    if dir_end > section_len {
        return false;
    }
    let full_dir = bytes.len() >= dir_end;
    let available_entries = if full_dir {
        count
    } else {
        (bytes.len() - 4) / 24
    };
    let mut cursor = dir_end;
    let mut prev_key: Option<u64> = None;
    for idx in 0..available_entries {
        let base = 4 + idx * 24;
        let Ok(first_key_arr) = <[u8; 8]>::try_from(&bytes[base..base + 8]) else {
            return false;
        };
        let Ok(rel_arr) = <[u8; 4]>::try_from(&bytes[base + 8..base + 12]) else {
            return false;
        };
        let Ok(len_arr) = <[u8; 4]>::try_from(&bytes[base + 12..base + 16]) else {
            return false;
        };
        let Ok(crc_arr) = <[u8; 4]>::try_from(&bytes[base + 20..base + 24]) else {
            return false;
        };
        let first_key = u64::from_le_bytes(first_key_arr);
        if prev_key.is_some_and(|prev| first_key < prev) {
            return false;
        }
        prev_key = Some(first_key);
        let rel_offset = u32::from_le_bytes(rel_arr) as usize;
        let packed_len = (u32::from_le_bytes(len_arr) & PACKED_LEN_MASK) as usize;
        let expected_crc = u32::from_le_bytes(crc_arr);
        if rel_offset != cursor || packed_len > MAX_POSTING_PAGE_BYTES {
            return false;
        }
        let Some(end) = rel_offset.checked_add(packed_len) else {
            return false;
        };
        if end > section_len {
            return false;
        }
        if let Some(page_slice) = bytes.get(rel_offset..end)
            && crc32c::crc32c(page_slice) != expected_crc
        {
            return false;
        }
        cursor = end;
    }
    !full_dir || cursor == section_len
}

fn validate_ingested_dir_bytes(bytes: &[u8], section_len: usize) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let Some(dir_end) = count.checked_mul(32).and_then(|n| n.checked_add(4)) else {
        return false;
    };
    if dir_end > section_len {
        return false;
    }
    let full_dir = bytes.len() >= dir_end;
    let available_entries = if full_dir {
        count
    } else {
        (bytes.len() - 4) / 32
    };
    let mut cursor = dir_end;
    let mut prev_ts: Option<i64> = None;
    for idx in 0..available_entries {
        let base = 4 + idx * 32;
        let Ok(first_ts_arr) = <[u8; 8]>::try_from(&bytes[base..base + 8]) else {
            return false;
        };
        let Ok(last_ts_arr) = <[u8; 8]>::try_from(&bytes[base + 8..base + 16]) else {
            return false;
        };
        let Ok(rel_arr) = <[u8; 4]>::try_from(&bytes[base + 16..base + 20]) else {
            return false;
        };
        let Ok(len_arr) = <[u8; 4]>::try_from(&bytes[base + 20..base + 24]) else {
            return false;
        };
        let Ok(crc_arr) = <[u8; 4]>::try_from(&bytes[base + 28..base + 32]) else {
            return false;
        };
        let first_ts = i64::from_le_bytes(first_ts_arr);
        let last_ts = i64::from_le_bytes(last_ts_arr);
        if first_ts > last_ts || prev_ts.is_some_and(|prev| first_ts < prev) {
            return false;
        }
        prev_ts = Some(first_ts);
        let rel_offset = u32::from_le_bytes(rel_arr) as usize;
        let packed_len = (u32::from_le_bytes(len_arr) & PACKED_LEN_MASK) as usize;
        let expected_crc = u32::from_le_bytes(crc_arr);
        if rel_offset != cursor || packed_len > MAX_POSTING_PAGE_BYTES {
            return false;
        }
        let Some(end) = rel_offset.checked_add(packed_len) else {
            return false;
        };
        if end > section_len {
            return false;
        }
        if let Some(page_slice) = bytes.get(rel_offset..end)
            && crc32c::crc32c(page_slice) != expected_crc
        {
            return false;
        }
        cursor = end;
    }
    !full_dir || cursor == section_len
}

pub(crate) fn partition_point_times_seqs_lt(
    times: &[i64],
    sequences: &[u64],
    before: Cursor,
) -> usize {
    let target_at = before.at.as_millis();
    let target_seq = before.sequence.get();
    let mut lo = 0usize;
    let mut hi = times.len().min(sequences.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let at = times[mid];
        let lt = at < target_at || (at == target_at && sequences[mid] < target_seq);
        if lt {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

pub(crate) fn partition_point_times_seqs_le(
    times: &[i64],
    sequences: &[u64],
    after: Cursor,
) -> usize {
    let target_at = after.at.as_millis();
    let target_seq = after.sequence.get();
    let mut lo = 0usize;
    let mut hi = times.len().min(sequences.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let at = times[mid];
        let le = at < target_at || (at == target_at && sequences[mid] <= target_seq);
        if le {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

fn extract_single_key_at(
    raw: &[u8],
    target_row: usize,
    path: &Path,
) -> Result<Option<Key>, SegmentError> {
    let mut at = 0usize;
    for row in 0..=target_row {
        let key_len =
            usize::try_from(
                decode_uvarint(raw, &mut at).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "malformed keys column",
                })?,
            )
            .map_err(|_| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "key length overflow",
            })?;
        let slice = take(raw, &mut at, key_len).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "truncated key slice",
        })?;
        if row == target_row {
            if key_len == 0 {
                return Ok(None);
            }
            let text = std::str::from_utf8(slice).map_err(|_| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "non-utf8 key in block",
            })?;
            let key = Key::try_from(text).map_err(|_| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "invalid key in block",
            })?;
            return Ok(Some(key));
        }
    }
    Ok(None)
}

fn extract_single_origin_at(
    raw: &[u8],
    flags: u16,
    count: usize,
    target_row: usize,
    dicts: &Dictionaries,
    path: &Path,
) -> Result<Option<Origin>, SegmentError> {
    if flags & FLAG_DELTA_ORIGINS != 0 {
        if raw.len() < 2 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed delta origins column",
            });
        }
        let nid = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        let node = *dicts.nodes.get(nid).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "invalid origin node id",
        })?;
        let mut seqs = vec![0u64; count];
        let used = store_simd::decode_zigzag_u64_delta_nonzero(&raw[2..], 0, &mut seqs)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed delta origins column",
            })?;
        if 2 + used != raw.len() {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "trailing bytes in delta origins column",
            });
        }
        let sequence = NonZeroU64::new(seqs[target_row])
            .map(Sequence::new)
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "zero origin sequence",
            })?;
        return Ok(Some(Origin { node, sequence }));
    }
    let mut at = 0usize;
    for row in 0..=target_row {
        let tag = *raw.get(at).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "truncated origins column",
        })?;
        at += 1;
        match tag {
            0 => {
                if row == target_row {
                    return Ok(None);
                }
            }
            1 => {
                let nid_bytes = take(raw, &mut at, 2).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "truncated origin node id",
                })?;
                let nid = u16::from_be_bytes([nid_bytes[0], nid_bytes[1]]) as usize;
                let oseq = decode_uvarint(raw, &mut at).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "malformed origin sequence",
                })?;
                if row == target_row {
                    let node = *dicts.nodes.get(nid).ok_or_else(|| SegmentError::Corrupt {
                        path: path.to_path_buf(),
                        reason: "invalid origin node id",
                    })?;
                    let sequence = NonZeroU64::new(oseq).map(Sequence::new).ok_or_else(|| {
                        SegmentError::Corrupt {
                            path: path.to_path_buf(),
                            reason: "zero origin sequence",
                        }
                    })?;
                    return Ok(Some(Origin { node, sequence }));
                }
            }
            _ => {
                return Err(SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "invalid origin tag",
                });
            }
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn unpack_column_into(
    codec_id: CodecId,
    col_flags: u16,
    packed: &[u8],
    raw_len: usize,
    codecs: &Codecs,
    seg_dict: Option<&zstd::dict::DecoderDictionary<'static>>,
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
        if (col_flags & FLAG_ZSTD_SEG_DICT) != 0 {
            let Some(dict) = seg_dict else {
                return Err(SegmentError::Codec(CodecError::Damaged(
                    "missing segment dictionary",
                )));
            };
            if zstd_decompress_dict_into(packed, raw_len, dict, out) {
                return Ok(());
            }
            return Err(SegmentError::Codec(CodecError::Damaged(
                "zstd dict column body",
            )));
        }
        if zstd_decompress_tl_into(packed, raw_len, out) {
            return Ok(());
        }
        return Err(SegmentError::Codec(CodecError::Damaged("zstd column body")));
    }
    *out = codecs.decode(codec_id, packed, raw_len)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn unpack_column_prefix_into(
    codec_id: CodecId,
    col_flags: u16,
    packed: &[u8],
    raw_len: usize,
    prefix_len: usize,
    codecs: &Codecs,
    seg_dict: Option<&zstd::dict::DecoderDictionary<'static>>,
    out: &mut Vec<u8>,
) -> Result<(), SegmentError> {
    if raw_len > MAX_COLUMN_RAW_BYTES {
        return Err(SegmentError::Codec(CodecError::TooLarge(raw_len)));
    }
    let want = prefix_len.min(raw_len);
    if want >= raw_len {
        return unpack_column_into(codec_id, col_flags, packed, raw_len, codecs, seg_dict, out);
    }
    if codec_id == RAW_CODEC {
        if packed.len() != raw_len {
            return Err(SegmentError::Codec(CodecError::Damaged(
                "raw column length mismatch",
            )));
        }
        out.clear();
        out.extend_from_slice(&packed[..want]);
        return Ok(());
    }
    if codec_id == ZSTD_CODEC {
        if (col_flags & FLAG_ZSTD_SEG_DICT) != 0 {
            let Some(dict) = seg_dict else {
                return Err(SegmentError::Codec(CodecError::Damaged(
                    "missing segment dictionary",
                )));
            };
            if zstd_decompress_dict_prefix_into(packed, raw_len, want, dict, out) {
                return Ok(());
            }
            return Err(SegmentError::Codec(CodecError::Damaged(
                "zstd dict column body",
            )));
        }
        if zstd_decompress_prefix_tl_into(packed, raw_len, want, out) {
            return Ok(());
        }
        return Err(SegmentError::Codec(CodecError::Damaged("zstd column body")));
    }
    codecs.decode_prefix_into(codec_id, packed, raw_len, want, out)?;
    Ok(())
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

fn decode_transposed_cuts(cuts_col: &[u8], count: usize) -> Option<TransposedCuts> {
    if count
        .checked_mul(3)
        .is_none_or(|min_bytes| min_bytes > cuts_col.len())
    {
        return None;
    }
    let mut at = 0usize;
    let mut gaps = vec![0u32; count];
    at += store_simd::decode_uvarint_u32_slice(&cuts_col[at..], &mut gaps)?;
    let mut tlens = vec![0u32; count];
    at += store_simd::decode_uvarint_u32_slice(&cuts_col[at..], &mut tlens)?;
    let mut tails = vec![0u32; count];
    at += store_simd::decode_uvarint_u32_slice(&cuts_col[at..], &mut tails)?;
    if at != cuts_col.len() {
        return None;
    }
    Some(TransposedCuts { gaps, tlens, tails })
}

fn decode_seq_col_bulk(raw: &[u8], flags: u16, meta: &BlockMeta, count: usize) -> Option<Vec<u64>> {
    let unit_stride = flags & FLAG_UNIT_STRIDE_SEQ != 0;
    if unit_stride {
        if !raw.is_empty() {
            return None;
        }
        let base = meta.min_seq.get();
        let count_u64 = u64::try_from(count).ok()?;
        if count_u64 > 0 && base.checked_add(count_u64 - 1) != Some(meta.max_seq.get()) {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count_u64 {
            out.push(base + i);
        }
        return Some(out);
    }
    if flags & FLAG_SPARSE_EMPTY != 0 {
        return None;
    }
    let mut out = vec![0u64; count];
    let used = store_simd::decode_zigzag_u64_delta_nonzero(raw, meta.min_seq.get(), &mut out)?;
    (used == raw.len()).then_some(out)
}

fn decode_time_col_bulk(
    raw: &[u8],
    flags: u16,
    earliest: Timestamp,
    latest: Timestamp,
    count: usize,
) -> Option<Vec<i64>> {
    let is_const = flags & FLAG_SPARSE_EMPTY != 0;
    let unsigned = flags & FLAG_TIMES_UNSIGNED_DELTA != 0;
    let gcd1000 = flags & FLAG_TIMES_GCD1000 != 0;
    if is_const {
        if !raw.is_empty() || earliest != latest || unsigned || gcd1000 {
            return None;
        }
        return Some(vec![earliest.as_millis(); count]);
    }
    if !unsigned && gcd1000 {
        return None;
    }
    let scale = if unsigned && gcd1000 { 1_000 } else { 1 };
    let mut out = vec![0i64; count];
    let used = store_simd::decode_uvarint_u64_delta_i64(
        raw,
        earliest.as_millis(),
        scale,
        unsigned,
        &mut out,
    )?;
    (used == raw.len()).then_some(out)
}

type SynthesizedCuts = (Box<[u8]>, Box<[u32]>);

fn synthesize_legacy_cuts_from_transposed(transposed: &TransposedCuts) -> Option<SynthesizedCuts> {
    let count = transposed.gaps.len();
    let mut cuts = Vec::with_capacity(count * 5);
    let mut offsets = Vec::with_capacity(count + 1);
    offsets.push(0u32);
    for idx in 0..count {
        let gap = u64::from(transposed.gaps[idx]);
        let tlen = u64::from(transposed.tlens[idx]);
        let tail = u64::from(transposed.tails[idx]);
        let total = gap.checked_add(tlen)?.checked_add(tail)?;
        encode_uvarint(total, &mut cuts);
        encode_uvarint(1, &mut cuts);
        encode_uvarint(gap, &mut cuts);
        encode_uvarint(tlen, &mut cuts);
        offsets.push(u32::try_from(cuts.len()).ok()?);
    }
    Some((cuts.into_boxed_slice(), offsets.into_boxed_slice()))
}

fn validate_block_column_bounds(
    count: usize,
    descs: &[ColumnDesc; COLUMN_COUNT],
    cols: &[Vec<u8>; COLUMN_COUNT],
) -> Option<()> {
    if count == 0 {
        return None;
    }
    let seq_flags = descs[ColumnKind::Sequences as usize].flags;
    let kinds_flags = descs[ColumnKind::Kinds as usize].flags;
    let times_flags = descs[ColumnKind::Times as usize].flags;
    let ing_flags = descs[ColumnKind::IngestedTimes as usize].flags;
    let keys_flags = descs[ColumnKind::Keys as usize].flags;
    let orig_flags = descs[ColumnKind::Origins as usize].flags;
    let cuts_flags = descs[ColumnKind::Cuts as usize].flags;

    let unit_stride_seq = seq_flags & FLAG_UNIT_STRIDE_SEQ != 0;
    let constant_kind = kinds_flags & FLAG_CONSTANT_KIND != 0;
    let times_const = times_flags & FLAG_SPARSE_EMPTY != 0;
    let ing_const = ing_flags & FLAG_SPARSE_EMPTY != 0;
    let keys_empty = keys_flags & FLAG_SPARSE_EMPTY != 0;
    let origins_empty = orig_flags & FLAG_SPARSE_EMPTY != 0;
    let delta_origins = orig_flags & FLAG_DELTA_ORIGINS != 0;
    let cuts_transposed = cuts_flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0;

    if origins_empty && delta_origins {
        return None;
    }

    let seq_col = &cols[ColumnKind::Sequences as usize];
    let kinds_col = &cols[ColumnKind::Kinds as usize];
    let times_col = &cols[ColumnKind::Times as usize];
    let ing_col = &cols[ColumnKind::IngestedTimes as usize];
    let keys_col = &cols[ColumnKind::Keys as usize];
    let orig_col = &cols[ColumnKind::Origins as usize];
    let cuts_col = &cols[ColumnKind::Cuts as usize];

    let cuts_min_bytes = count.checked_mul(if cuts_transposed { 3 } else { 2 })?;
    let kinds_expected_len = if constant_kind {
        4
    } else {
        count.checked_mul(4)?
    };

    if (!unit_stride_seq && count > seq_col.len())
        || kinds_col.len() != kinds_expected_len
        || (!times_const && count > times_col.len())
        || (!ing_const && count > ing_col.len())
        || (!keys_empty && count > keys_col.len())
        || (keys_empty && !keys_col.is_empty())
        || (origins_empty && !orig_col.is_empty())
        || (!origins_empty && !delta_origins && count > orig_col.len())
        || (delta_origins && (orig_col.len() < 2 || count > orig_col.len() - 2))
        || cuts_min_bytes > cuts_col.len()
    {
        return None;
    }
    Some(())
}

#[allow(clippy::too_many_lines)]
fn decode_columns_to_soa(
    meta: &BlockMeta,
    descs: &[ColumnDesc; COLUMN_COUNT],
    stream: &StreamId,
    dicts: &Dictionaries,
    cols: &mut [Vec<u8>; COLUMN_COUNT],
) -> Option<CachedBlock> {
    let count = meta.event_count as usize;
    validate_block_column_bounds(count, descs, cols)?;

    let seq_flags = descs[ColumnKind::Sequences as usize].flags;
    let times_flags = descs[ColumnKind::Times as usize].flags;
    let ing_flags = descs[ColumnKind::IngestedTimes as usize].flags;
    let keys_flags = descs[ColumnKind::Keys as usize].flags;
    let orig_flags = descs[ColumnKind::Origins as usize].flags;
    let cuts_flags = descs[ColumnKind::Cuts as usize].flags;

    let keys_empty = keys_flags & FLAG_SPARSE_EMPTY != 0;
    let origins_empty = orig_flags & FLAG_SPARSE_EMPTY != 0;
    let constant_kind = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
    let delta_origins = orig_flags & FLAG_DELTA_ORIGINS != 0;
    let cuts_transposed = cuts_flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0;
    let cuts_no_unshaped = cuts_flags & FLAG_CUTS_NO_UNSHAPED_REST != 0;

    let kinds_col = &cols[ColumnKind::Kinds as usize];
    let kinds = if constant_kind {
        let kid = u16::from_be_bytes([kinds_col[0], kinds_col[1]]) as usize;
        let version = u16::from_be_bytes([kinds_col[2], kinds_col[3]]);
        KindCol::Constant {
            kind: dicts.kinds.get(kid)?.clone(),
            version,
        }
    } else {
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

    let sequences = if seq_flags & FLAG_UNIT_STRIDE_SEQ != 0 {
        if !seq_col.is_empty()
            || meta
                .min_seq
                .get()
                .checked_add((count as u64).saturating_sub(1))
                != Some(meta.max_seq.get())
        {
            return None;
        }
        SeqCol::UnitStride {
            start: meta.min_seq.get(),
            len: meta.event_count,
        }
    } else {
        SeqCol::Explicit(decode_seq_col_bulk(seq_col, seq_flags, meta, count)?.into_boxed_slice())
    };
    let times = if times_flags & FLAG_SPARSE_EMPTY != 0 {
        if !times_col.is_empty()
            || meta.earliest_at != meta.latest_at
            || (times_flags & (FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000)) != 0
        {
            return None;
        }
        TimeCol::Const {
            value: meta.earliest_at.as_millis(),
            len: meta.event_count,
        }
    } else {
        TimeCol::Explicit(
            decode_time_col_bulk(
                times_col,
                times_flags,
                meta.earliest_at,
                meta.latest_at,
                count,
            )?
            .into_boxed_slice(),
        )
    };
    let ingested_times = if ing_flags & FLAG_SPARSE_EMPTY != 0 {
        if !ing_col.is_empty()
            || meta.earliest_ingested_at != meta.latest_ingested_at
            || (ing_flags & (FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000)) != 0
        {
            return None;
        }
        TimeCol::Const {
            value: meta.earliest_ingested_at.as_millis(),
            len: meta.event_count,
        }
    } else {
        TimeCol::Explicit(
            decode_time_col_bulk(
                ing_col,
                ing_flags,
                meta.earliest_ingested_at,
                meta.latest_ingested_at,
                count,
            )?
            .into_boxed_slice(),
        )
    };
    let transposed_cuts = if cuts_transposed {
        Some(decode_transposed_cuts(cuts_col, count)?)
    } else {
        None
    };

    let mut key_offsets = Vec::with_capacity(count + 1);
    key_offsets.push(0u32);
    let mut key_arena = String::with_capacity(keys_col.len());
    let has_rest = !rest_col.is_empty();
    let mut text_offsets = Vec::with_capacity(count + 1);
    text_offsets.push(0u32);
    let mut rest_offsets = if has_rest {
        let mut offs = Vec::with_capacity(count + 1);
        offs.push(0u32);
        offs
    } else {
        Vec::new()
    };
    let mut prefix_lens = if has_rest {
        Vec::with_capacity(count)
    } else {
        Vec::new()
    };
    let mut single_span_rows = true;
    let mut can_split_single = has_rest;
    let mut has_unshaped_rest_rows = false;

    let (delta_node, uniform_origin_seqs, mut o_at) = if delta_origins {
        let nid = u16::from_be_bytes([orig_col[0], orig_col[1]]) as usize;
        let node = *dicts.nodes.get(nid)?;
        let mut seqs = vec![0u64; count];
        let used = store_simd::decode_zigzag_u64_delta_nonzero(&orig_col[2..], 0, &mut seqs)?;
        (Some(node), seqs, 2 + used)
    } else {
        (None, Vec::new(), 0usize)
    };
    let mut sparse_origins: Vec<(u16, Origin)> = Vec::new();

    let (mut key_at, mut c_at, mut txt_at, mut rst_at) = (0usize, 0usize, 0usize, 0usize);

    for row in 0..count {
        if !origins_empty && delta_node.is_none() {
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

        if !keys_empty {
            let key_len = usize::try_from(decode_uvarint(keys_col, &mut key_at)?).ok()?;
            if key_len > 0 {
                let slice = take(keys_col, &mut key_at, key_len)?;
                let text = std::str::from_utf8(slice).ok()?;
                let _ = Key::try_from(text).ok()?;
                key_arena.push_str(text);
            }
        }
        key_offsets.push(u32::try_from(key_arena.len()).ok()?);

        let mut row_prefix = 0u16;
        if let Some(ref tc) = transposed_cuts {
            let gap = tc.gaps[row] as usize;
            let tlen = tc.tlens[row] as usize;
            let tail = tc.tails[row] as usize;
            let _total = gap.checked_add(tlen)?.checked_add(tail)?;
            rst_at = rst_at.checked_add(gap)?.checked_add(tail)?;
            txt_at = txt_at.checked_add(tlen)?;
            if can_split_single {
                if let Ok(pref_u16) = u16::try_from(gap) {
                    row_prefix = pref_u16;
                } else {
                    can_split_single = false;
                }
            }
        } else {
            let total = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
            let spans = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
            if spans > 1 {
                single_span_rows = false;
                can_split_single = false;
            } else if spans == 0 && total > 0 {
                if !cuts_no_unshaped {
                    has_unshaped_rest_rows = true;
                }
                single_span_rows = false;
            }
            let mut consumed = 0usize;
            for span_idx in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                rst_at = rst_at.checked_add(gap)?;
                txt_at = txt_at.checked_add(tlen)?;
                consumed = consumed.checked_add(gap)?.checked_add(tlen)?;
                if span_idx == 0 && can_split_single {
                    if let Ok(pref_u16) = u16::try_from(gap) {
                        row_prefix = pref_u16;
                    } else {
                        can_split_single = false;
                    }
                }
            }
            let rem = total.checked_sub(consumed)?;
            rst_at = rst_at.checked_add(rem)?;
        }
        if txt_at > text_col.len() || rst_at > rest_col.len() {
            return None;
        }
        text_offsets.push(u32::try_from(txt_at).ok()?);
        if has_rest {
            rest_offsets.push(u32::try_from(rst_at).ok()?);
            if can_split_single {
                prefix_lens.push(row_prefix);
            }
        }
    }

    if key_at != keys_col.len()
        || o_at != orig_col.len()
        || (!cuts_transposed && c_at != cuts_col.len())
        || txt_at != text_col.len()
        || rst_at != rest_col.len()
    {
        return None;
    }
    if key_offsets.last().copied() != u32::try_from(key_arena.len()).ok() {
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

    let payloads = if !has_rest {
        PayloadCols::SingleSlab {
            text: Arc::from(std::mem::take(&mut cols[ColumnKind::Text as usize])),
            offsets: text_offsets.into_boxed_slice(),
        }
    } else if can_split_single {
        PayloadCols::SplitSingleSpan {
            text: std::mem::take(&mut cols[ColumnKind::Text as usize]).into_boxed_slice(),
            text_offsets: text_offsets.into_boxed_slice(),
            rest: std::mem::take(&mut cols[ColumnKind::Rest as usize]).into_boxed_slice(),
            rest_offsets: rest_offsets.into_boxed_slice(),
            prefix_lens: prefix_lens.into_boxed_slice(),
        }
    } else if let Some(tc) = transposed_cuts {
        let (cuts, cut_offsets) = synthesize_legacy_cuts_from_transposed(&tc)?;
        PayloadCols::SplitMultiSpan {
            text: std::mem::take(&mut cols[ColumnKind::Text as usize]).into_boxed_slice(),
            text_offsets: text_offsets.into_boxed_slice(),
            rest: std::mem::take(&mut cols[ColumnKind::Rest as usize]).into_boxed_slice(),
            rest_offsets: rest_offsets.into_boxed_slice(),
            cuts,
            cut_offsets,
        }
    } else {
        let cut_offsets = build_cut_offsets(&cols[ColumnKind::Cuts as usize], count)?;
        PayloadCols::SplitMultiSpan {
            text: std::mem::take(&mut cols[ColumnKind::Text as usize]).into_boxed_slice(),
            text_offsets: text_offsets.into_boxed_slice(),
            rest: std::mem::take(&mut cols[ColumnKind::Rest as usize]).into_boxed_slice(),
            rest_offsets: rest_offsets.into_boxed_slice(),
            cuts: std::mem::take(&mut cols[ColumnKind::Cuts as usize]).into_boxed_slice(),
            cut_offsets,
        }
    };

    Some(CachedBlock {
        stream: stream.clone(),
        len: meta.event_count,
        sequences,
        times,
        ingested_times,
        kinds,
        origins,
        parents: parents.into_boxed_slice(),
        dedups: dedups.into_boxed_slice(),
        key_offsets: key_offsets.into_boxed_slice(),
        key_arena: key_arena.into_boxed_str(),
        payloads,
        single_span_rows,
        has_unshaped_rest_rows,
        key_hashes: OnceLock::new(),
    })
}

fn build_cut_offsets(cuts_col: &[u8], count: usize) -> Option<Box<[u32]>> {
    let mut offsets = Vec::with_capacity(count + 1);
    offsets.push(0u32);
    let mut at = 0usize;
    for _ in 0..count {
        let _total = decode_uvarint(cuts_col, &mut at)?;
        let spans = usize::try_from(decode_uvarint(cuts_col, &mut at)?).ok()?;
        for _ in 0..spans {
            let _gap = decode_uvarint(cuts_col, &mut at)?;
            let _tlen = decode_uvarint(cuts_col, &mut at)?;
        }
        offsets.push(u32::try_from(at).ok()?);
    }
    (at == cuts_col.len()).then(|| offsets.into_boxed_slice())
}

#[allow(clippy::too_many_lines)]
fn decode_block_columns_into(
    meta: &BlockMeta,
    descs: &[ColumnDesc; COLUMN_COUNT],
    stream: &StreamId,
    dicts: &Dictionaries,
    cols: &[Vec<u8>; COLUMN_COUNT],
    selection: RowSelection<'_>,
    out: &mut Vec<StoredEvent>,
) -> Option<()> {
    let count = meta.event_count as usize;
    validate_block_column_bounds(count, descs, cols)?;

    let seq_flags = descs[ColumnKind::Sequences as usize].flags;
    let times_flags = descs[ColumnKind::Times as usize].flags;
    let ing_flags = descs[ColumnKind::IngestedTimes as usize].flags;
    let keys_flags = descs[ColumnKind::Keys as usize].flags;
    let orig_flags = descs[ColumnKind::Origins as usize].flags;
    let cuts_flags = descs[ColumnKind::Cuts as usize].flags;

    let keys_empty = keys_flags & FLAG_SPARSE_EMPTY != 0;
    let origins_empty = orig_flags & FLAG_SPARSE_EMPTY != 0;
    let constant_kind = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
    let delta_origins = orig_flags & FLAG_DELTA_ORIGINS != 0;
    let cuts_transposed = cuts_flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED != 0;

    let const_kv = if constant_kind {
        let kb = &cols[ColumnKind::Kinds as usize];
        let kid = u16::from_be_bytes([kb[0], kb[1]]) as usize;
        let ver = u16::from_be_bytes([kb[2], kb[3]]);
        Some((dicts.kinds.get(kid)?.clone(), ver))
    } else {
        None
    };

    let delta_node = if delta_origins {
        let ob = &cols[ColumnKind::Origins as usize];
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

    let mut seq_cursor = SeqColCursor::new(seq_col, seq_flags, meta)?;
    let mut times_cursor =
        TimeColCursor::new(times_col, times_flags, meta.earliest_at, meta.latest_at)?;
    let mut ing_cursor = TimeColCursor::new(
        ing_col,
        ing_flags,
        meta.earliest_ingested_at,
        meta.latest_ingested_at,
    )?;
    let transposed_cuts = if cuts_transposed {
        Some(decode_transposed_cuts(cuts_col, count)?)
    } else {
        None
    };

    let (mut k_at, mut key_at, mut o_at) = (0usize, 0usize, if delta_origins { 2 } else { 0 });
    let (mut c_at, mut txt_at, mut rst_at) = (0usize, 0usize, 0usize);
    let mut origin_seq_acc = 0u64;

    let (reserve_n, is_partial, last_wanted) = match selection {
        RowSelection::All => (count, false, None),
        RowSelection::Sparse(rows) => (rows.len().min(count), true, rows.last().copied()),
        RowSelection::Range { start, end } => (
            end.saturating_sub(start).min(count),
            true,
            end.checked_sub(1),
        ),
    };
    out.reserve(reserve_n);
    let max_payload_bytes = text_col.len().saturating_add(rest_col.len());
    let mut slab = Vec::with_capacity(if is_partial {
        reserve_n.saturating_mul(128).min(max_payload_bytes)
    } else {
        max_payload_bytes
    });
    let mut slab_slots: Vec<(usize, usize, usize)> = Vec::new();
    let mut w_cursor = 0usize;

    for row in 0..count {
        if let Some(limit_row) = last_wanted
            && row > limit_row
        {
            break;
        }
        let raw_seq = seq_cursor.next()?;
        let sequence = Sequence::new(NonZeroU64::new(raw_seq)?);
        let at_ms = times_cursor.next()?;
        let ing_ms = ing_cursor.next()?;

        let origin = if origins_empty {
            None
        } else if let Some(node) = delta_node {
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

        let key_slice = if keys_empty {
            None
        } else {
            let key_len = usize::try_from(decode_uvarint(keys_col, &mut key_at)?).ok()?;
            if key_len == 0 {
                None
            } else {
                Some(take(keys_col, &mut key_at, key_len)?)
            }
        };

        let keep = match selection {
            RowSelection::All => true,
            RowSelection::Sparse(wanted) => {
                while w_cursor < wanted.len() && wanted[w_cursor] < row {
                    w_cursor += 1;
                }
                w_cursor < wanted.len() && wanted[w_cursor] == row
            }
            RowSelection::Range { start, end } => row >= start && row < end,
        };

        if let Some(ref tc) = transposed_cuts {
            let gap = tc.gaps[row] as usize;
            let tlen = tc.tlens[row] as usize;
            let tail = tc.tails[row] as usize;
            let total = gap.checked_add(tlen)?.checked_add(tail)?;
            if !keep {
                if !constant_kind {
                    k_at = k_at.checked_add(4)?;
                    if k_at > kinds_col.len() {
                        return None;
                    }
                }
                rst_at = rst_at.checked_add(gap)?.checked_add(tail)?;
                txt_at = txt_at.checked_add(tlen)?;
                if rst_at > rest_col.len() || txt_at > text_col.len() {
                    return None;
                }
                continue;
            }

            let (kind, version) = if let Some((k, v)) = &const_kv {
                (k.clone(), *v)
            } else {
                let kid =
                    u16::from_be_bytes(take(kinds_col, &mut k_at, 2)?.try_into().ok()?) as usize;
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
                slab.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
                slab.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
                slab.extend_from_slice(take(rest_col, &mut rst_at, tail)?);
                slab_slots.push((out_idx, s_start, total));
                Payload::default()
            } else {
                if gap
                    .checked_add(tail)
                    .is_none_or(|r| r > rest_col.len().saturating_sub(rst_at))
                    || tlen > text_col.len().saturating_sub(txt_at)
                {
                    return None;
                }
                let mut buf = Vec::with_capacity(total);
                buf.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
                buf.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
                buf.extend_from_slice(take(rest_col, &mut rst_at, tail)?);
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
                    at: Timestamp::from_millis(at_ms),
                    ingested_at: Timestamp::from_millis(ing_ms),
                    origin,
                    parent,
                    dedup_key,
                    payload,
                },
            });
            continue;
        }

        let total = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
        let spans = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;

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
            if total
                > rest_col
                    .len()
                    .saturating_sub(rst_at)
                    .saturating_add(text_col.len().saturating_sub(txt_at))
            {
                return None;
            }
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
                at: Timestamp::from_millis(at_ms),
                ingested_at: Timestamp::from_millis(ing_ms),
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
    if !is_partial
        && (!seq_cursor.is_eof()
            || !times_cursor.is_eof()
            || !ing_cursor.is_eof()
            || key_at != keys_col.len()
            || o_at != orig_col.len()
            || (!cuts_transposed && c_at != cuts_col.len())
            || txt_at != text_col.len()
            || rst_at != rest_col.len())
    {
        return None;
    }
    Some(())
}

fn posting_dir_approx_bytes(section: SectionRef, cell: &OnceLock<CachedPostingDir>) -> usize {
    let actual = cached_posting_dir_bytes(cell);
    if section.len == 0 {
        return actual;
    }
    let sec_len = section.len as usize;
    let inline_est = sec_len.min(SPECULATIVE_DIR_READ_BYTES);
    let pages_est = (sec_len / 4_096)
        .max(1)
        .saturating_mul(std::mem::size_of::<u64>() + std::mem::size_of::<PostingPageMeta>());
    actual.max(inline_est.saturating_add(pages_est))
}

fn ingested_dir_approx_bytes(section: SectionRef, cell: &OnceLock<CachedIngestedDir>) -> usize {
    let actual = cached_ingested_dir_bytes(cell);
    if section.len == 0 {
        return actual;
    }
    let sec_len = section.len as usize;
    let inline_est = sec_len.min(SPECULATIVE_DIR_READ_BYTES);
    let pages_est = (sec_len / 4_096)
        .max(1)
        .saturating_mul(std::mem::size_of::<IngestedPageMeta>());
    actual.max(inline_est.saturating_add(pages_est))
}

fn cached_posting_dir_bytes(cell: &OnceLock<CachedPostingDir>) -> usize {
    cell.get().map_or(0, |entry| {
        entry.dir.pages.len()
            * (std::mem::size_of::<u64>() + std::mem::size_of::<PostingPageMeta>())
            + entry.inline.as_ref().map_or(0, |bytes| bytes.len())
    })
}

fn cached_ingested_dir_bytes(cell: &OnceLock<CachedIngestedDir>) -> usize {
    cell.get().map_or(0, |entry| {
        entry.dir.pages.len() * std::mem::size_of::<IngestedPageMeta>()
            + entry.inline.as_ref().map_or(0, |bytes| bytes.len())
    })
}

fn dicts_bytes(dicts: &Dictionaries) -> usize {
    let streams_bytes = dicts.streams.approx_bytes();
    let kinds_bytes = dicts.kinds.len() * std::mem::size_of::<Kind>()
        + dicts.kinds.iter().map(|k| k.as_ref().len()).sum::<usize>();
    let nodes_bytes = dicts.nodes.len() * std::mem::size_of::<NodeId>();
    streams_bytes + kinds_bytes + nodes_bytes
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::Arc;

    use kernel::{
        Codecs, Event, InstanceName, Kind, Payload, Sequence, StoredEvent, Stream, Timestamp,
    };

    use super::*;
    use crate::segment::format::IndexConfig;
    use crate::segment::writer::{SegmentWriteOptions, write_segment};

    fn make_reader_test_events(count: usize) -> Vec<StoredEvent> {
        let source = InstanceName::try_from("src").unwrap();
        let stream = Stream::try_from("stream-a").unwrap();
        let kind = Kind::try_from("msg").unwrap();
        (0..count)
            .map(|i| {
                let seq = Sequence::new(NonZeroU64::new(i as u64 + 1).unwrap());
                let ts = Timestamp::from_millis(1_700_000_000_000 + i64::try_from(i).unwrap() * 10);
                let text = format!("token_{i:05} alpha_{} beta_{}", i % 97, i / 3);
                StoredEvent {
                    sequence: seq,
                    event: Event {
                        source: source.clone(),
                        kind: kind.clone(),
                        version: 1,
                        stream: stream.clone(),
                        key: None,
                        at: ts,
                        ingested_at: ts,
                        origin: None,
                        parent: None,
                        dedup_key: None,
                        payload: Payload::from(text.as_bytes()),
                    },
                }
            })
            .collect()
    }

    #[test]
    fn open_for_compaction_streams_pages_without_retaining_page_cache() {
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("compact_reader.eblk");
        let codecs = Arc::new(Codecs::default());
        let events = make_reader_test_events(64);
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
        let summary = write_segment(&seg_path, events, &opts).unwrap();

        let compact_reader =
            SegmentReader::open_for_compaction(&seg_path, summary.size_bytes, Arc::clone(&codecs))
                .unwrap();
        assert_eq!(compact_reader.loaded_page_count(), 0);
        let metas = compact_reader.all_blocks().unwrap();
        assert_eq!(metas.len(), 4);
        assert_eq!(
            compact_reader.loaded_page_count(),
            0,
            "compaction reader must stream BlockMeta pages without caching pages_cache"
        );

        let mut raw_buf = Vec::new();
        for meta in &metas {
            let _ = compact_reader
                .read_raw_block_parsed_into(meta, &mut raw_buf)
                .unwrap();
        }
        assert_eq!(compact_reader.loaded_page_count(), 0);

        let normal_reader = SegmentReader::open(&seg_path, codecs).unwrap();
        assert_eq!(normal_reader.loaded_page_count(), 0);
        let _ = normal_reader.all_blocks().unwrap();
        assert_eq!(normal_reader.loaded_page_count(), 1);
    }

    fn write_chunk_test_segment(dir: &Path) -> SegmentReader {
        let seg_path = dir.join("chunk_reads.eblk");
        let codecs = Arc::new(Codecs::default());
        let events = make_reader_test_events(1_200);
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
        let summary = write_segment(&seg_path, events, &opts).unwrap();
        SegmentReader::open_for_compaction(&seg_path, summary.size_bytes, codecs).unwrap()
    }

    #[test]
    fn coalesced_posting_chunk_reads_match_single_page_decodes_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let reader = write_chunk_test_segment(dir.path());
        let fts_dir = reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        assert!(fts_dir.pages.len() >= 3);
        if let Some(inline) = reader.posting_inline_bytes(PostingSectionKind::Fts) {
            let p0 = fts_dir.pages[0];
            let s = p0.rel_offset as usize;
            let from_inline =
                decode_posting_page(&inline[s..s + p0.packed_len() as usize], p0).unwrap();
            let single = reader
                .read_posting_page(PostingSectionKind::Fts, p0)
                .unwrap();
            assert_eq!(from_inline.len(), single.len());
        }

        let mut chunk_buf = Vec::new();
        let loaded = reader
            .read_posting_pages_chunk(PostingSectionKind::Fts, &fts_dir.pages, &mut chunk_buf)
            .unwrap();
        assert_eq!(loaded, fts_dir.pages.len());

        let base_rel = fts_dir.pages[0].rel_offset;
        for &page_meta in &fts_dir.pages {
            let start = (page_meta.rel_offset - base_rel) as usize;
            let end = start + page_meta.packed_len() as usize;
            let from_chunk = decode_posting_page(&chunk_buf[start..end], page_meta).unwrap();
            let single = reader
                .read_posting_page(PostingSectionKind::Fts, page_meta)
                .unwrap();
            assert_eq!(from_chunk.len(), single.len());
            for i in 0..single.len() {
                let a = from_chunk.entry(i).unwrap();
                let b = single.entry(i).unwrap();
                assert_eq!(
                    (a.key, a.granularity, a.bytes),
                    (b.key, b.granularity, b.bytes)
                );
            }
        }

        // Corrupt CRC must be rejected by decode_posting_page on the chunk slice.
        let mut corrupt_meta = fts_dir.pages[0];
        corrupt_meta.crc32c ^= 0x1;
        assert!(
            decode_posting_page(
                &chunk_buf[..corrupt_meta.packed_len() as usize],
                corrupt_meta
            )
            .is_none()
        );

        // Non-contiguous page list stops before gap; tight byte cap splits runs and loads >= 1 page.
        let gapped = [fts_dir.pages[0], fts_dir.pages[2]];
        assert_eq!(
            reader
                .read_posting_pages_chunk(PostingSectionKind::Fts, &gapped, &mut chunk_buf)
                .unwrap(),
            1
        );
        let two_page_cap = (fts_dir.pages[0].packed_len() + fts_dir.pages[1].packed_len()) as usize;
        assert_eq!(
            reader
                .read_contiguous_pages_chunk(
                    reader.dir.fts,
                    &fts_dir.pages,
                    |p| (p.rel_offset, p.packed_len()),
                    &mut chunk_buf,
                    two_page_cap,
                    "posting page exceeds section",
                )
                .unwrap(),
            2
        );
        assert_eq!(
            reader
                .read_contiguous_pages_chunk(
                    reader.dir.fts,
                    &fts_dir.pages,
                    |p| (p.rel_offset, p.packed_len()),
                    &mut chunk_buf,
                    1,
                    "posting page exceeds section",
                )
                .unwrap(),
            1
        );
    }

    #[test]
    fn coalesced_ingested_chunk_reads_match_single_page_decodes_and_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let reader = write_chunk_test_segment(dir.path());
        let ing_dir = reader.ingested_dir().unwrap().unwrap();
        assert!(ing_dir.pages.len() >= 3);
        if let Some(inline) = reader.ingested_inline_bytes() {
            let p0 = ing_dir.pages[0];
            let s = p0.rel_offset as usize;
            let from_inline =
                decode_ingested_page(&inline[s..s + p0.packed_len() as usize], p0).unwrap();
            let single = reader.read_ingested_page(p0).unwrap();
            assert_eq!(from_inline.times(), single.times());
            assert_eq!(from_inline.doc_ids(), single.doc_ids());
        }

        let mut chunk_buf = Vec::new();
        let ing_loaded = reader
            .read_ingested_pages_chunk(&ing_dir.pages, &mut chunk_buf)
            .unwrap();
        assert_eq!(ing_loaded, ing_dir.pages.len());
        let ing_base = ing_dir.pages[0].rel_offset;
        for &page_meta in &ing_dir.pages {
            let start = (page_meta.rel_offset - ing_base) as usize;
            let end = start + page_meta.packed_len() as usize;
            let from_chunk = decode_ingested_page(&chunk_buf[start..end], page_meta).unwrap();
            let single = reader.read_ingested_page(page_meta).unwrap();
            assert_eq!(from_chunk.times(), single.times());
            assert_eq!(from_chunk.doc_ids(), single.doc_ids());
        }
        let ing_gapped = [ing_dir.pages[0], ing_dir.pages[2]];
        assert_eq!(
            reader
                .read_ingested_pages_chunk(&ing_gapped, &mut chunk_buf)
                .unwrap(),
            1
        );
    }

    #[test]
    fn segment_file_pool_enforces_exact_non_power_of_two_cap_and_reuses_hot_handles() {
        for req_cap in [0usize, 1, 4, 7, 8, 9, 16, 24, 25, 48, 256] {
            let pool = SegmentFilePool::new(req_cap);
            assert_eq!(pool.capacity(), req_cap.max(MIN_OPEN_SEGMENT_FILES));
        }

        let dir = tempfile::tempdir().unwrap();
        let pool = SegmentFilePool::new(24);
        assert_eq!(pool.capacity(), 24);
        let paths: Vec<PathBuf> = (0..60u64)
            .map(|i| {
                let p = dir.path().join(format!("seg_{i:03}.eblk"));
                std::fs::write(&p, b"data").unwrap();
                p
            })
            .collect();

        for (idx, path) in paths.iter().enumerate() {
            let key = idx as u64 + 1;
            let first = pool.get_or_open(key, path).unwrap();
            let second = pool.get_or_open(key, path).unwrap();
            assert!(
                Arc::ptr_eq(&first, &second),
                "newly opened handle must be admitted immediately without ghost rejection"
            );
            assert!(pool.open_count() <= 24);
        }
        assert_eq!(pool.open_count(), 24);

        for idx in 0..60u64 {
            pool.remove(idx + 1);
        }
        assert_eq!(pool.open_count(), 0);
    }

    #[test]
    fn approx_bytes_accounts_for_lazy_metadata_counts_and_rest_dict() {
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("approx_meta.eblk");
        let codecs = Arc::new(Codecs::default());
        let events = make_reader_test_events(256);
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
        let summary = write_segment(&seg_path, events, &opts).unwrap();

        let normal = SegmentReader::open(&seg_path, Arc::clone(&codecs)).unwrap();
        let compact =
            SegmentReader::open_for_compaction(&seg_path, summary.size_bytes, codecs).unwrap();
        let blocks = normal.block_count() as usize;
        assert_eq!(blocks, 16);
        assert!(normal.approx_bytes() >= blocks * UNLOADED_BLOCK_META_APPROX_BYTES);
        assert!(normal.approx_bytes() > compact.approx_bytes());
    }

    #[test]
    fn open_pooled_with_size_removes_fd_from_pool_on_corrupt_segment() {
        use crate::manifest::{LeaseTable, SegmentId};

        let dir = tempfile::tempdir().unwrap();
        let bad_path = dir.path().join("corrupt.eblk");
        std::fs::write(&bad_path, vec![0xABu8; 256]).unwrap();

        let pool = Arc::new(SegmentFilePool::new(16));
        let leases = LeaseTable::new();
        let seg_id = SegmentId(42);
        let lease = leases.acquire(seg_id);
        let err = SegmentReader::open_pooled_with_size(
            &bad_path,
            256,
            Arc::new(Codecs::default()),
            Arc::clone(&pool),
            seg_id.0,
            lease,
        );
        assert!(err.is_err());
        assert_eq!(
            pool.open_count(),
            0,
            "failed pooled open must evict the corrupt segment handle from the FD pool"
        );
    }

    #[test]
    fn validate_directory_sections_rejects_out_of_bounds_rest_dict() {
        let dir = tempfile::tempdir().unwrap();
        let reader = write_chunk_test_segment(dir.path());
        let file_len = std::fs::metadata(&reader.path).unwrap().len();
        assert!(validate_directory_sections(&reader.dir, file_len));

        let mut bad_dir = reader.dir;
        bad_dir.rest_dict = SectionRef {
            offset: file_len,
            len: 64,
            crc32c: 0,
        };
        assert!(!validate_directory_sections(&bad_dir, file_len));
    }
}
