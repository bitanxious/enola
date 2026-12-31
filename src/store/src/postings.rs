use std::cell::RefCell;
use std::io;
use std::sync::{Arc, OnceLock};

use kernel::Timestamp;
use parking_lot::Mutex;
use zstd::stream::raw::{InBuffer, OutBuffer};
use zstd::zstd_safe::{CCtx, CParameter, DCtx, ResetDirective, compress_bound};

use crate::index::{decode_uvarint, encode_uvarint};
use crate::pool::{PoolError, segment_pool};

pub(crate) const POSTING_PAGE_KEYS: usize = 512;
pub(crate) const INGESTED_PAGE_ROWS: usize = 512;
pub(crate) const MINI_GROUP_BITS: u8 = 4;
pub(crate) const MULTIGRAN_MIN_BLOCKS: usize = 16;
pub(crate) const FTS_PROMOTE_ROW_MAX: usize = 256;
pub(crate) const UNIVERSAL_DF_NUM: usize = 65;
pub(crate) const UNIVERSAL_DF_DEN: usize = 100;
pub(crate) const MULTIGRAN_BUDGET_NUM: usize = 70;
pub(crate) const MULTIGRAN_BUDGET_DEN: usize = 100;
const GRANULARITY_SHIFT: u32 = 30;
const ENTRY_OFFSET_MASK: u32 = 0x3fff_ffff;
const COMPRESSED_FLAG: u32 = 0x8000_0000;
pub(crate) const COMPACT_PAGE_FLAG: u32 = 1 << 30;
pub(crate) const PACKED_LEN_MASK: u32 = 0x3fff_ffff;
const RICE_RAW_FALLBACK: u8 = 64;
const PAGE_MIN_COMPRESS_BYTES: usize = 512;
const POSTING_SCRATCH_TRIM_BYTES: usize = 256 << 10;
pub(crate) const MAX_DECODED_PAGE_BYTES: usize = 64 << 20;
const MAX_ZSTD_DECOMPRESS_BYTES: usize = 256 << 20;
const ZSTD_CCTX_POOL_MAX: usize = 8;
const ZSTD_POOLED_INPUT_LIMIT: usize = 256 << 10;
const ZSTD_POOLED_WINDOW_LOG: u32 = 18;
const ZSTD_BULK_FAST_LIMIT: usize = 256 << 10;
const ZSTD_PREFIX_BULK_LIMIT: usize = 32 << 10;
const ZSTD_STREAM_INIT_CAP: usize = 64 << 10;
const MAX_LEAPFROG_INLINE: usize = 16;
const STREAM_ENCODE_PAGE_BATCH: usize = 64;

static ZSTD_CCTX_POOL: OnceLock<Mutex<Vec<CCtx<'static>>>> = OnceLock::new();

thread_local! {
    static ZSTD_DCTX: RefCell<Option<DCtx<'static>>> = const { RefCell::new(None) };
    static ZSTD_COLD_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static PAGE_SCRATCH: RefCell<PageEncodeScratch> = const { RefCell::new(PageEncodeScratch::new()) };
}

struct PooledCctxGuard {
    cctx: Option<CCtx<'static>>,
    pooled: bool,
}

struct DctxSessionGuard<'a>(&'a mut DCtx<'static>);

enum CompactKeySearch {
    Absent,
    Hit {
        hit_idx: usize,
        key_header_end: usize,
    },
}

struct PageEncodeScratch {
    raw_page: Vec<u8>,
    key_header: Vec<u8>,
    payloads: Vec<u8>,
    zstd_buf: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum PostingGranularity {
    Block = 0,
    MiniGroup16 = 1,
    Row = 2,
    Universal = 3,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ColdPostingLookup {
    Absent,
    Universal,
    Hit {
        granularity: PostingGranularity,
        bytes: Box<[u8]>,
    },
}

pub(crate) struct RawCompactPostingPage {
    pub first_key: u64,
    pub keys: Vec<u64>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostingPageMeta {
    pub rel_offset: u32,
    pub len_flags: u32,
    pub raw_len: u32,
    pub crc32c: u32,
}

const _: () = assert!(std::mem::size_of::<PostingPageMeta>() == 16);

#[derive(Debug, Clone, Copy, Default)]
struct InterpParams {
    min_key: u64,
    max_key: u64,
    inv_mul: u128,
}

#[derive(Debug, Clone)]
pub(crate) struct PostingDir {
    pub first_keys: Box<[u64]>,
    pub pages: Box<[PostingPageMeta]>,
    interp: InterpParams,
}

#[derive(Debug)]
pub(crate) struct DecodedPostingPage {
    keys: Box<[u64]>,
    offsets: Box<[u32]>,
    raw: Box<[u8]>,
    interp: InterpParams,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostingEntryRef {
    pub granularity: PostingGranularity,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PostingPageEntry<'a> {
    pub key: u64,
    pub granularity: PostingGranularity,
    pub bytes: &'a [u8],
}

pub(crate) struct DeltaIds<'a> {
    bytes: &'a [u8],
    at: usize,
    prev: u32,
}

/// Tight cursor over delta-uvarint encoded ascending `u32` posting lists with inline `seek`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeltaCursor<'a> {
    bytes: &'a [u8],
    at: usize,
    prev: u32,
    cur: Option<u32>,
}

struct LeapfrogStore<'a> {
    inline: [DeltaCursor<'a>; MAX_LEAPFROG_INLINE],
    len: usize,
    overflow: Option<Vec<DeltaCursor<'a>>>,
}

/// Zero-allocation streaming leapfrog intersection over `k` delta-encoded posting lists bounded by `[lo, hi]`.
pub(crate) struct LeapfrogDeltaIter<'a> {
    store: LeapfrogStore<'a>,
    hi: u32,
    done: bool,
}

/// Streaming `MiniGroup16` posting intersection pruned on the fly by block-level postings via leapfrog seeks.
pub(crate) struct MiniGroupWithBlockFilterIter<'a> {
    mg_iter: LeapfrogDeltaIter<'a>,
    block_iter: Option<LeapfrogDeltaIter<'a>>,
    cur_block: Option<u32>,
}

/// Streaming row-level posting intersection pruned on the fly by mini-group and/or block-level postings.
pub(crate) struct RowWithMiniGroupAndBlockFilterIter<'a> {
    row_iter: LeapfrogDeltaIter<'a>,
    mg_iter: Option<LeapfrogDeltaIter<'a>>,
    cur_mg: Option<u32>,
    block_iter: Option<LeapfrogDeltaIter<'a>>,
    cur_block: Option<u32>,
    row_bits: u8,
}

#[cfg(test)]
pub(crate) struct RowWithBlockFilterIter<'a>(RowWithMiniGroupAndBlockFilterIter<'a>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IngestedPageMeta {
    pub first_ts: i64,
    pub last_ts: i64,
    pub rel_offset: u32,
    pub len_flags: u32,
    pub raw_len: u32,
    pub crc32c: u32,
}

const _: () = assert!(std::mem::size_of::<IngestedPageMeta>() == 32);

#[derive(Debug, Clone)]
pub(crate) struct IngestedDir {
    pub pages: Box<[IngestedPageMeta]>,
}

#[derive(Debug)]
pub(crate) struct DecodedIngestedPage {
    times: Box<[i64]>,
    doc_ids: Box<[u32]>,
}

#[derive(Default)]
pub(crate) struct BucketEncoded {
    pub keys: Vec<u64>,
    pub payload_starts: Vec<usize>,
    pub granularities: Vec<PostingGranularity>,
    pub payloads: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct IngestedBucket {
    pub times_u: Vec<u64>,
    pub docs: Vec<u32>,
}

pub(crate) struct RawPostingPageBuilder {
    keys: Vec<u64>,
    granularities: Vec<PostingGranularity>,
    lengths: Vec<u32>,
    payloads: Vec<u8>,
}

/// Incrementally builds a posting directory while page payloads are streamed to disk.
#[derive(Default)]
pub(crate) struct PostingDirBuilder {
    entries: Vec<(u64, PostingPageMeta)>,
    cursor: u32,
}

/// Incrementally builds an ingested-time directory while page payloads are streamed to disk.
#[derive(Default)]
pub(crate) struct IngestedDirBuilder {
    entries: Vec<IngestedPageMeta>,
    cursor: u32,
}

impl PooledCctxGuard {
    fn acquire(input_len: usize) -> Option<Self> {
        if input_len <= ZSTD_POOLED_INPUT_LIMIT {
            let cached = zstd_cctx_pool().lock().pop();
            let cctx = match cached {
                Some(cctx) => cctx,
                None => CCtx::try_create()?,
            };
            Some(Self {
                cctx: Some(cctx),
                pooled: true,
            })
        } else {
            Some(Self {
                cctx: Some(CCtx::try_create()?),
                pooled: false,
            })
        }
    }

    #[inline]
    const fn is_pooled(&self) -> bool {
        self.pooled
    }

    #[inline]
    fn cctx_mut(&mut self) -> Option<&mut CCtx<'static>> {
        self.cctx.as_mut()
    }
}

impl Drop for PooledCctxGuard {
    fn drop(&mut self) {
        let Some(mut cctx) = self.cctx.take() else {
            return;
        };
        if !self.pooled {
            return;
        }
        if cctx.reset(ResetDirective::SessionAndParameters).is_err()
            || cctx.disable_dictionary().is_err()
        {
            return;
        }
        let overflow = {
            let mut pool = zstd_cctx_pool().lock();
            if pool.len() < ZSTD_CCTX_POOL_MAX {
                pool.push(cctx);
                None
            } else {
                Some(cctx)
            }
        };
        drop(overflow);
    }
}

impl Drop for DctxSessionGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.reset(ResetDirective::SessionOnly);
        let _ = self.0.disable_dictionary();
    }
}

impl PostingGranularity {
    #[inline]
    pub(crate) const fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            0 => Self::Block,
            1 => Self::MiniGroup16,
            2 => Self::Row,
            _ => Self::Universal,
        }
    }
}

impl PageEncodeScratch {
    const fn new() -> Self {
        Self {
            raw_page: Vec::new(),
            key_header: Vec::new(),
            payloads: Vec::new(),
            zstd_buf: Vec::new(),
        }
    }

    fn trim(&mut self) {
        if self.raw_page.capacity() > POSTING_SCRATCH_TRIM_BYTES {
            self.raw_page = Vec::new();
        }
        if self.key_header.capacity() > POSTING_SCRATCH_TRIM_BYTES {
            self.key_header = Vec::new();
        }
        if self.payloads.capacity() > POSTING_SCRATCH_TRIM_BYTES {
            self.payloads = Vec::new();
        }
        if self.zstd_buf.capacity() > POSTING_SCRATCH_TRIM_BYTES {
            self.zstd_buf = Vec::new();
        }
    }
}

impl BucketEncoded {
    pub(crate) fn with_capacity(keys_cap: usize, payload_cap: usize) -> Self {
        let mut payload_starts = Vec::with_capacity(keys_cap.saturating_add(1));
        payload_starts.push(0);
        Self {
            keys: Vec::with_capacity(keys_cap),
            granularities: Vec::with_capacity(keys_cap),
            payload_starts,
            payloads: Vec::with_capacity(payload_cap),
        }
    }

    pub(crate) fn push_delta_ids(
        &mut self,
        key: u64,
        granularity: PostingGranularity,
        ids: &[u32],
    ) {
        if self.payload_starts.is_empty() {
            self.payload_starts.push(0);
        }
        self.keys.push(key);
        self.granularities.push(granularity);
        if granularity != PostingGranularity::Universal {
            let mut prev = 0u32;
            for &id in ids {
                encode_uvarint(u64::from(id.saturating_sub(prev)), &mut self.payloads);
                prev = id;
            }
        }
        self.payload_starts.push(self.payloads.len());
    }

    #[inline]
    pub(crate) fn entry_bytes(&self, idx: usize) -> &[u8] {
        let start = self.payload_starts[idx];
        let end = self.payload_starts[idx + 1];
        &self.payloads[start..end]
    }
}

impl PostingDirBuilder {
    pub(crate) fn with_capacity(pages: usize) -> Self {
        Self {
            entries: Vec::with_capacity(pages),
            cursor: 0,
        }
    }

    pub(crate) fn push_page(
        &mut self,
        first_key: u64,
        mut meta: PostingPageMeta,
        packed_len: usize,
    ) -> Result<(), io::Error> {
        let len_u32 = u32::try_from(packed_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "posting page length exceeds u32 limit",
            )
        })?;
        let next_cursor = self.cursor.checked_add(len_u32).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "posting directory offset exceeds u32 limit",
            )
        })?;
        meta.rel_offset = self.cursor;
        self.cursor = next_cursor;
        self.entries.push((first_key, meta));
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut dir = Vec::with_capacity(4 + self.entries.len() * 24);
        dir.extend_from_slice(
            &u32::try_from(self.entries.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for (first_key, page) in self.entries {
            dir.extend_from_slice(&first_key.to_le_bytes());
            dir.extend_from_slice(&page.rel_offset.to_le_bytes());
            dir.extend_from_slice(&page.len_flags.to_le_bytes());
            dir.extend_from_slice(&page.raw_len.to_le_bytes());
            dir.extend_from_slice(&page.crc32c.to_le_bytes());
        }
        dir
    }
}

impl IngestedDirBuilder {
    pub(crate) fn with_capacity(pages: usize) -> Self {
        Self {
            entries: Vec::with_capacity(pages),
            cursor: 0,
        }
    }

    pub(crate) fn push_page(
        &mut self,
        mut meta: IngestedPageMeta,
        packed_len: usize,
    ) -> Result<(), io::Error> {
        let len_u32 = u32::try_from(packed_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ingested page length exceeds u32 limit",
            )
        })?;
        let next_cursor = self.cursor.checked_add(len_u32).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ingested directory offset exceeds u32 limit",
            )
        })?;
        meta.rel_offset = self.cursor;
        self.cursor = next_cursor;
        self.entries.push(meta);
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut dir = Vec::with_capacity(4 + self.entries.len() * 32);
        dir.extend_from_slice(
            &u32::try_from(self.entries.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for page in self.entries {
            dir.extend_from_slice(&page.first_ts.to_le_bytes());
            dir.extend_from_slice(&page.last_ts.to_le_bytes());
            dir.extend_from_slice(&page.rel_offset.to_le_bytes());
            dir.extend_from_slice(&page.len_flags.to_le_bytes());
            dir.extend_from_slice(&page.raw_len.to_le_bytes());
            dir.extend_from_slice(&page.crc32c.to_le_bytes());
        }
        dir
    }
}

impl RawPostingPageBuilder {
    pub(crate) fn new() -> Self {
        Self {
            keys: Vec::with_capacity(POSTING_PAGE_KEYS),
            granularities: Vec::with_capacity(POSTING_PAGE_KEYS),
            lengths: Vec::with_capacity(POSTING_PAGE_KEYS),
            payloads: Vec::with_capacity(4_096),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub(crate) fn push_raw_bytes(
        &mut self,
        key: u64,
        granularity: PostingGranularity,
        delta_bytes: &[u8],
    ) {
        self.keys.push(key);
        self.granularities.push(granularity);
        if granularity == PostingGranularity::Universal {
            self.lengths.push(0);
        } else {
            self.lengths
                .push(u32::try_from(delta_bytes.len()).unwrap_or(ENTRY_OFFSET_MASK));
            self.payloads.extend_from_slice(delta_bytes);
        }
    }

    pub(crate) fn push_ids(&mut self, key: u64, granularity: PostingGranularity, ids: &[u32]) {
        self.keys.push(key);
        self.granularities.push(granularity);
        if granularity == PostingGranularity::Universal {
            self.lengths.push(0);
            return;
        }
        let start = self.payloads.len();
        let mut prev = 0u32;
        for &id in ids {
            encode_uvarint(u64::from(id.saturating_sub(prev)), &mut self.payloads);
            prev = id;
        }
        let len = self.payloads.len() - start;
        self.lengths
            .push(u32::try_from(len).unwrap_or(ENTRY_OFFSET_MASK));
    }

    pub(crate) fn finish_raw_page(&mut self) -> Option<RawCompactPostingPage> {
        let first_key = *self.keys.first()?;
        let mut body = Vec::with_capacity(
            self.keys.len().div_ceil(4) + self.keys.len() * 2 + self.payloads.len(),
        );
        encode_compact_body(
            &self.granularities,
            &self.lengths,
            &self.payloads,
            &mut body,
        );
        let keys = std::mem::replace(&mut self.keys, Vec::with_capacity(POSTING_PAGE_KEYS));
        self.granularities.clear();
        self.lengths.clear();
        self.payloads.clear();
        Some(RawCompactPostingPage {
            first_key,
            keys,
            body,
        })
    }
}

impl InterpParams {
    #[inline]
    fn new(len: usize, min_key: u64, max_key: u64) -> Self {
        if len <= 1 || max_key <= min_key {
            return Self {
                min_key,
                max_key,
                inv_mul: 0,
            };
        }
        let Ok(last_idx) = u32::try_from(len - 1) else {
            return Self {
                min_key,
                max_key,
                inv_mul: 0,
            };
        };
        let span = u128::from(max_key - min_key);
        let inv_mul = (u128::from(last_idx) << 64) / span;
        Self {
            min_key,
            max_key,
            inv_mul,
        }
    }

    #[inline]
    fn estimate(self, target: u64, len: usize) -> usize {
        // For `target in min_key..=max_key`, `delta <= max_key - min_key = span`, so
        // `delta * inv_mul <= (len - 1) << 64 < 2^96 < u128::MAX` for all `len <= u32::MAX`.
        let delta = u128::from(target.saturating_sub(self.min_key));
        let shifted = delta.wrapping_mul(self.inv_mul) >> 64;
        usize::try_from(shifted).unwrap_or(len - 1).min(len - 1)
    }
}

impl PostingPageMeta {
    #[inline]
    pub(crate) const fn packed_len(self) -> u32 {
        self.len_flags & PACKED_LEN_MASK
    }

    #[inline]
    pub(crate) const fn is_compressed(self) -> bool {
        (self.len_flags & COMPRESSED_FLAG) != 0
    }

    #[inline]
    pub(crate) const fn is_compact(self) -> bool {
        (self.len_flags & COMPACT_PAGE_FLAG) != 0
    }
}

impl IngestedPageMeta {
    #[inline]
    pub(crate) const fn packed_len(self) -> u32 {
        self.len_flags & PACKED_LEN_MASK
    }

    #[inline]
    pub(crate) const fn is_compressed(self) -> bool {
        (self.len_flags & COMPRESSED_FLAG) != 0
    }

    #[inline]
    pub(crate) const fn is_compact(self) -> bool {
        (self.len_flags & COMPACT_PAGE_FLAG) != 0
    }
}

impl PostingDir {
    pub fn find_page(&self, key: u64) -> Option<usize> {
        let len = self.first_keys.len();
        if len == 0 || key < self.first_keys[0] {
            return None;
        }
        if len == 1 || key >= self.first_keys[len - 1] {
            return Some(len - 1);
        }
        if self.interp.inv_mul == 0 {
            return self
                .first_keys
                .partition_point(|&first_key| first_key <= key)
                .checked_sub(1);
        }
        let est = self.interp.estimate(key, len);
        if self.first_keys[est] <= key {
            if est + 1 < len && self.first_keys[est + 1] > key {
                return Some(est);
            }
            let mut lo = est;
            let mut hi = est + 1;
            let mut step = 1usize;
            while hi < len && self.first_keys[hi] <= key {
                lo = hi;
                hi = hi.saturating_add(step);
                step = step.saturating_mul(2);
            }
            let hi = hi.min(len);
            let rel = self.first_keys[lo..hi].partition_point(|&first_key| first_key <= key);
            (lo + rel).checked_sub(1)
        } else {
            if self.first_keys[est - 1] <= key {
                return Some(est - 1);
            }
            let mut hi = est - 1;
            let mut lo = hi.saturating_sub(1);
            let mut step = 2usize;
            while lo > 0 && self.first_keys[lo] > key {
                hi = lo;
                lo = lo.saturating_sub(step);
                step = step.saturating_mul(2);
            }
            let rel = self.first_keys[lo..hi].partition_point(|&first_key| first_key <= key);
            (lo + rel).checked_sub(1)
        }
    }

    pub fn first_page_ge(&self, min_key: u64) -> usize {
        let idx = self
            .first_keys
            .partition_point(|&first_key| first_key < min_key);
        idx.saturating_sub(1)
    }
}

impl PostingEntryRef {
    #[inline]
    pub(crate) const fn byte_len(self) -> usize {
        (self.end - self.start) as usize
    }
}

impl DecodedPostingPage {
    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns the first entry index whose key is greater than or equal to `min_key`.
    #[inline]
    pub(crate) fn first_idx_ge(&self, min_key: u64) -> usize {
        self.keys.partition_point(|&k| k < min_key)
    }

    /// Returns the approximate in-memory footprint of this decoded posting page in bytes.
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.keys.len() * std::mem::size_of::<u64>()
            + self.offsets.len() * std::mem::size_of::<u32>()
            + self.raw.len()
    }

    #[inline]
    fn payloads(&self) -> &[u8] {
        &self.raw
    }

    #[inline]
    pub fn entry(&self, idx: usize) -> Option<PostingPageEntry<'_>> {
        let &key = self.keys.get(idx)?;
        let raw_start = *self.offsets.get(idx)?;
        let raw_end = *self.offsets.get(idx + 1)?;
        let granularity = PostingGranularity::from_bits((raw_start >> GRANULARITY_SHIFT) as u8);
        let start = (raw_start & ENTRY_OFFSET_MASK) as usize;
        let end = (raw_end & ENTRY_OFFSET_MASK) as usize;
        Some(PostingPageEntry {
            key,
            granularity,
            bytes: self.payloads().get(start..end)?,
        })
    }

    #[inline]
    fn entry_ref_at(&self, idx: usize) -> Option<PostingEntryRef> {
        let raw_start = *self.offsets.get(idx)?;
        let raw_end = *self.offsets.get(idx + 1)?;
        let granularity = PostingGranularity::from_bits((raw_start >> GRANULARITY_SHIFT) as u8);
        let start = raw_start & ENTRY_OFFSET_MASK;
        let end = raw_end & ENTRY_OFFSET_MASK;
        if start > end || (end as usize) > self.payloads().len() {
            return None;
        }
        Some(PostingEntryRef {
            granularity,
            start,
            end,
        })
    }

    pub fn lookup_entry(&self, target: u64) -> Option<PostingEntryRef> {
        let len = self.keys.len();
        if len == 0 {
            return None;
        }
        if self.interp.inv_mul == 0 {
            let idx = self.keys.binary_search(&target).ok()?;
            return self.entry_ref_at(idx);
        }
        if target < self.interp.min_key || target > self.interp.max_key {
            return None;
        }
        let est = self.interp.estimate(target, len);
        let (mut lo, mut hi) = match self.keys[est].cmp(&target) {
            std::cmp::Ordering::Equal => return self.entry_ref_at(est),
            std::cmp::Ordering::Less => {
                let mut prev = est;
                let mut probe = est + 1;
                let mut step = 1usize;
                while probe < len && self.keys[probe] < target {
                    prev = probe;
                    probe = probe.saturating_add(step);
                    step = step.saturating_mul(2);
                }
                if probe < len && self.keys[probe] == target {
                    return self.entry_ref_at(probe);
                }
                (prev + 1, probe.min(len))
            }
            std::cmp::Ordering::Greater => {
                if est == 0 {
                    return None;
                }
                let mut next_hi = est;
                let mut probe = est - 1;
                let mut step = 1usize;
                while self.keys[probe] > target {
                    next_hi = probe;
                    if probe == 0 {
                        return None;
                    }
                    probe = probe.saturating_sub(step);
                    step = step.saturating_mul(2);
                }
                if self.keys[probe] == target {
                    return self.entry_ref_at(probe);
                }
                (probe + 1, next_hi)
            }
        };
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.keys[mid].cmp(&target) {
                std::cmp::Ordering::Equal => return self.entry_ref_at(mid),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    #[inline]
    pub fn slice(&self, entry: PostingEntryRef) -> &[u8] {
        self.payloads()
            .get(entry.start as usize..entry.end as usize)
            .unwrap_or(&[])
    }

    pub fn collect_range(&self, min_key: u64, max_key: u64, out: &mut Vec<u32>) {
        let payloads = self.payloads();
        let start_idx = self.keys.partition_point(|&k| k < min_key);
        for idx in start_idx..self.keys.len() {
            if self.keys[idx] > max_key {
                break;
            }
            let start = (self.offsets[idx] & ENTRY_OFFSET_MASK) as usize;
            let end = (self.offsets[idx + 1] & ENTRY_OFFSET_MASK) as usize;
            if let Some(slice) = payloads.get(start..end) {
                DeltaIds::new(slice).decode_into(out);
            }
        }
    }
}

impl<'a> DeltaIds<'a> {
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            prev: 0,
        }
    }

    #[inline]
    pub(crate) fn decode_into(self, out: &mut Vec<u32>) {
        if self.at == 0 && self.prev == 0 && store_simd::decode_delta_u32_all(self.bytes, out) {
            return;
        }
        out.extend(self);
    }
}

impl Iterator for DeltaIds<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        let bytes = self.bytes;
        let at = self.at;
        if at >= bytes.len() {
            return None;
        }
        let b0 = bytes[at];
        let delta = if b0 < 0x80 {
            self.at = at + 1;
            u32::from(b0)
        } else if at + 1 < bytes.len() && bytes[at + 1] < 0x80 {
            let b1 = bytes[at + 1];
            self.at = at + 2;
            u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
        } else {
            u32::try_from(decode_uvarint(bytes, &mut self.at)?).ok()?
        };
        self.prev = self.prev.checked_add(delta)?;
        Some(self.prev)
    }
}

impl<'a> DeltaCursor<'a> {
    const EMPTY: Self = Self {
        bytes: &[],
        at: 0,
        prev: 0,
        cur: None,
    };

    #[inline]
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        let mut cursor = Self {
            bytes,
            at: 0,
            prev: 0,
            cur: None,
        };
        let _ = cursor.step();
        cursor
    }

    #[inline]
    pub(crate) const fn current(&self) -> Option<u32> {
        self.cur
    }

    #[inline]
    pub(crate) const fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
    pub(crate) fn step(&mut self) -> Option<u32> {
        let bytes = self.bytes;
        let len = bytes.len();
        let at = self.at;
        if at >= len {
            self.cur = None;
            return None;
        }
        let b0 = bytes[at];
        let delta = if b0 < 0x80 {
            self.at = at + 1;
            u32::from(b0)
        } else if at + 1 < len && bytes[at + 1] < 0x80 {
            let b1 = bytes[at + 1];
            self.at = at + 2;
            u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
        } else {
            let Some(raw) = decode_uvarint(bytes, &mut self.at) else {
                self.at = len;
                self.cur = None;
                return None;
            };
            let Ok(d) = u32::try_from(raw) else {
                self.at = len;
                self.cur = None;
                return None;
            };
            d
        };
        let Some(next) = self.prev.checked_add(delta) else {
            self.at = len;
            self.cur = None;
            return None;
        };
        self.prev = next;
        self.cur = Some(next);
        Some(next)
    }

    #[inline]
    pub(crate) fn seek(&mut self, target: u32) -> Option<u32> {
        if let Some(c) = self.cur {
            if c >= target {
                return Some(c);
            }
        } else {
            return None;
        }
        let bytes = self.bytes;
        let len = bytes.len();
        let mut at = self.at;
        let mut prev = self.prev;
        while at < len {
            let b0 = bytes[at];
            let delta = if b0 < 0x80 {
                at += 1;
                u32::from(b0)
            } else if at + 1 < len && bytes[at + 1] < 0x80 {
                let b1 = bytes[at + 1];
                at += 2;
                u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
            } else {
                let Some(raw) = decode_uvarint(bytes, &mut at) else {
                    self.at = len;
                    self.cur = None;
                    return None;
                };
                let Ok(d) = u32::try_from(raw) else {
                    self.at = len;
                    self.cur = None;
                    return None;
                };
                d
            };
            let Some(next) = prev.checked_add(delta) else {
                self.at = len;
                self.cur = None;
                return None;
            };
            prev = next;
            if prev >= target {
                self.at = at;
                self.prev = prev;
                self.cur = Some(prev);
                return Some(prev);
            }
        }
        self.at = len;
        self.prev = prev;
        self.cur = None;
        None
    }
}

impl<'a> LeapfrogStore<'a> {
    const fn empty() -> Self {
        Self {
            inline: [DeltaCursor::EMPTY; MAX_LEAPFROG_INLINE],
            len: 0,
            overflow: None,
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [DeltaCursor<'a>] {
        match &mut self.overflow {
            Some(vec) => vec.as_mut_slice(),
            None => &mut self.inline[..self.len],
        }
    }
}

impl<'a> LeapfrogDeltaIter<'a> {
    pub(crate) fn new(slices: &[&'a [u8]], lo: u32, hi: u32) -> Self {
        if slices.is_empty() || lo > hi {
            return Self {
                store: LeapfrogStore::empty(),
                hi,
                done: true,
            };
        }
        let mut store = if slices.len() <= MAX_LEAPFROG_INLINE {
            let mut inline = [DeltaCursor::EMPTY; MAX_LEAPFROG_INLINE];
            for (slot, &slice) in inline.iter_mut().zip(slices.iter()) {
                *slot = DeltaCursor::new(slice);
            }
            LeapfrogStore {
                inline,
                len: slices.len(),
                overflow: None,
            }
        } else {
            let vec: Vec<DeltaCursor<'a>> = slices.iter().map(|&s| DeltaCursor::new(s)).collect();
            LeapfrogStore {
                inline: [DeltaCursor::EMPTY; MAX_LEAPFROG_INLINE],
                len: vec.len(),
                overflow: Some(vec),
            }
        };
        let cursors = store.as_mut_slice();
        if cursors.len() > 1 {
            cursors.sort_unstable_by_key(DeltaCursor::byte_len);
        }
        let done = cursors[0].seek(lo).is_none_or(|v| v > hi);
        Self { store, hi, done }
    }

    #[inline]
    pub(crate) fn seek(&mut self, target: u32) -> Option<u32> {
        if self.done || target > self.hi {
            self.done = true;
            return None;
        }
        let cursors = self.store.as_mut_slice();
        if cursors[0].seek(target).is_none_or(|v| v > self.hi) {
            self.done = true;
            return None;
        }
        self.next()
    }
}

impl Iterator for LeapfrogDeltaIter<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        if self.done {
            return None;
        }
        let cursors = self.store.as_mut_slice();
        let Some(mut max_val) = cursors[0].current() else {
            self.done = true;
            return None;
        };
        if max_val > self.hi {
            self.done = true;
            return None;
        }
        let k = cursors.len();
        if k > 1 {
            let mut matched = 1usize;
            let mut idx = 1usize;
            while matched < k {
                let Some(v) = cursors[idx].seek(max_val) else {
                    self.done = true;
                    return None;
                };
                if v > self.hi {
                    self.done = true;
                    return None;
                }
                if v == max_val {
                    matched += 1;
                } else {
                    max_val = v;
                    matched = 1;
                }
                idx += 1;
                if idx == k {
                    idx = 0;
                }
            }
        }
        if max_val >= self.hi || cursors[0].seek(max_val + 1).is_none_or(|v| v > self.hi) {
            self.done = true;
        }
        Some(max_val)
    }
}

/// Counts the number of delta-uvarint encoded `u32` IDs in `bytes` without allocating.
#[inline]
pub(crate) fn count_delta_u32(bytes: &[u8]) -> u64 {
    let mut at = 0usize;
    let mut prev = 0u32;
    let mut count = 0u64;
    let len = bytes.len();
    while at < len {
        let b0 = bytes[at];
        let delta = if b0 < 0x80 {
            at += 1;
            u32::from(b0)
        } else if at + 1 < len && bytes[at + 1] < 0x80 {
            let b1 = bytes[at + 1];
            at += 2;
            u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
        } else {
            let Some(raw) = decode_uvarint(bytes, &mut at) else {
                break;
            };
            let Ok(d) = u32::try_from(raw) else {
                break;
            };
            d
        };
        let Some(next) = prev.checked_add(delta) else {
            break;
        };
        prev = next;
        count += 1;
    }
    count
}

/// Counts delta-uvarint encoded `u32` IDs by counting terminating bytes (`b < 0x80`) via SWAR.
///
/// Falls back to [`count_delta_u32`] if the slice ends with an incomplete continuation byte.
#[allow(dead_code)]
#[inline]
pub(crate) fn count_delta_u32_fast(bytes: &[u8]) -> u64 {
    let Some(&last) = bytes.last() else {
        return 0;
    };
    if last >= 0x80 {
        return count_delta_u32(bytes);
    }
    let mut count = 0u64;
    let (chunks, tail) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_ne_bytes(chunk);
        count += u64::from(((!word) & 0x8080_8080_8080_8080).count_ones());
    }
    for &b in tail {
        count += u64::from(b < 0x80);
    }
    count
}

/// Counts delta-uvarint encoded `u32` IDs falling within `[lo, hi]` with early stop above `hi`.
#[inline]
pub(crate) fn count_delta_u32_in_range(bytes: &[u8], lo: u32, hi: u32) -> u64 {
    if lo > hi {
        return 0;
    }
    let mut at = 0usize;
    let mut prev = 0u32;
    let mut count = 0u64;
    let len = bytes.len();
    while at < len {
        let b0 = bytes[at];
        let delta = if b0 < 0x80 {
            at += 1;
            u32::from(b0)
        } else if at + 1 < len && bytes[at + 1] < 0x80 {
            let b1 = bytes[at + 1];
            at += 2;
            u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
        } else {
            let Some(raw) = decode_uvarint(bytes, &mut at) else {
                break;
            };
            let Ok(d) = u32::try_from(raw) else {
                break;
            };
            d
        };
        let Some(next) = prev.checked_add(delta) else {
            break;
        };
        prev = next;
        if prev > hi {
            break;
        }
        if prev >= lo {
            count += 1;
        }
    }
    count
}

/// Counts delta-uvarint encoded `u32` IDs falling within any of the sorted, disjoint, inclusive
/// `[lo, hi]` ranges in a single sequential pass with early exit past the last range.
pub(crate) fn count_delta_u32_in_ranges(bytes: &[u8], ranges: &[(u32, u32)]) -> u64 {
    match ranges {
        [] => return 0,
        &[(lo, hi)] => return count_delta_u32_in_range(bytes, lo, hi),
        _ => {}
    }
    let mut range_idx = 0usize;
    let mut cur_lo = ranges[0].0;
    let mut cur_hi = ranges[0].1;
    let mut at = 0usize;
    let mut prev = 0u32;
    let mut count = 0u64;
    let len = bytes.len();
    while at < len {
        let b0 = bytes[at];
        let delta = if b0 < 0x80 {
            at += 1;
            u32::from(b0)
        } else if at + 1 < len && bytes[at + 1] < 0x80 {
            let b1 = bytes[at + 1];
            at += 2;
            u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
        } else {
            let Some(raw) = decode_uvarint(bytes, &mut at) else {
                break;
            };
            let Ok(d) = u32::try_from(raw) else {
                break;
            };
            d
        };
        let Some(next) = prev.checked_add(delta) else {
            break;
        };
        prev = next;
        while prev > cur_hi {
            range_idx += 1;
            if range_idx >= ranges.len() {
                return count;
            }
            cur_lo = ranges[range_idx].0;
            cur_hi = ranges[range_idx].1;
        }
        if prev >= cur_lo {
            count += 1;
        }
    }
    count
}

#[inline]
const fn shifted_bid_bounds(bid_range: Option<(u32, u32)>, shift: u8) -> (u32, u32) {
    let low_mask = (1u32 << shift) - 1;
    match bid_range {
        Some((lo_bid, hi_bid)) => {
            let max_bid = u32::MAX >> shift;
            if lo_bid > max_bid {
                (1, 0)
            } else {
                let lo = lo_bid << shift;
                let hi = if hi_bid >= max_bid {
                    u32::MAX
                } else {
                    (hi_bid << shift) | low_mask
                };
                (lo, hi)
            }
        }
        None => (0, u32::MAX),
    }
}

impl<'a> MiniGroupWithBlockFilterIter<'a> {
    pub(crate) fn new(
        mg_slices: &[&'a [u8]],
        block_slices: &[&'a [u8]],
        bid_range: Option<(u32, u32)>,
    ) -> Self {
        let (mg_lo, mg_hi) = shifted_bid_bounds(bid_range, MINI_GROUP_BITS);
        let mg_iter = LeapfrogDeltaIter::new(mg_slices, mg_lo, mg_hi);
        let (block_iter, cur_block) = if block_slices.is_empty() {
            (None, None)
        } else {
            let (b_lo, b_hi) = bid_range.unwrap_or((0, u32::MAX));
            let mut iter = LeapfrogDeltaIter::new(block_slices, b_lo, b_hi);
            let first = iter.next();
            (Some(iter), first)
        };
        Self {
            mg_iter,
            block_iter,
            cur_block,
        }
    }

    #[inline]
    fn align_mg(&mut self, mg_id: u32) -> Option<u32> {
        align_mg_with_block(
            &mut self.mg_iter,
            self.block_iter.as_mut(),
            &mut self.cur_block,
            mg_id,
        )
    }

    #[inline]
    pub(crate) fn seek(&mut self, target_mg: u32) -> Option<u32> {
        let mg_id = self.mg_iter.seek(target_mg)?;
        self.align_mg(mg_id)
    }
}

#[inline]
fn align_mg_with_block(
    mg_iter: &mut LeapfrogDeltaIter<'_>,
    block_iter: Option<&mut LeapfrogDeltaIter<'_>>,
    cur_block: &mut Option<u32>,
    mut mg_id: u32,
) -> Option<u32> {
    let Some(block_iter) = block_iter else {
        return Some(mg_id);
    };
    let mut allowed_bid = (*cur_block)?;
    let max_shiftable_bid = u32::MAX >> MINI_GROUP_BITS;
    loop {
        let block_id = mg_id >> MINI_GROUP_BITS;
        if block_id == allowed_bid {
            *cur_block = Some(allowed_bid);
            return Some(mg_id);
        }
        if block_id < allowed_bid {
            if allowed_bid > max_shiftable_bid {
                *cur_block = None;
                return None;
            }
            let target = allowed_bid << MINI_GROUP_BITS;
            let Some(next_mg) = mg_iter.seek(target) else {
                *cur_block = None;
                return None;
            };
            mg_id = next_mg;
        } else {
            let Some(next_bid) = block_iter.seek(block_id) else {
                *cur_block = None;
                return None;
            };
            allowed_bid = next_bid;
        }
    }
}

impl Iterator for MiniGroupWithBlockFilterIter<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        let mg_id = self.mg_iter.next()?;
        self.align_mg(mg_id)
    }
}

impl<'a> RowWithMiniGroupAndBlockFilterIter<'a> {
    pub(crate) fn new(
        row_slices: &[&'a [u8]],
        mg_slices: &[&'a [u8]],
        block_slices: &[&'a [u8]],
        bid_range: Option<(u32, u32)>,
        row_bits: u8,
    ) -> Self {
        let (row_lo, row_hi) = shifted_bid_bounds(bid_range, row_bits);
        let row_iter = LeapfrogDeltaIter::new(row_slices, row_lo, row_hi);
        let (mut block_iter, mut cur_block) = if block_slices.is_empty() {
            (None, None)
        } else {
            let (b_lo, b_hi) = bid_range.unwrap_or((0, u32::MAX));
            let mut iter = LeapfrogDeltaIter::new(block_slices, b_lo, b_hi);
            let first = iter.next();
            (Some(iter), first)
        };
        let (mg_iter, cur_mg) = if mg_slices.is_empty() {
            (None, None)
        } else {
            let (mg_lo, mg_hi) = shifted_bid_bounds(bid_range, MINI_GROUP_BITS);
            let mut iter = LeapfrogDeltaIter::new(mg_slices, mg_lo, mg_hi);
            let first = iter.next().and_then(|mg| {
                align_mg_with_block(&mut iter, block_iter.as_mut(), &mut cur_block, mg)
            });
            (Some(iter), first)
        };
        Self {
            row_iter,
            mg_iter,
            cur_mg,
            block_iter,
            cur_block,
            row_bits,
        }
    }

    #[inline]
    fn next_with_block_filter(&mut self) -> Option<u32> {
        let iter = self.block_iter.as_mut()?;
        let mut allowed_bid = self.cur_block?;
        let mut doc_id = self.row_iter.next()?;
        let max_shiftable_bid = u32::MAX >> self.row_bits;
        loop {
            let block_id = doc_id >> self.row_bits;
            if block_id == allowed_bid {
                self.cur_block = Some(allowed_bid);
                return Some(doc_id);
            }
            if block_id < allowed_bid {
                if allowed_bid > max_shiftable_bid {
                    self.cur_block = None;
                    return None;
                }
                let target = allowed_bid << self.row_bits;
                let Some(next_doc) = self.row_iter.seek(target) else {
                    self.cur_block = None;
                    return None;
                };
                doc_id = next_doc;
            } else {
                let Some(next_bid) = iter.seek(block_id) else {
                    self.cur_block = None;
                    return None;
                };
                allowed_bid = next_bid;
            }
        }
    }

    #[inline]
    fn next_with_mg_shifted(&mut self) -> Option<u32> {
        let mg_iter = self.mg_iter.as_mut()?;
        let mut allowed_mg = self.cur_mg?;
        let mut doc_id = self.row_iter.next()?;
        let mini_shift = self.row_bits - MINI_GROUP_BITS;
        let max_shiftable_mg = u32::MAX >> mini_shift;
        loop {
            let doc_mg = doc_id >> mini_shift;
            if doc_mg == allowed_mg {
                self.cur_mg = Some(allowed_mg);
                return Some(doc_id);
            }
            if doc_mg < allowed_mg {
                if allowed_mg > max_shiftable_mg {
                    self.cur_mg = None;
                    return None;
                }
                let target = allowed_mg << mini_shift;
                let Some(next_doc) = self.row_iter.seek(target) else {
                    self.cur_mg = None;
                    return None;
                };
                doc_id = next_doc;
            } else {
                let Some(next_mg) = mg_iter.seek(doc_mg).and_then(|mg| {
                    align_mg_with_block(mg_iter, self.block_iter.as_mut(), &mut self.cur_block, mg)
                }) else {
                    self.cur_mg = None;
                    return None;
                };
                allowed_mg = next_mg;
            }
        }
    }

    #[inline]
    fn next_with_mg_small(&mut self) -> Option<u32> {
        let mg_iter = self.mg_iter.as_mut()?;
        let mut allowed_mg = self.cur_mg?;
        let mut doc_id = self.row_iter.next()?;
        let row_cap = 1u32 << self.row_bits;
        let row_mask = row_cap - 1;
        let max_shiftable_bid = u32::MAX >> self.row_bits;
        let max_mg_bid = u32::MAX >> MINI_GROUP_BITS;
        loop {
            let block_id = doc_id >> self.row_bits;
            if block_id > max_mg_bid {
                self.cur_mg = None;
                return None;
            }
            let row_idx = doc_id & row_mask;
            let doc_mg = (block_id << MINI_GROUP_BITS) | row_idx;
            if doc_mg == allowed_mg {
                self.cur_mg = Some(allowed_mg);
                return Some(doc_id);
            }
            if doc_mg < allowed_mg {
                let allowed_bid = allowed_mg >> MINI_GROUP_BITS;
                let target_group = allowed_mg & 0xf;
                if target_group >= row_cap {
                    if allowed_bid >= max_mg_bid {
                        self.cur_mg = None;
                        return None;
                    }
                    let next_bid = allowed_bid + 1;
                    let Some(next_mg) = mg_iter.seek(next_bid << MINI_GROUP_BITS).and_then(|mg| {
                        align_mg_with_block(
                            mg_iter,
                            self.block_iter.as_mut(),
                            &mut self.cur_block,
                            mg,
                        )
                    }) else {
                        self.cur_mg = None;
                        return None;
                    };
                    allowed_mg = next_mg;
                    continue;
                }
                if allowed_bid > max_shiftable_bid {
                    self.cur_mg = None;
                    return None;
                }
                let target = (allowed_bid << self.row_bits) | target_group;
                let Some(next_doc) = self.row_iter.seek(target) else {
                    self.cur_mg = None;
                    return None;
                };
                doc_id = next_doc;
            } else {
                let Some(next_mg) = mg_iter.seek(doc_mg).and_then(|mg| {
                    align_mg_with_block(mg_iter, self.block_iter.as_mut(), &mut self.cur_block, mg)
                }) else {
                    self.cur_mg = None;
                    return None;
                };
                allowed_mg = next_mg;
            }
        }
    }
}

impl Iterator for RowWithMiniGroupAndBlockFilterIter<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        if self.mg_iter.is_some() {
            if self.row_bits >= MINI_GROUP_BITS {
                self.next_with_mg_shifted()
            } else {
                self.next_with_mg_small()
            }
        } else if self.block_iter.is_some() {
            self.next_with_block_filter()
        } else {
            self.row_iter.next()
        }
    }
}

#[cfg(test)]
impl<'a> RowWithBlockFilterIter<'a> {
    pub(crate) fn new(
        row_slices: &[&'a [u8]],
        block_slices: &[&'a [u8]],
        bid_range: Option<(u32, u32)>,
        shift: u8,
    ) -> Self {
        Self(RowWithMiniGroupAndBlockFilterIter::new(
            row_slices,
            &[],
            block_slices,
            bid_range,
            shift,
        ))
    }
}

#[cfg(test)]
impl Iterator for RowWithBlockFilterIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        self.0.next()
    }
}

#[inline]
const fn uvarint_u32_len(d: u32) -> usize {
    if d < (1 << 7) {
        1
    } else if d < (1 << 14) {
        2
    } else if d < (1 << 21) {
        3
    } else if d < (1 << 28) {
        4
    } else {
        5
    }
}

pub(crate) fn delta_uvarint_byte_len(ids: &[u32]) -> usize {
    let mut prev = 0u32;
    let mut bytes = 0usize;
    for &id in ids {
        bytes += uvarint_u32_len(id.saturating_sub(prev));
        prev = id;
    }
    bytes
}

impl DecodedIngestedPage {
    #[inline]
    pub fn len(&self) -> usize {
        self.times.len()
    }

    #[inline]
    pub(crate) fn times(&self) -> &[i64] {
        &self.times
    }

    #[inline]
    pub(crate) fn doc_ids(&self) -> &[u32] {
        &self.doc_ids
    }

    /// Returns the approximate in-memory footprint of this decoded ingested-time page in bytes.
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.times.len() * std::mem::size_of::<i64>()
            + self.doc_ids.len() * std::mem::size_of::<u32>()
    }

    #[cfg(test)]
    #[inline]
    pub fn entry(&self, idx: usize) -> Option<(i64, u32)> {
        Some((*self.times.get(idx)?, *self.doc_ids.get(idx)?))
    }

    pub fn collect_range(
        &self,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
        out: &mut Vec<u32>,
    ) {
        let lo = since.map_or(0, |s| self.times.partition_point(|&t| t < s.as_millis()));
        let hi = until.map_or(self.times.len(), |u| {
            self.times.partition_point(|&t| t <= u.as_millis())
        });
        if lo < hi {
            out.extend_from_slice(&self.doc_ids[lo..hi]);
        }
    }
}

#[inline]
fn zstd_cctx_pool() -> &'static Mutex<Vec<CCtx<'static>>> {
    ZSTD_CCTX_POOL.get_or_init(|| Mutex::new(Vec::with_capacity(ZSTD_CCTX_POOL_MAX)))
}

fn with_zstd_cctx<T>(
    input_len: usize,
    f: impl FnOnce(&mut CCtx<'static>, bool) -> Option<T>,
) -> Option<T> {
    let mut guard = PooledCctxGuard::acquire(input_len)?;
    let pooled = guard.is_pooled();
    let cctx = guard.cctx_mut()?;
    f(cctx, pooled)
}

pub(crate) fn zstd_compress_tl(raw: &[u8], level: i32) -> Option<Vec<u8>> {
    with_zstd_cctx(raw.len(), |cctx, pooled| {
        cctx.set_parameter(CParameter::CompressionLevel(level))
            .ok()?;
        if pooled {
            cctx.set_parameter(CParameter::WindowLog(ZSTD_POOLED_WINDOW_LOG))
                .ok()?;
        }
        let mut out = Vec::with_capacity(compress_bound(raw.len()));
        cctx.compress2(&mut out, raw).ok()?;
        Some(out)
    })
}

/// Compresses `raw` into the high-water `scratch` buffer without truncating or zero-filling on reuse.
/// Returns `Some(written)` when compression succeeds and strictly shrinks `raw`.
pub(crate) fn zstd_compress_tl_scratch(
    raw: &[u8],
    level: i32,
    scratch: &mut Vec<u8>,
) -> Option<usize> {
    if raw.len() <= 1 {
        return None;
    }
    if scratch.len() < raw.len() {
        scratch.resize(raw.len(), 0);
    }
    let written = with_zstd_cctx(raw.len(), |cctx, pooled| {
        cctx.set_parameter(CParameter::CompressionLevel(level))
            .ok()?;
        if pooled {
            cctx.set_parameter(CParameter::WindowLog(ZSTD_POOLED_WINDOW_LOG))
                .ok()?;
        }
        cctx.compress2(&mut scratch[..raw.len()], raw).ok()
    })?;
    (written < raw.len()).then_some(written)
}

/// Trains a bounded Zstd dictionary from concatenated payload samples.
pub(crate) fn zstd_train_dict(
    samples_buf: &[u8],
    sample_sizes: &[usize],
    max_dict_bytes: usize,
) -> Option<Vec<u8>> {
    if sample_sizes.len() < 8 || samples_buf.len() < 4_096 || max_dict_bytes < 1_024 {
        return None;
    }
    let dict = zstd::dict::from_continuous(samples_buf, sample_sizes, max_dict_bytes).ok()?;
    (dict.len() >= 256).then_some(dict)
}

/// Compresses `raw` using a pre-prepared segment Zstd dictionary into `scratch`.
pub(crate) fn zstd_compress_dict_scratch(
    raw: &[u8],
    dict: &zstd::dict::EncoderDictionary<'static>,
    scratch: &mut Vec<u8>,
) -> Option<usize> {
    if raw.len() <= 1 {
        return None;
    }
    if scratch.len() < raw.len() {
        scratch.resize(raw.len(), 0);
    }
    let written = with_zstd_cctx(raw.len(), |cctx, _pooled| {
        cctx.compress_using_cdict(&mut scratch[..raw.len()], raw, dict.as_cdict())
            .ok()
    })?;
    (written < raw.len()).then_some(written)
}

fn with_zstd_dctx<T>(f: impl FnOnce(&mut DCtx<'static>) -> Option<T>) -> Option<T> {
    ZSTD_DCTX.with(|cell| {
        let mut slot = cell.borrow_mut();
        let dctx = match slot.as_mut() {
            Some(dctx) => dctx,
            None => slot.insert(DCtx::try_create()?),
        };
        let guard = DctxSessionGuard(dctx);
        f(guard.0)
    })
}

fn with_zstd_stream_dctx<T>(f: impl FnOnce(&mut DCtx<'static>) -> Option<T>) -> Option<T> {
    with_zstd_dctx(|dctx| {
        dctx.reset(ResetDirective::SessionOnly).ok()?;
        dctx.disable_dictionary().ok()?;
        f(dctx)
    })
}

fn with_zstd_dict_stream_dctx<T>(
    dict: &zstd::dict::DecoderDictionary<'static>,
    f: impl FnOnce(&mut DCtx<'static>) -> Option<T>,
) -> Option<T> {
    with_zstd_dctx(|dctx| {
        dctx.reset(ResetDirective::SessionOnly).ok()?;
        dctx.ref_ddict(dict.as_ddict()).ok()?;
        f(dctx)
    })
}

fn dctx_read_exact_append(
    dctx: &mut DCtx<'static>,
    input: &mut InBuffer<'_>,
    buf: &mut Vec<u8>,
    target_len: usize,
) -> Option<()> {
    if buf.len() >= target_len {
        return Some(());
    }
    let old_len = buf.len();
    buf.resize(target_len, 0);
    let mut written = old_len;
    while written < target_len {
        let prev_in = input.pos();
        let mut ob = OutBuffer::around(&mut buf[written..target_len]);
        let Ok(hint) = dctx.decompress_stream(&mut ob, input) else {
            buf.truncate(old_len);
            return None;
        };
        let made = ob.pos();
        written += made;
        if written == target_len {
            return Some(());
        }
        if (made == 0 && input.pos() == prev_in) || (hint == 0 && input.pos() >= input.src.len()) {
            buf.truncate(old_len);
            return None;
        }
    }
    Some(())
}

fn dctx_decompress_stream_exact(
    dctx: &mut DCtx<'static>,
    packed: &[u8],
    raw_len: usize,
    out: &mut Vec<u8>,
) -> Option<()> {
    out.reserve(raw_len.min(ZSTD_STREAM_INIT_CAP));
    let mut input = InBuffer::around(packed);
    let mut chunk = [0u8; 16 << 10];
    loop {
        let prev_in = input.pos();
        let mut ob = OutBuffer::around(&mut chunk);
        let hint = dctx.decompress_stream(&mut ob, &mut input).ok()?;
        let produced = ob.as_slice();
        if out.len().saturating_add(produced.len()) > raw_len {
            return None;
        }
        out.extend_from_slice(produced);
        if hint == 0 {
            if input.pos() >= input.src.len() {
                return (out.len() == raw_len).then_some(());
            }
        } else if produced.is_empty() && input.pos() == prev_in {
            return None;
        }
    }
}

fn zstd_decompress_dict_stream_exact(
    packed: &[u8],
    raw_len: usize,
    dict: &zstd::dict::DecoderDictionary<'static>,
    out: &mut Vec<u8>,
) -> bool {
    out.clear();
    if packed.is_empty() {
        return false;
    }
    let ok = with_zstd_dict_stream_dctx(dict, |dctx| {
        dctx_decompress_stream_exact(dctx, packed, raw_len, out)
    });
    if ok.is_some() {
        true
    } else {
        out.clear();
        false
    }
}

/// Decompresses a dictionary-compressed Zstd column frame into `out`.
pub(crate) fn zstd_decompress_dict_into(
    packed: &[u8],
    raw_len: usize,
    dict: &zstd::dict::DecoderDictionary<'static>,
    out: &mut Vec<u8>,
) -> bool {
    if raw_len > MAX_ZSTD_DECOMPRESS_BYTES {
        out.clear();
        return false;
    }
    if raw_len > ZSTD_BULK_FAST_LIMIT {
        return zstd_decompress_dict_stream_exact(packed, raw_len, dict, out);
    }
    out.resize(raw_len, 0);
    let written = with_zstd_dctx(|dctx| {
        dctx.decompress_using_ddict(&mut out[..raw_len], packed, dict.as_ddict())
            .ok()
    });
    if written == Some(raw_len) {
        true
    } else {
        out.clear();
        false
    }
}

/// Decompresses the first `want` bytes of a dictionary-compressed Zstd column into `out`.
pub(crate) fn zstd_decompress_dict_prefix_into(
    packed: &[u8],
    raw_len: usize,
    prefix_len: usize,
    dict: &zstd::dict::DecoderDictionary<'static>,
    out: &mut Vec<u8>,
) -> bool {
    if raw_len > MAX_ZSTD_DECOMPRESS_BYTES {
        out.clear();
        return false;
    }
    let want = prefix_len.min(raw_len);
    if want == 0 {
        out.clear();
        return true;
    }
    if want >= raw_len
        || raw_len <= ZSTD_PREFIX_BULK_LIMIT
        || want.saturating_mul(4) >= raw_len.saturating_mul(3)
    {
        if zstd_decompress_dict_into(packed, raw_len, dict, out) {
            out.truncate(want);
            return true;
        }
        out.clear();
        return false;
    }
    out.clear();
    if packed.is_empty() {
        return false;
    }
    let ok = with_zstd_dict_stream_dctx(dict, |dctx| {
        let mut input = InBuffer::around(packed);
        dctx_read_exact_append(dctx, &mut input, out, want)
    });
    if ok.is_some() && out.len() == want {
        true
    } else {
        out.clear();
        false
    }
}

#[cfg(test)]
pub(crate) fn zstd_compress_tl_into(raw: &[u8], level: i32, out: &mut Vec<u8>) -> bool {
    if let Some(len) = zstd_compress_tl_scratch(raw, level, out) {
        out.truncate(len);
        true
    } else {
        out.clear();
        false
    }
}

fn with_zstd_cold_buf<T>(f: impl FnOnce(&mut Vec<u8>) -> T) -> T {
    ZSTD_COLD_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        let out = f(&mut buf);
        if buf.capacity() > POSTING_SCRATCH_TRIM_BYTES {
            *buf = Vec::new();
        }
        out
    })
}

fn zstd_decompress_stream_exact(packed: &[u8], raw_len: usize, out: &mut Vec<u8>) -> bool {
    out.clear();
    if packed.is_empty() {
        return false;
    }
    let ok = with_zstd_stream_dctx(|dctx| dctx_decompress_stream_exact(dctx, packed, raw_len, out));
    if ok.is_some() {
        true
    } else {
        out.clear();
        false
    }
}

pub(crate) fn zstd_decompress_tl(packed: &[u8], raw_len: usize) -> Option<Vec<u8>> {
    if raw_len > MAX_ZSTD_DECOMPRESS_BYTES {
        return None;
    }
    if raw_len > ZSTD_BULK_FAST_LIMIT {
        let mut out = Vec::new();
        return zstd_decompress_stream_exact(packed, raw_len, &mut out).then_some(out);
    }
    let mut out = Vec::with_capacity(raw_len);
    let written = with_zstd_dctx(|dctx| dctx.decompress(&mut out, packed).ok())?;
    (written == raw_len && out.len() == raw_len).then_some(out)
}

pub(crate) fn zstd_decompress_tl_into(packed: &[u8], raw_len: usize, out: &mut Vec<u8>) -> bool {
    if raw_len > MAX_ZSTD_DECOMPRESS_BYTES {
        out.clear();
        return false;
    }
    if raw_len > ZSTD_BULK_FAST_LIMIT {
        return zstd_decompress_stream_exact(packed, raw_len, out);
    }
    out.resize(raw_len, 0);
    let written = with_zstd_dctx(|dctx| dctx.decompress(&mut out[..raw_len], packed).ok());
    if written == Some(raw_len) {
        true
    } else {
        out.clear();
        false
    }
}

pub(crate) fn zstd_decompress_prefix_tl_into(
    packed: &[u8],
    raw_len: usize,
    prefix_len: usize,
    out: &mut Vec<u8>,
) -> bool {
    if raw_len > MAX_ZSTD_DECOMPRESS_BYTES {
        out.clear();
        return false;
    }
    let want = prefix_len.min(raw_len);
    if want == 0 {
        out.clear();
        return true;
    }
    if want >= raw_len
        || raw_len <= ZSTD_PREFIX_BULK_LIMIT
        || want.saturating_mul(4) >= raw_len.saturating_mul(3)
    {
        if zstd_decompress_tl_into(packed, raw_len, out) {
            out.truncate(want);
            return true;
        }
        out.clear();
        return false;
    }
    out.clear();
    if packed.is_empty() {
        return false;
    }
    let ok = with_zstd_stream_dctx(|dctx| {
        let mut input = InBuffer::around(packed);
        dctx_read_exact_append(dctx, &mut input, out, want)
    });
    if ok.is_some() && out.len() == want {
        true
    } else {
        out.clear();
        false
    }
}

pub(crate) fn stream_single_posting_bucket<E>(
    bucket: &BucketEncoded,
    zstd_level: i32,
    mut emit_body: impl FnMut(&[u8]) -> Result<(), E>,
    map_overflow_err: impl Fn() -> E,
) -> Result<Vec<u8>, E> {
    let total_keys = bucket.keys.len();
    if total_keys == 0 {
        return Ok(Vec::new());
    }
    let page_count = total_keys.div_ceil(POSTING_PAGE_KEYS);
    let mut dir = PostingDirBuilder::with_capacity(page_count);
    for page_idx in 0..page_count {
        let start = page_idx * POSTING_PAGE_KEYS;
        let end = (start + POSTING_PAGE_KEYS).min(total_keys);
        let (first_key, meta, packed) =
            encode_posting_page_from_single_bucket(bucket, start, end, zstd_level);
        emit_body(&packed)?;
        dir.push_page(first_key, meta, packed.len())
            .map_err(|_| map_overflow_err())?;
    }
    Ok(dir.finish())
}

pub(crate) fn stream_posting_buckets<E>(
    buckets: &Arc<[BucketEncoded; 256]>,
    zstd_level: i32,
    inner_workers: usize,
    mut emit_body: impl FnMut(&[u8]) -> Result<(), E>,
    map_pool_err: impl Fn(PoolError) -> E,
    map_overflow_err: impl Fn() -> E,
) -> Result<Vec<u8>, E> {
    let mut bucket_key_offsets = [0usize; 257];
    for b in 0..256 {
        bucket_key_offsets[b + 1] = bucket_key_offsets[b] + buckets[b].keys.len();
    }
    let total_keys = bucket_key_offsets[256];
    if total_keys == 0 {
        return Ok(Vec::new());
    }
    let page_count = total_keys.div_ceil(POSTING_PAGE_KEYS);
    let mut dir = PostingDirBuilder::with_capacity(page_count);
    if inner_workers <= 1 || page_count < 4 {
        for page_idx in 0..page_count {
            let (first_key, meta, packed) = encode_posting_page_from_buckets(
                buckets,
                &bucket_key_offsets,
                total_keys,
                page_idx,
                zstd_level,
            );
            emit_body(&packed)?;
            dir.push_page(first_key, meta, packed.len())
                .map_err(|_| map_overflow_err())?;
        }
        return Ok(dir.finish());
    }
    let mut batch_start = 0usize;
    while batch_start < page_count {
        let batch_len = (page_count - batch_start).min(STREAM_ENCODE_PAGE_BATCH);
        let workers = if batch_len < 4 { 1 } else { inner_workers };
        let buckets_ref = Arc::clone(buckets);
        let batch = segment_pool()
            .run_collect(batch_len, workers, move |offset| {
                encode_posting_page_from_buckets(
                    &buckets_ref,
                    &bucket_key_offsets,
                    total_keys,
                    batch_start + offset,
                    zstd_level,
                )
            })
            .map_err(&map_pool_err)?;
        for (first_key, meta, packed) in batch {
            emit_body(&packed)?;
            dir.push_page(first_key, meta, packed.len())
                .map_err(|_| map_overflow_err())?;
        }
        batch_start += batch_len;
    }
    Ok(dir.finish())
}

#[cfg(test)]
pub(crate) fn encode_single_posting_bucket(
    bucket: &BucketEncoded,
    zstd_level: i32,
) -> (Vec<u8>, Vec<u8>) {
    let total_keys = bucket.keys.len();
    if total_keys == 0 {
        return (Vec::new(), Vec::new());
    }
    let page_count = total_keys.div_ceil(POSTING_PAGE_KEYS);
    let mut encoded_pages = Vec::with_capacity(page_count);
    for page_idx in 0..page_count {
        let start = page_idx * POSTING_PAGE_KEYS;
        let end = (start + POSTING_PAGE_KEYS).min(total_keys);
        encoded_pages.push(encode_posting_page_from_single_bucket(
            bucket, start, end, zstd_level,
        ));
    }
    assemble_posting_parts(encoded_pages)
}

#[cfg(test)]
pub(crate) fn encode_posting_buckets_parallel(
    buckets: Arc<[BucketEncoded; 256]>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(Vec<u8>, Vec<u8>), PoolError> {
    let mut bucket_key_offsets = [0usize; 257];
    for b in 0..256 {
        bucket_key_offsets[b + 1] = bucket_key_offsets[b] + buckets[b].keys.len();
    }
    let total_keys = bucket_key_offsets[256];
    if total_keys == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let page_count = total_keys.div_ceil(POSTING_PAGE_KEYS);
    let workers = if page_count < 4 { 1 } else { inner_workers };
    let encoded_pages = segment_pool().run_collect(page_count, workers, move |page_idx| {
        encode_posting_page_from_buckets(
            &buckets,
            &bucket_key_offsets,
            total_keys,
            page_idx,
            zstd_level,
        )
    })?;
    Ok(assemble_posting_parts(encoded_pages))
}

pub(crate) fn compress_raw_posting_pages_batch(
    pages: Vec<RawCompactPostingPage>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<(u64, PostingPageMeta, Vec<u8>)>, PoolError> {
    if pages.is_empty() {
        return Ok(Vec::new());
    }
    let page_count = pages.len();
    let workers = if page_count < 4 { 1 } else { inner_workers };
    let pages_arc: Arc<[RawCompactPostingPage]> = Arc::from(pages);
    segment_pool().run_collect(page_count, workers, move |idx| {
        let page = &pages_arc[idx];
        compress_compact_posting_page(page.first_key, &page.keys, &page.body, zstd_level)
    })
}

pub(crate) fn stream_single_ingested_bucket<E>(
    bucket: &IngestedBucket,
    zstd_level: i32,
    mut emit_body: impl FnMut(&[u8]) -> Result<(), E>,
    map_overflow_err: impl Fn() -> E,
) -> Result<Vec<u8>, E> {
    let total_rows = bucket.times_u.len();
    if total_rows == 0 {
        return Ok(Vec::new());
    }
    let page_count = total_rows.div_ceil(INGESTED_PAGE_ROWS);
    let mut dir = IngestedDirBuilder::with_capacity(page_count);
    for page_idx in 0..page_count {
        let start = page_idx * INGESTED_PAGE_ROWS;
        let end = (start + INGESTED_PAGE_ROWS).min(total_rows);
        let (meta, packed) =
            encode_ingested_page_from_single_bucket(bucket, start, end, zstd_level);
        emit_body(&packed)?;
        dir.push_page(meta, packed.len())
            .map_err(|_| map_overflow_err())?;
    }
    Ok(dir.finish())
}

pub(crate) fn stream_ingested_buckets<E>(
    buckets: &Arc<[IngestedBucket; 256]>,
    zstd_level: i32,
    inner_workers: usize,
    mut emit_body: impl FnMut(&[u8]) -> Result<(), E>,
    map_pool_err: impl Fn(PoolError) -> E,
    map_overflow_err: impl Fn() -> E,
) -> Result<Vec<u8>, E> {
    let mut bucket_row_offsets = [0usize; 257];
    for b in 0..256 {
        bucket_row_offsets[b + 1] = bucket_row_offsets[b] + buckets[b].times_u.len();
    }
    let total_rows = bucket_row_offsets[256];
    if total_rows == 0 {
        return Ok(Vec::new());
    }
    let page_count = total_rows.div_ceil(INGESTED_PAGE_ROWS);
    let mut dir = IngestedDirBuilder::with_capacity(page_count);
    if inner_workers <= 1 || page_count < 4 {
        for page_idx in 0..page_count {
            let (meta, packed) = encode_ingested_page_from_buckets(
                buckets,
                &bucket_row_offsets,
                total_rows,
                page_idx,
                zstd_level,
            );
            emit_body(&packed)?;
            dir.push_page(meta, packed.len())
                .map_err(|_| map_overflow_err())?;
        }
        return Ok(dir.finish());
    }
    let mut batch_start = 0usize;
    while batch_start < page_count {
        let batch_len = (page_count - batch_start).min(STREAM_ENCODE_PAGE_BATCH);
        let workers = if batch_len < 4 { 1 } else { inner_workers };
        let buckets_ref = Arc::clone(buckets);
        let batch = segment_pool()
            .run_collect(batch_len, workers, move |offset| {
                encode_ingested_page_from_buckets(
                    &buckets_ref,
                    &bucket_row_offsets,
                    total_rows,
                    batch_start + offset,
                    zstd_level,
                )
            })
            .map_err(&map_pool_err)?;
        for (meta, packed) in batch {
            emit_body(&packed)?;
            dir.push_page(meta, packed.len())
                .map_err(|_| map_overflow_err())?;
        }
        batch_start += batch_len;
    }
    Ok(dir.finish())
}

#[cfg(test)]
pub(crate) fn encode_single_ingested_bucket(
    bucket: &IngestedBucket,
    zstd_level: i32,
) -> (Vec<u8>, Vec<u8>) {
    let total_rows = bucket.times_u.len();
    if total_rows == 0 {
        return (Vec::new(), Vec::new());
    }
    let page_count = total_rows.div_ceil(INGESTED_PAGE_ROWS);
    let mut encoded_pages = Vec::with_capacity(page_count);
    for page_idx in 0..page_count {
        let start = page_idx * INGESTED_PAGE_ROWS;
        let end = (start + INGESTED_PAGE_ROWS).min(total_rows);
        encoded_pages.push(encode_ingested_page_from_single_bucket(
            bucket, start, end, zstd_level,
        ));
    }
    assemble_ingested_parts(encoded_pages)
}

#[cfg(test)]
pub(crate) fn encode_ingested_buckets_parallel(
    buckets: Arc<[IngestedBucket; 256]>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<(Vec<u8>, Vec<u8>), PoolError> {
    let mut bucket_row_offsets = [0usize; 257];
    for b in 0..256 {
        bucket_row_offsets[b + 1] = bucket_row_offsets[b] + buckets[b].times_u.len();
    }
    let total_rows = bucket_row_offsets[256];
    if total_rows == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let page_count = total_rows.div_ceil(INGESTED_PAGE_ROWS);
    let workers = if page_count < 4 { 1 } else { inner_workers };
    let encoded_pages = segment_pool().run_collect(page_count, workers, move |page_idx| {
        encode_ingested_page_from_buckets(
            &buckets,
            &bucket_row_offsets,
            total_rows,
            page_idx,
            zstd_level,
        )
    })?;
    Ok(assemble_ingested_parts(encoded_pages))
}

pub(crate) fn build_raw_ingested_page(rows: &[(i64, u32)]) -> Option<(i64, i64, Vec<u8>)> {
    let first_ts = rows.first()?.0;
    let last_ts = rows.last()?.0;
    let count_u16 = u16::try_from(rows.len()).unwrap_or(u16::MAX);
    let mut raw_page = Vec::with_capacity(10 + rows.len() * 6);
    raw_page.extend_from_slice(&count_u16.to_le_bytes());
    raw_page.extend_from_slice(&first_ts.to_le_bytes());
    let mut prev = first_ts;
    for &(ts, _) in rows {
        let delta = ts.wrapping_sub(prev).cast_unsigned();
        encode_uvarint(delta, &mut raw_page);
        prev = ts;
    }
    encode_transposed_doc_ids(
        rows.iter().map(|&(_, doc_id)| doc_id),
        rows.len(),
        &mut raw_page,
    );
    Some((first_ts, last_ts, raw_page))
}

pub(crate) fn compress_raw_ingested_pages_batch(
    pages: Vec<(i64, i64, Vec<u8>)>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<(IngestedPageMeta, Vec<u8>)>, PoolError> {
    if pages.is_empty() {
        return Ok(Vec::new());
    }
    let page_count = pages.len();
    let workers = if page_count < 4 { 1 } else { inner_workers };
    let pages_arc: Arc<[(i64, i64, Vec<u8>)]> = Arc::from(pages);
    segment_pool().run_collect(page_count, workers, move |idx| {
        let (first_ts, last_ts, ref raw_page) = pages_arc[idx];
        compress_ingested_raw_page(first_ts, last_ts, raw_page, zstd_level)
    })
}

pub(crate) fn decode_posting_dir(bytes: &[u8]) -> Option<PostingDir> {
    if bytes.is_empty() {
        return Some(PostingDir {
            first_keys: Box::default(),
            pages: Box::default(),
            interp: InterpParams::default(),
        });
    }
    if bytes.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let dir_end = 4usize.checked_add(count.checked_mul(24)?)?;
    if bytes.len() < dir_end {
        return None;
    }
    let mut first_keys = Vec::with_capacity(count);
    let mut pages = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 4 + idx * 24;
        let first_key = u64::from_le_bytes(bytes[base..base + 8].try_into().ok()?);
        let rel_offset = u32::from_le_bytes(bytes[base + 8..base + 12].try_into().ok()?);
        let len_flags = u32::from_le_bytes(bytes[base + 12..base + 16].try_into().ok()?);
        let raw_len = u32::from_le_bytes(bytes[base + 16..base + 20].try_into().ok()?);
        let crc32c = u32::from_le_bytes(bytes[base + 20..base + 24].try_into().ok()?);
        first_keys.push(first_key);
        pages.push(PostingPageMeta {
            rel_offset,
            len_flags,
            raw_len,
            crc32c,
        });
    }
    let interp = match (first_keys.first(), first_keys.last()) {
        (Some(&first), Some(&last)) => InterpParams::new(first_keys.len(), first, last),
        _ => InterpParams::default(),
    };
    Some(PostingDir {
        first_keys: first_keys.into_boxed_slice(),
        pages: pages.into_boxed_slice(),
        interp,
    })
}

pub(crate) fn decode_posting_page(
    packed: &[u8],
    page_ref: PostingPageMeta,
) -> Option<DecodedPostingPage> {
    if (page_ref.raw_len as usize) > MAX_DECODED_PAGE_BYTES {
        return None;
    }
    if crc32c::crc32c(packed) != page_ref.crc32c {
        return None;
    }
    if page_ref.is_compact() {
        return decode_compact_posting_page_verified(packed, page_ref);
    }
    let raw_vec = if page_ref.is_compressed() {
        zstd_decompress_tl(packed, page_ref.raw_len as usize)?
    } else {
        if packed.len() != page_ref.raw_len as usize {
            return None;
        }
        packed.to_vec()
    };
    if raw_vec.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([raw_vec[0], raw_vec[1]]) as usize;
    let keys_end = 2usize.checked_add(count.checked_mul(8)?)?;
    let offsets_end = keys_end.checked_add(count.checked_add(1)?.checked_mul(4)?)?;
    if raw_vec.len() < offsets_end {
        return None;
    }
    let payload_len = raw_vec.len() - offsets_end;
    let mut keys = Vec::with_capacity(count);
    for chunk in raw_vec[2..keys_end].chunks_exact(8) {
        keys.push(u64::from_le_bytes(chunk.try_into().ok()?));
    }
    let mut offsets = Vec::with_capacity(count + 1);
    for chunk in raw_vec[keys_end..offsets_end].chunks_exact(4) {
        let raw_off = u32::from_le_bytes(chunk.try_into().ok()?);
        let off = (raw_off & ENTRY_OFFSET_MASK) as usize;
        if off > payload_len {
            return None;
        }
        offsets.push(raw_off);
    }
    let interp = match (keys.first(), keys.last()) {
        (Some(&first), Some(&last)) => InterpParams::new(keys.len(), first, last),
        _ => InterpParams::default(),
    };
    Some(DecodedPostingPage {
        keys: keys.into_boxed_slice(),
        offsets: offsets.into_boxed_slice(),
        raw: Box::<[u8]>::from(&raw_vec[offsets_end..]),
        interp,
    })
}

fn decode_compact_posting_page_verified(
    packed: &[u8],
    page_ref: PostingPageMeta,
) -> Option<DecodedPostingPage> {
    if packed.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([packed[0], packed[1]]) as usize;
    let mut keys = vec![0u64; count];
    let key_header_end = decode_compact_keys_body(packed, &mut keys)?;
    let body_packed = packed.get(key_header_end..)?;
    let raw_body = if page_ref.is_compressed() {
        zstd_decompress_tl(body_packed, page_ref.raw_len as usize)?
    } else {
        if body_packed.len() != page_ref.raw_len as usize {
            return None;
        }
        body_packed.to_vec()
    };
    let tags_len = count.div_ceil(4);
    if raw_body.len() < tags_len {
        return None;
    }
    let mut lengths = vec![0u32; count];
    let len_bytes = store_simd::decode_uvarint_u32_slice(&raw_body[tags_len..], &mut lengths)?;
    let payload_base_usize = tags_len.checked_add(len_bytes)?;
    let payload_len = raw_body.len().checked_sub(payload_base_usize)?;
    if payload_len > ENTRY_OFFSET_MASK as usize {
        return None;
    }
    let mut offsets = Vec::with_capacity(count + 1);
    let mut cursor = 0u32;
    for (idx, &len) in lengths.iter().enumerate() {
        let g = (raw_body[idx >> 2] >> ((idx & 3) * 2)) & 3;
        offsets.push((u32::from(g) << GRANULARITY_SHIFT) | cursor);
        cursor = cursor.checked_add(len)?;
    }
    if cursor as usize != payload_len {
        return None;
    }
    offsets.push(cursor);
    let interp = match (keys.first(), keys.last()) {
        (Some(&first), Some(&last)) => InterpParams::new(keys.len(), first, last),
        _ => InterpParams::default(),
    };
    Some(DecodedPostingPage {
        keys: keys.into_boxed_slice(),
        offsets: offsets.into_boxed_slice(),
        raw: Box::<[u8]>::from(&raw_body[payload_base_usize..]),
        interp,
    })
}

/// Performs a single-term cold lookup on an encoded posting page.
///
/// For compact pages, scans the uncompressed Golomb-Rice key header in a single pass with early
/// stop on miss and zero Zstd work; on hit, stream-decompresses Zstd only up to the target
/// entry's end offset. Legacy pages stream-decompress only through keys+offsets on miss or
/// through the target entry's end offset on hit.
pub(crate) fn lookup_cold_posting_entry(
    packed: &[u8],
    page_ref: PostingPageMeta,
    target: u64,
) -> Option<ColdPostingLookup> {
    if (page_ref.raw_len as usize) > MAX_DECODED_PAGE_BYTES {
        return None;
    }
    if crc32c::crc32c(packed) != page_ref.crc32c {
        return None;
    }
    if page_ref.is_compact() {
        return lookup_cold_compact_verified(packed, page_ref, target);
    }
    lookup_cold_legacy_verified(packed, page_ref, target)
}

fn lookup_cold_compact_verified(
    packed: &[u8],
    page_ref: PostingPageMeta,
    target: u64,
) -> Option<ColdPostingLookup> {
    if packed.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([packed[0], packed[1]]) as usize;
    let raw_len = page_ref.raw_len as usize;
    if count == 0 {
        return (page_ref.is_compressed() || packed.len() - 2 == raw_len)
            .then_some(ColdPostingLookup::Absent);
    }
    let (hit_idx, key_header_end) = match search_compact_keys_header(packed, count, target)? {
        CompactKeySearch::Absent => return Some(ColdPostingLookup::Absent),
        CompactKeySearch::Hit {
            hit_idx,
            key_header_end,
        } => (hit_idx, key_header_end),
    };
    let body_packed = packed.get(key_header_end..)?;
    if !page_ref.is_compressed() {
        if body_packed.len() != raw_len {
            return None;
        }
        return extract_compact_entry_raw(body_packed, count, hit_idx);
    }
    extract_compact_entry_zstd_prefix(body_packed, raw_len, count, hit_idx)
}

fn extract_compact_entry_raw(
    body: &[u8],
    count: usize,
    hit_idx: usize,
) -> Option<ColdPostingLookup> {
    let tags_len = count.div_ceil(4);
    if body.len() < tags_len {
        return None;
    }
    let granularity =
        PostingGranularity::from_bits((body[hit_idx >> 2] >> ((hit_idx & 3) * 2)) & 3);
    let mut stack_lens = [0u32; POSTING_PAGE_KEYS];
    let mut heap_lens = Vec::new();
    let lengths: &mut [u32] = if count <= POSTING_PAGE_KEYS {
        &mut stack_lens[..count]
    } else {
        heap_lens.resize(count, 0);
        &mut heap_lens
    };
    let len_bytes = store_simd::decode_uvarint_u32_slice(&body[tags_len..], lengths)?;
    let payload_base = tags_len.checked_add(len_bytes)?;
    let mut start = 0usize;
    let mut total = 0usize;
    for (idx, &len_u32) in lengths.iter().enumerate() {
        let len = len_u32 as usize;
        if idx < hit_idx {
            start = start.checked_add(len)?;
        }
        total = total.checked_add(len)?;
    }
    if payload_base.checked_add(total) != Some(body.len()) || total > ENTRY_OFFSET_MASK as usize {
        return None;
    }
    if granularity == PostingGranularity::Universal {
        return Some(ColdPostingLookup::Universal);
    }
    let hit_len = lengths[hit_idx] as usize;
    let entry_start = payload_base.checked_add(start)?;
    let entry_end = entry_start.checked_add(hit_len)?;
    Some(ColdPostingLookup::Hit {
        granularity,
        bytes: body.get(entry_start..entry_end)?.into(),
    })
}

fn extract_compact_entry_zstd_prefix(
    body_packed: &[u8],
    raw_len: usize,
    count: usize,
    hit_idx: usize,
) -> Option<ColdPostingLookup> {
    let tags_len = count.div_ceil(4);
    let min_header = tags_len.checked_add(count)?;
    if min_header > raw_len {
        return None;
    }
    if raw_len <= ZSTD_PREFIX_BULK_LIMIT {
        return with_zstd_cold_buf(|buf| {
            zstd_decompress_tl_into(body_packed, raw_len, buf)
                .then(|| extract_compact_entry_raw(buf, count, hit_idx))
                .flatten()
        });
    }
    with_zstd_cold_buf(|buf| {
        with_zstd_stream_dctx(|dctx| {
            let mut input = InBuffer::around(body_packed);
            dctx_read_exact_append(dctx, &mut input, buf, min_header)?;
            let granularity =
                PostingGranularity::from_bits((buf[hit_idx >> 2] >> ((hit_idx & 3) * 2)) & 3);

            let mut at = tags_len;
            let mut payload_start = 0usize;
            let mut hit_len = 0usize;
            let mut total_payload = 0usize;
            for entry_idx in 0..count {
                let len_u64 = loop {
                    let mut probe = at;
                    if let Some(val) = decode_uvarint(buf, &mut probe) {
                        at = probe;
                        break val;
                    }
                    if buf.len().saturating_sub(at) >= 10 || buf.len() >= raw_len {
                        return None;
                    }
                    let remaining_entries = count - entry_idx;
                    let next_target = buf
                        .len()
                        .saturating_add(remaining_entries.max(64))
                        .min(raw_len);
                    if next_target == buf.len() {
                        return None;
                    }
                    dctx_read_exact_append(dctx, &mut input, buf, next_target)?;
                };
                let len = usize::try_from(u32::try_from(len_u64).ok()?).ok()?;
                if entry_idx < hit_idx {
                    payload_start = payload_start.checked_add(len)?;
                } else if entry_idx == hit_idx {
                    hit_len = len;
                }
                total_payload = total_payload.checked_add(len)?;
            }

            let payload_base = at;
            if payload_base.checked_add(total_payload) != Some(raw_len)
                || total_payload > ENTRY_OFFSET_MASK as usize
            {
                return None;
            }
            if granularity == PostingGranularity::Universal {
                return Some(ColdPostingLookup::Universal);
            }
            let entry_start = payload_base.checked_add(payload_start)?;
            let entry_end = entry_start.checked_add(hit_len)?;
            dctx_read_exact_append(dctx, &mut input, buf, entry_end)?;
            Some(ColdPostingLookup::Hit {
                granularity,
                bytes: buf.get(entry_start..entry_end)?.into(),
            })
        })
    })
}

fn binary_search_le_u64_bytes(key_bytes: &[u8], count: usize, target: u64) -> Option<usize> {
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * 8;
        let key = u64::from_le_bytes(key_bytes.get(off..off + 8)?.try_into().ok()?);
        match key.cmp(&target) {
            std::cmp::Ordering::Equal => return Some(mid),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

fn extract_legacy_entry_raw(body: &[u8], target: u64) -> Option<ColdPostingLookup> {
    let raw_len = body.len();
    if raw_len < 2 {
        return None;
    }
    let count = u16::from_le_bytes([body[0], body[1]]) as usize;
    let keys_end = 2usize.checked_add(count.checked_mul(8)?)?;
    let offsets_end = keys_end.checked_add(count.checked_add(1)?.checked_mul(4)?)?;
    if raw_len < offsets_end {
        return None;
    }
    let Some(hit_idx) = binary_search_le_u64_bytes(&body[2..keys_end], count, target) else {
        return Some(ColdPostingLookup::Absent);
    };
    let off_pos = keys_end + hit_idx * 4;
    let raw_start = u32::from_le_bytes(body.get(off_pos..off_pos + 4)?.try_into().ok()?);
    let raw_end = u32::from_le_bytes(body.get(off_pos + 4..off_pos + 8)?.try_into().ok()?);
    let granularity = PostingGranularity::from_bits((raw_start >> GRANULARITY_SHIFT) as u8);
    let start = (raw_start & ENTRY_OFFSET_MASK) as usize;
    let end = (raw_end & ENTRY_OFFSET_MASK) as usize;
    let payload_len = raw_len - offsets_end;
    if start > end || end > payload_len {
        return None;
    }
    if granularity == PostingGranularity::Universal {
        return Some(ColdPostingLookup::Universal);
    }
    Some(ColdPostingLookup::Hit {
        granularity,
        bytes: body.get(offsets_end + start..offsets_end + end)?.into(),
    })
}

fn lookup_cold_legacy_verified(
    packed: &[u8],
    page_ref: PostingPageMeta,
    target: u64,
) -> Option<ColdPostingLookup> {
    let raw_len = page_ref.raw_len as usize;
    if raw_len < 2 {
        return None;
    }
    if !page_ref.is_compressed() {
        if packed.len() != raw_len {
            return None;
        }
        return extract_legacy_entry_raw(packed, target);
    }
    if raw_len <= ZSTD_PREFIX_BULK_LIMIT {
        return with_zstd_cold_buf(|buf| {
            zstd_decompress_tl_into(packed, raw_len, buf)
                .then(|| extract_legacy_entry_raw(buf, target))
                .flatten()
        });
    }
    with_zstd_cold_buf(|buf| {
        with_zstd_stream_dctx(|dctx| {
            let mut input = InBuffer::around(packed);
            dctx_read_exact_append(dctx, &mut input, buf, 2)?;
            let count = u16::from_le_bytes([buf[0], buf[1]]) as usize;
            let keys_end = 2usize.checked_add(count.checked_mul(8)?)?;
            let offsets_end = keys_end.checked_add(count.checked_add(1)?.checked_mul(4)?)?;
            if raw_len < offsets_end {
                return None;
            }
            dctx_read_exact_append(dctx, &mut input, buf, offsets_end)?;
            let Some(hit_idx) = binary_search_le_u64_bytes(&buf[2..keys_end], count, target) else {
                return Some(ColdPostingLookup::Absent);
            };
            let off_pos = keys_end + hit_idx * 4;
            let raw_start = u32::from_le_bytes(buf.get(off_pos..off_pos + 4)?.try_into().ok()?);
            let raw_end = u32::from_le_bytes(buf.get(off_pos + 4..off_pos + 8)?.try_into().ok()?);
            let granularity = PostingGranularity::from_bits((raw_start >> GRANULARITY_SHIFT) as u8);
            let start = (raw_start & ENTRY_OFFSET_MASK) as usize;
            let end = (raw_end & ENTRY_OFFSET_MASK) as usize;
            let payload_len = raw_len - offsets_end;
            if start > end || end > payload_len {
                return None;
            }
            if granularity == PostingGranularity::Universal {
                return Some(ColdPostingLookup::Universal);
            }
            let abs_start = offsets_end.checked_add(start)?;
            let abs_end = offsets_end.checked_add(end)?;
            dctx_read_exact_append(dctx, &mut input, buf, abs_end)?;
            Some(ColdPostingLookup::Hit {
                granularity,
                bytes: buf.get(abs_start..abs_end)?.into(),
            })
        })
    })
}

pub(crate) fn decode_ingested_dir(bytes: &[u8]) -> Option<IngestedDir> {
    if bytes.is_empty() {
        return Some(IngestedDir {
            pages: Box::default(),
        });
    }
    if bytes.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let dir_end = 4usize.checked_add(count.checked_mul(32)?)?;
    if bytes.len() < dir_end {
        return None;
    }
    let mut pages = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 4 + idx * 32;
        let first_ts = i64::from_le_bytes(bytes[base..base + 8].try_into().ok()?);
        let last_ts = i64::from_le_bytes(bytes[base + 8..base + 16].try_into().ok()?);
        let rel_offset = u32::from_le_bytes(bytes[base + 16..base + 20].try_into().ok()?);
        let len_flags = u32::from_le_bytes(bytes[base + 20..base + 24].try_into().ok()?);
        let raw_len = u32::from_le_bytes(bytes[base + 24..base + 28].try_into().ok()?);
        let crc32c = u32::from_le_bytes(bytes[base + 28..base + 32].try_into().ok()?);
        pages.push(IngestedPageMeta {
            first_ts,
            last_ts,
            rel_offset,
            len_flags,
            raw_len,
            crc32c,
        });
    }
    Some(IngestedDir {
        pages: pages.into_boxed_slice(),
    })
}

pub(crate) fn decode_ingested_page(
    packed: &[u8],
    page_ref: IngestedPageMeta,
) -> Option<DecodedIngestedPage> {
    if (page_ref.raw_len as usize) > MAX_DECODED_PAGE_BYTES {
        return None;
    }
    if crc32c::crc32c(packed) != page_ref.crc32c {
        return None;
    }
    let owned;
    let raw = if page_ref.is_compressed() {
        owned = zstd_decompress_tl(packed, page_ref.raw_len as usize)?;
        owned.as_slice()
    } else {
        if packed.len() != page_ref.raw_len as usize {
            return None;
        }
        packed
    };
    if raw.len() < 10 {
        return None;
    }
    let count = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let first_ts = i64::from_le_bytes(raw[2..10].try_into().ok()?);
    let mut times = vec![0i64; count];
    let at = if let Some(used) =
        store_simd::decode_uvarint_u64_delta_i64(&raw[10..], first_ts, 1, true, &mut times)
    {
        10 + used
    } else {
        let mut cursor = 10usize;
        let mut prev = first_ts;
        for slot in &mut times {
            let delta = decode_uvarint(raw, &mut cursor)?;
            prev = prev.wrapping_add(delta.cast_signed());
            *slot = prev;
        }
        cursor
    };
    let docs_end = at.checked_add(count.checked_mul(4)?)?;
    if docs_end != raw.len() {
        return None;
    }
    let mut doc_ids = Vec::with_capacity(count);
    if page_ref.is_compact() {
        let p0 = &raw[at..at + count];
        let p1 = &raw[at + count..at + 2 * count];
        let p2 = &raw[at + 2 * count..at + 3 * count];
        let p3 = &raw[at + 3 * count..docs_end];
        for i in 0..count {
            doc_ids.push(u32::from_le_bytes([p0[i], p1[i], p2[i], p3[i]]));
        }
    } else {
        for chunk in raw[at..docs_end].chunks_exact(4) {
            doc_ids.push(u32::from_le_bytes(chunk.try_into().ok()?));
        }
    }
    Some(DecodedIngestedPage {
        times: times.into_boxed_slice(),
        doc_ids: doc_ids.into_boxed_slice(),
    })
}

#[inline]
pub(crate) fn gallop_advance(slice: &[u32], mut idx: usize, target: u32) -> usize {
    let len = slice.len();
    if idx >= len || slice[idx] >= target {
        return idx;
    }
    let mut step = 1usize;
    while idx.saturating_add(step) < len && slice[idx + step] < target {
        idx += step;
        step = step.saturating_mul(2);
    }
    let hi = idx.saturating_add(step).min(len);
    idx + slice[idx..hi].partition_point(|&v| v < target)
}

#[cfg(test)]
fn intersect_gallop_small_in_large(small: &[u32], large: &[u32], out: &mut Vec<u32>) {
    let Some(&max_large) = large.last() else {
        return;
    };
    let mut j = 0usize;
    for &val in small {
        if val > max_large {
            break;
        }
        j = gallop_advance(large, j, val);
        if j >= large.len() {
            break;
        }
        if large[j] == val {
            out.push(val);
            j += 1;
        }
    }
}

#[cfg(test)]
pub(crate) fn intersect_sorted_into(a: &[u32], b: &[u32], out: &mut Vec<u32>) {
    out.clear();
    if a.is_empty() || b.is_empty() {
        return;
    }
    if a.len().saturating_mul(8) <= b.len() {
        intersect_gallop_small_in_large(a, b, out);
        return;
    }
    if b.len().saturating_mul(8) <= a.len() {
        intersect_gallop_small_in_large(b, a, out);
        return;
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
}

#[cfg(test)]
pub(crate) fn intersect_sorted_with_delta_into(
    sorted: &[u32],
    delta_bytes: &[u8],
    out: &mut Vec<u32>,
) {
    out.clear();
    let Some(&max_sorted) = sorted.last() else {
        return;
    };
    let mut idx = 0usize;
    let use_gallop = sorted.len() > delta_bytes.len().saturating_mul(4);
    for val in DeltaIds::new(delta_bytes) {
        if val > max_sorted {
            break;
        }
        if use_gallop {
            idx = gallop_advance(sorted, idx, val);
        } else {
            while idx < sorted.len() && sorted[idx] < val {
                idx += 1;
            }
        }
        if idx >= sorted.len() {
            break;
        }
        if sorted[idx] == val {
            out.push(val);
            idx += 1;
        }
    }
}

struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    acc: u64,
    bits: u32,
}

impl<'a> BitWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            acc: 0,
            bits: 0,
        }
    }

    #[inline]
    fn flush_bytes(&mut self) {
        let shift = self.bits & !7;
        if shift > 0 {
            let nbytes = (shift >> 3) as usize;
            let le = self.acc.to_le_bytes();
            self.out.extend_from_slice(&le[..nbytes]);
            self.acc = if shift == 64 { 0 } else { self.acc >> shift };
            self.bits &= 7;
        }
    }

    #[inline]
    fn push_bits(&mut self, mut val: u64, mut nbits: u32) {
        if nbits <= 56 {
            let mask = if nbits == 0 { 0 } else { (1u64 << nbits) - 1 };
            self.acc |= (val & mask) << self.bits;
            self.bits += nbits;
            self.flush_bytes();
            return;
        }
        while nbits > 0 {
            let take = nbits.min(64 - self.bits).min(56);
            let mask = (1u64 << take) - 1;
            self.acc |= (val & mask) << self.bits;
            self.bits += take;
            val >>= take;
            nbits -= take;
            self.flush_bytes();
        }
    }

    #[inline]
    fn push_unary_ones(&mut self, mut q: u64) {
        if let Ok(q32) = u32::try_from(q)
            && q32 < 56
        {
            let bits = (1u64 << q32) - 1;
            self.acc |= bits << self.bits;
            self.bits += q32 + 1;
            self.flush_bytes();
            return;
        }
        while q >= 32 {
            self.push_bits(u64::from(u32::MAX), 32);
            q -= 32;
        }
        if q > 0 {
            let q32 = u32::try_from(q).unwrap_or(0);
            self.push_bits((1u64 << q32) - 1, q32);
        }
        self.push_bits(0, 1);
    }

    #[inline]
    fn finish(self) {
        if self.bits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    byte_pos: usize,
    acc: u64,
    bits: u32,
    total_bits_read: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            byte_pos: 0,
            acc: 0,
            bits: 0,
            total_bits_read: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        if self.bits > 56 {
            return;
        }
        let avail = self.bytes.len() - self.byte_pos;
        if avail >= 8 {
            let s = &self.bytes[self.byte_pos..self.byte_pos + 8];
            let word = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            if self.bits == 0 {
                self.acc = word;
                self.byte_pos += 8;
                self.bits = 64;
                return;
            }
            let add_bits = (64 - self.bits) & !7;
            let consume_bytes = (add_bits >> 3) as usize;
            let masked = word & ((1u64 << add_bits) - 1);
            self.acc |= masked << self.bits;
            self.byte_pos += consume_bytes;
            self.bits += add_bits;
            return;
        }
        while self.bits <= 56 && self.byte_pos < self.bytes.len() {
            self.acc |= u64::from(self.bytes[self.byte_pos]) << self.bits;
            self.byte_pos += 1;
            self.bits += 8;
        }
    }

    #[inline]
    fn read_unary_ones(&mut self) -> Option<u64> {
        let mut q = 0u64;
        loop {
            if self.bits == 0 {
                self.refill();
                if self.bits == 0 {
                    return None;
                }
            }
            let ones = self.acc.trailing_ones().min(self.bits);
            q = q.checked_add(u64::from(ones))?;
            if ones < self.bits {
                let consume = ones + 1;
                self.acc = if consume == 64 {
                    0
                } else {
                    self.acc >> consume
                };
                self.bits -= consume;
                self.total_bits_read = self.total_bits_read.checked_add(consume as usize)?;
                return Some(q);
            }
            self.total_bits_read = self.total_bits_read.checked_add(self.bits as usize)?;
            self.acc = 0;
            self.bits = 0;
        }
    }

    #[inline]
    fn read_bits(&mut self, mut nbits: u32) -> Option<u64> {
        if nbits == 0 {
            return Some(0);
        }
        if nbits <= 56 {
            if self.bits < nbits {
                self.refill();
                if self.bits < nbits {
                    return None;
                }
            }
            let out = self.acc & ((1u64 << nbits) - 1);
            self.acc >>= nbits;
            self.bits -= nbits;
            self.total_bits_read = self.total_bits_read.checked_add(nbits as usize)?;
            return Some(out);
        }
        let mut out = 0u64;
        let mut shift = 0u32;
        while nbits > 0 {
            if self.bits == 0 {
                self.refill();
                if self.bits == 0 {
                    return None;
                }
            }
            let take = nbits.min(self.bits);
            let mask = if take == 64 {
                u64::MAX
            } else {
                (1u64 << take) - 1
            };
            out |= (self.acc & mask) << shift;
            self.acc = if take == 64 { 0 } else { self.acc >> take };
            self.bits -= take;
            self.total_bits_read = self.total_bits_read.checked_add(take as usize)?;
            shift += take;
            nbits -= take;
        }
        Some(out)
    }
}

fn encode_compact_key_header(keys: &[u64], out: &mut Vec<u8>) {
    let count = keys.len();
    out.extend_from_slice(&u16::try_from(count).unwrap_or(u16::MAX).to_le_bytes());
    if count == 0 {
        return;
    }
    out.extend_from_slice(&keys[0].to_le_bytes());
    if count == 1 {
        return;
    }
    let deltas_n = (count - 1) as u64;
    let span = keys[count - 1].saturating_sub(keys[0]);
    let mean = span / deltas_n;
    let target = (mean >> 8)
        .saturating_mul(177)
        .saturating_add(((mean & 0xff) * 177) >> 8);
    let cand_b = if target == 0 {
        0u32
    } else {
        target.ilog2().min(63)
    };
    let raw_bits = deltas_n.saturating_mul(64);
    let mut total_bits = 0u64;
    let mut sorted = true;
    for w in keys.windows(2) {
        if w[1] < w[0] {
            sorted = false;
            break;
        }
        let d = w[1] - w[0];
        let q = d >> cand_b;
        total_bits = total_bits.saturating_add(q.saturating_add(1 + u64::from(cand_b)));
        if total_bits >= raw_bits {
            break;
        }
    }
    if sorted && total_bits.div_ceil(8) < deltas_n * 8 {
        out.reserve(1 + usize::try_from(total_bits.div_ceil(8)).unwrap_or(0));
        out.push(u8::try_from(cand_b).unwrap_or(0));
        let rem_mask = if cand_b == 0 { 0 } else { (1u64 << cand_b) - 1 };
        let mut writer = BitWriter::new(out);
        for w in keys.windows(2) {
            let d = w[1] - w[0];
            writer.push_unary_ones(d >> cand_b);
            if cand_b > 0 {
                writer.push_bits(d & rem_mask, cand_b);
            }
        }
        writer.finish();
    } else {
        out.reserve(1 + (count - 1) * 8);
        out.push(RICE_RAW_FALLBACK);
        for &key in &keys[1..] {
            out.extend_from_slice(&key.to_le_bytes());
        }
    }
}

fn search_compact_keys_header(src: &[u8], count: usize, target: u64) -> Option<CompactKeySearch> {
    if count == 0 {
        return Some(CompactKeySearch::Absent);
    }
    if src.len() < 10 {
        return None;
    }
    let first = u64::from_le_bytes(src[2..10].try_into().ok()?);
    if count == 1 {
        return Some(if first == target {
            CompactKeySearch::Hit {
                hit_idx: 0,
                key_header_end: 10,
            }
        } else {
            CompactKeySearch::Absent
        });
    }
    let &rice_b = src.get(10)?;
    if rice_b == RICE_RAW_FALLBACK {
        let end = 11usize.checked_add((count - 1).checked_mul(8)?)?;
        let raw_slice = src.get(11..end)?;
        if first == target {
            return Some(CompactKeySearch::Hit {
                hit_idx: 0,
                key_header_end: end,
            });
        }
        if target < first {
            return Some(CompactKeySearch::Absent);
        }
        return Some(
            match binary_search_le_u64_bytes(raw_slice, count - 1, target) {
                Some(rel_idx) => CompactKeySearch::Hit {
                    hit_idx: rel_idx + 1,
                    key_header_end: end,
                },
                None => CompactKeySearch::Absent,
            },
        );
    }
    if rice_b > RICE_RAW_FALLBACK {
        return None;
    }
    if target < first {
        return Some(CompactKeySearch::Absent);
    }
    let mut hit_idx = (first == target).then_some(0usize);
    let b = u32::from(rice_b);
    let max_q = u64::MAX >> b;
    let mut reader = BitReader::new(&src[11..]);
    let mut prev = first;
    for idx in 1..count {
        let q = reader.read_unary_ones()?;
        if q > max_q {
            return None;
        }
        let r = reader.read_bits(b)?;
        let delta = (q << b) | r;
        prev = prev.checked_add(delta)?;
        if hit_idx.is_none() {
            match prev.cmp(&target) {
                std::cmp::Ordering::Equal => hit_idx = Some(idx),
                std::cmp::Ordering::Greater => return Some(CompactKeySearch::Absent),
                std::cmp::Ordering::Less => {}
            }
        }
    }
    let header_end = 11usize.checked_add(reader.total_bits_read.div_ceil(8))?;
    if header_end > src.len() {
        return None;
    }
    Some(match hit_idx {
        Some(hit_idx) => CompactKeySearch::Hit {
            hit_idx,
            key_header_end: header_end,
        },
        None => CompactKeySearch::Absent,
    })
}

fn decode_compact_keys_body(src: &[u8], out: &mut [u64]) -> Option<usize> {
    let count = out.len();
    if count == 0 {
        return Some(2);
    }
    if src.len() < 10 {
        return None;
    }
    let first = u64::from_le_bytes(src[2..10].try_into().ok()?);
    out[0] = first;
    if count == 1 {
        return Some(10);
    }
    let &rice_b = src.get(10)?;
    if rice_b == RICE_RAW_FALLBACK {
        let end = 11usize.checked_add((count - 1).checked_mul(8)?)?;
        let raw_slice = src.get(11..end)?;
        for (slot, chunk) in out[1..].iter_mut().zip(raw_slice.chunks_exact(8)) {
            *slot = u64::from_le_bytes(chunk.try_into().ok()?);
        }
        return Some(end);
    }
    if rice_b > RICE_RAW_FALLBACK {
        return None;
    }
    let b = u32::from(rice_b);
    let max_q = u64::MAX >> b;
    let mut reader = BitReader::new(&src[11..]);
    let mut prev = first;
    for slot in &mut out[1..] {
        let q = reader.read_unary_ones()?;
        if q > max_q {
            return None;
        }
        let r = reader.read_bits(b)?;
        let delta = (q << b) | r;
        prev = prev.checked_add(delta)?;
        *slot = prev;
    }
    let header_end = 11usize.checked_add(reader.total_bits_read.div_ceil(8))?;
    (header_end <= src.len()).then_some(header_end)
}

fn encode_compact_body(
    granularities: &[PostingGranularity],
    lengths: &[u32],
    payloads: &[u8],
    out: &mut Vec<u8>,
) {
    let count = granularities.len();
    let tags_len = count.div_ceil(4);
    let base = out.len();
    out.resize(base + tags_len, 0);
    for (idx, &g) in granularities.iter().enumerate() {
        out[base + (idx >> 2)] |= (g as u8) << ((idx & 3) * 2);
    }
    for &len in lengths {
        encode_uvarint(u64::from(len), out);
    }
    out.extend_from_slice(payloads);
}

fn encode_posting_page_from_single_bucket(
    bucket: &BucketEncoded,
    start: usize,
    end: usize,
    zstd_level: i32,
) -> (u64, PostingPageMeta, Vec<u8>) {
    let count = end - start;
    let mut keys = [0u64; POSTING_PAGE_KEYS];
    let mut granularities = [PostingGranularity::Block; POSTING_PAGE_KEYS];
    let mut lengths = [0u32; POSTING_PAGE_KEYS];
    PAGE_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.payloads.clear();
        for (slot, idx) in (start..end).enumerate() {
            keys[slot] = bucket.keys[idx];
            let g = bucket.granularities[idx];
            granularities[slot] = g;
            if g == PostingGranularity::Universal {
                lengths[slot] = 0;
            } else {
                let bytes = bucket.entry_bytes(idx);
                lengths[slot] = u32::try_from(bytes.len()).unwrap_or(ENTRY_OFFSET_MASK);
                scratch.payloads.extend_from_slice(bytes);
            }
        }
        let out = finalize_compact_posting_page(
            &keys[..count],
            &granularities[..count],
            &lengths[..count],
            &mut scratch,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn encode_posting_page_from_buckets(
    buckets: &[BucketEncoded; 256],
    bucket_key_offsets: &[usize; 257],
    total_keys: usize,
    page_idx: usize,
    zstd_level: i32,
) -> (u64, PostingPageMeta, Vec<u8>) {
    let page_start = page_idx * POSTING_PAGE_KEYS;
    let page_end = (page_start + POSTING_PAGE_KEYS).min(total_keys);
    let count = page_end - page_start;
    let mut b = bucket_key_offsets
        .partition_point(|&off| off <= page_start)
        .saturating_sub(1);
    let mut local = page_start - bucket_key_offsets[b];
    let mut keys = [0u64; POSTING_PAGE_KEYS];
    let mut granularities = [PostingGranularity::Block; POSTING_PAGE_KEYS];
    let mut lengths = [0u32; POSTING_PAGE_KEYS];
    PAGE_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.payloads.clear();
        for slot in 0..count {
            while local >= buckets[b].keys.len() {
                b += 1;
                local = 0;
            }
            let bucket = &buckets[b];
            keys[slot] = bucket.keys[local];
            let g = bucket.granularities[local];
            granularities[slot] = g;
            if g == PostingGranularity::Universal {
                lengths[slot] = 0;
            } else {
                let bytes = bucket.entry_bytes(local);
                lengths[slot] = u32::try_from(bytes.len()).unwrap_or(ENTRY_OFFSET_MASK);
                scratch.payloads.extend_from_slice(bytes);
            }
            local += 1;
        }
        let out = finalize_compact_posting_page(
            &keys[..count],
            &granularities[..count],
            &lengths[..count],
            &mut scratch,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn finalize_compact_posting_page(
    keys: &[u64],
    granularities: &[PostingGranularity],
    lengths: &[u32],
    scratch: &mut PageEncodeScratch,
    zstd_level: i32,
) -> (u64, PostingPageMeta, Vec<u8>) {
    scratch.key_header.clear();
    encode_compact_key_header(keys, &mut scratch.key_header);
    scratch.raw_page.clear();
    encode_compact_body(
        granularities,
        lengths,
        &scratch.payloads,
        &mut scratch.raw_page,
    );
    compress_compact_posting_page_with_buf(
        keys[0],
        &scratch.key_header,
        &scratch.raw_page,
        &mut scratch.zstd_buf,
        zstd_level,
    )
}

fn compress_compact_posting_page(
    first_key: u64,
    keys: &[u64],
    body: &[u8],
    zstd_level: i32,
) -> (u64, PostingPageMeta, Vec<u8>) {
    PAGE_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.key_header.clear();
        encode_compact_key_header(keys, &mut scratch.key_header);
        let scratch = &mut *scratch;
        let out = compress_compact_posting_page_with_buf(
            first_key,
            &scratch.key_header,
            body,
            &mut scratch.zstd_buf,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn compress_compact_posting_page_with_buf(
    first_key: u64,
    key_header: &[u8],
    body: &[u8],
    zstd_buf: &mut Vec<u8>,
    zstd_level: i32,
) -> (u64, PostingPageMeta, Vec<u8>) {
    let raw_len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    let compressed_len = if body.len() >= PAGE_MIN_COMPRESS_BYTES {
        zstd_compress_tl_scratch(body, zstd_level, zstd_buf)
    } else {
        None
    };
    let compressed = compressed_len.is_some();
    let body_packed: &[u8] = match compressed_len {
        Some(len) => &zstd_buf[..len],
        None => body,
    };
    let mut packed = Vec::with_capacity(key_header.len() + body_packed.len());
    packed.extend_from_slice(key_header);
    packed.extend_from_slice(body_packed);
    let crc32c = crc32c::crc32c(&packed);
    let packed_len = u32::try_from(packed.len()).unwrap_or(PACKED_LEN_MASK) & PACKED_LEN_MASK;
    let mut len_flags = packed_len | COMPACT_PAGE_FLAG;
    if compressed {
        len_flags |= COMPRESSED_FLAG;
    }
    (
        first_key,
        PostingPageMeta {
            rel_offset: 0,
            len_flags,
            raw_len,
            crc32c,
        },
        packed,
    )
}

/// Assembles encoded posting pages into separate `(dir_bytes, body_bytes)` blobs with page
/// `rel_offset` relative to the start of `body_bytes` (`0`).
#[cfg(test)]
pub(crate) fn assemble_posting_parts(
    pages: Vec<(u64, PostingPageMeta, Vec<u8>)>,
) -> (Vec<u8>, Vec<u8>) {
    if pages.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let header_len = 4 + pages.len() * 24;
    let body_len: usize = pages.iter().map(|(_, _, bytes)| bytes.len()).sum();
    let mut dir = Vec::with_capacity(header_len);
    let mut body = Vec::with_capacity(body_len);
    dir.extend_from_slice(&u32::try_from(pages.len()).unwrap_or(u32::MAX).to_le_bytes());
    let mut cursor = 0u32;
    for (first_key, page, bytes) in pages {
        dir.extend_from_slice(&first_key.to_le_bytes());
        dir.extend_from_slice(&cursor.to_le_bytes());
        dir.extend_from_slice(&page.len_flags.to_le_bytes());
        dir.extend_from_slice(&page.raw_len.to_le_bytes());
        dir.extend_from_slice(&page.crc32c.to_le_bytes());
        cursor = cursor.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        body.extend_from_slice(&bytes);
    }
    (dir, body)
}

#[inline]
pub(crate) const fn ordered_i64_to_u64(ts: i64) -> u64 {
    ts.cast_unsigned() ^ (1u64 << 63)
}

#[inline]
pub(crate) const fn ordered_u64_to_i64(ts_u: u64) -> i64 {
    (ts_u ^ (1u64 << 63)).cast_signed()
}

fn encode_transposed_doc_ids(docs: impl Iterator<Item = u32>, count: usize, out: &mut Vec<u8>) {
    let base = out.len();
    out.resize(base + count * 4, 0);
    for (idx, doc_id) in docs.enumerate() {
        let [b0, b1, b2, b3] = doc_id.to_le_bytes();
        out[base + idx] = b0;
        out[base + count + idx] = b1;
        out[base + 2 * count + idx] = b2;
        out[base + 3 * count + idx] = b3;
    }
}

fn encode_ingested_page_from_single_bucket(
    bucket: &IngestedBucket,
    start: usize,
    end: usize,
    zstd_level: i32,
) -> (IngestedPageMeta, Vec<u8>) {
    let count = end - start;
    let first_ts = ordered_u64_to_i64(bucket.times_u[start]);
    let last_ts = ordered_u64_to_i64(bucket.times_u[end - 1]);
    PAGE_SCRATCH.with(|cell| {
        let scratch = &mut *cell.borrow_mut();
        scratch.raw_page.clear();
        let count_u16 = u16::try_from(count).unwrap_or(u16::MAX);
        scratch.raw_page.extend_from_slice(&count_u16.to_le_bytes());
        scratch.raw_page.extend_from_slice(&first_ts.to_le_bytes());
        let mut prev = first_ts;
        for &ts_u in &bucket.times_u[start..end] {
            let ts = ordered_u64_to_i64(ts_u);
            let delta = ts.wrapping_sub(prev).cast_unsigned();
            encode_uvarint(delta, &mut scratch.raw_page);
            prev = ts;
        }
        encode_transposed_doc_ids(
            bucket.docs[start..end].iter().copied(),
            count,
            &mut scratch.raw_page,
        );
        let out = compress_ingested_raw_page_with_buf(
            first_ts,
            last_ts,
            &scratch.raw_page,
            &mut scratch.zstd_buf,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn encode_ingested_page_from_buckets(
    buckets: &[IngestedBucket; 256],
    bucket_row_offsets: &[usize; 257],
    total_rows: usize,
    page_idx: usize,
    zstd_level: i32,
) -> (IngestedPageMeta, Vec<u8>) {
    let page_start = page_idx * INGESTED_PAGE_ROWS;
    let page_end = (page_start + INGESTED_PAGE_ROWS).min(total_rows);
    let count = page_end - page_start;
    let mut b = bucket_row_offsets
        .partition_point(|&off| off <= page_start)
        .saturating_sub(1);
    let mut local = page_start - bucket_row_offsets[b];
    let mut times = [0i64; INGESTED_PAGE_ROWS];
    let mut docs = [0u32; INGESTED_PAGE_ROWS];
    for slot in 0..count {
        while local >= buckets[b].times_u.len() {
            b += 1;
            local = 0;
        }
        times[slot] = ordered_u64_to_i64(buckets[b].times_u[local]);
        docs[slot] = buckets[b].docs[local];
        local += 1;
    }
    let first_ts = times[0];
    let last_ts = times[count - 1];
    PAGE_SCRATCH.with(|cell| {
        let scratch = &mut *cell.borrow_mut();
        scratch.raw_page.clear();
        let count_u16 = u16::try_from(count).unwrap_or(u16::MAX);
        scratch.raw_page.extend_from_slice(&count_u16.to_le_bytes());
        scratch.raw_page.extend_from_slice(&first_ts.to_le_bytes());
        let mut prev = first_ts;
        for &ts in &times[..count] {
            let delta = ts.wrapping_sub(prev).cast_unsigned();
            encode_uvarint(delta, &mut scratch.raw_page);
            prev = ts;
        }
        encode_transposed_doc_ids(docs[..count].iter().copied(), count, &mut scratch.raw_page);
        let out = compress_ingested_raw_page_with_buf(
            first_ts,
            last_ts,
            &scratch.raw_page,
            &mut scratch.zstd_buf,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn compress_ingested_raw_page(
    first_ts: i64,
    last_ts: i64,
    raw_page: &[u8],
    zstd_level: i32,
) -> (IngestedPageMeta, Vec<u8>) {
    PAGE_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        let out = compress_ingested_raw_page_with_buf(
            first_ts,
            last_ts,
            raw_page,
            &mut scratch.zstd_buf,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn compress_ingested_raw_page_with_buf(
    first_ts: i64,
    last_ts: i64,
    raw_page: &[u8],
    zstd_buf: &mut Vec<u8>,
    zstd_level: i32,
) -> (IngestedPageMeta, Vec<u8>) {
    let raw_len = u32::try_from(raw_page.len()).unwrap_or(u32::MAX);
    let compressed_len = if raw_page.len() >= PAGE_MIN_COMPRESS_BYTES {
        zstd_compress_tl_scratch(raw_page, zstd_level, zstd_buf)
    } else {
        None
    };
    let compressed = compressed_len.is_some();
    let packed_slice: &[u8] = match compressed_len {
        Some(len) => &zstd_buf[..len],
        None => raw_page,
    };
    let crc32c = crc32c::crc32c(packed_slice);
    let packed_len = u32::try_from(packed_slice.len()).unwrap_or(PACKED_LEN_MASK) & PACKED_LEN_MASK;
    let mut len_flags = packed_len | COMPACT_PAGE_FLAG;
    if compressed {
        len_flags |= COMPRESSED_FLAG;
    }
    (
        IngestedPageMeta {
            first_ts,
            last_ts,
            rel_offset: 0,
            len_flags,
            raw_len,
            crc32c,
        },
        packed_slice.to_vec(),
    )
}

/// Assembles encoded ingested-time pages into separate `(dir_bytes, body_bytes)` blobs with page
/// `rel_offset` relative to the start of `body_bytes` (`0`).
#[cfg(test)]
pub(crate) fn assemble_ingested_parts(
    pages: Vec<(IngestedPageMeta, Vec<u8>)>,
) -> (Vec<u8>, Vec<u8>) {
    if pages.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let header_len = 4 + pages.len() * 32;
    let body_len: usize = pages.iter().map(|(_, bytes)| bytes.len()).sum();
    let mut dir = Vec::with_capacity(header_len);
    let mut body = Vec::with_capacity(body_len);
    dir.extend_from_slice(&u32::try_from(pages.len()).unwrap_or(u32::MAX).to_le_bytes());
    let mut cursor = 0u32;
    for (page, bytes) in pages {
        dir.extend_from_slice(&page.first_ts.to_le_bytes());
        dir.extend_from_slice(&page.last_ts.to_le_bytes());
        dir.extend_from_slice(&cursor.to_le_bytes());
        dir.extend_from_slice(&page.len_flags.to_le_bytes());
        dir.extend_from_slice(&page.raw_len.to_le_bytes());
        dir.extend_from_slice(&page.crc32c.to_le_bytes());
        cursor = cursor.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        body.extend_from_slice(&bytes);
    }
    (dir, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zstd_tl_into_reuses_buffer_and_rejects_incompressible_or_corrupt() {
        let mut out = Vec::with_capacity(64);
        let raw = vec![b'a'; 4_096];
        assert!(zstd_compress_tl_into(&raw, 1, &mut out));
        assert!(out.len() < raw.len());

        let mut decomp = Vec::with_capacity(8_192);
        assert!(zstd_decompress_tl_into(&out, raw.len(), &mut decomp));
        assert_eq!(decomp, raw);

        assert!(!zstd_decompress_tl_into(&out, raw.len() - 1, &mut decomp));
        assert!(decomp.is_empty());

        let mut tiny = Vec::new();
        assert!(!zstd_compress_tl_into(b"x", 1, &mut tiny));
        assert!(tiny.is_empty());

        let mut scratch = Vec::new();
        let big = vec![b'b'; 8_192];
        let small = vec![b'c'; 2_048];
        let n1 = zstd_compress_tl_scratch(&big, 1, &mut scratch).unwrap();
        assert_eq!(scratch.len(), big.len());
        assert!(zstd_decompress_tl_into(
            &scratch[..n1],
            big.len(),
            &mut decomp
        ));
        assert_eq!(decomp, big);

        let n2 = zstd_compress_tl_scratch(&small, 3, &mut scratch).unwrap();
        assert_eq!(scratch.len(), big.len());
        assert!(zstd_decompress_tl_into(
            &scratch[..n2],
            small.len(),
            &mut decomp
        ));
        assert_eq!(decomp, small);

        // Alternate back to level 1 (hits 2-slot LRU) and verify round-trip.
        let n3 = zstd_compress_tl_scratch(&small, 1, &mut scratch).unwrap();
        assert!(zstd_decompress_tl_into(
            &scratch[..n3],
            small.len(),
            &mut decomp
        ));
        assert_eq!(decomp, small);
    }

    fn encode_delta_list(ids: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut prev = 0u32;
        for &id in ids {
            encode_uvarint(u64::from(id - prev), &mut out);
            prev = id;
        }
        out
    }

    fn naive_intersect(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Equal => {
                    out.push(a[i]);
                    i += 1;
                    j += 1;
                }
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
            }
        }
        out
    }

    #[test]
    fn delta_ids_fast_paths_and_galloping_intersections_match_naive() {
        let large: Vec<u32> = (0..100_000u32).map(|i| i * 3 + 1).collect();
        let cases: Vec<Vec<u32>> = vec![
            vec![],
            vec![1],
            vec![4],
            vec![299_998],
            vec![300_001],
            vec![1, 130, 16_384, 50_002, 299_998],
            vec![0, 1, 2, 3, 4, 5, 1_000, 1_001, 250_000],
            (0..2_000u32).map(|i| i * 150 + 1).collect(),
            large.clone(),
            (0..500u32).map(|i| i * 6 + 2).collect(),
        ];

        let mut got_a = Vec::new();
        let mut got_b = Vec::new();
        let mut got_delta = Vec::new();

        for small in &cases {
            let expected = naive_intersect(&large, small);
            intersect_sorted_into(&large, small, &mut got_a);
            intersect_sorted_into(small, &large, &mut got_b);
            assert_eq!(got_a, expected);
            assert_eq!(got_b, expected);

            let delta_small = encode_delta_list(small);
            let decoded_small: Vec<u32> = DeltaIds::new(&delta_small).collect();
            assert_eq!(decoded_small, *small);
            intersect_sorted_with_delta_into(&large, &delta_small, &mut got_delta);
            assert_eq!(got_delta, expected);

            let delta_large = encode_delta_list(&large);
            intersect_sorted_with_delta_into(small, &delta_large, &mut got_delta);
            assert_eq!(got_delta, expected);
        }

        let wide_deltas = vec![
            0u32,
            1,
            127,
            128,
            255,
            16_383,
            16_384,
            16_385,
            2_097_151,
            2_097_152,
            100_000_000,
        ];
        let encoded_wide = encode_delta_list(&wide_deltas);
        let decoded_wide: Vec<u32> = DeltaIds::new(&encoded_wide).collect();
        assert_eq!(decoded_wide, wide_deltas);
    }

    #[test]
    fn posting_entry_ref_lookup_and_slice() {
        let mut bucket = BucketEncoded::default();
        bucket.push_delta_ids(10, PostingGranularity::Row, &[1, 5, 100]);
        bucket.push_delta_ids(20, PostingGranularity::Block, &[2, 4, 8, 16, 32]);
        let (dir_bytes, body_bytes) = encode_single_posting_bucket(&bucket, 1);
        let dir = decode_posting_dir(&dir_bytes).unwrap();
        let p = dir.pages[0];
        assert!(p.is_compact());
        let start = p.rel_offset as usize;
        let end = start + p.packed_len() as usize;
        let page = decode_posting_page(&body_bytes[start..end], p).unwrap();

        let e1 = page.lookup_entry(10).unwrap();
        assert_eq!(e1.granularity, PostingGranularity::Row);
        assert_eq!(e1.byte_len(), page.slice(e1).len());
        assert_eq!(
            DeltaIds::new(page.slice(e1)).collect::<Vec<_>>(),
            vec![1, 5, 100]
        );

        let e2 = page.lookup_entry(20).unwrap();
        assert_eq!(e2.granularity, PostingGranularity::Block);
        assert_eq!(
            DeltaIds::new(page.slice(e2)).collect::<Vec<_>>(),
            vec![2, 4, 8, 16, 32]
        );
        assert!(page.lookup_entry(15).is_none());
    }

    fn build_legacy_posting_page(
        entries: &[(u64, PostingGranularity, &[u32])],
        compress: bool,
    ) -> (PostingPageMeta, Vec<u8>) {
        let count = entries.len();
        let mut raw = Vec::new();
        raw.extend_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
        for &(key, _, _) in entries {
            raw.extend_from_slice(&key.to_le_bytes());
        }
        let mut payloads = Vec::new();
        let mut offsets = Vec::with_capacity(count + 1);
        for &(_, granularity, ids) in entries {
            let start = u32::try_from(payloads.len()).unwrap();
            offsets.push((u32::from(granularity as u8) << GRANULARITY_SHIFT) | start);
            if granularity != PostingGranularity::Universal {
                let mut prev = 0u32;
                for &id in ids {
                    encode_uvarint(u64::from(id - prev), &mut payloads);
                    prev = id;
                }
            }
        }
        offsets.push(u32::try_from(payloads.len()).unwrap());
        for off in offsets {
            raw.extend_from_slice(&off.to_le_bytes());
        }
        raw.extend_from_slice(&payloads);
        let raw_len = u32::try_from(raw.len()).unwrap();
        let (packed, is_compressed) = if compress {
            match zstd_compress_tl(&raw, 1) {
                Some(z) => (z, true),
                None => (raw, false),
            }
        } else {
            (raw, false)
        };
        let mut len_flags = u32::try_from(packed.len()).unwrap() & PACKED_LEN_MASK;
        if is_compressed {
            len_flags |= COMPRESSED_FLAG;
        }
        let meta = PostingPageMeta {
            rel_offset: 0,
            len_flags,
            raw_len,
            crc32c: crc32c::crc32c(&packed),
        };
        (meta, packed)
    }

    #[test]
    fn golomb_rice_key_header_roundtrip_and_corruption_rejection() {
        let mut rng = SplitMix64::new(0x51ce_beef_1234_5678);
        let cases: Vec<Vec<u64>> = vec![
            vec![],
            vec![0],
            vec![u64::MAX],
            vec![42, 42, 42, 42],
            (0..512u64).collect(),
            (0..512u64).map(|i| i * 3 + 100).collect(),
            (0..512u64).map(|i| i << 40).collect(),
            vec![0, u64::MAX],
            vec![0, 1, u64::MAX - 1, u64::MAX],
            {
                let mut v: Vec<u64> = (0..512).map(|_| rng.next_u64()).collect();
                v.sort_unstable();
                v.dedup();
                v
            },
            {
                // Extreme skew forcing raw fallback.
                let mut v = vec![0u64, 1, 2, 3, u64::MAX];
                v.sort_unstable();
                v
            },
        ];

        for keys in cases {
            let mut enc = Vec::new();
            encode_compact_key_header(&keys, &mut enc);
            assert!(enc.len() >= 2);
            let count = u16::from_le_bytes([enc[0], enc[1]]) as usize;
            assert_eq!(count, keys.len());
            let mut dec = vec![0u64; count];
            let used = decode_compact_keys_body(&enc, &mut dec).expect("valid header");
            assert_eq!(used, enc.len());
            assert_eq!(dec, keys);
        }

        // Invalid rice_b > 64 rejected.
        let mut bad_b = Vec::new();
        bad_b.extend_from_slice(&2u16.to_le_bytes());
        bad_b.extend_from_slice(&10u64.to_le_bytes());
        bad_b.push(65);
        bad_b.extend_from_slice(&[0u8; 16]);
        let mut out = [0u64; 2];
        assert!(decode_compact_keys_body(&bad_b, &mut out).is_none());

        // Unary all-ones flood (no terminating 0 bit) rejected without panic or overflow.
        let mut flood = Vec::new();
        flood.extend_from_slice(&2u16.to_le_bytes());
        flood.extend_from_slice(&0u64.to_le_bytes());
        flood.push(0);
        flood.extend_from_slice(&[0xffu8; 32]);
        assert!(decode_compact_keys_body(&flood, &mut out).is_none());

        // Delta overflow past u64::MAX rejected.
        let mut ovf = Vec::new();
        ovf.extend_from_slice(&2u16.to_le_bytes());
        ovf.extend_from_slice(&(u64::MAX - 2).to_le_bytes());
        ovf.push(3);
        ovf.push(0b0000_1111); // q=4 -> delta >= 32, overflows u64::MAX
        assert!(decode_compact_keys_body(&ovf, &mut out).is_none());
    }

    #[test]
    fn compact_posting_page_all_granularities_and_oneshot_zero_zstd_miss() {
        let mut builder = RawPostingPageBuilder::new();
        builder.push_ids(100, PostingGranularity::Block, &[1, 3, 9, 27]);
        builder.push_ids(250, PostingGranularity::MiniGroup16, &[16, 17, 48]);
        builder.push_ids(400, PostingGranularity::Row, &[5, 12, 99, 1024]);
        builder.push_ids(600, PostingGranularity::Universal, &[]);
        for i in 1..200u64 {
            builder.push_ids(
                1_000 + i * 37,
                PostingGranularity::Row,
                &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            );
        }
        let raw_page = builder.finish_raw_page().unwrap();
        let encoded = compress_raw_posting_pages_batch(vec![raw_page], 1, 1).unwrap();
        let (first_key, meta, packed) = encoded.into_iter().next().unwrap();
        assert_eq!(first_key, 100);
        assert!(meta.is_compact());
        assert!(meta.is_compressed());

        let page = decode_posting_page(&packed, meta).unwrap();
        let e_block = page.lookup_entry(100).unwrap();
        assert_eq!(e_block.granularity, PostingGranularity::Block);
        assert_eq!(
            DeltaIds::new(page.slice(e_block)).collect::<Vec<_>>(),
            vec![1, 3, 9, 27]
        );

        let e_mini = page.lookup_entry(250).unwrap();
        assert_eq!(e_mini.granularity, PostingGranularity::MiniGroup16);
        assert_eq!(
            DeltaIds::new(page.slice(e_mini)).collect::<Vec<_>>(),
            vec![16, 17, 48]
        );

        let e_row = page.lookup_entry(400).unwrap();
        assert_eq!(e_row.granularity, PostingGranularity::Row);
        assert_eq!(
            DeltaIds::new(page.slice(e_row)).collect::<Vec<_>>(),
            vec![5, 12, 99, 1024]
        );

        let e_univ = page.lookup_entry(600).unwrap();
        assert_eq!(e_univ.granularity, PostingGranularity::Universal);
        assert!(page.slice(e_univ).is_empty());

        // Cold lookup matches full decode on hits, Universal, and misses.
        assert_eq!(
            lookup_cold_posting_entry(&packed, meta, 555),
            Some(ColdPostingLookup::Absent)
        );
        assert_eq!(
            lookup_cold_posting_entry(&packed, meta, 600),
            Some(ColdPostingLookup::Universal)
        );
        match lookup_cold_posting_entry(&packed, meta, 400).unwrap() {
            ColdPostingLookup::Hit { granularity, bytes } => {
                assert_eq!(granularity, PostingGranularity::Row);
                assert_eq!(
                    DeltaIds::new(&bytes).collect::<Vec<_>>(),
                    vec![5, 12, 99, 1024]
                );
            }
            other => panic!("expected Hit, got {other:?}"),
        }

        // One-shot zero-Zstd proof: destroy Zstd body bytes after the uncompressed Golomb-Rice key
        // header, recompute CRC32C, and verify absent lookup STILL returns Absent without touching
        // Zstd while hit lookup cleanly fails Zstd decode (None).
        let count = u16::from_le_bytes([packed[0], packed[1]]) as usize;
        let mut tmp_keys = vec![0u64; count];
        let header_end = decode_compact_keys_body(&packed, &mut tmp_keys).unwrap();
        assert!(header_end < packed.len());
        let mut poisoned = packed.clone();
        for b in &mut poisoned[header_end..] {
            *b ^= 0xa5;
        }
        let poisoned_meta = PostingPageMeta {
            crc32c: crc32c::crc32c(&poisoned),
            ..meta
        };
        assert_eq!(
            lookup_cold_posting_entry(&poisoned, poisoned_meta, 555),
            Some(ColdPostingLookup::Absent)
        );
        assert!(lookup_cold_posting_entry(&poisoned, poisoned_meta, 400).is_none());
    }

    #[test]
    fn legacy_posting_page_cold_lookup_parity() {
        // Legacy posting page (compressed & uncompressed) cold lookup parity.
        let legacy_entries: Vec<(u64, PostingGranularity, &[u32])> = vec![
            (10, PostingGranularity::Block, &[1, 4, 9]),
            (25, PostingGranularity::Row, &[10, 20, 30, 40, 50, 60, 70]),
            (50, PostingGranularity::Universal, &[]),
            (
                99,
                PostingGranularity::Block,
                &[
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                ],
            ),
        ];
        for compress in [false, true] {
            let (lmeta, lpacked) = build_legacy_posting_page(&legacy_entries, compress);
            assert!(!lmeta.is_compact());
            let lpage = decode_posting_page(&lpacked, lmeta).unwrap();
            assert_eq!(
                lookup_cold_posting_entry(&lpacked, lmeta, 15),
                Some(ColdPostingLookup::Absent)
            );
            assert_eq!(
                lookup_cold_posting_entry(&lpacked, lmeta, 50),
                Some(ColdPostingLookup::Universal)
            );
            match lookup_cold_posting_entry(&lpacked, lmeta, 25).unwrap() {
                ColdPostingLookup::Hit { granularity, bytes } => {
                    assert_eq!(granularity, PostingGranularity::Row);
                    let e = lpage.lookup_entry(25).unwrap();
                    assert_eq!(bytes.as_ref(), lpage.slice(e));
                }
                other => panic!("expected legacy Hit, got {other:?}"),
            }
        }
    }

    #[test]
    fn compact_and_legacy_ingested_pages_decode_identically() {
        let mut bucket = IngestedBucket::default();
        for i in 0..300i64 {
            bucket
                .times_u
                .push(ordered_i64_to_u64(1_700_000_000 + i * 73));
            bucket
                .docs
                .push((u32::try_from(i).unwrap() << 9) | u32::try_from(i % 256).unwrap());
        }
        let (dir_bytes, body_bytes) = encode_single_ingested_bucket(&bucket, 1);
        let dir = decode_ingested_dir(&dir_bytes).unwrap();
        let meta = dir.pages[0];
        assert!(meta.is_compact());
        let packed =
            &body_bytes[meta.rel_offset as usize..(meta.rel_offset + meta.packed_len()) as usize];
        let compact_decoded = decode_ingested_page(packed, meta).unwrap();
        assert_eq!(compact_decoded.len(), 300);

        // Build legacy interleaved-doc_ids ingested page and verify identical decoded result.
        let mut legacy_raw = Vec::new();
        legacy_raw.extend_from_slice(&300u16.to_le_bytes());
        let first_ts = 1_700_000_000i64;
        legacy_raw.extend_from_slice(&first_ts.to_le_bytes());
        let mut prev = first_ts;
        for i in 0..300i64 {
            let ts = first_ts + i * 73;
            encode_uvarint(ts.wrapping_sub(prev).cast_unsigned(), &mut legacy_raw);
            prev = ts;
        }
        for i in 0..300u32 {
            let doc = (i << 9) | (i % 256);
            legacy_raw.extend_from_slice(&doc.to_le_bytes());
        }
        let legacy_meta = IngestedPageMeta {
            first_ts,
            last_ts: first_ts + 299 * 73,
            rel_offset: 0,
            len_flags: u32::try_from(legacy_raw.len()).unwrap() & PACKED_LEN_MASK,
            raw_len: u32::try_from(legacy_raw.len()).unwrap(),
            crc32c: crc32c::crc32c(&legacy_raw),
        };
        assert!(!legacy_meta.is_compact());
        let legacy_decoded = decode_ingested_page(&legacy_raw, legacy_meta).unwrap();
        assert_eq!(compact_decoded.times, legacy_decoded.times);
        assert_eq!(compact_decoded.doc_ids, legacy_decoded.doc_ids);
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let word = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }
    }

    fn fuzz_seed() -> u64 {
        std::env::var("ENOLA_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x7057_1965_c0de_f00d)
    }

    fn fuzz_cases(default: usize) -> usize {
        std::env::var("ENOLA_FUZZ_CASES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default)
    }

    fn mutate_bytes(rng: &mut SplitMix64, buf: &mut Vec<u8>) {
        match rng.gen_range(5) {
            0 if !buf.is_empty() => {
                let flips = 1 + rng.gen_range(4);
                for _ in 0..flips {
                    let idx = rng.gen_range(buf.len());
                    let bit = 1u8 << rng.gen_range(8);
                    buf[idx] ^= bit;
                }
            }
            1 if !buf.is_empty() => {
                let new_len = rng.gen_range(buf.len());
                buf.truncate(new_len);
            }
            2 => {
                let extra = 1 + rng.gen_range(32);
                let old = buf.len();
                buf.resize(old + extra, 0);
                rng.fill_bytes(&mut buf[old..]);
            }
            3 if buf.len() >= 4 => {
                let idx = rng.gen_range(buf.len() - 3);
                let interest: [u32; 6] = [0, 1, 2, 0xffff, 0x7fff_ffff, u32::MAX];
                let val = interest[rng.gen_range(interest.len())].to_le_bytes();
                buf[idx..idx + 4].copy_from_slice(&val);
            }
            _ => {
                let len = rng.gen_range(256);
                buf.resize(len, 0);
                rng.fill_bytes(buf);
            }
        }
    }

    struct FuzzSeeds {
        raw_posting_section: Vec<u8>,
        raw_posting_ref: PostingPageMeta,
        raw_posting_bytes: Vec<u8>,
        zstd_posting_section: Vec<u8>,
        zstd_posting_ref: PostingPageMeta,
        zstd_posting_bytes: Vec<u8>,
        legacy_zstd_posting_ref: PostingPageMeta,
        legacy_zstd_posting_bytes: Vec<u8>,
        raw_ingested_section: Vec<u8>,
        raw_ingested_ref: IngestedPageMeta,
        raw_ingested_bytes: Vec<u8>,
        zstd_ingested_ref: IngestedPageMeta,
        zstd_ingested_bytes: Vec<u8>,
    }

    fn build_fuzz_seeds() -> FuzzSeeds {
        let mut small_bucket = BucketEncoded::default();
        for i in 0..16u64 {
            let gran = if i % 2 == 0 {
                PostingGranularity::Row
            } else {
                PostingGranularity::Block
            };
            small_bucket.push_delta_ids((i << 58) | (i * 97 + 3), gran, &[1, 5, 130, 16_500]);
        }
        let (raw_posting_section, raw_posting_body) =
            encode_single_posting_bucket(&small_bucket, 1);
        let raw_posting_ref = decode_posting_dir(&raw_posting_section).unwrap().pages[0];
        let raw_posting_bytes = raw_posting_body[raw_posting_ref.rel_offset as usize
            ..(raw_posting_ref.rel_offset + raw_posting_ref.packed_len()) as usize]
            .to_vec();

        let mut big_bucket = BucketEncoded::default();
        for i in 0..128u64 {
            let gran = if i % 3 == 0 {
                PostingGranularity::Row
            } else {
                PostingGranularity::Block
            };
            big_bucket.push_delta_ids(
                (i << 56) | (i * 13 + 7),
                gran,
                &[1, 2, 3, 4, 10, 20, 30, 40, 50, 100],
            );
        }
        let (zstd_posting_section, zstd_posting_body) =
            encode_single_posting_bucket(&big_bucket, 1);
        let zstd_posting_ref = decode_posting_dir(&zstd_posting_section).unwrap().pages[0];
        assert!(zstd_posting_ref.is_compressed());
        let zstd_posting_bytes = zstd_posting_body[zstd_posting_ref.rel_offset as usize
            ..(zstd_posting_ref.rel_offset + zstd_posting_ref.packed_len()) as usize]
            .to_vec();

        let legacy_entries: Vec<(u64, PostingGranularity, &[u32])> = (0..64u64)
            .map(|i| {
                let g = if i % 2 == 0 {
                    PostingGranularity::Row
                } else {
                    PostingGranularity::Block
                };
                (i * 19 + 5, g, &[1u32, 2, 3, 4, 10, 20, 30, 40][..])
            })
            .collect();
        let (legacy_zstd_posting_ref, legacy_zstd_posting_bytes) =
            build_legacy_posting_page(&legacy_entries, true);

        let mut small_ing = IngestedBucket::default();
        for i in 0..16i64 {
            small_ing
                .times_u
                .push(ordered_i64_to_u64(1_700_000_000 + i * 100));
            small_ing.docs.push(u32::try_from(i).unwrap());
        }
        let (raw_ingested_section, raw_ingested_body) =
            encode_single_ingested_bucket(&small_ing, 1);
        let raw_ingested_ref = decode_ingested_dir(&raw_ingested_section).unwrap().pages[0];
        let raw_ingested_bytes = raw_ingested_body[raw_ingested_ref.rel_offset as usize
            ..(raw_ingested_ref.rel_offset + raw_ingested_ref.packed_len()) as usize]
            .to_vec();

        let mut big_ing = IngestedBucket::default();
        for i in 0..256i64 {
            big_ing
                .times_u
                .push(ordered_i64_to_u64(1_700_000_000 + i * 50));
            big_ing.docs.push(u32::try_from(i * 2).unwrap());
        }
        let (zstd_ingested_dir, zstd_ingested_body) = encode_single_ingested_bucket(&big_ing, 1);
        let zstd_ingested_ref = decode_ingested_dir(&zstd_ingested_dir).unwrap().pages[0];
        assert!(zstd_ingested_ref.is_compressed());
        let zstd_ingested_bytes = zstd_ingested_body[zstd_ingested_ref.rel_offset as usize
            ..(zstd_ingested_ref.rel_offset + zstd_ingested_ref.packed_len()) as usize]
            .to_vec();

        FuzzSeeds {
            raw_posting_section,
            raw_posting_ref,
            raw_posting_bytes,
            zstd_posting_section,
            zstd_posting_ref,
            zstd_posting_bytes,
            legacy_zstd_posting_ref,
            legacy_zstd_posting_bytes,
            raw_ingested_section,
            raw_ingested_ref,
            raw_ingested_bytes,
            zstd_ingested_ref,
            zstd_ingested_bytes,
        }
    }

    fn fuzz_posting_page_case(
        rng: &mut SplitMix64,
        seeds: &FuzzSeeds,
        case: usize,
        scratch_out: &mut Vec<u32>,
    ) {
        let (mut bytes, mut page_ref) = match case % 3 {
            0 => (seeds.raw_posting_bytes.clone(), seeds.raw_posting_ref),
            1 => (seeds.zstd_posting_bytes.clone(), seeds.zstd_posting_ref),
            _ => (
                seeds.legacy_zstd_posting_bytes.clone(),
                seeds.legacy_zstd_posting_ref,
            ),
        };
        let flags_hi = page_ref.len_flags & !PACKED_LEN_MASK;
        if page_ref.is_compressed() && case % 6 == 1 {
            if page_ref.is_compact() {
                if bytes.len() >= 2 {
                    let count = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
                    let mut keys = vec![0u64; count];
                    if let Some(hdr_end) = decode_compact_keys_body(&bytes, &mut keys)
                        && let Some(mut inner) =
                            zstd_decompress_tl(&bytes[hdr_end..], page_ref.raw_len as usize)
                    {
                        mutate_bytes(rng, &mut inner);
                        if let Some(repacked_body) = zstd_compress_tl(&inner, 1) {
                            let mut combined = Vec::with_capacity(hdr_end + repacked_body.len());
                            combined.extend_from_slice(&bytes[..hdr_end]);
                            combined.extend_from_slice(&repacked_body);
                            bytes = combined;
                            page_ref.raw_len = u32::try_from(inner.len()).unwrap_or(u32::MAX);
                            page_ref.len_flags = flags_hi
                                | (u32::try_from(bytes.len()).unwrap_or(PACKED_LEN_MASK)
                                    & PACKED_LEN_MASK);
                            page_ref.crc32c = crc32c::crc32c(&bytes);
                        }
                    }
                }
            } else if let Some(mut inner) = zstd_decompress_tl(&bytes, page_ref.raw_len as usize) {
                mutate_bytes(rng, &mut inner);
                if let Some(repacked) = zstd_compress_tl(&inner, 1) {
                    bytes = repacked;
                    page_ref.raw_len = u32::try_from(inner.len()).unwrap_or(u32::MAX);
                    page_ref.len_flags = flags_hi
                        | (u32::try_from(bytes.len()).unwrap_or(PACKED_LEN_MASK) & PACKED_LEN_MASK);
                    page_ref.crc32c = crc32c::crc32c(&bytes);
                }
            }
        } else {
            mutate_bytes(rng, &mut bytes);
            if rng.gen_range(3) != 0 {
                page_ref.crc32c = crc32c::crc32c(&bytes);
                page_ref.len_flags = flags_hi
                    | (u32::try_from(bytes.len()).unwrap_or(PACKED_LEN_MASK) & PACKED_LEN_MASK);
                if !page_ref.is_compressed() {
                    page_ref.raw_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                } else if rng.gen_range(5) == 0 {
                    page_ref.raw_len = match rng.gen_range(3) {
                        0 => 0,
                        1 => u32::try_from(MAX_DECODED_PAGE_BYTES).unwrap_or(u32::MAX),
                        _ => u32::MAX,
                    };
                }
            }
        }
        let target = rng.next_u64();
        let _ = lookup_cold_posting_entry(&bytes, page_ref, target);
        if let Some(page) = decode_posting_page(&bytes, page_ref) {
            let _ = page.len();
            let _ = page.approx_bytes();
            let _ = page.entry(0);
            let _ = page.entry(page.len().saturating_sub(1));
            if let Some(e0) = page.entry(0) {
                let _ = lookup_cold_posting_entry(&bytes, page_ref, e0.key);
            }
            if let Some(entry_ref) = page.lookup_entry(target) {
                let slice = page.slice(entry_ref);
                let _ = DeltaIds::new(slice).take(64).count();
            }
            let lo = rng.next_u64();
            let hi = lo.saturating_add(rng.next_u64() & 0xffff);
            scratch_out.clear();
            page.collect_range(lo, hi, scratch_out);
        }
    }

    fn fuzz_ingested_page_case(
        rng: &mut SplitMix64,
        seeds: &FuzzSeeds,
        case: usize,
        scratch_out: &mut Vec<u32>,
    ) {
        let (mut bytes, mut page_ref) = if case.is_multiple_of(2) {
            (seeds.raw_ingested_bytes.clone(), seeds.raw_ingested_ref)
        } else {
            (seeds.zstd_ingested_bytes.clone(), seeds.zstd_ingested_ref)
        };
        let flags_hi = page_ref.len_flags & !PACKED_LEN_MASK;
        if page_ref.is_compressed() && case % 4 == 1 {
            if let Some(mut inner) = zstd_decompress_tl(&bytes, page_ref.raw_len as usize) {
                mutate_bytes(rng, &mut inner);
                if let Some(repacked) = zstd_compress_tl(&inner, 1) {
                    bytes = repacked;
                    page_ref.raw_len = u32::try_from(inner.len()).unwrap_or(u32::MAX);
                    page_ref.len_flags = flags_hi
                        | (u32::try_from(bytes.len()).unwrap_or(PACKED_LEN_MASK) & PACKED_LEN_MASK);
                    page_ref.crc32c = crc32c::crc32c(&bytes);
                }
            }
        } else {
            mutate_bytes(rng, &mut bytes);
            if rng.gen_range(3) != 0 {
                page_ref.crc32c = crc32c::crc32c(&bytes);
                page_ref.len_flags = flags_hi
                    | (u32::try_from(bytes.len()).unwrap_or(PACKED_LEN_MASK) & PACKED_LEN_MASK);
                if !page_ref.is_compressed() {
                    page_ref.raw_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                } else if rng.gen_range(5) == 0 {
                    page_ref.raw_len = u32::MAX;
                }
            }
        }
        if let Some(page) = decode_ingested_page(&bytes, page_ref) {
            let _ = page.len();
            let _ = page.approx_bytes();
            let _ = page.entry(0);
            scratch_out.clear();
            let since = (!case.is_multiple_of(3))
                .then(|| Timestamp::from_millis(rng.next_u64().cast_signed()));
            let until = case
                .is_multiple_of(2)
                .then(|| Timestamp::from_millis(rng.next_u64().cast_signed()));
            page.collect_range(since, until, scratch_out);
        }
    }

    #[test]
    fn fuzz_posting_and_ingested_decoders_never_panic_or_oom() {
        let seed = fuzz_seed();
        let cases = fuzz_cases(400);
        let mut rng = SplitMix64::new(seed);
        let seeds = build_fuzz_seeds();

        let oom_post_ref = PostingPageMeta {
            raw_len: u32::MAX,
            len_flags: seeds.zstd_posting_ref.len_flags | COMPRESSED_FLAG,
            crc32c: crc32c::crc32c(&seeds.zstd_posting_bytes),
            ..seeds.zstd_posting_ref
        };
        assert!(decode_posting_page(&seeds.zstd_posting_bytes, oom_post_ref).is_none());
        let oom_ing_ref = IngestedPageMeta {
            raw_len: u32::MAX,
            len_flags: seeds.zstd_ingested_ref.len_flags | COMPRESSED_FLAG,
            crc32c: crc32c::crc32c(&seeds.zstd_ingested_bytes),
            ..seeds.zstd_ingested_ref
        };
        assert!(decode_ingested_page(&seeds.zstd_ingested_bytes, oom_ing_ref).is_none());

        let mut scratch_out = Vec::new();
        for case in 0..cases {
            let mut dir_buf = match case % 4 {
                0 => seeds.raw_posting_section.clone(),
                1 => seeds.zstd_posting_section.clone(),
                2 => seeds.raw_ingested_section.clone(),
                _ => {
                    let mut v = vec![0u8; rng.gen_range(256)];
                    rng.fill_bytes(&mut v);
                    v
                }
            };
            mutate_bytes(&mut rng, &mut dir_buf);
            if let Some(dir) = decode_posting_dir(&dir_buf) {
                let probe = rng.next_u64();
                let _ = dir.find_page(probe);
                let _ = dir.first_page_ge(probe);
            }
            let _ = decode_ingested_dir(&dir_buf);

            fuzz_posting_page_case(&mut rng, &seeds, case, &mut scratch_out);
            fuzz_ingested_page_case(&mut rng, &seeds, case, &mut scratch_out);

            let delta_len = rng.gen_range(96);
            let mut delta_buf = vec![0u8; delta_len];
            if case % 5 == 0 {
                delta_buf.fill(0xff);
            } else {
                rng.fill_bytes(&mut delta_buf);
            }
            let _ = DeltaIds::new(&delta_buf).count();
        }
    }

    #[test]
    fn interpolation_search_uniform_and_boundaries() {
        let mut rng = SplitMix64::new(0x1234_5678_9abc_def0);

        for total_keys in [1usize, 2, 17, 512, 513, 2_500] {
            let mut keys: Vec<u64> = (0..total_keys).map(|_| rng.next_u64()).collect();
            keys.sort_unstable();
            keys.dedup();
            let mut bucket = BucketEncoded::default();
            for (idx, &k) in keys.iter().enumerate() {
                let gran = if idx % 2 == 0 {
                    PostingGranularity::Row
                } else {
                    PostingGranularity::Block
                };
                bucket.push_delta_ids(k, gran, &[u32::try_from(idx + 1).unwrap()]);
            }
            let (dir_bytes, body_bytes) = encode_single_posting_bucket(&bucket, 1);
            let dir = decode_posting_dir(&dir_bytes).unwrap();

            let mut probes = vec![0u64, u64::MAX];
            for &k in &keys {
                probes.push(k);
                probes.push(k.saturating_sub(1));
                probes.push(k.saturating_add(1));
            }
            for &probe in &probes {
                let want = dir
                    .first_keys
                    .partition_point(|&first_key| first_key <= probe)
                    .checked_sub(1);
                assert_eq!(
                    dir.find_page(probe),
                    want,
                    "find_page mismatch for total_keys={total_keys}, probe={probe}"
                );
            }

            for (page_idx, &p) in dir.pages.iter().enumerate() {
                let start = p.rel_offset as usize;
                let end = start + p.packed_len() as usize;
                let page = decode_posting_page(&body_bytes[start..end], p).unwrap();
                let key_slice_start = page_idx * POSTING_PAGE_KEYS;
                let key_slice_end = (key_slice_start + POSTING_PAGE_KEYS).min(keys.len());
                for (local, &k) in keys[key_slice_start..key_slice_end].iter().enumerate() {
                    let entry = page.lookup_entry(k).expect("expected key hit");
                    let ids: Vec<u32> = DeltaIds::new(page.slice(entry)).collect();
                    assert_eq!(
                        ids,
                        vec![u32::try_from(key_slice_start + local + 1).unwrap()]
                    );
                    if k > 0 && keys.binary_search(&(k - 1)).is_err() {
                        assert!(page.lookup_entry(k - 1).is_none());
                    }
                    if k < u64::MAX && keys.binary_search(&(k + 1)).is_err() {
                        assert!(page.lookup_entry(k + 1).is_none());
                    }
                }
                assert!(page.lookup_entry(0).is_none() || keys[key_slice_start] == 0);
                assert!(
                    page.lookup_entry(u64::MAX).is_none() || keys[key_slice_end - 1] == u64::MAX
                );
            }
        }
    }

    #[test]
    fn interpolation_search_skewed_equal_and_unsorted() {
        let skewed_sets: [Vec<u64>; 3] = [
            (0..64u32).map(|shift| 1u64 << shift).collect(),
            (0..511u64).chain(std::iter::once(u64::MAX - 1)).collect(),
            std::iter::once(1u64)
                .chain((0..511u64).map(|i| u64::MAX - 600 + i))
                .collect(),
        ];
        for keys in skewed_sets {
            let mut bucket = BucketEncoded::default();
            for (idx, &k) in keys.iter().enumerate() {
                bucket.push_delta_ids(
                    k,
                    PostingGranularity::Row,
                    &[u32::try_from(idx + 1).unwrap()],
                );
            }
            let (dir_bytes, body_bytes) = encode_single_posting_bucket(&bucket, 1);
            let dir = decode_posting_dir(&dir_bytes).unwrap();
            let p = dir.pages[0];
            let start = p.rel_offset as usize;
            let end = start + p.packed_len() as usize;
            let page = decode_posting_page(&body_bytes[start..end], p).unwrap();
            for &k in &keys {
                assert!(page.lookup_entry(k).is_some(), "skewed hit failed for {k}");
                if k > 0 && keys.binary_search(&(k - 1)).is_err() {
                    assert!(page.lookup_entry(k - 1).is_none());
                }
                if k < u64::MAX && keys.binary_search(&(k + 1)).is_err() {
                    assert!(page.lookup_entry(k + 1).is_none());
                }
            }
        }

        let equal_dir = PostingDir {
            first_keys: vec![42; 4].into_boxed_slice(),
            pages: vec![
                PostingPageMeta {
                    rel_offset: 0,
                    len_flags: 0,
                    raw_len: 0,
                    crc32c: 0,
                };
                4
            ]
            .into_boxed_slice(),
            interp: InterpParams::new(4, 42, 42),
        };
        assert_eq!(equal_dir.find_page(41), None);
        assert_eq!(equal_dir.find_page(42), Some(3));
        assert_eq!(equal_dir.find_page(43), Some(3));

        let unsorted_page = DecodedPostingPage {
            keys: vec![10, 500, 5, 200, 150, 999].into_boxed_slice(),
            offsets: vec![0, 0, 0, 0, 0, 0, 0].into_boxed_slice(),
            raw: Box::default(),
            interp: InterpParams::new(6, 10, 999),
        };
        for probe in [0u64, 5, 10, 100, 150, 200, 500, 999, u64::MAX] {
            let _ = unsorted_page.lookup_entry(probe);
        }
    }

    fn encode_delta_u32s(ids: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut prev = 0u32;
        for &id in ids {
            encode_uvarint(u64::from(id.saturating_sub(prev)), &mut out);
            prev = id;
        }
        out
    }

    fn materialize_intersect(lists: &[Vec<u32>], lo: u32, hi: u32) -> Vec<u32> {
        if lists.is_empty() || lo > hi {
            return Vec::new();
        }
        let mut cur: Vec<u32> = lists[0]
            .iter()
            .copied()
            .filter(|&v| v >= lo && v <= hi)
            .collect();
        cur.dedup();
        let mut next = Vec::new();
        for list in &lists[1..] {
            intersect_sorted_into(&cur, list, &mut next);
            std::mem::swap(&mut cur, &mut next);
        }
        cur
    }

    #[test]
    fn leapfrog_delta_iter_matches_materialized_intersection_inline_and_overflow() {
        let base_lists: Vec<Vec<u32>> = vec![
            (0..5_000u32).filter(|v| v % 2 == 0).collect(),
            (0..5_000u32).filter(|v| v % 3 == 0).collect(),
            (0..5_000u32).filter(|v| v % 5 == 0).collect(),
            vec![0, 30, 60, 90, 300, 1_500, 4_980, u32::MAX],
        ];
        let encoded: Vec<Vec<u8>> = base_lists.iter().map(|l| encode_delta_u32s(l)).collect();
        let slices: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();

        for (lo, hi) in [
            (0u32, u32::MAX),
            (0, 100),
            (31, 1_500),
            (4_980, 4_980),
            (5_000, 6_000),
            (100, 50),
        ] {
            for count in 0..=slices.len() {
                let got: Vec<u32> = LeapfrogDeltaIter::new(&slices[..count], lo, hi).collect();
                let exp = materialize_intersect(&base_lists[..count], lo, hi);
                assert_eq!(got, exp, "mismatch for count={count}, range=[{lo}, {hi}]");
            }
        }

        // Test > MAX_LEAPFROG_INLINE (20 lists) overflow path.
        let mut overflow_lists: Vec<Vec<u32>> = Vec::new();
        for idx in 0..20u32 {
            let mut list: Vec<u32> = (0..600u32)
                .filter(|&v| v % (idx % 5 + 1) == 0 || v == 123 || v == 599)
                .collect();
            list.sort_unstable();
            list.dedup();
            overflow_lists.push(list);
        }
        let overflow_enc: Vec<Vec<u8>> = overflow_lists
            .iter()
            .map(|l| encode_delta_u32s(l))
            .collect();
        let overflow_slices: Vec<&[u8]> = overflow_enc.iter().map(Vec::as_slice).collect();
        let got: Vec<u32> = LeapfrogDeltaIter::new(&overflow_slices, 0, u32::MAX).collect();
        let exp = materialize_intersect(&overflow_lists, 0, u32::MAX);
        assert_eq!(got, exp);
        assert!(got.contains(&123));
        assert!(got.contains(&599));

        // Corrupt/duplicate zero-delta list stays strictly monotonic and never hangs.
        let dup_bytes = encode_delta_u32s(&[10, 10, 20, 20, 20, u32::MAX, u32::MAX]);
        let got_dup: Vec<u32> = LeapfrogDeltaIter::new(&[&dup_bytes], 0, u32::MAX).collect();
        assert_eq!(got_dup, vec![10, 20, u32::MAX]);
    }

    #[test]
    fn row_with_block_filter_iter_leaps_and_matches_reference() {
        for shift in [4u8, 9, 12] {
            let row_list_a: Vec<u32> = (0..40u32)
                .flat_map(|bid| [0u32, 2, 5, 7].into_iter().map(move |r| (bid << shift) | r))
                .collect();
            let row_list_b: Vec<u32> = (0..40u32)
                .filter(|bid| bid % 2 == 0)
                .flat_map(|bid| [2u32, 7, 9].into_iter().map(move |r| (bid << shift) | r))
                .collect();
            let block_list_a: Vec<u32> = vec![0, 4, 6, 10, 18, 22, 34, 38];
            let block_list_b: Vec<u32> = vec![4, 10, 18, 24, 34, 38];

            let ra = encode_delta_u32s(&row_list_a);
            let rb = encode_delta_u32s(&row_list_b);
            let ba = encode_delta_u32s(&block_list_a);
            let bb = encode_delta_u32s(&block_list_b);

            for bid_range in [None, Some((4, 34)), Some((11, 17)), Some((18, 18))] {
                let got: Vec<u32> =
                    RowWithBlockFilterIter::new(&[&ra, &rb], &[&ba, &bb], bid_range, shift)
                        .collect();
                let mut exp =
                    materialize_intersect(&[row_list_a.clone(), row_list_b.clone()], 0, u32::MAX);
                let allowed_blocks = materialize_intersect(
                    &[block_list_a.clone(), block_list_b.clone()],
                    0,
                    u32::MAX,
                );
                exp.retain(|&doc| {
                    let bid = doc >> shift;
                    allowed_blocks.binary_search(&bid).is_ok()
                        && bid_range.is_none_or(|(lo, hi)| bid >= lo && bid <= hi)
                });
                assert_eq!(got, exp, "mismatch for shift={shift}, range={bid_range:?}");
            }
        }
    }

    #[test]
    fn zstd_decompress_prefix_tl_into_matches_full_and_rejects_corrupt() {
        for repeat in [300usize, 2_500] {
            let raw = b"enola zstd prefix streaming payload check ".repeat(repeat);
            let packed = zstd_compress_tl(&raw, 3).unwrap();
            let mut out = Vec::new();
            for prefix in [
                0usize,
                1,
                17,
                4096,
                20_000.min(raw.len()),
                raw.len() / 2,
                raw.len() - 1,
                raw.len(),
                raw.len() + 64,
            ] {
                let want = prefix.min(raw.len());
                assert!(
                    zstd_decompress_prefix_tl_into(&packed, raw.len(), prefix, &mut out),
                    "repeat={repeat} prefix={prefix} should succeed"
                );
                assert_eq!(out, &raw[..want]);
            }
            assert!(!zstd_decompress_prefix_tl_into(
                b"invalid-zstd",
                raw.len(),
                16,
                &mut out
            ));
            assert!(out.is_empty());
            assert!(!zstd_decompress_prefix_tl_into(
                &packed[..packed.len() / 2],
                raw.len(),
                raw.len() - 1,
                &mut out
            ));
            assert!(out.is_empty());
        }
    }

    #[test]
    fn mini_group_and_row_multi_granularity_iters_match_reference() {
        for row_bits in [3u8, 4, 5, 9] {
            let row_cap = 1u32 << row_bits;
            let row_mask = row_cap - 1;
            let mini_shift = row_bits.saturating_sub(MINI_GROUP_BITS);

            let row_list: Vec<u32> = (0..32u32)
                .flat_map(|bid| {
                    (0..row_cap)
                        .step_by((row_cap as usize / 8).max(1))
                        .map(move |r| (bid << row_bits) | r)
                })
                .collect();
            let mg_list_a: Vec<u32> = (0..32u32)
                .filter(|bid| bid % 2 == 0)
                .flat_map(|bid| [0u32, 1, 3, 7, 15].into_iter().map(move |g| (bid << 4) | g))
                .collect();
            let mg_list_b: Vec<u32> = (0..32u32)
                .filter(|&bid| bid % 3 == 0 || bid == 10 || bid == 22)
                .flat_map(|bid| [1u32, 3, 12, 15].into_iter().map(move |g| (bid << 4) | g))
                .collect();
            let block_list: Vec<u32> = vec![0, 6, 10, 12, 18, 22, 24, 30];

            let r_enc = encode_delta_u32s(&row_list);
            let first_mg_enc = encode_delta_u32s(&mg_list_a);
            let second_mg_enc = encode_delta_u32s(&mg_list_b);
            let b_enc = encode_delta_u32s(&block_list);

            for bid_range in [None, Some((6, 24)), Some((11, 17)), Some((22, 22))] {
                let got_mgs: Vec<u32> = MiniGroupWithBlockFilterIter::new(
                    &[&first_mg_enc, &second_mg_enc],
                    &[&b_enc],
                    bid_range,
                )
                .collect();
                let mut exp_mgs =
                    materialize_intersect(&[mg_list_a.clone(), mg_list_b.clone()], 0, u32::MAX);
                exp_mgs.retain(|&mg| {
                    let bid = mg >> MINI_GROUP_BITS;
                    block_list.binary_search(&bid).is_ok()
                        && bid_range.is_none_or(|(lo, hi)| bid >= lo && bid <= hi)
                });
                assert_eq!(got_mgs, exp_mgs);

                // Verify MiniGroupWithBlockFilterIter::seek on mid-stream targets.
                if let Some(&target) = exp_mgs.get(exp_mgs.len() / 2) {
                    let mut seeker = MiniGroupWithBlockFilterIter::new(
                        &[&first_mg_enc, &second_mg_enc],
                        &[&b_enc],
                        bid_range,
                    );
                    let first_ge = seeker.seek(target);
                    assert_eq!(first_ge, Some(target));
                    let rest: Vec<u32> = std::iter::once(target).chain(seeker).collect();
                    let exp_tail: Vec<u32> =
                        exp_mgs.iter().copied().filter(|&m| m >= target).collect();
                    assert_eq!(rest, exp_tail);
                }

                let got_rows: Vec<u32> = RowWithMiniGroupAndBlockFilterIter::new(
                    &[&r_enc],
                    &[&first_mg_enc, &second_mg_enc],
                    &[&b_enc],
                    bid_range,
                    row_bits,
                )
                .collect();
                let exp_rows: Vec<u32> = row_list
                    .iter()
                    .copied()
                    .filter(|&doc| {
                        let mg = if row_bits >= MINI_GROUP_BITS {
                            doc >> mini_shift
                        } else {
                            ((doc >> row_bits) << MINI_GROUP_BITS) | (doc & row_mask)
                        };
                        exp_mgs.binary_search(&mg).is_ok()
                    })
                    .collect();
                assert_eq!(
                    got_rows, exp_rows,
                    "row+mg+block mismatch for row_bits={row_bits}, range={bid_range:?}"
                );
            }
        }
    }

    #[test]
    fn next_with_mg_small_terminates_cleanly_on_corrupt_u32_max_ids() {
        let max_mg_bid = u32::MAX >> MINI_GROUP_BITS;

        // Case 1: doc_id whose block_id exceeds u32::MAX >> MINI_GROUP_BITS with row_bits = 2.
        let overflow_doc = (max_mg_bid + 1) << 2;
        let row_enc = encode_delta_list(&[0, overflow_doc, u32::MAX]);
        let mg_enc = encode_delta_list(&[0, u32::MAX]);
        let got: Vec<u32> =
            RowWithMiniGroupAndBlockFilterIter::new(&[&row_enc], &[&mg_enc], &[], None, 2)
                .collect();
        assert_eq!(got, vec![0]);

        // Case 2: allowed_mg at u32::MAX (allowed_bid == max_mg_bid, target_group == 15 >= 4).
        let row_enc2 = encode_delta_list(&[0, 1, 2, 3]);
        let mg_enc2 = encode_delta_list(&[u32::MAX]);
        let got2: Vec<u32> =
            RowWithMiniGroupAndBlockFilterIter::new(&[&row_enc2], &[&mg_enc2], &[], None, 2)
                .collect();
        assert!(got2.is_empty());

        // Case 3: allowed_mg with target_group >= row_cap at max_mg_bid followed by nothing.
        let high_mg_invalid_group = (max_mg_bid << MINI_GROUP_BITS) | 4;
        let mg_enc3 = encode_delta_list(&[high_mg_invalid_group]);
        let got3: Vec<u32> =
            RowWithMiniGroupAndBlockFilterIter::new(&[&row_enc2], &[&mg_enc3], &[], None, 2)
                .collect();
        assert!(got3.is_empty());
    }

    #[test]
    fn count_delta_helpers_match_reference() {
        let a = encode_delta_list(&[1, 3, 5, 100, 1_000, 50_000]);
        let b = encode_delta_list(&[2, 3, 4, 100, 200, 50_000, 70_000]);
        let empty = encode_delta_list(&[]);

        assert_eq!(count_delta_u32(&empty), 0);
        assert_eq!(count_delta_u32(&a), 6);
        assert_eq!(count_delta_u32(&b), 7);
        assert_eq!(count_delta_u32_in_range(&b, 3, 50_000), 5);
        assert_eq!(count_delta_u32_in_range(&b, 100, 100), 1);
        assert_eq!(count_delta_u32_in_range(&b, 101, 199), 0);
        assert_eq!(count_delta_u32_in_range(&b, 500, 100), 0);
    }

    #[test]
    fn streaming_posting_encoders_match_reference_bytes() {
        let empty_posting = BucketEncoded::default();
        let mut empty_body = Vec::new();
        let empty_dir = stream_single_posting_bucket::<()>(
            &empty_posting,
            1,
            |chunk| {
                empty_body.extend_from_slice(chunk);
                Ok(())
            },
            || (),
        )
        .unwrap();
        assert!(empty_dir.is_empty());
        assert!(empty_body.is_empty());

        // > 128 pages across 256 partitioned buckets (> 2 streaming batches of 64 pages).
        let total_keys = POSTING_PAGE_KEYS * 130 + 17;
        let mut single_post = BucketEncoded::with_capacity(total_keys, total_keys * 4);
        let mut part_post: [BucketEncoded; 256] = std::array::from_fn(|_| BucketEncoded::default());
        for i in 0..total_keys {
            let bucket_idx = (i * 256) / total_keys;
            let key = ((bucket_idx as u64) << 56) | (i as u64);
            let doc = u32::try_from(i).unwrap();
            let gran = if i % 11 == 0 {
                PostingGranularity::Block
            } else {
                PostingGranularity::Row
            };
            single_post.push_delta_ids(key, gran, &[doc, doc + 1]);
            part_post[bucket_idx].push_delta_ids(key, gran, &[doc, doc + 1]);
        }

        let (ref_single_dir, ref_single_body) = encode_single_posting_bucket(&single_post, 1);
        let mut streamed_single_body = Vec::new();
        let streamed_single_dir = stream_single_posting_bucket::<()>(
            &single_post,
            1,
            |chunk| {
                streamed_single_body.extend_from_slice(chunk);
                Ok(())
            },
            || (),
        )
        .unwrap();
        assert_eq!(streamed_single_dir, ref_single_dir);
        assert_eq!(streamed_single_body, ref_single_body);

        let part_post_arc = Arc::new(part_post);
        let (ref_part_dir, ref_part_body) =
            encode_posting_buckets_parallel(Arc::clone(&part_post_arc), 1, 4).unwrap();
        for workers in [1usize, 4] {
            let mut streamed_body = Vec::new();
            let streamed_dir = stream_posting_buckets(
                &part_post_arc,
                1,
                workers,
                |chunk| {
                    streamed_body.extend_from_slice(chunk);
                    Ok::<(), PoolError>(())
                },
                |err| err,
                || PoolError::WorkerPanicked,
            )
            .unwrap();
            assert_eq!(streamed_dir, ref_part_dir);
            assert_eq!(streamed_body, ref_part_body);
        }

        // Verify DecodedPostingPage::first_idx_ge on the first decoded page.
        let decoded_dir = decode_posting_dir(&ref_part_dir).unwrap();
        let page0 = decoded_dir.pages[0];
        let page0_end = (page0.rel_offset + page0.packed_len()) as usize;
        let decoded_page =
            decode_posting_page(&ref_part_body[page0.rel_offset as usize..page0_end], page0)
                .unwrap();
        assert_eq!(decoded_page.first_idx_ge(0), 0);
        let mid_key = decoded_page.entry(100).unwrap().key;
        assert_eq!(decoded_page.first_idx_ge(mid_key), 100);
        assert_eq!(decoded_page.first_idx_ge(mid_key + 1), 101);
        assert_eq!(decoded_page.first_idx_ge(u64::MAX), decoded_page.len());
    }

    #[test]
    fn streaming_ingested_encoders_match_reference_bytes() {
        let empty_ingested = IngestedBucket::default();
        let mut empty_body = Vec::new();
        let empty_ing_dir = stream_single_ingested_bucket::<()>(
            &empty_ingested,
            1,
            |chunk| {
                empty_body.extend_from_slice(chunk);
                Ok(())
            },
            || (),
        )
        .unwrap();
        assert!(empty_ing_dir.is_empty());
        assert!(empty_body.is_empty());

        // > 128 ingested pages across 256 partitioned buckets.
        let total_rows = INGESTED_PAGE_ROWS * 130 + 23;
        let mut single_ing = IngestedBucket::default();
        let mut part_ing: [IngestedBucket; 256] =
            std::array::from_fn(|_| IngestedBucket::default());
        for i in 0..total_rows {
            let bucket_idx = (i * 256) / total_rows;
            let ts = 1_700_000_000_000i64 + i64::try_from(i).unwrap() * 5;
            let ts_u = ordered_i64_to_u64(ts);
            let doc = u32::try_from(i).unwrap();
            single_ing.times_u.push(ts_u);
            single_ing.docs.push(doc);
            part_ing[bucket_idx].times_u.push(ts_u);
            part_ing[bucket_idx].docs.push(doc);
        }

        let (ref_ing_single_dir, ref_ing_single_body) =
            encode_single_ingested_bucket(&single_ing, 1);
        let mut streamed_ing_single_body = Vec::new();
        let streamed_ing_single_dir = stream_single_ingested_bucket::<()>(
            &single_ing,
            1,
            |chunk| {
                streamed_ing_single_body.extend_from_slice(chunk);
                Ok(())
            },
            || (),
        )
        .unwrap();
        assert_eq!(streamed_ing_single_dir, ref_ing_single_dir);
        assert_eq!(streamed_ing_single_body, ref_ing_single_body);

        let part_ing_arc = Arc::new(part_ing);
        let (ref_ing_part_dir, ref_ing_part_body) =
            encode_ingested_buckets_parallel(Arc::clone(&part_ing_arc), 1, 4).unwrap();
        for workers in [1usize, 4] {
            let mut streamed_body = Vec::new();
            let streamed_dir = stream_ingested_buckets(
                &part_ing_arc,
                1,
                workers,
                |chunk| {
                    streamed_body.extend_from_slice(chunk);
                    Ok::<(), PoolError>(())
                },
                |err| err,
                || PoolError::WorkerPanicked,
            )
            .unwrap();
            assert_eq!(streamed_dir, ref_ing_part_dir);
            assert_eq!(streamed_body, ref_ing_part_body);
        }

        // Verify DecodedIngestedPage::times() and doc_ids().
        let ing_dir = decode_ingested_dir(&ref_ing_part_dir).unwrap();
        let ing_page0 = ing_dir.pages[0];
        let ing_end = (ing_page0.rel_offset + ing_page0.packed_len()) as usize;
        let decoded_ing = decode_ingested_page(
            &ref_ing_part_body[ing_page0.rel_offset as usize..ing_end],
            ing_page0,
        )
        .unwrap();
        assert_eq!(decoded_ing.times().len(), decoded_ing.len());
        assert_eq!(decoded_ing.doc_ids().len(), decoded_ing.len());
        assert_eq!(decoded_ing.times()[0], 1_700_000_000_000i64);
        assert_eq!(decoded_ing.doc_ids()[0], 0);
    }

    #[test]
    fn dir_builders_reject_u32_cursor_overflow() {
        let posting_meta = PostingPageMeta {
            rel_offset: 0,
            len_flags: 16,
            raw_len: 16,
            crc32c: 0,
        };
        let mut p_dir = PostingDirBuilder::with_capacity(4);
        p_dir
            .push_page(1, posting_meta, (u32::MAX as usize) - 16)
            .unwrap();
        assert_eq!(p_dir.cursor, u32::MAX - 16);

        let err = p_dir.push_page(2, posting_meta, 17).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(p_dir.cursor, u32::MAX - 16);
        assert_eq!(p_dir.entries.len(), 1);

        p_dir.push_page(2, posting_meta, 16).unwrap();
        assert_eq!(p_dir.cursor, u32::MAX);
        assert_eq!(p_dir.entries.len(), 2);

        let err = p_dir.push_page(3, posting_meta, 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(p_dir.cursor, u32::MAX);
        assert_eq!(p_dir.entries.len(), 2);

        #[cfg(target_pointer_width = "64")]
        {
            let mut big_p_dir = PostingDirBuilder::with_capacity(1);
            let err = big_p_dir
                .push_page(1, posting_meta, (u32::MAX as usize) + 1)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(big_p_dir.cursor, 0);
        }

        let ingested_meta = IngestedPageMeta {
            first_ts: 1,
            last_ts: 2,
            rel_offset: 0,
            len_flags: 16,
            raw_len: 16,
            crc32c: 0,
        };
        let mut i_dir = IngestedDirBuilder::with_capacity(4);
        i_dir
            .push_page(ingested_meta, (u32::MAX as usize) - 16)
            .unwrap();
        assert_eq!(i_dir.cursor, u32::MAX - 16);

        let err = i_dir.push_page(ingested_meta, 17).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(i_dir.cursor, u32::MAX - 16);
        assert_eq!(i_dir.entries.len(), 1);

        i_dir.push_page(ingested_meta, 16).unwrap();
        assert_eq!(i_dir.cursor, u32::MAX);
        assert_eq!(i_dir.entries.len(), 2);

        let err = i_dir.push_page(ingested_meta, 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(i_dir.cursor, u32::MAX);
        assert_eq!(i_dir.entries.len(), 2);

        #[cfg(target_pointer_width = "64")]
        {
            let mut big_i_dir = IngestedDirBuilder::with_capacity(1);
            let err = big_i_dir
                .push_page(ingested_meta, (u32::MAX as usize) + 1)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(big_i_dir.cursor, 0);
        }
    }

    #[test]
    fn zstd_dict_tl_reuses_contexts_across_dicts_prefixes_and_corrupt_inputs() {
        let train_pair = |tag: &str| {
            let mut samples = Vec::new();
            let mut sizes = Vec::new();
            for i in 0..64usize {
                let s = format!(
                    r#"{{"tag":"{tag}","repo":"org/service-{i:02}","actor":"user_{i}","payload":{{"ref":"refs/heads/main","seq":{i},"msg":"common repetitive dictionary training sample {tag} {i}"}}}}"#
                );
                sizes.push(s.len());
                samples.extend_from_slice(s.as_bytes());
            }
            let raw = zstd_train_dict(&samples, &sizes, 8 << 10).unwrap();
            let enc = zstd::dict::EncoderDictionary::copy(&raw, 3);
            let dec = zstd::dict::DecoderDictionary::copy(&raw);
            (enc, dec)
        };

        let (enc_a, dec_a) = train_pair("alpha");
        let (enc_b, dec_b) = train_pair("beta");

        let mut scratch = Vec::new();
        let mut out = Vec::new();

        // Exercise bulk (<= 32 KiB), streaming-prefix (> 32 KiB), and streaming-exact (> 256 KiB).
        for repeat in [4usize, 600, 4_500] {
            let raw_a = br#"{"tag":"alpha","repo":"org/service-07","actor":"user_7","payload":{"ref":"refs/heads/main","msg":"common repetitive dictionary training sample alpha 7"}}"#
                .repeat(repeat);
            let packed_len = zstd_compress_dict_scratch(&raw_a, &enc_a, &mut scratch).unwrap();
            let packed_a = scratch[..packed_len].to_vec();

            assert!(zstd_decompress_dict_into(
                &packed_a,
                raw_a.len(),
                &dec_a,
                &mut out
            ));
            assert_eq!(out, raw_a);

            for prefix in [0usize, 1, 64, 4_096, raw_a.len() / 2, raw_a.len() + 16] {
                let want = prefix.min(raw_a.len());
                assert!(
                    zstd_decompress_dict_prefix_into(
                        &packed_a,
                        raw_a.len(),
                        prefix,
                        &dec_a,
                        &mut out,
                    ),
                    "repeat={repeat} prefix={prefix} should succeed"
                );
                assert_eq!(out, &raw_a[..want]);
            }

            // Wrong dictionary and corrupt payloads must fail cleanly without poisoning TLS contexts.
            assert!(!zstd_decompress_dict_into(
                &packed_a,
                raw_a.len(),
                &dec_b,
                &mut out
            ));
            assert!(out.is_empty());
            assert!(!zstd_decompress_dict_prefix_into(
                b"corrupt-zstd-frame",
                raw_a.len(),
                64,
                &dec_a,
                &mut out
            ));
            assert!(out.is_empty());
        }

        // Drop the first dictionary pair completely before using the second pair on the same
        // thread-local contexts, ensuring no stale dictionary references remain.
        drop((enc_a, dec_a));
        let raw_b = br#"{"tag":"beta","repo":"org/service-12","actor":"user_12","payload":{"ref":"refs/heads/main","msg":"common repetitive dictionary training sample beta 12"}}"#
            .repeat(600);
        let packed_len_b = zstd_compress_dict_scratch(&raw_b, &enc_b, &mut scratch).unwrap();
        let packed_b = scratch[..packed_len_b].to_vec();
        assert!(zstd_decompress_dict_prefix_into(
            &packed_b,
            raw_b.len(),
            128,
            &dec_b,
            &mut out
        ));
        assert_eq!(out, &raw_b[..128]);
        assert!(zstd_decompress_dict_into(
            &packed_b,
            raw_b.len(),
            &dec_b,
            &mut out
        ));
        assert_eq!(out, raw_b);
    }

    #[test]
    fn shared_cctx_pool_reuses_bounded_contexts_without_dict_bleed_and_handles_large_inputs() {
        let mut samples = Vec::new();
        let mut sizes = Vec::new();
        for i in 0..48usize {
            let s = format!(
                r#"{{"service":"ingest-{i:02}","event":"message_received","body":"shared pool dictionary training payload sample {i}"}}"#
            );
            sizes.push(s.len());
            samples.extend_from_slice(s.as_bytes());
        }
        let dict_bytes = zstd_train_dict(&samples, &sizes, 8 << 10).unwrap();
        let enc_dict = zstd::dict::EncoderDictionary::copy(&dict_bytes, 3);
        let dec_dict = zstd::dict::DecoderDictionary::copy(&dict_bytes);

        let mut scratch = Vec::new();
        let mut out = Vec::new();

        // Compress with dictionary using pooled CCtx, then immediately compress non-dict at
        // several levels and decompress with a fresh standard zstd decoder (no dictionary) to
        // prove dictionary state never bleeds into non-dict frames.
        let dict_raw = br#"{"service":"ingest-03","event":"message_received","body":"shared pool dictionary training payload sample 3"}"#
            .repeat(64);
        let dict_len = zstd_compress_dict_scratch(&dict_raw, &enc_dict, &mut scratch).unwrap();
        let dict_packed = scratch[..dict_len].to_vec();
        assert!(zstd_decompress_dict_into(
            &dict_packed,
            dict_raw.len(),
            &dec_dict,
            &mut out
        ));
        assert_eq!(out, dict_raw);

        // Input right at the 256 KiB pooled boundary and smaller inputs across multiple levels.
        for (size, level) in [
            (0usize, 1),
            (1_024, 1),
            (64 << 10, 3),
            (ZSTD_POOLED_INPUT_LIMIT, 3),
        ] {
            let plain: Vec<u8> = (0..size)
                .map(|i| u8::try_from((i * 31 + (i >> 8)) & 0xff).unwrap())
                .collect();
            let packed = zstd_compress_tl(&plain, level).unwrap();
            let restored = zstd_decompress_tl(&packed, plain.len()).unwrap();
            assert_eq!(restored, plain);
            // Also verify bit-exact round-trip through an independent libzstd decode with no dict.
            let standalone = zstd::bulk::decompress(&packed, plain.len().max(1)).unwrap();
            assert_eq!(standalone, plain);
        }

        // Large inputs strictly above 256 KiB take the on-demand CCtx path (both plain and dict).
        let large_plain =
            b"large-frame-over-256kib-window-default-roundtrip-check-0123456789 ".repeat(6_000);
        assert!(large_plain.len() > ZSTD_POOLED_INPUT_LIMIT);
        let large_packed = zstd_compress_tl(&large_plain, 3).unwrap();
        assert_eq!(
            zstd_decompress_tl(&large_packed, large_plain.len()).unwrap(),
            large_plain
        );

        let large_dict_raw = br#"{"service":"ingest-11","event":"message_received","body":"shared pool dictionary training payload sample 11"}"#
            .repeat(3_500);
        assert!(large_dict_raw.len() > ZSTD_POOLED_INPUT_LIMIT);
        let large_dict_len =
            zstd_compress_dict_scratch(&large_dict_raw, &enc_dict, &mut scratch).unwrap();
        assert!(zstd_decompress_dict_into(
            &scratch[..large_dict_len],
            large_dict_raw.len(),
            &dec_dict,
            &mut out
        ));
        assert_eq!(out, large_dict_raw);

        // Concurrent checkout from > ZSTD_CCTX_POOL_MAX threads keeps pool bounded at <= 8.
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16usize)
                .map(|tid| {
                    scope.spawn(move || {
                        let payload = format!("worker-{tid:02}-pooled-cctx-data-").repeat(256);
                        let packed = zstd_compress_tl(payload.as_bytes(), 1).unwrap();
                        let restored = zstd_decompress_tl(&packed, payload.len()).unwrap();
                        assert_eq!(restored, payload.as_bytes());
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
        assert!(zstd_cctx_pool().lock().len() <= ZSTD_CCTX_POOL_MAX);
    }

    #[test]
    fn unified_dctx_handles_bulk_dict_streaming_prefix_and_corrupt_sequences() {
        let mut samples = Vec::new();
        let mut sizes = Vec::new();
        for i in 0..64usize {
            let s = format!(
                r#"{{"kind":"unified_dctx","slot":{i:02},"msg":"unified-dctx-dict-sample-{i:02}-payload-repeated-segment-data"}}"#
            );
            sizes.push(s.len());
            samples.extend_from_slice(s.as_bytes());
        }
        let dict_bytes = zstd_train_dict(&samples, &sizes, 8 << 10).unwrap();
        let enc_dict = zstd::dict::EncoderDictionary::copy(&dict_bytes, 3);
        let dec_dict = zstd::dict::DecoderDictionary::copy(&dict_bytes);

        let small_plain = b"bulk-plain-payload-".repeat(128);
        let small_plain_packed = zstd_compress_tl(&small_plain, 3).unwrap();
        let large_plain = b"streaming-plain-payload-".repeat(15_000);
        assert!(large_plain.len() > ZSTD_BULK_FAST_LIMIT);
        let large_plain_packed = zstd_compress_tl(&large_plain, 1).unwrap();

        let dict_small = b"unified-dctx-dict-sample-05-payload-repeated-segment-data".repeat(32);
        let dict_large = b"unified-dctx-dict-sample-09-payload-repeated-segment-data".repeat(6_000);
        assert!(dict_large.len() > ZSTD_BULK_FAST_LIMIT);

        let mut scratch = Vec::new();
        let small_dict_len =
            zstd_compress_dict_scratch(&dict_small, &enc_dict, &mut scratch).unwrap();
        let dict_small_packed = scratch[..small_dict_len].to_vec();
        let large_dict_len =
            zstd_compress_dict_scratch(&dict_large, &enc_dict, &mut scratch).unwrap();
        let dict_large_packed = scratch[..large_dict_len].to_vec();

        let mut out = Vec::new();

        // Interleave dict streaming prefix -> corrupt dict -> plain bulk -> corrupt plain stream
        // -> plain streaming prefix -> dict bulk -> large plain stream -> large dict stream.
        assert!(zstd_decompress_dict_prefix_into(
            &dict_large_packed,
            dict_large.len(),
            512,
            &dec_dict,
            &mut out
        ));
        assert_eq!(out, &dict_large[..512]);

        assert!(!zstd_decompress_dict_into(
            b"bad-dict-bytes",
            dict_small.len(),
            &dec_dict,
            &mut out
        ));
        assert!(out.is_empty());

        assert!(zstd_decompress_tl_into(
            &small_plain_packed,
            small_plain.len(),
            &mut out
        ));
        assert_eq!(out, small_plain);

        assert!(!zstd_decompress_prefix_tl_into(
            b"bad-stream-bytes",
            large_plain.len(),
            1_024,
            &mut out
        ));
        assert!(out.is_empty());

        assert!(zstd_decompress_prefix_tl_into(
            &large_plain_packed,
            large_plain.len(),
            2_048,
            &mut out
        ));
        assert_eq!(out, &large_plain[..2_048]);

        assert!(zstd_decompress_dict_into(
            &dict_small_packed,
            dict_small.len(),
            &dec_dict,
            &mut out
        ));
        assert_eq!(out, dict_small);

        assert_eq!(
            zstd_decompress_tl(&large_plain_packed, large_plain.len()).unwrap(),
            large_plain
        );

        assert!(zstd_decompress_dict_into(
            &dict_large_packed,
            dict_large.len(),
            &dec_dict,
            &mut out
        ));
        assert_eq!(out, dict_large);

        // Plain bulk frame must not succeed when decoded with dictionary, nor leave dict sticky.
        assert_eq!(
            zstd_decompress_tl(&small_plain_packed, small_plain.len()).unwrap(),
            small_plain
        );
    }

    #[test]
    fn count_delta_u32_fast_matches_scalar_across_valid_extreme_and_malformed_inputs() {
        let valid_cases: Vec<Vec<u32>> = vec![
            vec![],
            vec![0],
            vec![1],
            vec![127],
            vec![128],
            vec![16_383, 16_384],
            vec![u32::MAX],
            vec![
                0,
                1,
                127,
                128,
                16_383,
                16_384,
                2_097_151,
                2_097_152,
                u32::MAX,
            ],
            (0..25u32).collect(),
            (0..513u32).map(|i| i * 131 + 7).collect(),
            (0..2_048u32).map(|i| i * 257).collect(),
        ];

        for ids in valid_cases {
            let encoded = encode_delta_list(&ids);
            assert_eq!(
                count_delta_u32_fast(&encoded),
                count_delta_u32(&encoded),
                "parity mismatch for len={} bytes={}",
                ids.len(),
                encoded.len()
            );
            assert_eq!(count_delta_u32_fast(&encoded), ids.len() as u64);

            // Truncating at every byte offset (creating trailing continuation bytes) matches scalar.
            for cut in 0..encoded.len() {
                let prefix = &encoded[..cut];
                assert_eq!(
                    count_delta_u32_fast(prefix),
                    count_delta_u32(prefix),
                    "truncated parity mismatch at cut={cut}"
                );
            }
        }

        // Explicitly malformed trailing continuation bytes (short, 8-byte aligned, and long).
        let malformed_cases: [&[u8]; 6] = [
            &[0x80],
            &[0x01, 0x02, 0xff],
            &[0xff; 8],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x80],
            &[0x01, 0x80, 0x01, 0x80, 0x01, 0x80, 0x01, 0x80, 0x81],
            &[0xff; 19],
        ];
        for bytes in malformed_cases {
            assert_eq!(
                count_delta_u32_fast(bytes),
                count_delta_u32(bytes),
                "malformed parity mismatch for {bytes:?}"
            );
        }
    }

    #[test]
    fn lookup_cold_compact_verified_parity_and_golomb_rice_miss_early_stop() {
        let mut builder = RawPostingPageBuilder::new();
        let keys: Vec<u64> = (0..128u64).map(|i| 1_000 + i * 37).collect();
        for (idx, &k) in keys.iter().enumerate() {
            let gran = match idx % 4 {
                0 => PostingGranularity::Block,
                1 => PostingGranularity::MiniGroup16,
                2 => PostingGranularity::Row,
                _ => PostingGranularity::Universal,
            };
            let base = u32::try_from(idx * 10 + 1).unwrap();
            builder.push_ids(k, gran, &[base, base + 3, base + 9, base + 27]);
        }
        let raw_page = builder.finish_raw_page().unwrap();
        let encoded = compress_raw_posting_pages_batch(vec![raw_page], 1, 1).unwrap();
        let (_, meta, packed) = encoded.into_iter().next().unwrap();
        assert!(meta.is_compact());
        let decoded = decode_posting_page(&packed, meta).unwrap();

        let probe_keys = [
            0u64,          // miss before first
            keys[0] - 1,   // miss immediately before first
            keys[0],       // hit first
            keys[0] + 1,   // miss right after first
            keys[63],      // hit middle
            keys[63] + 17, // miss in middle
            keys[127] - 1, // miss right before last
            keys[127],     // hit last
            keys[127] + 1, // miss right after last
            u64::MAX,      // miss far after last
        ];
        for probe in probe_keys {
            let got = lookup_cold_posting_entry(&packed, meta, probe).unwrap();
            match decoded.lookup_entry(probe) {
                None => assert_eq!(got, ColdPostingLookup::Absent, "miss mismatch for {probe}"),
                Some(entry_ref) if entry_ref.granularity == PostingGranularity::Universal => {
                    assert_eq!(
                        got,
                        ColdPostingLookup::Universal,
                        "univ mismatch for {probe}"
                    );
                }
                Some(entry_ref) => match got {
                    ColdPostingLookup::Hit { granularity, bytes } => {
                        assert_eq!(granularity, entry_ref.granularity);
                        assert_eq!(bytes.as_ref(), decoded.slice(entry_ref));
                    }
                    other => panic!("expected Hit for {probe}, got {other:?}"),
                },
            }
        }

        // Also verify raw-fallback compact key header (extreme skew -> rice_b == 64) parity.
        let mut skew_builder = RawPostingPageBuilder::new();
        let skew_keys = [10u64, 11, 12, 13, u64::MAX - 5];
        for (idx, &k) in skew_keys.iter().enumerate() {
            let v = u32::try_from(idx + 1).unwrap();
            skew_builder.push_ids(k, PostingGranularity::Row, &[v, v + 100]);
        }
        let skew_raw = skew_builder.finish_raw_page().unwrap();
        let (_, skew_meta, skew_packed) = compress_raw_posting_pages_batch(vec![skew_raw], 1, 1)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(skew_packed[10], RICE_RAW_FALLBACK);
        let skew_decoded = decode_posting_page(&skew_packed, skew_meta).unwrap();
        for probe in [0u64, 9, 10, 11, 12, 13, 14, 1_000, u64::MAX - 5, u64::MAX] {
            let got = lookup_cold_posting_entry(&skew_packed, skew_meta, probe).unwrap();
            match skew_decoded.lookup_entry(probe) {
                None => assert_eq!(got, ColdPostingLookup::Absent),
                Some(entry_ref) => match got {
                    ColdPostingLookup::Hit { granularity, bytes } => {
                        assert_eq!(granularity, entry_ref.granularity);
                        assert_eq!(bytes.as_ref(), skew_decoded.slice(entry_ref));
                    }
                    other => panic!("expected raw-fallback Hit for {probe}, got {other:?}"),
                },
            }
        }

        // Proof of Golomb-Rice early-stop on miss: corrupt the tail half of the Golomb-Rice key
        // header with 0xff all-ones flood and recompute CRC32C. Full decode rejects the corrupted
        // header, while misses before the corrupted tail still return Absent via early-stop.
        let mut tmp_keys = vec![0u64; keys.len()];
        let header_end = decode_compact_keys_body(&packed, &mut tmp_keys).unwrap();
        assert!(packed[10] < RICE_RAW_FALLBACK);
        let poison_start = 11 + (header_end - 11) / 2;
        assert!(poison_start < header_end);
        let mut tail_poisoned = packed.clone();
        tail_poisoned[poison_start..header_end].fill(0xff);
        let tail_poisoned_meta = PostingPageMeta {
            crc32c: crc32c::crc32c(&tail_poisoned),
            ..meta
        };
        assert!(decode_posting_page(&tail_poisoned, tail_poisoned_meta).is_none());
        assert_eq!(
            lookup_cold_posting_entry(&tail_poisoned, tail_poisoned_meta, keys[0] - 1),
            Some(ColdPostingLookup::Absent)
        );
        assert_eq!(
            lookup_cold_posting_entry(&tail_poisoned, tail_poisoned_meta, keys[1] + 1),
            Some(ColdPostingLookup::Absent)
        );
        // Any hit must still finish scanning the header to locate body_packed and thus rejects
        // the corrupted tail cleanly with None.
        assert!(lookup_cold_posting_entry(&tail_poisoned, tail_poisoned_meta, keys[0]).is_none());
    }

    #[test]
    fn decoded_posting_page_trims_header_bytes_from_raw_and_approx_bytes() {
        let mut builder = RawPostingPageBuilder::new();
        let mut expected_payload_bytes = 0usize;
        for i in 0..256u64 {
            let ids = [
                u32::try_from(i * 4 + 1).unwrap(),
                u32::try_from(i * 4 + 2).unwrap(),
                u32::try_from(i * 4 + 3).unwrap(),
            ];
            expected_payload_bytes += delta_uvarint_byte_len(&ids);
            builder.push_ids(10_000 + i * 19, PostingGranularity::Row, &ids);
        }
        let raw_page = builder.finish_raw_page().unwrap();
        let body_raw_len = raw_page.body.len();
        let (_, compact_meta, compact_packed) =
            compress_raw_posting_pages_batch(vec![raw_page], 1, 1)
                .unwrap()
                .into_iter()
                .next()
                .unwrap();
        let compact_decoded = decode_posting_page(&compact_packed, compact_meta).unwrap();
        assert_eq!(compact_decoded.raw.len(), expected_payload_bytes);
        assert!(compact_decoded.raw.len() < body_raw_len);
        assert_eq!(
            compact_decoded.approx_bytes(),
            std::mem::size_of::<DecodedPostingPage>()
                + compact_decoded.keys.len() * std::mem::size_of::<u64>()
                + compact_decoded.offsets.len() * std::mem::size_of::<u32>()
                + expected_payload_bytes
        );

        // Verify exact lookup and entry iteration on trimmed compact page.
        for i in 0..256u64 {
            let key = 10_000 + i * 19;
            let expected = vec![
                u32::try_from(i * 4 + 1).unwrap(),
                u32::try_from(i * 4 + 2).unwrap(),
                u32::try_from(i * 4 + 3).unwrap(),
            ];
            let entry_ref = compact_decoded.lookup_entry(key).unwrap();
            assert_eq!(
                DeltaIds::new(compact_decoded.slice(entry_ref)).collect::<Vec<_>>(),
                expected
            );
            let by_idx = compact_decoded.entry(usize::try_from(i).unwrap()).unwrap();
            assert_eq!(by_idx.key, key);
            assert_eq!(DeltaIds::new(by_idx.bytes).collect::<Vec<_>>(), expected);
        }

        // Legacy page also trims keys+offsets header from `raw`.
        let legacy_ids: Vec<[u32; 3]> = (0..64u32).map(|i| [i + 1, i + 10, i + 100]).collect();
        let legacy_entries: Vec<(u64, PostingGranularity, &[u32])> = legacy_ids
            .iter()
            .enumerate()
            .map(|(idx, ids)| {
                (
                    500 + (idx as u64) * 11,
                    PostingGranularity::Row,
                    ids.as_slice(),
                )
            })
            .collect();
        let legacy_payload_bytes: usize = legacy_ids
            .iter()
            .map(|ids| delta_uvarint_byte_len(ids))
            .sum();
        let (legacy_meta, legacy_packed) = build_legacy_posting_page(&legacy_entries, true);
        let legacy_decoded = decode_posting_page(&legacy_packed, legacy_meta).unwrap();
        assert_eq!(legacy_decoded.raw.len(), legacy_payload_bytes);
        assert!(legacy_decoded.raw.len() < legacy_meta.raw_len as usize);
        for (idx, &(key, _, ids)) in legacy_entries.iter().enumerate() {
            let entry_ref = legacy_decoded.lookup_entry(key).unwrap();
            assert_eq!(
                DeltaIds::new(legacy_decoded.slice(entry_ref)).collect::<Vec<_>>(),
                ids
            );
            let by_idx = legacy_decoded.entry(idx).unwrap();
            assert_eq!(by_idx.key, key);
            assert_eq!(DeltaIds::new(by_idx.bytes).collect::<Vec<_>>(), ids);
        }
    }
}
