use std::cell::RefCell;
use std::io::Read as _;
use std::sync::Arc;

use kernel::Timestamp;
use zstd::bulk::{Compressor, Decompressor};

use crate::index::{decode_uvarint, encode_uvarint};
use crate::pool::{PoolError, segment_pool};

pub(crate) const POSTING_PAGE_KEYS: usize = 512;
pub(crate) const INGESTED_PAGE_ROWS: usize = 512;
pub(crate) const ROW_LEVEL_FLAG: u32 = 0x8000_0000;
const OFFSET_MASK: u32 = 0x7fff_ffff;
const COMPRESSED_FLAG: u32 = 0x8000_0000;
const PAGE_MIN_COMPRESS_BYTES: usize = 512;
const SCRATCH_TRIM_BYTES: usize = 4 << 20;
pub(crate) const MAX_DECODED_PAGE_BYTES: usize = 64 << 20;
const MAX_ZSTD_DECOMPRESS_BYTES: usize = 256 << 20;
const ZSTD_BULK_FAST_LIMIT: usize = 256 << 10;
const ZSTD_STREAM_INIT_CAP: usize = 64 << 10;
const MAX_LEAPFROG_INLINE: usize = 16;

thread_local! {
    static ZSTD_COMP: RefCell<[Option<(i32, Compressor<'static>)>; 2]> =
        const { RefCell::new([None, None]) };
    static ZSTD_DECOMP: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
    static PAGE_SCRATCH: RefCell<PageEncodeScratch> = const { RefCell::new(PageEncodeScratch::new()) };
}

struct PageEncodeScratch {
    raw_page: Vec<u8>,
    payloads: Vec<u8>,
    zstd_buf: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostingPageRef {
    pub first_key: u64,
    pub rel_offset: u32,
    pub packed_len: u32,
    pub compressed: bool,
    pub raw_len: u32,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct InterpParams {
    min_key: u64,
    max_key: u64,
    inv_mul: u128,
}

#[derive(Debug, Clone)]
pub(crate) struct PostingDir {
    pub pages: Box<[PostingPageRef]>,
    interp: InterpParams,
}

#[derive(Debug)]
pub(crate) struct DecodedPostingPage {
    keys: Box<[u64]>,
    offsets: Box<[u32]>,
    payloads: Box<[u8]>,
    interp: InterpParams,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostingEntryRef {
    pub is_row_level: bool,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PostingPageEntry<'a> {
    pub key: u64,
    pub is_row_level: bool,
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

/// Streaming row-level posting intersection pruned on the fly by block-level postings via leapfrog seeks.
pub(crate) struct RowWithBlockFilterIter<'a> {
    row_iter: LeapfrogDeltaIter<'a>,
    block_iter: Option<LeapfrogDeltaIter<'a>>,
    cur_block: Option<u32>,
    shift: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IngestedPageRef {
    pub first_ts: i64,
    pub last_ts: i64,
    pub rel_offset: u32,
    pub packed_len: u32,
    pub compressed: bool,
    pub raw_len: u32,
    pub crc32c: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct IngestedDir {
    pub pages: Box<[IngestedPageRef]>,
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
    pub is_row_level: Vec<bool>,
    pub payloads: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct IngestedBucket {
    pub times_u: Vec<u64>,
    pub docs: Vec<u32>,
}

pub(crate) struct RawPostingPageBuilder {
    keys: Vec<u64>,
    offsets: Vec<u32>,
    payloads: Vec<u8>,
}

impl PageEncodeScratch {
    const fn new() -> Self {
        Self {
            raw_page: Vec::new(),
            payloads: Vec::new(),
            zstd_buf: Vec::new(),
        }
    }

    fn trim(&mut self) {
        if self.raw_page.capacity() > SCRATCH_TRIM_BYTES {
            self.raw_page = Vec::new();
        }
        if self.payloads.capacity() > SCRATCH_TRIM_BYTES {
            self.payloads = Vec::new();
        }
        if self.zstd_buf.capacity() > SCRATCH_TRIM_BYTES {
            self.zstd_buf = Vec::new();
        }
    }
}

impl BucketEncoded {
    pub(crate) fn push_delta_ids(&mut self, key: u64, is_row_level: bool, ids: &[u32]) {
        if self.payload_starts.is_empty() {
            self.payload_starts.push(0);
        }
        self.keys.push(key);
        self.is_row_level.push(is_row_level);
        let mut prev = 0u32;
        for &id in ids {
            encode_uvarint(u64::from(id.saturating_sub(prev)), &mut self.payloads);
            prev = id;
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

impl RawPostingPageBuilder {
    pub(crate) fn new() -> Self {
        Self {
            keys: Vec::with_capacity(POSTING_PAGE_KEYS),
            offsets: Vec::with_capacity(POSTING_PAGE_KEYS + 1),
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

    pub(crate) fn push_raw_bytes(&mut self, key: u64, is_row_level: bool, delta_bytes: &[u8]) {
        let mut off = u32::try_from(self.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
        if is_row_level {
            off |= ROW_LEVEL_FLAG;
        }
        self.keys.push(key);
        self.offsets.push(off);
        self.payloads.extend_from_slice(delta_bytes);
    }

    pub(crate) fn push_ids(&mut self, key: u64, is_row_level: bool, ids: &[u32]) {
        let mut off = u32::try_from(self.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
        if is_row_level {
            off |= ROW_LEVEL_FLAG;
        }
        self.keys.push(key);
        self.offsets.push(off);
        let mut prev = 0u32;
        for &id in ids {
            encode_uvarint(u64::from(id.saturating_sub(prev)), &mut self.payloads);
            prev = id;
        }
    }

    pub(crate) fn finish_raw_page(&mut self) -> Option<(u64, Vec<u8>)> {
        let first_key = *self.keys.first()?;
        self.offsets
            .push(u32::try_from(self.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK);
        let count_u16 = u16::try_from(self.keys.len()).unwrap_or(u16::MAX);
        let raw_len = 2 + self.keys.len() * 8 + self.offsets.len() * 4 + self.payloads.len();
        let mut raw = Vec::with_capacity(raw_len);
        raw.extend_from_slice(&count_u16.to_le_bytes());
        for &k in &self.keys {
            raw.extend_from_slice(&k.to_le_bytes());
        }
        for &off in &self.offsets {
            raw.extend_from_slice(&off.to_le_bytes());
        }
        raw.extend_from_slice(&self.payloads);
        self.keys.clear();
        self.offsets.clear();
        self.payloads.clear();
        Some((first_key, raw))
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

impl PostingDir {
    pub fn find_page(&self, key: u64) -> Option<usize> {
        let len = self.pages.len();
        if len == 0 || key < self.pages[0].first_key {
            return None;
        }
        if len == 1 || key >= self.pages[len - 1].first_key {
            return Some(len - 1);
        }
        if self.interp.inv_mul == 0 {
            return self
                .pages
                .partition_point(|page| page.first_key <= key)
                .checked_sub(1);
        }
        let est = self.interp.estimate(key, len);
        if self.pages[est].first_key <= key {
            if est + 1 < len && self.pages[est + 1].first_key > key {
                return Some(est);
            }
            let mut lo = est;
            let mut hi = est + 1;
            let mut step = 1usize;
            while hi < len && self.pages[hi].first_key <= key {
                lo = hi;
                hi = hi.saturating_add(step);
                step = step.saturating_mul(2);
            }
            let hi = hi.min(len);
            let rel = self.pages[lo..hi].partition_point(|page| page.first_key <= key);
            (lo + rel).checked_sub(1)
        } else {
            if self.pages[est - 1].first_key <= key {
                return Some(est - 1);
            }
            let mut hi = est - 1;
            let mut lo = hi.saturating_sub(1);
            let mut step = 2usize;
            while lo > 0 && self.pages[lo].first_key > key {
                hi = lo;
                lo = lo.saturating_sub(step);
                step = step.saturating_mul(2);
            }
            let rel = self.pages[lo..hi].partition_point(|page| page.first_key <= key);
            (lo + rel).checked_sub(1)
        }
    }

    pub fn first_page_ge(&self, min_key: u64) -> usize {
        let idx = self.pages.partition_point(|page| page.first_key < min_key);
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

    /// Returns the approximate in-memory footprint of this decoded posting page in bytes.
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.keys.len() * std::mem::size_of::<u64>()
            + self.offsets.len() * std::mem::size_of::<u32>()
            + self.payloads.len()
    }

    #[inline]
    pub fn entry(&self, idx: usize) -> Option<PostingPageEntry<'_>> {
        let &key = self.keys.get(idx)?;
        let raw_start = *self.offsets.get(idx)?;
        let raw_end = *self.offsets.get(idx + 1)?;
        let is_row_level = raw_start & ROW_LEVEL_FLAG != 0;
        let start = (raw_start & OFFSET_MASK) as usize;
        let end = (raw_end & OFFSET_MASK) as usize;
        Some(PostingPageEntry {
            key,
            is_row_level,
            bytes: self.payloads.get(start..end)?,
        })
    }

    #[inline]
    fn entry_ref_at(&self, idx: usize) -> Option<PostingEntryRef> {
        let raw_start = *self.offsets.get(idx)?;
        let raw_end = *self.offsets.get(idx + 1)?;
        let is_row_level = raw_start & ROW_LEVEL_FLAG != 0;
        let start = raw_start & OFFSET_MASK;
        let end = raw_end & OFFSET_MASK;
        if start > end || (end as usize) > self.payloads.len() {
            return None;
        }
        Some(PostingEntryRef {
            is_row_level,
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
        self.payloads
            .get(entry.start as usize..entry.end as usize)
            .unwrap_or(&[])
    }

    pub fn collect_range(&self, min_key: u64, max_key: u64, out: &mut Vec<u32>) {
        let start_idx = self.keys.partition_point(|&k| k < min_key);
        for idx in start_idx..self.keys.len() {
            if self.keys[idx] > max_key {
                break;
            }
            let start = (self.offsets[idx] & OFFSET_MASK) as usize;
            let end = (self.offsets[idx + 1] & OFFSET_MASK) as usize;
            if let Some(slice) = self.payloads.get(start..end) {
                out.extend(DeltaIds::new(slice));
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

impl<'a> RowWithBlockFilterIter<'a> {
    pub(crate) fn new(
        row_slices: &[&'a [u8]],
        block_slices: &[&'a [u8]],
        bid_range: Option<(u32, u32)>,
        shift: u8,
    ) -> Self {
        let row_mask = (1u32 << shift) - 1;
        let (row_lo, row_hi) = match bid_range {
            Some((lo_bid, hi_bid)) => {
                let max_bid = u32::MAX >> shift;
                if lo_bid > max_bid {
                    (1, 0)
                } else {
                    let lo = lo_bid << shift;
                    let hi = if hi_bid >= max_bid {
                        u32::MAX
                    } else {
                        (hi_bid << shift) | row_mask
                    };
                    (lo, hi)
                }
            }
            None => (0, u32::MAX),
        };
        let row_iter = LeapfrogDeltaIter::new(row_slices, row_lo, row_hi);
        let (block_iter, cur_block) = if block_slices.is_empty() {
            (None, None)
        } else {
            let (b_lo, b_hi) = bid_range.unwrap_or((0, u32::MAX));
            let mut iter = LeapfrogDeltaIter::new(block_slices, b_lo, b_hi);
            let first = iter.next();
            (Some(iter), first)
        };
        Self {
            row_iter,
            block_iter,
            cur_block,
            shift,
        }
    }
}

impl Iterator for RowWithBlockFilterIter<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        let Some(block_iter) = self.block_iter.as_mut() else {
            return self.row_iter.next();
        };
        let mut allowed_bid = self.cur_block?;
        let mut doc_id = self.row_iter.next()?;
        let max_shiftable_bid = u32::MAX >> self.shift;
        loop {
            let block_id = doc_id >> self.shift;
            if block_id == allowed_bid {
                self.cur_block = Some(allowed_bid);
                return Some(doc_id);
            }
            if block_id < allowed_bid {
                if allowed_bid > max_shiftable_bid {
                    self.cur_block = None;
                    return None;
                }
                let target = allowed_bid << self.shift;
                let Some(next_doc) = self.row_iter.seek(target) else {
                    self.cur_block = None;
                    return None;
                };
                doc_id = next_doc;
            } else {
                let Some(next_bid) = block_iter.seek(block_id) else {
                    self.cur_block = None;
                    return None;
                };
                allowed_bid = next_bid;
            }
        }
    }
}

impl DecodedIngestedPage {
    #[inline]
    pub fn len(&self) -> usize {
        self.times.len()
    }

    /// Returns the approximate in-memory footprint of this decoded ingested-time page in bytes.
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.times.len() * std::mem::size_of::<i64>()
            + self.doc_ids.len() * std::mem::size_of::<u32>()
    }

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

fn with_zstd_compressor<T>(
    level: i32,
    f: impl FnOnce(&mut Compressor<'static>) -> Option<T>,
) -> Option<T> {
    ZSTD_COMP.with(|cell| {
        let mut slots = cell.borrow_mut();
        if slots[0].as_ref().is_some_and(|(lvl, _)| *lvl == level) {
            let (_, comp) = slots[0].as_mut()?;
            return f(comp);
        }
        if slots[1].as_ref().is_some_and(|(lvl, _)| *lvl == level) {
            slots.swap(0, 1);
            let (_, comp) = slots[0].as_mut()?;
            return f(comp);
        }
        let comp = Compressor::new(level).ok()?;
        slots[1] = slots[0].take();
        slots[0] = Some((level, comp));
        let (_, comp) = slots[0].as_mut()?;
        f(comp)
    })
}

pub(crate) fn zstd_compress_tl(raw: &[u8], level: i32) -> Option<Vec<u8>> {
    with_zstd_compressor(level, |comp| comp.compress(raw).ok())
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
    let written = with_zstd_compressor(level, |comp| {
        comp.compress_to_buffer(raw, &mut scratch[..raw.len()]).ok()
    })?;
    (written < raw.len()).then_some(written)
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

fn zstd_decompress_stream_exact(packed: &[u8], raw_len: usize, out: &mut Vec<u8>) -> bool {
    out.clear();
    let Ok(decoder) = zstd::stream::read::Decoder::new(packed) else {
        return false;
    };
    let Some(limit) = u64::try_from(raw_len).ok().and_then(|n| n.checked_add(1)) else {
        return false;
    };
    out.reserve(raw_len.min(ZSTD_STREAM_INIT_CAP));
    let mut limited = decoder.take(limit);
    if limited.read_to_end(out).is_err() || out.len() != raw_len {
        out.clear();
        return false;
    }
    true
}

pub(crate) fn zstd_decompress_tl(packed: &[u8], raw_len: usize) -> Option<Vec<u8>> {
    if raw_len > MAX_ZSTD_DECOMPRESS_BYTES {
        return None;
    }
    if raw_len > ZSTD_BULK_FAST_LIMIT {
        let mut out = Vec::new();
        return zstd_decompress_stream_exact(packed, raw_len, &mut out).then_some(out);
    }
    ZSTD_DECOMP.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let decomp = Decompressor::new().ok()?;
            *slot = Some(decomp);
        }
        let decomp = slot.as_mut()?;
        let out = decomp.decompress(packed, raw_len).ok()?;
        (out.len() == raw_len).then_some(out)
    })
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
    let written = ZSTD_DECOMP.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let decomp = Decompressor::new().ok()?;
            *slot = Some(decomp);
        }
        let decomp = slot.as_mut()?;
        decomp
            .decompress_to_buffer(packed, &mut out[..raw_len])
            .ok()
    });
    if written == Some(raw_len) {
        true
    } else {
        out.clear();
        false
    }
}

pub(crate) fn encode_single_posting_bucket(bucket: &BucketEncoded, zstd_level: i32) -> Vec<u8> {
    let total_keys = bucket.keys.len();
    if total_keys == 0 {
        return Vec::new();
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
    assemble_posting_section(encoded_pages)
}

pub(crate) fn encode_posting_buckets_parallel(
    buckets: Arc<[BucketEncoded; 256]>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<u8>, PoolError> {
    let mut bucket_key_offsets = [0usize; 257];
    for b in 0..256 {
        bucket_key_offsets[b + 1] = bucket_key_offsets[b] + buckets[b].keys.len();
    }
    let total_keys = bucket_key_offsets[256];
    if total_keys == 0 {
        return Ok(Vec::new());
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
    Ok(assemble_posting_section(encoded_pages))
}

pub(crate) fn compress_raw_posting_pages_batch(
    pages: Vec<(u64, Vec<u8>)>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<(PostingPageRef, Vec<u8>)>, PoolError> {
    if pages.is_empty() {
        return Ok(Vec::new());
    }
    let page_count = pages.len();
    let workers = if page_count < 4 { 1 } else { inner_workers };
    let pages_arc: Arc<[(u64, Vec<u8>)]> = Arc::from(pages);
    segment_pool().run_collect(page_count, workers, move |idx| {
        let (first_key, ref raw_page) = pages_arc[idx];
        compress_posting_raw_page(first_key, raw_page, zstd_level)
    })
}

pub(crate) fn encode_single_ingested_bucket(bucket: &IngestedBucket, zstd_level: i32) -> Vec<u8> {
    let total_rows = bucket.times_u.len();
    if total_rows == 0 {
        return Vec::new();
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
    assemble_ingested_section(encoded_pages)
}

pub(crate) fn encode_ingested_buckets_parallel(
    buckets: Arc<[IngestedBucket; 256]>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<u8>, PoolError> {
    let mut bucket_row_offsets = [0usize; 257];
    for b in 0..256 {
        bucket_row_offsets[b + 1] = bucket_row_offsets[b] + buckets[b].times_u.len();
    }
    let total_rows = bucket_row_offsets[256];
    if total_rows == 0 {
        return Ok(Vec::new());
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
    Ok(assemble_ingested_section(encoded_pages))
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
    for &(_, doc_id) in rows {
        raw_page.extend_from_slice(&doc_id.to_le_bytes());
    }
    Some((first_ts, last_ts, raw_page))
}

pub(crate) fn compress_raw_ingested_pages_batch(
    pages: Vec<(i64, i64, Vec<u8>)>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<Vec<(IngestedPageRef, Vec<u8>)>, PoolError> {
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
    let mut pages = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 4 + idx * 24;
        let first_key = u64::from_le_bytes(bytes[base..base + 8].try_into().ok()?);
        let rel_offset = u32::from_le_bytes(bytes[base + 8..base + 12].try_into().ok()?);
        let len_flags = u32::from_le_bytes(bytes[base + 12..base + 16].try_into().ok()?);
        let raw_len = u32::from_le_bytes(bytes[base + 16..base + 20].try_into().ok()?);
        let crc32c = u32::from_le_bytes(bytes[base + 20..base + 24].try_into().ok()?);
        pages.push(PostingPageRef {
            first_key,
            rel_offset,
            packed_len: len_flags & OFFSET_MASK,
            compressed: len_flags & COMPRESSED_FLAG != 0,
            raw_len,
            crc32c,
        });
    }
    let interp = match (pages.first(), pages.last()) {
        (Some(first), Some(last)) => {
            InterpParams::new(pages.len(), first.first_key, last.first_key)
        }
        _ => InterpParams::default(),
    };
    Some(PostingDir {
        pages: pages.into_boxed_slice(),
        interp,
    })
}

pub(crate) fn decode_posting_page(
    packed: &[u8],
    page_ref: PostingPageRef,
) -> Option<DecodedPostingPage> {
    if (page_ref.raw_len as usize) > MAX_DECODED_PAGE_BYTES {
        return None;
    }
    if crc32c::crc32c(packed) != page_ref.crc32c {
        return None;
    }
    let owned;
    let raw = if page_ref.compressed {
        owned = zstd_decompress_tl(packed, page_ref.raw_len as usize)?;
        owned.as_slice()
    } else {
        if packed.len() != page_ref.raw_len as usize {
            return None;
        }
        packed
    };
    if raw.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let keys_end = 2usize.checked_add(count.checked_mul(8)?)?;
    let offsets_end = keys_end.checked_add(count.checked_add(1)?.checked_mul(4)?)?;
    if raw.len() < offsets_end {
        return None;
    }
    let mut keys = Vec::with_capacity(count);
    for chunk in raw[2..keys_end].chunks_exact(8) {
        keys.push(u64::from_le_bytes(chunk.try_into().ok()?));
    }
    let mut offsets = Vec::with_capacity(count + 1);
    for chunk in raw[keys_end..offsets_end].chunks_exact(4) {
        offsets.push(u32::from_le_bytes(chunk.try_into().ok()?));
    }
    let interp = match (keys.first(), keys.last()) {
        (Some(&first), Some(&last)) => InterpParams::new(keys.len(), first, last),
        _ => InterpParams::default(),
    };
    let payloads = raw[offsets_end..].to_vec().into_boxed_slice();
    Some(DecodedPostingPage {
        keys: keys.into_boxed_slice(),
        offsets: offsets.into_boxed_slice(),
        payloads,
        interp,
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
        pages.push(IngestedPageRef {
            first_ts,
            last_ts,
            rel_offset,
            packed_len: len_flags & OFFSET_MASK,
            compressed: len_flags & COMPRESSED_FLAG != 0,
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
    page_ref: IngestedPageRef,
) -> Option<DecodedIngestedPage> {
    if (page_ref.raw_len as usize) > MAX_DECODED_PAGE_BYTES {
        return None;
    }
    if crc32c::crc32c(packed) != page_ref.crc32c {
        return None;
    }
    let owned;
    let raw = if page_ref.compressed {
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
    let mut prev = i64::from_le_bytes(raw[2..10].try_into().ok()?);
    let mut at = 10usize;
    let mut times = Vec::with_capacity(count);
    for _ in 0..count {
        let delta = decode_uvarint(raw, &mut at)?;
        prev = prev.wrapping_add(delta.cast_signed());
        times.push(prev);
    }
    let docs_end = at.checked_add(count.checked_mul(4)?)?;
    if docs_end != raw.len() {
        return None;
    }
    let mut doc_ids = Vec::with_capacity(count);
    for chunk in raw[at..docs_end].chunks_exact(4) {
        doc_ids.push(u32::from_le_bytes(chunk.try_into().ok()?));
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

fn encode_posting_page_from_single_bucket(
    bucket: &BucketEncoded,
    start: usize,
    end: usize,
    zstd_level: i32,
) -> (PostingPageRef, Vec<u8>) {
    let count = end - start;
    let mut keys = [0u64; POSTING_PAGE_KEYS];
    let mut offsets = [0u32; POSTING_PAGE_KEYS + 1];
    PAGE_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.payloads.clear();
        for (slot, idx) in (start..end).enumerate() {
            keys[slot] = bucket.keys[idx];
            let mut off =
                u32::try_from(scratch.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
            if bucket.is_row_level[idx] {
                off |= ROW_LEVEL_FLAG;
            }
            offsets[slot] = off;
            scratch.payloads.extend_from_slice(bucket.entry_bytes(idx));
        }
        offsets[count] = u32::try_from(scratch.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
        let out =
            finalize_posting_raw_page(&keys[..count], &offsets[..=count], &mut scratch, zstd_level);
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
) -> (PostingPageRef, Vec<u8>) {
    let page_start = page_idx * POSTING_PAGE_KEYS;
    let page_end = (page_start + POSTING_PAGE_KEYS).min(total_keys);
    let count = page_end - page_start;
    let mut b = bucket_key_offsets
        .partition_point(|&off| off <= page_start)
        .saturating_sub(1);
    let mut local = page_start - bucket_key_offsets[b];
    let mut keys = [0u64; POSTING_PAGE_KEYS];
    let mut offsets = [0u32; POSTING_PAGE_KEYS + 1];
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
            let mut off =
                u32::try_from(scratch.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
            if bucket.is_row_level[local] {
                off |= ROW_LEVEL_FLAG;
            }
            offsets[slot] = off;
            scratch
                .payloads
                .extend_from_slice(bucket.entry_bytes(local));
            local += 1;
        }
        offsets[count] = u32::try_from(scratch.payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
        let out =
            finalize_posting_raw_page(&keys[..count], &offsets[..=count], &mut scratch, zstd_level);
        scratch.trim();
        out
    })
}

fn finalize_posting_raw_page(
    keys: &[u64],
    offsets: &[u32],
    scratch: &mut PageEncodeScratch,
    zstd_level: i32,
) -> (PostingPageRef, Vec<u8>) {
    let count_u16 = u16::try_from(keys.len()).unwrap_or(u16::MAX);
    scratch.raw_page.clear();
    scratch
        .raw_page
        .reserve(2 + keys.len() * 8 + offsets.len() * 4 + scratch.payloads.len());
    scratch.raw_page.extend_from_slice(&count_u16.to_le_bytes());
    for &key in keys {
        scratch.raw_page.extend_from_slice(&key.to_le_bytes());
    }
    for &off in offsets {
        scratch.raw_page.extend_from_slice(&off.to_le_bytes());
    }
    scratch.raw_page.extend_from_slice(&scratch.payloads);
    compress_posting_raw_page_with_buf(
        keys[0],
        &scratch.raw_page,
        &mut scratch.zstd_buf,
        zstd_level,
    )
}

fn compress_posting_raw_page(
    first_key: u64,
    raw_page: &[u8],
    zstd_level: i32,
) -> (PostingPageRef, Vec<u8>) {
    PAGE_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        let out = compress_posting_raw_page_with_buf(
            first_key,
            raw_page,
            &mut scratch.zstd_buf,
            zstd_level,
        );
        scratch.trim();
        out
    })
}

fn compress_posting_raw_page_with_buf(
    first_key: u64,
    raw_page: &[u8],
    zstd_buf: &mut Vec<u8>,
    zstd_level: i32,
) -> (PostingPageRef, Vec<u8>) {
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
    let packed_len = u32::try_from(packed_slice.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
    (
        PostingPageRef {
            first_key,
            rel_offset: 0,
            packed_len,
            compressed,
            raw_len,
            crc32c,
        },
        packed_slice.to_vec(),
    )
}

pub(crate) fn assemble_posting_section(pages: Vec<(PostingPageRef, Vec<u8>)>) -> Vec<u8> {
    if pages.is_empty() {
        return Vec::new();
    }
    let header_len = 4 + pages.len() * 24;
    let body_len: usize = pages.iter().map(|(_, bytes)| bytes.len()).sum();
    let header_len_u32 = u32::try_from(header_len).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(header_len + body_len);
    out.extend_from_slice(&u32::try_from(pages.len()).unwrap_or(u32::MAX).to_le_bytes());
    let mut cursor = 0u32;
    for (page, bytes) in &pages {
        out.extend_from_slice(&page.first_key.to_le_bytes());
        out.extend_from_slice(&(cursor + header_len_u32).to_le_bytes());
        let len_flags = if page.compressed {
            page.packed_len | COMPRESSED_FLAG
        } else {
            page.packed_len
        };
        out.extend_from_slice(&len_flags.to_le_bytes());
        out.extend_from_slice(&page.raw_len.to_le_bytes());
        out.extend_from_slice(&page.crc32c.to_le_bytes());
        cursor = cursor.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    }
    for (_, bytes) in pages {
        out.extend_from_slice(&bytes);
    }
    out
}

#[inline]
pub(crate) const fn ordered_i64_to_u64(ts: i64) -> u64 {
    ts.cast_unsigned() ^ (1u64 << 63)
}

#[inline]
pub(crate) const fn ordered_u64_to_i64(ts_u: u64) -> i64 {
    (ts_u ^ (1u64 << 63)).cast_signed()
}

fn encode_ingested_page_from_single_bucket(
    bucket: &IngestedBucket,
    start: usize,
    end: usize,
    zstd_level: i32,
) -> (IngestedPageRef, Vec<u8>) {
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
        for &doc_id in &bucket.docs[start..end] {
            scratch.raw_page.extend_from_slice(&doc_id.to_le_bytes());
        }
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
) -> (IngestedPageRef, Vec<u8>) {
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
        for &doc_id in &docs[..count] {
            scratch.raw_page.extend_from_slice(&doc_id.to_le_bytes());
        }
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
) -> (IngestedPageRef, Vec<u8>) {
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
) -> (IngestedPageRef, Vec<u8>) {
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
    let packed_len = u32::try_from(packed_slice.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
    (
        IngestedPageRef {
            first_ts,
            last_ts,
            rel_offset: 0,
            packed_len,
            compressed,
            raw_len,
            crc32c,
        },
        packed_slice.to_vec(),
    )
}

pub(crate) fn assemble_ingested_section(pages: Vec<(IngestedPageRef, Vec<u8>)>) -> Vec<u8> {
    if pages.is_empty() {
        return Vec::new();
    }
    let header_len = 4 + pages.len() * 32;
    let body_len: usize = pages.iter().map(|(_, bytes)| bytes.len()).sum();
    let header_len_u32 = u32::try_from(header_len).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(header_len + body_len);
    out.extend_from_slice(&u32::try_from(pages.len()).unwrap_or(u32::MAX).to_le_bytes());
    let mut cursor = 0u32;
    for (page, bytes) in &pages {
        out.extend_from_slice(&page.first_ts.to_le_bytes());
        out.extend_from_slice(&page.last_ts.to_le_bytes());
        out.extend_from_slice(&(cursor + header_len_u32).to_le_bytes());
        let len_flags = if page.compressed {
            page.packed_len | COMPRESSED_FLAG
        } else {
            page.packed_len
        };
        out.extend_from_slice(&len_flags.to_le_bytes());
        out.extend_from_slice(&page.raw_len.to_le_bytes());
        out.extend_from_slice(&page.crc32c.to_le_bytes());
        cursor = cursor.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    }
    for (_, bytes) in pages {
        out.extend_from_slice(&bytes);
    }
    out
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
        bucket.push_delta_ids(10, true, &[1, 5, 100]);
        bucket.push_delta_ids(20, false, &[2, 4, 8, 16, 32]);
        let section = encode_single_posting_bucket(&bucket, 1);
        let dir = decode_posting_dir(&section).unwrap();
        let p = dir.pages[0];
        let start = p.rel_offset as usize;
        let end = start + p.packed_len as usize;
        let page = decode_posting_page(&section[start..end], p).unwrap();

        let e1 = page.lookup_entry(10).unwrap();
        assert!(e1.is_row_level);
        assert_eq!(e1.byte_len(), page.slice(e1).len());
        assert_eq!(
            DeltaIds::new(page.slice(e1)).collect::<Vec<_>>(),
            vec![1, 5, 100]
        );

        let e2 = page.lookup_entry(20).unwrap();
        assert!(!e2.is_row_level);
        assert_eq!(
            DeltaIds::new(page.slice(e2)).collect::<Vec<_>>(),
            vec![2, 4, 8, 16, 32]
        );
        assert!(page.lookup_entry(15).is_none());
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
        raw_posting_ref: PostingPageRef,
        raw_posting_bytes: Vec<u8>,
        zstd_posting_section: Vec<u8>,
        zstd_posting_ref: PostingPageRef,
        zstd_posting_bytes: Vec<u8>,
        raw_ingested_section: Vec<u8>,
        raw_ingested_ref: IngestedPageRef,
        raw_ingested_bytes: Vec<u8>,
        zstd_ingested_ref: IngestedPageRef,
        zstd_ingested_bytes: Vec<u8>,
    }

    fn build_fuzz_seeds() -> FuzzSeeds {
        let mut small_bucket = BucketEncoded::default();
        for i in 0..16u64 {
            small_bucket.push_delta_ids((i << 58) | (i * 97 + 3), i % 2 == 0, &[1, 5, 130, 16_500]);
        }
        let raw_posting_section = encode_single_posting_bucket(&small_bucket, 1);
        let raw_posting_ref = decode_posting_dir(&raw_posting_section).unwrap().pages[0];
        let raw_posting_bytes = raw_posting_section[raw_posting_ref.rel_offset as usize
            ..(raw_posting_ref.rel_offset + raw_posting_ref.packed_len) as usize]
            .to_vec();

        let mut big_bucket = BucketEncoded::default();
        for i in 0..128u64 {
            big_bucket.push_delta_ids(
                (i << 56) | (i * 13 + 7),
                i % 3 == 0,
                &[1, 2, 3, 4, 10, 20, 30, 40, 50, 100],
            );
        }
        let zstd_posting_section = encode_single_posting_bucket(&big_bucket, 1);
        let zstd_posting_ref = decode_posting_dir(&zstd_posting_section).unwrap().pages[0];
        assert!(zstd_posting_ref.compressed);
        let zstd_posting_bytes = zstd_posting_section[zstd_posting_ref.rel_offset as usize
            ..(zstd_posting_ref.rel_offset + zstd_posting_ref.packed_len) as usize]
            .to_vec();

        let mut small_ing = IngestedBucket::default();
        for i in 0..16i64 {
            small_ing
                .times_u
                .push(ordered_i64_to_u64(1_700_000_000 + i * 100));
            small_ing.docs.push(u32::try_from(i).unwrap());
        }
        let raw_ingested_section = encode_single_ingested_bucket(&small_ing, 1);
        let raw_ingested_ref = decode_ingested_dir(&raw_ingested_section).unwrap().pages[0];
        let raw_ingested_bytes = raw_ingested_section[raw_ingested_ref.rel_offset as usize
            ..(raw_ingested_ref.rel_offset + raw_ingested_ref.packed_len) as usize]
            .to_vec();

        let mut big_ing = IngestedBucket::default();
        for i in 0..256i64 {
            big_ing
                .times_u
                .push(ordered_i64_to_u64(1_700_000_000 + i * 50));
            big_ing.docs.push(u32::try_from(i * 2).unwrap());
        }
        let zstd_ingested_section = encode_single_ingested_bucket(&big_ing, 1);
        let zstd_ingested_ref = decode_ingested_dir(&zstd_ingested_section).unwrap().pages[0];
        assert!(zstd_ingested_ref.compressed);
        let zstd_ingested_bytes = zstd_ingested_section[zstd_ingested_ref.rel_offset as usize
            ..(zstd_ingested_ref.rel_offset + zstd_ingested_ref.packed_len) as usize]
            .to_vec();

        FuzzSeeds {
            raw_posting_section,
            raw_posting_ref,
            raw_posting_bytes,
            zstd_posting_section,
            zstd_posting_ref,
            zstd_posting_bytes,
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
        let (mut bytes, mut page_ref) = if case.is_multiple_of(2) {
            (seeds.raw_posting_bytes.clone(), seeds.raw_posting_ref)
        } else {
            (seeds.zstd_posting_bytes.clone(), seeds.zstd_posting_ref)
        };
        if page_ref.compressed && case % 4 == 1 {
            if let Some(mut inner) = zstd_decompress_tl(&bytes, page_ref.raw_len as usize) {
                mutate_bytes(rng, &mut inner);
                if let Some(repacked) = zstd_compress_tl(&inner, 1) {
                    bytes = repacked;
                    page_ref.raw_len = u32::try_from(inner.len()).unwrap_or(u32::MAX);
                    page_ref.packed_len = u32::try_from(bytes.len()).unwrap_or(OFFSET_MASK);
                    page_ref.crc32c = crc32c::crc32c(&bytes);
                }
            }
        } else {
            mutate_bytes(rng, &mut bytes);
            if rng.gen_range(3) != 0 {
                page_ref.crc32c = crc32c::crc32c(&bytes);
                page_ref.packed_len = u32::try_from(bytes.len()).unwrap_or(OFFSET_MASK);
                if !page_ref.compressed {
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
        if let Some(page) = decode_posting_page(&bytes, page_ref) {
            let _ = page.len();
            let _ = page.approx_bytes();
            let _ = page.entry(0);
            let _ = page.entry(page.len().saturating_sub(1));
            let target = rng.next_u64();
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
        if page_ref.compressed && case % 4 == 1 {
            if let Some(mut inner) = zstd_decompress_tl(&bytes, page_ref.raw_len as usize) {
                mutate_bytes(rng, &mut inner);
                if let Some(repacked) = zstd_compress_tl(&inner, 1) {
                    bytes = repacked;
                    page_ref.raw_len = u32::try_from(inner.len()).unwrap_or(u32::MAX);
                    page_ref.packed_len = u32::try_from(bytes.len()).unwrap_or(OFFSET_MASK);
                    page_ref.crc32c = crc32c::crc32c(&bytes);
                }
            }
        } else {
            mutate_bytes(rng, &mut bytes);
            if rng.gen_range(3) != 0 {
                page_ref.crc32c = crc32c::crc32c(&bytes);
                page_ref.packed_len = u32::try_from(bytes.len()).unwrap_or(OFFSET_MASK);
                if !page_ref.compressed {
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

        let oom_post_ref = PostingPageRef {
            raw_len: u32::MAX,
            compressed: true,
            crc32c: crc32c::crc32c(&seeds.zstd_posting_bytes),
            ..seeds.zstd_posting_ref
        };
        assert!(decode_posting_page(&seeds.zstd_posting_bytes, oom_post_ref).is_none());
        let oom_ing_ref = IngestedPageRef {
            raw_len: u32::MAX,
            compressed: true,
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
                bucket.push_delta_ids(k, idx % 2 == 0, &[u32::try_from(idx + 1).unwrap()]);
            }
            let section = encode_single_posting_bucket(&bucket, 1);
            let dir = decode_posting_dir(&section).unwrap();

            let mut probes = vec![0u64, u64::MAX];
            for &k in &keys {
                probes.push(k);
                probes.push(k.saturating_sub(1));
                probes.push(k.saturating_add(1));
            }
            for &probe in &probes {
                let want = dir
                    .pages
                    .partition_point(|p| p.first_key <= probe)
                    .checked_sub(1);
                assert_eq!(
                    dir.find_page(probe),
                    want,
                    "find_page mismatch for total_keys={total_keys}, probe={probe}"
                );
            }

            for (page_idx, &p) in dir.pages.iter().enumerate() {
                let start = p.rel_offset as usize;
                let end = start + p.packed_len as usize;
                let page = decode_posting_page(&section[start..end], p).unwrap();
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
                bucket.push_delta_ids(k, true, &[u32::try_from(idx + 1).unwrap()]);
            }
            let section = encode_single_posting_bucket(&bucket, 1);
            let dir = decode_posting_dir(&section).unwrap();
            let p = dir.pages[0];
            let start = p.rel_offset as usize;
            let end = start + p.packed_len as usize;
            let page = decode_posting_page(&section[start..end], p).unwrap();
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
            pages: vec![
                PostingPageRef {
                    first_key: 42,
                    rel_offset: 0,
                    packed_len: 0,
                    compressed: false,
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
            payloads: Box::default(),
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
}
