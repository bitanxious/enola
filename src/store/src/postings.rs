use std::cell::RefCell;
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

thread_local! {
    static ZSTD_COMP: RefCell<Option<(i32, Compressor<'static>)>> = const { RefCell::new(None) };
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

#[derive(Debug, Clone)]
pub(crate) struct PostingDir {
    pub pages: Box<[PostingPageRef]>,
}

#[derive(Debug)]
pub(crate) struct DecodedPostingPage {
    keys: Box<[u64]>,
    offsets: Box<[u32]>,
    payloads: Box<[u8]>,
    radix: Option<[u16; 65]>,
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

impl PostingDir {
    pub fn find_page(&self, key: u64) -> Option<usize> {
        if self.pages.is_empty() || key < self.pages[0].first_key {
            return None;
        }
        let idx = self.pages.partition_point(|page| page.first_key <= key);
        idx.checked_sub(1)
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

    pub fn lookup_entry(&self, target: u64) -> Option<PostingEntryRef> {
        let (mut lo, mut hi) = if let Some(radix) = &self.radix {
            let bucket = (target >> 58) as usize;
            (usize::from(radix[bucket]), usize::from(radix[bucket + 1]))
        } else {
            (0, self.keys.len())
        };
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.keys[mid].cmp(&target) {
                std::cmp::Ordering::Equal => {
                    let raw_start = self.offsets[mid];
                    let is_row_level = raw_start & ROW_LEVEL_FLAG != 0;
                    let start = raw_start & OFFSET_MASK;
                    let end = self.offsets[mid + 1] & OFFSET_MASK;
                    if start > end || (end as usize) > self.payloads.len() {
                        return None;
                    }
                    return Some(PostingEntryRef {
                        is_row_level,
                        start,
                        end,
                    });
                }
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

impl DecodedIngestedPage {
    #[inline]
    pub fn len(&self) -> usize {
        self.times.len()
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

pub(crate) fn zstd_compress_tl(raw: &[u8], level: i32) -> Option<Vec<u8>> {
    ZSTD_COMP.with(|cell| {
        let mut slot = cell.borrow_mut();
        let needs_new = slot.as_ref().is_none_or(|(lvl, _)| *lvl != level);
        if needs_new {
            let comp = Compressor::new(level).ok()?;
            *slot = Some((level, comp));
        }
        let (_, comp) = slot.as_mut()?;
        comp.compress(raw).ok()
    })
}

pub(crate) fn zstd_compress_tl_into(raw: &[u8], level: i32, out: &mut Vec<u8>) -> bool {
    if raw.len() <= 1 {
        out.clear();
        return false;
    }
    out.resize(raw.len(), 0);
    let written = ZSTD_COMP.with(|cell| {
        let mut slot = cell.borrow_mut();
        let needs_new = slot.as_ref().is_none_or(|(lvl, _)| *lvl != level);
        if needs_new {
            let comp = Compressor::new(level).ok()?;
            *slot = Some((level, comp));
        }
        let (_, comp) = slot.as_mut()?;
        comp.compress_to_buffer(raw, out.as_mut_slice()).ok()
    });
    match written {
        Some(len) if len < raw.len() => {
            out.truncate(len);
            true
        }
        _ => {
            out.clear();
            false
        }
    }
}

pub(crate) fn zstd_decompress_tl(packed: &[u8], raw_len: usize) -> Option<Vec<u8>> {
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
    Some(PostingDir {
        pages: pages.into_boxed_slice(),
    })
}

pub(crate) fn decode_posting_page(
    packed: &[u8],
    page_ref: PostingPageRef,
    build_radix: bool,
) -> Option<DecodedPostingPage> {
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
    let radix = if build_radix {
        let mut table = [0u16; 65];
        let mut cursor = 0usize;
        for (bucket, slot) in table.iter_mut().enumerate().take(64) {
            *slot = u16::try_from(cursor).unwrap_or(u16::MAX);
            while cursor < keys.len() && (keys[cursor] >> 58) as usize <= bucket {
                cursor += 1;
            }
        }
        table[64] = u16::try_from(keys.len()).unwrap_or(u16::MAX);
        Some(table)
    } else {
        None
    };
    let payloads = raw[offsets_end..].to_vec().into_boxed_slice();
    Some(DecodedPostingPage {
        keys: keys.into_boxed_slice(),
        offsets: offsets.into_boxed_slice(),
        payloads,
        radix,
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
fn gallop_advance(slice: &[u32], mut idx: usize, target: u32) -> usize {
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
    let compressed = raw_page.len() >= PAGE_MIN_COMPRESS_BYTES
        && zstd_compress_tl_into(raw_page, zstd_level, zstd_buf);
    let packed_slice: &[u8] = if compressed {
        zstd_buf.as_slice()
    } else {
        raw_page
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
    let compressed = raw_page.len() >= PAGE_MIN_COMPRESS_BYTES
        && zstd_compress_tl_into(raw_page, zstd_level, zstd_buf);
    let packed_slice: &[u8] = if compressed {
        zstd_buf.as_slice()
    } else {
        raw_page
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
        let page = decode_posting_page(&section[start..end], p, true).unwrap();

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
}
