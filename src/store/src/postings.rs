use std::cell::RefCell;

use kernel::Timestamp;
use zstd::bulk::{Compressor, Decompressor};

use crate::index::{decode_uvarint, encode_uvarint};

pub(crate) const POSTING_PAGE_KEYS: usize = 512;
pub(crate) const INGESTED_PAGE_ROWS: usize = 512;
pub(crate) const ROW_LEVEL_FLAG: u32 = 0x8000_0000;
const OFFSET_MASK: u32 = 0x7fff_ffff;
const COMPRESSED_FLAG: u32 = 0x8000_0000;
const PAGE_MIN_COMPRESS_BYTES: usize = 512;

thread_local! {
    static ZSTD_COMP: RefCell<Option<(i32, Compressor<'static>)>> = const { RefCell::new(None) };
    static ZSTD_DECOMP: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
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

#[derive(Debug, Clone, Copy)]
pub(crate) struct PostingLookup<'a> {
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

impl DecodedPostingPage {
    pub fn lookup(&self, target: u64) -> Option<PostingLookup<'_>> {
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
                    let start = (raw_start & OFFSET_MASK) as usize;
                    let end = (self.offsets[mid + 1] & OFFSET_MASK) as usize;
                    return Some(PostingLookup {
                        is_row_level,
                        bytes: self.payloads.get(start..end)?,
                    });
                }
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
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
        if self.at >= self.bytes.len() {
            return None;
        }
        let delta = u32::try_from(decode_uvarint(self.bytes, &mut self.at)?).ok()?;
        self.prev = self.prev.checked_add(delta)?;
        Some(self.prev)
    }
}

impl DecodedIngestedPage {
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

pub(crate) struct PostingEntry<'a> {
    pub key: u64,
    pub is_row_level: bool,
    pub ids: &'a [u32],
}

pub(crate) fn encode_blocked_postings(entries: &[PostingEntry<'_>], zstd_level: i32) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }
    let page_count = entries.len().div_ceil(POSTING_PAGE_KEYS);
    let mut page_refs: Vec<PostingPageRef> = Vec::with_capacity(page_count);
    let mut body = Vec::new();
    let mut raw_page = Vec::new();
    let mut offsets = Vec::with_capacity(POSTING_PAGE_KEYS + 1);
    let mut payloads = Vec::new();

    for chunk in entries.chunks(POSTING_PAGE_KEYS) {
        raw_page.clear();
        offsets.clear();
        payloads.clear();
        for entry in chunk {
            let mut off = u32::try_from(payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
            if entry.is_row_level {
                off |= ROW_LEVEL_FLAG;
            }
            offsets.push(off);
            let mut prev = 0u32;
            for &id in entry.ids {
                encode_uvarint(u64::from(id - prev), &mut payloads);
                prev = id;
            }
        }
        offsets.push(u32::try_from(payloads.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK);

        let count_u16 = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        raw_page.reserve(2 + chunk.len() * 8 + offsets.len() * 4 + payloads.len());
        raw_page.extend_from_slice(&count_u16.to_le_bytes());
        for entry in chunk {
            raw_page.extend_from_slice(&entry.key.to_le_bytes());
        }
        for &off in &offsets {
            raw_page.extend_from_slice(&off.to_le_bytes());
        }
        raw_page.extend_from_slice(&payloads);

        let rel_offset = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let raw_len = u32::try_from(raw_page.len()).unwrap_or(u32::MAX);
        let (compressed, packed) = if raw_page.len() >= PAGE_MIN_COMPRESS_BYTES
            && let Some(comp) = zstd_compress_tl(&raw_page, zstd_level)
            && comp.len() < raw_page.len()
        {
            (true, comp)
        } else {
            (false, raw_page.clone())
        };
        let crc = crc32c::crc32c(&packed);
        let packed_len = u32::try_from(packed.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
        body.extend_from_slice(&packed);
        page_refs.push(PostingPageRef {
            first_key: chunk[0].key,
            rel_offset,
            packed_len,
            compressed,
            raw_len,
            crc32c: crc,
        });
    }

    let header_len = 4 + page_refs.len() * 24;
    let header_len_u32 = u32::try_from(header_len).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(header_len + body.len());
    out.extend_from_slice(
        &u32::try_from(page_refs.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for page in page_refs {
        out.extend_from_slice(&page.first_key.to_le_bytes());
        out.extend_from_slice(&(page.rel_offset + header_len_u32).to_le_bytes());
        let len_flags = if page.compressed {
            page.packed_len | COMPRESSED_FLAG
        } else {
            page.packed_len
        };
        out.extend_from_slice(&len_flags.to_le_bytes());
        out.extend_from_slice(&page.raw_len.to_le_bytes());
        out.extend_from_slice(&page.crc32c.to_le_bytes());
    }
    out.extend_from_slice(&body);
    out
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

pub(crate) fn encode_ingested_index(rows: &[(i64, u32)], zstd_level: i32) -> Vec<u8> {
    if rows.is_empty() {
        return Vec::new();
    }
    let page_count = rows.len().div_ceil(INGESTED_PAGE_ROWS);
    let mut page_refs = Vec::with_capacity(page_count);
    let mut body = Vec::new();
    let mut raw_page = Vec::new();

    for chunk in rows.chunks(INGESTED_PAGE_ROWS) {
        raw_page.clear();
        let count_u16 = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        let first_ts = chunk[0].0;
        let last_ts = chunk[chunk.len() - 1].0;
        raw_page.extend_from_slice(&count_u16.to_le_bytes());
        raw_page.extend_from_slice(&first_ts.to_le_bytes());
        let mut prev = first_ts;
        for &(ts, _) in chunk {
            let delta = ts.wrapping_sub(prev).cast_unsigned();
            encode_uvarint(delta, &mut raw_page);
            prev = ts;
        }
        for &(_, doc_id) in chunk {
            raw_page.extend_from_slice(&doc_id.to_le_bytes());
        }
        let rel_offset = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let raw_len = u32::try_from(raw_page.len()).unwrap_or(u32::MAX);
        let (compressed, packed) = if raw_page.len() >= PAGE_MIN_COMPRESS_BYTES
            && let Some(comp) = zstd_compress_tl(&raw_page, zstd_level)
            && comp.len() < raw_page.len()
        {
            (true, comp)
        } else {
            (false, raw_page.clone())
        };
        let crc = crc32c::crc32c(&packed);
        let packed_len = u32::try_from(packed.len()).unwrap_or(OFFSET_MASK) & OFFSET_MASK;
        body.extend_from_slice(&packed);
        page_refs.push(IngestedPageRef {
            first_ts,
            last_ts,
            rel_offset,
            packed_len,
            compressed,
            raw_len,
            crc32c: crc,
        });
    }

    let header_len = 4 + page_refs.len() * 32;
    let header_len_u32 = u32::try_from(header_len).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(header_len + body.len());
    out.extend_from_slice(
        &u32::try_from(page_refs.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for page in page_refs {
        out.extend_from_slice(&page.first_ts.to_le_bytes());
        out.extend_from_slice(&page.last_ts.to_le_bytes());
        out.extend_from_slice(&(page.rel_offset + header_len_u32).to_le_bytes());
        let len_flags = if page.compressed {
            page.packed_len | COMPRESSED_FLAG
        } else {
            page.packed_len
        };
        out.extend_from_slice(&len_flags.to_le_bytes());
        out.extend_from_slice(&page.raw_len.to_le_bytes());
        out.extend_from_slice(&page.crc32c.to_le_bytes());
    }
    out.extend_from_slice(&body);
    out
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

pub(crate) fn intersect_sorted_into(a: &[u32], b: &[u32], out: &mut Vec<u32>) {
    out.clear();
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
}
