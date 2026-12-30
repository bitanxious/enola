use std::borrow::Cow;
use std::cmp::Ordering;
use std::hash::{BuildHasher, Hasher};

use kernel::{Origin, StreamId, Timestamp};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;
const FX_K: u64 = 0x517c_c1b7_2722_0a95;
const QUERY_TERMS_STACK: usize = 16;
const FUSE8_MIN_LOG2: u8 = 4;
const FUSE8_MAX_LOG2: u8 = 18;
const FUSE8_MAX_RETRIES: u64 = 64;
const FUSE8_HEADER_BYTES: usize = 13;

pub(crate) const MAX_FUSE8_BYTES: usize = 16 << 20;
pub(crate) const INGESTED_SHIFT_FINE: u32 = 6;
pub(crate) const INGESTED_SHIFT_COARSE: u32 = 14;
pub(crate) const INGESTED_BLOOM_MAX_BUCKETS: usize = 512;
pub(crate) const INGESTED_FINE_TAG: u64 = 0x1111_2222_3333_4444;
pub(crate) const INGESTED_COARSE_TAG: u64 = 0x5555_6666_7777_8888;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FastBuildHasher;

#[derive(Debug, Default)]
pub(crate) struct FastHasher(u64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bloom128([u8; 16]);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bloom256([u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bloom2048([u8; 256]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bloom4096([u64; 64]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fuse8 {
    seed: u64,
    segment_length_log2: u8,
    segment_count_length: u32,
    fingerprints: Box<[u8]>,
}

struct Fuse8Scratch {
    t2count: Vec<u8>,
    t2hash: Vec<u64>,
    alone: Vec<u32>,
    reverse_order: Vec<u64>,
    reverse_h: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockBloomProbe {
    pub word_idx: usize,
    pub mask: u64,
    pub hash: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct QueryTerms {
    inline: [u64; QUERY_TERMS_STACK],
    len: usize,
    overflow: Option<Vec<u64>>,
}

struct UnicodeDualPattern {
    lo: Vec<u8>,
    hi: Vec<u8>,
    cp_lens: Box<[u8]>,
}

#[derive(Debug, Clone)]
pub(crate) enum TextMatcher {
    Ascii {
        lo: Vec<u8>,
        finder: store_simd::ByteFinder,
    },
    ExactBytes {
        needle: Vec<u8>,
        finder: store_simd::ByteFinder,
    },
    UnicodeDual {
        lo: Vec<u8>,
        hi: Vec<u8>,
        cp_lens: Box<[u8]>,
        finder: store_simd::ByteFinder,
    },
    Unicode {
        lower: String,
    },
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

impl Hasher for FastHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(byte)).wrapping_mul(FX_K);
        }
    }

    fn write_u32(&mut self, value: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(value)).wrapping_mul(FX_K);
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(FX_K);
    }

    fn write_usize(&mut self, value: usize) {
        self.0 = (self.0.rotate_left(5) ^ (value as u64)).wrapping_mul(FX_K);
    }
}

impl Default for Bloom2048 {
    fn default() -> Self {
        Self([0u8; 256])
    }
}

impl Default for Bloom4096 {
    fn default() -> Self {
        Self([0u64; 64])
    }
}

impl BlockBloomProbe {
    #[inline]
    pub fn for_bytes(bytes: &[u8]) -> Self {
        Self::from_hash(hash_bytes_u64(bytes))
    }

    #[inline]
    pub const fn from_hash(hash: u64) -> Self {
        let word_idx = (hash >> 58) as usize;
        let mask = (1u64 << (hash & 63))
            | (1u64 << ((hash >> 6) & 63))
            | (1u64 << ((hash >> 12) & 63))
            | (1u64 << ((hash >> 18) & 63))
            | (1u64 << ((hash >> 24) & 63));
        Self {
            word_idx,
            mask,
            hash,
        }
    }
}

impl Bloom128 {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub const fn is_empty(&self) -> bool {
        u128::from_be_bytes(self.0) == 0
    }

    pub fn insert_bytes(&mut self, bytes: &[u8]) {
        for bit in probes_masked(bytes, 127) {
            self.0[bit / 8] |= 1 << (bit % 8);
        }
    }

    pub fn insert_i64(&mut self, value: i64) {
        self.insert_bytes(&value.to_be_bytes());
    }

    pub fn insert_origin(&mut self, origin: Origin) {
        self.insert_bytes(&origin_bytes(origin));
    }

    pub fn might_contain_bytes(&self, bytes: &[u8]) -> bool {
        probes_masked(bytes, 127)
            .into_iter()
            .all(|bit| self.0[bit / 8] & (1 << (bit % 8)) != 0)
    }

    pub fn might_contain_i64(&self, value: i64) -> bool {
        self.might_contain_bytes(&value.to_be_bytes())
    }

    pub fn might_contain_origin(&self, origin: Origin) -> bool {
        self.might_contain_bytes(&origin_bytes(origin))
    }
}

impl Bloom256 {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn insert_i64(&mut self, value: i64) {
        self.insert_bytes(&value.to_be_bytes());
    }

    pub fn insert_origin(&mut self, origin: Origin) {
        self.insert_bytes(&origin_bytes(origin));
    }

    pub fn might_contain_i64(&self, value: i64) -> bool {
        self.might_contain_bytes(&value.to_be_bytes())
    }

    pub fn might_contain_origin(&self, origin: Origin) -> bool {
        self.might_contain_bytes(&origin_bytes(origin))
    }

    pub(crate) fn insert_bytes(&mut self, bytes: &[u8]) {
        for bit in probes_masked(bytes, 255) {
            self.0[bit / 8] |= 1 << (bit % 8);
        }
    }

    pub(crate) fn might_contain_bytes(&self, bytes: &[u8]) -> bool {
        probes_masked(bytes, 255)
            .into_iter()
            .all(|bit| self.0[bit / 8] & (1 << (bit % 8)) != 0)
    }
}

impl Bloom2048 {
    pub const fn from_bytes(bytes: [u8; 256]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 256] {
        &self.0
    }

    pub fn insert_u64(&mut self, value: u64) {
        for bit in bloom2048_bits_u64(value) {
            self.0[bit / 8] |= 1 << (bit % 8);
        }
    }

    pub fn insert_i64(&mut self, value: i64) {
        self.insert_u64(hash_i64_u64(value));
    }

    pub fn insert_origin(&mut self, origin: Origin) {
        self.insert_u64(hash_origin(origin));
    }

    pub fn might_contain_u64(&self, value: u64) -> bool {
        bloom2048_bits_u64(value)
            .into_iter()
            .all(|bit| self.0[bit / 8] & (1 << (bit % 8)) != 0)
    }

    pub fn might_contain_i64(&self, value: i64) -> bool {
        self.might_contain_u64(hash_i64_u64(value))
    }

    pub fn might_contain_origin(&self, origin: Origin) -> bool {
        self.might_contain_u64(hash_origin(origin))
    }

    pub fn might_contain_all(&self, terms: &[u64]) -> bool {
        terms.iter().all(|&term| self.might_contain_u64(term))
    }

    #[inline]
    pub fn bit_is_set(&self, bit: usize) -> bool {
        self.0[bit / 8] & (1 << (bit % 8)) != 0
    }

    pub(crate) fn merge_or(&mut self, other: &Self) {
        for (dst, &src) in self.0.iter_mut().zip(other.0.iter()) {
            *dst |= src;
        }
    }
}

impl Bloom4096 {
    pub const BYTE_LEN: usize = 512;

    #[inline]
    pub(crate) const fn from_words(words: &[u64; 64]) -> Self {
        Self(*words)
    }

    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let probe = BlockBloomProbe::from_hash(hash);
        self.0[probe.word_idx] |= probe.mask;
    }

    #[inline]
    pub fn insert_bytes(&mut self, bytes: &[u8]) {
        self.insert_hash(hash_bytes_u64(bytes));
    }

    #[inline]
    pub(crate) const fn matches_probe(&self, probe: BlockBloomProbe) -> bool {
        (self.0[probe.word_idx] & probe.mask) == probe.mask
    }

    pub fn insert_bit_u64(&mut self, hash: u64) {
        for bit in bloom4096_bits_u64(hash) {
            self.0[bit / 64] |= 1u64 << (bit % 64);
        }
    }

    #[inline]
    pub const fn as_words(&self) -> &[u64; 64] {
        &self.0
    }

    #[inline]
    pub const fn bit_is_set(&self, bit: usize) -> bool {
        (self.0[bit / 64] & (1u64 << (bit % 64))) != 0
    }

    pub(crate) fn merge_or(&mut self, other: &Self) {
        for (dst, &src) in self.0.iter_mut().zip(other.0.iter()) {
            *dst |= src;
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(Self::BYTE_LEN);
        for word in self.0 {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }

    pub fn decode_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let mut words = [0u64; 64];
        for (idx, chunk) in bytes.chunks_exact(8).enumerate() {
            words[idx] = u64::from_le_bytes(chunk.try_into().ok()?);
        }
        Some(Self(words))
    }
}

impl Fuse8 {
    pub fn build(keys: &[u64]) -> Option<Self> {
        let unique: Cow<'_, [u64]> = if keys.windows(2).all(|w| w[0] < w[1]) {
            Cow::Borrowed(keys)
        } else {
            let mut deduped = keys.to_vec();
            deduped.sort_unstable();
            deduped.dedup();
            Cow::Owned(deduped)
        };
        Self::build_unique(&unique, 0)
    }

    #[inline]
    pub fn might_contain(&self, key: u64) -> bool {
        let seg_len = 1usize << self.segment_length_log2;
        let seg_mask = seg_len - 1;
        let h = splitmix64(key.wrapping_add(self.seed));
        let (h0, h1, h2) = fuse8_slots(h, seg_len, seg_mask, self.segment_count_length);
        let fp = fuse8_fingerprint(h);
        (self.fingerprints[h0] ^ self.fingerprints[h1] ^ self.fingerprints[h2]) == fp
    }

    pub fn encoded_len(&self) -> usize {
        FUSE8_HEADER_BYTES + self.fingerprints.len()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_len());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.push(self.segment_length_log2);
        out.extend_from_slice(&self.segment_count_length.to_le_bytes());
        out.extend_from_slice(&self.fingerprints);
    }

    pub(crate) fn validate_slice(bytes: &[u8]) -> Option<usize> {
        let (_, _, _, end) = Self::parse_header(bytes)?;
        Some(end)
    }

    pub fn decode_slice(bytes: &[u8]) -> Option<(Self, usize)> {
        let (seed, segment_length_log2, segment_count_length, end) = Self::parse_header(bytes)?;
        let fp_slice = bytes.get(FUSE8_HEADER_BYTES..end)?;
        Some((
            Self {
                seed,
                segment_length_log2,
                segment_count_length,
                fingerprints: fp_slice.to_vec().into_boxed_slice(),
            },
            end,
        ))
    }

    fn parse_header(bytes: &[u8]) -> Option<(u64, u8, u32, usize)> {
        if bytes.len() < FUSE8_HEADER_BYTES {
            return None;
        }
        let seed = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let segment_length_log2 = bytes[8];
        if !(FUSE8_MIN_LOG2..=FUSE8_MAX_LOG2).contains(&segment_length_log2) {
            return None;
        }
        let segment_count_length = u32::from_le_bytes(bytes[9..13].try_into().ok()?);
        let seg_len = 1u32 << segment_length_log2;
        if segment_count_length == 0 || !segment_count_length.is_multiple_of(seg_len) {
            return None;
        }
        let two_seg = seg_len.checked_mul(2)?;
        let array_len = usize::try_from(segment_count_length.checked_add(two_seg)?).ok()?;
        if array_len > MAX_FUSE8_BYTES {
            return None;
        }
        let end = FUSE8_HEADER_BYTES.checked_add(array_len)?;
        if end > bytes.len() {
            return None;
        }
        Some((seed, segment_length_log2, segment_count_length, end))
    }

    fn build_unique(keys: &[u64], start_attempt: u64) -> Option<Self> {
        let n = keys.len();
        if n == 0 {
            let log2 = FUSE8_MIN_LOG2;
            let seg_len = 1u32 << log2;
            let array_len = (seg_len as usize) * 3;
            return Some(Self {
                seed: splitmix64(start_attempt),
                segment_length_log2: log2,
                segment_count_length: seg_len,
                fingerprints: vec![0u8; array_len].into_boxed_slice(),
            });
        }
        let (log2, segment_count_length, array_len) = fuse8_params(n)?;
        Self::build_with_layout(keys, log2, segment_count_length, array_len, start_attempt)
    }

    fn build_with_layout(
        keys: &[u64],
        log2: u8,
        segment_count_length: u32,
        array_len: usize,
        start_attempt: u64,
    ) -> Option<Self> {
        let n = keys.len();
        let seg_len = 1usize << log2;
        let seg_mask = seg_len - 1;
        let mut scratch = Fuse8Scratch {
            t2count: vec![0u8; array_len],
            t2hash: vec![0u64; array_len],
            alone: Vec::with_capacity(array_len),
            reverse_order: vec![0u64; n],
            reverse_h: vec![0u8; n],
        };
        for offset in 0..FUSE8_MAX_RETRIES {
            let seed = splitmix64(start_attempt.wrapping_add(offset));
            if let Some(fingerprints) = fuse8_try_seed(
                keys,
                seed,
                seg_len,
                seg_mask,
                segment_count_length,
                array_len,
                &mut scratch,
            ) {
                return Some(Self {
                    seed,
                    segment_length_log2: log2,
                    segment_count_length,
                    fingerprints,
                });
            }
        }
        None
    }
}

impl QueryTerms {
    pub fn from_needle(needle: &str) -> Self {
        let mut inline = [0u64; QUERY_TERMS_STACK];
        let mut len = 0usize;
        let mut overflow: Option<Vec<u64>> = None;
        let mut push = |term: u64| {
            if let Some(vec) = overflow.as_mut() {
                vec.push(term);
            } else if len < QUERY_TERMS_STACK {
                inline[len] = term;
                len += 1;
            } else {
                let mut vec = Vec::with_capacity(QUERY_TERMS_STACK * 2);
                vec.extend_from_slice(&inline[..len]);
                vec.push(term);
                overflow = Some(vec);
            }
        };
        if needle.is_ascii() {
            let bytes = needle.as_bytes();
            if bytes.len() >= 3 {
                let mut a = bytes[0].to_ascii_lowercase();
                let mut b = bytes[1].to_ascii_lowercase();
                for &raw in &bytes[2..] {
                    let c = raw.to_ascii_lowercase();
                    push(pack_trigram(char::from(a), char::from(b), char::from(c)));
                    a = b;
                    b = c;
                }
            }
        } else {
            let (mut c0, mut c1) = ('\0', '\0');
            for (count, ch) in needle
                .chars()
                .flat_map(char::to_lowercase)
                .map(fold_lower_char)
                .enumerate()
            {
                match count {
                    0 => c0 = ch,
                    1 => c1 = ch,
                    _ => {
                        push(pack_trigram(c0, c1, ch));
                        c0 = c1;
                        c1 = ch;
                    }
                }
            }
        }
        if let Some(vec) = overflow.as_mut() {
            vec.sort_unstable();
            vec.dedup();
            return Self {
                inline,
                len: vec.len(),
                overflow,
            };
        }
        inline[..len].sort_unstable();
        let dedup_len = dedup_sorted_slice(&mut inline[..len]);
        Self {
            inline,
            len: dedup_len,
            overflow: None,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u64] {
        match &self.overflow {
            Some(vec) => vec.as_slice(),
            None => &self.inline[..self.len],
        }
    }
}

impl TextMatcher {
    pub fn new(needle: &str) -> Self {
        if needle.is_empty() {
            return Self::ExactBytes {
                needle: Vec::new(),
                finder: store_simd::ByteFinder::exact(&[]),
            };
        }
        if needle.is_ascii() {
            let lo: Vec<u8> = needle.bytes().map(|b| b.to_ascii_lowercase()).collect();
            let finder = store_simd::ByteFinder::ascii_ci(&lo);
            return Self::Ascii { lo, finder };
        }
        let mut lower = String::with_capacity(needle.len());
        fold_str_into(needle, &mut lower);
        let all_uncased = lower.chars().all(|ch| {
            !ch.is_ascii()
                && ch != 'σ'
                && ch.to_uppercase().count() == 1
                && ch.to_uppercase().next() == Some(ch)
                && ch.to_lowercase().count() == 1
                && ch.to_lowercase().next() == Some(ch)
        });
        if all_uncased {
            let bytes = lower.into_bytes();
            let finder = store_simd::ByteFinder::exact(&bytes);
            return Self::ExactBytes {
                needle: bytes,
                finder,
            };
        }
        if let Some(dual) = build_unicode_dual(&lower) {
            let finder = store_simd::ByteFinder::dual(&dual.lo, &dual.hi);
            return Self::UnicodeDual {
                lo: dual.lo,
                hi: dual.hi,
                cp_lens: dual.cp_lens,
                finder,
            };
        }
        Self::Unicode { lower }
    }

    pub fn matches_bytes(&self, haystack: &[u8], scratch: &mut String) -> bool {
        match self {
            Self::Ascii { lo, finder } => finder.find_ascii_ci(haystack, lo).is_some(),
            Self::ExactBytes { needle, finder } => finder.find_exact(haystack, needle).is_some(),
            Self::UnicodeDual {
                lo,
                hi,
                cp_lens,
                finder,
            } => finder.find_dual(haystack, lo, hi, cp_lens).is_some(),
            Self::Unicode { lower } => contains_unicode_ci(haystack, lower, scratch),
        }
    }

    #[inline]
    pub fn is_ascii(&self) -> bool {
        match self {
            Self::Ascii { .. } => true,
            Self::ExactBytes { needle, .. } => needle.is_empty(),
            Self::UnicodeDual { .. } | Self::Unicode { .. } => false,
        }
    }

    #[inline]
    pub fn byte_len(&self) -> Option<usize> {
        match self {
            Self::Ascii { lo, .. } | Self::UnicodeDual { lo, .. } => Some(lo.len()),
            Self::ExactBytes { needle, .. } => Some(needle.len()),
            Self::Unicode { .. } => None,
        }
    }

    #[inline]
    pub fn find_byte_offset(&self, haystack: &[u8]) -> Option<usize> {
        match self {
            Self::Ascii { lo, finder } => finder.find_ascii_ci(haystack, lo),
            Self::ExactBytes { needle, finder } => finder.find_exact(haystack, needle),
            Self::UnicodeDual {
                lo,
                hi,
                cp_lens,
                finder,
            } => finder.find_dual(haystack, lo, hi, cp_lens),
            Self::Unicode { .. } => None,
        }
    }
}

#[inline]
pub fn quick_text_contains_ci(haystack: &[u8], needle: &str, scratch: &mut String) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.is_ascii() {
        return store_simd::find_ascii_ci(haystack, needle.as_bytes()).is_some();
    }
    let Ok(text) = std::str::from_utf8(haystack) else {
        return false;
    };
    if text.contains(needle) {
        return true;
    }
    scratch.clear();
    fold_str_into(text, scratch);
    let mut lower_needle = String::with_capacity(needle.len());
    fold_str_into(needle, &mut lower_needle);
    scratch.contains(lower_needle.as_str())
}

#[inline]
pub fn stream_bucket_parts(source: &str, stream: &str) -> u8 {
    let mut h = fnv64(FNV_OFFSET, source.as_bytes());
    h = fnv64(h, &[0u8]);
    h = fnv64(h, stream.as_bytes());
    u8::try_from(splitmix64(h) & 0xff).unwrap_or(0)
}

#[inline]
pub fn stream_bucket(stream: &StreamId) -> u8 {
    stream_bucket_parts(stream.source.as_ref(), stream.stream.as_ref())
}

#[inline]
pub(crate) fn shortlex_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

#[inline]
pub(crate) fn shortlex_contains(key: &[u8], min: &[u8], max: &[u8]) -> bool {
    shortlex_cmp(key, min) != Ordering::Less && shortlex_cmp(key, max) != Ordering::Greater
}

#[inline]
pub(crate) const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
pub(crate) fn hash_bytes_u64(bytes: &[u8]) -> u64 {
    splitmix64(fnv64(FNV_OFFSET, bytes))
}

#[inline]
pub(crate) const fn hash_i64_u64(value: i64) -> u64 {
    splitmix64(value.cast_unsigned())
}

#[inline]
pub(crate) fn hash_origin(origin: Origin) -> u64 {
    let bytes = origin.node.as_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    splitmix64(lo ^ splitmix64(hi) ^ splitmix64(origin.sequence.get()))
}

#[inline]
pub(crate) const fn bloom2048_bits_u64(hashed: u64) -> [usize; 3] {
    [
        (hashed & 2047) as usize,
        ((hashed >> 11) & 2047) as usize,
        ((hashed >> 22) & 2047) as usize,
    ]
}

#[inline]
pub(crate) const fn bloom4096_bits_u64(hashed: u64) -> [usize; 3] {
    [
        (hashed & 4095) as usize,
        ((hashed >> 12) & 4095) as usize,
        ((hashed >> 24) & 4095) as usize,
    ]
}

#[inline]
pub(crate) const fn ingested_fine_hash(ts: Timestamp) -> u64 {
    let bucket = ts.as_millis() >> INGESTED_SHIFT_FINE;
    splitmix64(bucket.cast_unsigned() ^ INGESTED_FINE_TAG)
}

#[inline]
pub(crate) const fn ingested_coarse_hash(ts: Timestamp) -> u64 {
    let bucket = ts.as_millis() >> INGESTED_SHIFT_COARSE;
    splitmix64(bucket.cast_unsigned() ^ INGESTED_COARSE_TAG)
}

#[inline]
pub(crate) fn pack_unigram(a: char) -> u64 {
    let packed = (1u64 << 63) | u64::from(a as u32);
    splitmix64(packed)
}

#[inline]
pub(crate) fn pack_bigram(a: char, b: char) -> u64 {
    let packed = (1u64 << 63) | (1u64 << 62) | u64::from(a as u32) | (u64::from(b as u32) << 21);
    splitmix64(packed)
}

#[inline]
pub(crate) fn pack_trigram(a: char, b: char, c: char) -> u64 {
    let packed = u64::from(a as u32) | (u64::from(b as u32) << 21) | (u64::from(c as u32) << 42);
    splitmix64(packed)
}

#[inline]
const fn char_trigram_rarity(ch: char) -> u32 {
    if ch.is_ascii() {
        match ch as u8 {
            b' ' | b'"' | b':' | b',' | b'{' | b'}' | b'.' | b'-' | b'_' | b'/' | b'\n' | b'\t' => {
                40
            }
            b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' | b'h' | b'l' | b'd' | b'0'
            | b'1' => 25,
            b'c' | b'u' | b'm' | b'w' | b'f' | b'g' | b'y' | b'p' | b'b' | b'2'..=b'9' => 14,
            _ => 4,
        }
    } else if (ch as u32) >= 0x3000 {
        2
    } else {
        6
    }
}

/// Computes `(trigram_hash, rarity_rank)` pairs for cold rarest-first posting page loading.
/// Lower `rarity_rank` values correspond to statistically sparser trigrams.
pub(crate) fn fts_trigram_rarities(needle: &str) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    if needle.is_ascii() {
        let bytes = needle.as_bytes();
        if bytes.len() >= 3 {
            out.reserve(bytes.len() - 2);
            let mut a = char::from(bytes[0].to_ascii_lowercase());
            let mut b = char::from(bytes[1].to_ascii_lowercase());
            for &raw in &bytes[2..] {
                let c = char::from(raw.to_ascii_lowercase());
                let rank = char_trigram_rarity(a) + char_trigram_rarity(b) + char_trigram_rarity(c);
                out.push((pack_trigram(a, b, c), rank));
                a = b;
                b = c;
            }
        }
    } else {
        let (mut c0, mut c1) = ('\0', '\0');
        for (count, ch) in needle
            .chars()
            .flat_map(char::to_lowercase)
            .map(fold_lower_char)
            .enumerate()
        {
            match count {
                0 => c0 = ch,
                1 => c1 = ch,
                _ => {
                    let rank =
                        char_trigram_rarity(c0) + char_trigram_rarity(c1) + char_trigram_rarity(ch);
                    out.push((pack_trigram(c0, c1, ch), rank));
                    c0 = c1;
                    c1 = ch;
                }
            }
        }
    }
    out
}

pub(crate) fn short_query_term(needle: &str) -> Option<u64> {
    if needle.is_empty() {
        return None;
    }
    if needle.is_ascii() {
        let bytes = needle.as_bytes();
        return match bytes.len() {
            1 => Some(pack_unigram(char::from(bytes[0].to_ascii_lowercase()))),
            2 => Some(pack_bigram(
                char::from(bytes[0].to_ascii_lowercase()),
                char::from(bytes[1].to_ascii_lowercase()),
            )),
            _ => None,
        };
    }
    let mut folded = needle
        .chars()
        .flat_map(char::to_lowercase)
        .map(fold_lower_char);
    let c0 = folded.next()?;
    let Some(c1) = folded.next() else {
        return Some(pack_unigram(c0));
    };
    if folded.next().is_some() {
        return None;
    }
    Some(pack_bigram(c0, c1))
}

pub(crate) fn ascii_query_mask(needle: &str) -> Option<[u64; 2]> {
    if needle.is_empty() || !needle.is_ascii() {
        return None;
    }
    let mut mask = [0u64; 2];
    for &raw in needle.as_bytes() {
        let b = raw.to_ascii_lowercase();
        mask[usize::from(b >> 6)] |= 1u64 << (b & 63);
    }
    Some(mask)
}

pub(crate) fn for_each_folded_char(text: &str, mut emit: impl FnMut(char)) {
    for ch in text
        .chars()
        .flat_map(char::to_lowercase)
        .map(fold_lower_char)
    {
        emit(ch);
    }
}

#[cfg(test)]
pub(crate) fn for_each_unicode_trigram(text: &str, mut emit: impl FnMut(u64)) {
    let (mut c0, mut c1) = ('\0', '\0');
    let mut count = 0usize;
    for_each_folded_char(text, |ch| {
        match count {
            0 => c0 = ch,
            1 => c1 = ch,
            _ => {
                emit(pack_trigram(c0, c1, ch));
                c0 = c1;
                c1 = ch;
            }
        }
        count += 1;
    });
}

#[cfg(test)]
pub(crate) fn index_trigrams_into(text: &str, out: &mut Vec<u64>) {
    if text.is_ascii() {
        let bytes = text.as_bytes();
        if bytes.len() < 3 {
            return;
        }
        out.reserve(bytes.len() - 2);
        let mut a = bytes[0].to_ascii_lowercase();
        let mut b = bytes[1].to_ascii_lowercase();
        for &raw in &bytes[2..] {
            let c = raw.to_ascii_lowercase();
            out.push(pack_trigram(char::from(a), char::from(b), char::from(c)));
            a = b;
            b = c;
        }
        return;
    }
    for_each_unicode_trigram(text, |h| out.push(h));
}

pub fn query_trigrams(needle: &str) -> Vec<u64> {
    QueryTerms::from_needle(needle).as_slice().to_vec()
}

pub fn encode_uvarint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        let low = u8::try_from(value & 0x7f).unwrap_or(0);
        out.push(low | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0));
}

pub fn decode_uvarint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let &byte = bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

pub const fn zigzag_encode(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)).cast_unsigned()
}

pub const fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1).cast_signed()) ^ -((value & 1).cast_signed())
}

fn dedup_sorted_slice(slice: &mut [u64]) -> usize {
    if slice.is_empty() {
        return 0;
    }
    let mut write = 1usize;
    for read in 1..slice.len() {
        if slice[read] != slice[write - 1] {
            slice[write] = slice[read];
            write += 1;
        }
    }
    write
}

fn origin_bytes(origin: Origin) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[..16].copy_from_slice(origin.node.as_bytes());
    buf[16..].copy_from_slice(&origin.sequence.get().to_be_bytes());
    buf
}

fn probes_masked(bytes: &[u8], mask: u64) -> [usize; 3] {
    let h1 = fnv64(FNV_OFFSET, bytes);
    let h2 = fnv64(h1 ^ 0x9e37_79b9_7f4a_7c15, bytes);
    [
        usize::try_from(h1 & mask).unwrap_or(0),
        usize::try_from(h1.wrapping_add(h2) & mask).unwrap_or(0),
        usize::try_from(h1.wrapping_add(h2.wrapping_mul(2)) & mask).unwrap_or(0),
    ]
}

fn fnv64(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
const fn fold_lower_char(ch: char) -> char {
    match ch {
        'ς' => 'σ',
        other => other,
    }
}

#[inline]
fn fold_str_into(text: &str, out: &mut String) {
    for ch in text.chars() {
        for lc in ch.to_lowercase() {
            out.push(fold_lower_char(lc));
        }
    }
}

fn build_unicode_dual(lower: &str) -> Option<UnicodeDualPattern> {
    let mut lo = Vec::with_capacity(lower.len());
    let mut hi = Vec::with_capacity(lower.len());
    let mut cp_lens = Vec::with_capacity(lower.len());
    let mut lo_buf = [0u8; 4];
    let mut hi_buf = [0u8; 4];
    for ch in lower.chars() {
        if matches!(
            ch,
            'i' | 'ı'
                | '\u{0307}'
                | 'σ'
                | 'ς'
                | 'ß'
                | 'k'
                | 's'
                | 'ω'
                | 'θ'
                | 'å'
                | 'ǆ'
                | 'ǉ'
                | 'ǌ'
                | 'ǳ'
        ) {
            return None;
        }
        let mut upper_iter = ch.to_uppercase();
        let upper = upper_iter.next()?;
        if upper_iter.next().is_some() {
            return None;
        }
        let mut back = upper.to_lowercase();
        if back.next() != Some(ch) || back.next().is_some() {
            return None;
        }
        let lo_s = ch.encode_utf8(&mut lo_buf).as_bytes();
        let hi_s = upper.encode_utf8(&mut hi_buf).as_bytes();
        if lo_s.len() != hi_s.len() {
            return None;
        }
        lo.extend_from_slice(lo_s);
        hi.extend_from_slice(hi_s);
        cp_lens.push(u8::try_from(lo_s.len()).ok()?);
    }
    Some(UnicodeDualPattern {
        lo,
        hi,
        cp_lens: cp_lens.into_boxed_slice(),
    })
}

fn contains_unicode_ci(haystack: &[u8], lower: &str, scratch: &mut String) -> bool {
    let Ok(text) = std::str::from_utf8(haystack) else {
        return false;
    };
    scratch.clear();
    fold_str_into(text, scratch);
    scratch.contains(lower)
}

#[inline]
fn fuse8_fingerprint(h: u64) -> u8 {
    u8::try_from((h ^ (h >> 32)) & 0xff).unwrap_or(0)
}

#[inline]
fn fuse8_slots(
    h: u64,
    seg_len: usize,
    seg_mask: usize,
    segment_count_length: u32,
) -> (usize, usize, usize) {
    let seg_mask_u64 = seg_mask as u64;
    let h0 = usize::try_from((u128::from(h) * u128::from(segment_count_length)) >> 64).unwrap_or(0);
    let h1 = (h0 + seg_len) ^ usize::try_from((h >> 18) & seg_mask_u64).unwrap_or(0);
    let h2 = (h0 + 2 * seg_len) ^ usize::try_from(h & seg_mask_u64).unwrap_or(0);
    (h0, h1, h2)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn fuse8_params(n: usize) -> Option<(u8, u32, usize)> {
    if n == 0 || n > MAX_FUSE8_BYTES {
        return None;
    }
    let n_u32 = u32::try_from(n).ok()?;
    let n_f = f64::from(n_u32);
    let raw_log2 = (n_f.ln() / 3.33_f64.ln() + 2.25).floor();
    let log2 = (raw_log2 as u32).clamp(u32::from(FUSE8_MIN_LOG2), u32::from(FUSE8_MAX_LOG2));
    let log2_u8 = u8::try_from(log2).ok()?;
    let seg_len = 1usize << log2_u8;
    let size_factor = if n <= 2 {
        3.0
    } else {
        (0.875 + 0.25 * (1_000_000.0_f64.ln() / n_f.ln()).max(1.0)).max(1.125)
    };
    let capacity = (n_f * size_factor).ceil() as usize;
    let total_segments = capacity.div_ceil(seg_len).max(3);
    let segment_count = total_segments - 2;
    let segment_count_length = u32::try_from(segment_count.checked_mul(seg_len)?).ok()?;
    let array_len = total_segments.checked_mul(seg_len)?;
    if array_len > MAX_FUSE8_BYTES {
        return None;
    }
    Some((log2_u8, segment_count_length, array_len))
}

fn fuse8_try_seed(
    keys: &[u64],
    seed: u64,
    seg_len: usize,
    seg_mask: usize,
    segment_count_length: u32,
    array_len: usize,
    scratch: &mut Fuse8Scratch,
) -> Option<Box<[u8]>> {
    scratch.t2count.fill(0);
    scratch.t2hash.fill(0);
    for &key in keys {
        let h = splitmix64(key.wrapping_add(seed));
        let (h0, h1, h2) = fuse8_slots(h, seg_len, seg_mask, segment_count_length);
        if scratch.t2count[h0] == u8::MAX
            || scratch.t2count[h1] == u8::MAX
            || scratch.t2count[h2] == u8::MAX
        {
            return None;
        }
        scratch.t2count[h0] += 1;
        scratch.t2hash[h0] ^= h;
        scratch.t2count[h1] += 1;
        scratch.t2hash[h1] ^= h;
        scratch.t2count[h2] += 1;
        scratch.t2hash[h2] ^= h;
    }

    scratch.alone.clear();
    for (idx, &count) in scratch.t2count.iter().enumerate() {
        if count == 1 {
            scratch.alone.push(u32::try_from(idx).unwrap_or(u32::MAX));
        }
    }

    let mut stack_size = 0usize;
    while let Some(slot_u32) = scratch.alone.pop() {
        let slot = slot_u32 as usize;
        if scratch.t2count[slot] != 1 {
            continue;
        }
        let h = scratch.t2hash[slot];
        let (h0, h1, h2) = fuse8_slots(h, seg_len, seg_mask, segment_count_length);
        let found = if slot == h0 {
            0u8
        } else if slot == h1 {
            1u8
        } else {
            2u8
        };
        scratch.reverse_order[stack_size] = h;
        scratch.reverse_h[stack_size] = found;
        stack_size += 1;

        for target in [h0, h1, h2] {
            scratch.t2count[target] -= 1;
            scratch.t2hash[target] ^= h;
            if scratch.t2count[target] == 1 {
                scratch
                    .alone
                    .push(u32::try_from(target).unwrap_or(u32::MAX));
            }
        }
    }

    if stack_size != keys.len() {
        return None;
    }

    let mut fingerprints = vec![0u8; array_len];
    for idx in (0..stack_size).rev() {
        let h = scratch.reverse_order[idx];
        let (h0, h1, h2) = fuse8_slots(h, seg_len, seg_mask, segment_count_length);
        let fp = fuse8_fingerprint(h);
        match scratch.reverse_h[idx] {
            0 => fingerprints[h0] = fp ^ fingerprints[h1] ^ fingerprints[h2],
            1 => fingerprints[h1] = fp ^ fingerprints[h0] ^ fingerprints[h2],
            _ => fingerprints[h2] = fp ^ fingerprints[h0] ^ fingerprints[h1],
        }
    }
    Some(fingerprints.into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::num::NonZeroU64;

    use kernel::{InstanceName, NodeId, Sequence, Stream};

    use super::*;

    #[test]
    fn bloom_and_trigrams_have_zero_false_negatives() {
        let mut bloom = Bloom4096::default();
        bloom.insert_bytes(b"msg-42");
        assert!(bloom.matches_probe(BlockBloomProbe::for_bytes(b"msg-42")));
        let mut encoded = Vec::new();
        bloom.encode_into(&mut encoded);
        assert_eq!(Bloom4096::decode_slice(&encoded).unwrap(), bloom);

        let mut b2 = Bloom2048::default();
        b2.insert_i64(99_001);
        let origin = Origin {
            node: NodeId::from_public_key(b"n1"),
            sequence: Sequence::new(NonZeroU64::new(7).unwrap()),
        };
        b2.insert_origin(origin);
        assert!(b2.might_contain_i64(99_001));
        assert!(b2.might_contain_origin(origin));

        let mut vec = Vec::new();
        index_trigrams_into("Hello Привет 你好世界 https://t.me/x", &mut vec);
        let indexed: HashSet<u64> = vec.into_iter().collect();
        for needle in ["hello", "ell", "привет", "你好世", "t.me/x"] {
            let terms = QueryTerms::from_needle(needle);
            assert!(!terms.as_slice().is_empty());
            assert!(terms.as_slice().iter().all(|term| indexed.contains(term)));
        }

        let mut scratch = String::new();
        let sample = "Hello Привет 你好世界 https://t.me/x".as_bytes();
        for needle in ["HELLO", "привет", "ПРИВЕТ", "Привет", "你好世", "T.ME/X"]
        {
            assert!(TextMatcher::new(needle).matches_bytes(sample, &mut scratch));
            assert!(quick_text_contains_ci(sample, needle, &mut scratch));
        }
        assert!(!TextMatcher::new("absent_needle").matches_bytes(sample, &mut scratch));
        assert!(!TextMatcher::new("я").matches_bytes("\u{046f}".as_bytes(), &mut scratch));
    }

    #[test]
    fn varint_and_zigzag_round_trip() {
        let mut buf = Vec::new();
        let samples = [
            0i64,
            1,
            -1,
            127,
            -128,
            100_000,
            -100_000,
            i64::MAX / 2,
            i64::MIN / 2,
        ];
        for &val in &samples {
            encode_uvarint(zigzag_encode(val), &mut buf);
        }
        let mut at = 0;
        for &val in &samples {
            assert_eq!(zigzag_decode(decode_uvarint(&buf, &mut at).unwrap()), val);
        }
        assert_eq!(at, buf.len());

        let sid = StreamId {
            source: InstanceName::try_from("collector").unwrap(),
            stream: Stream::try_from("room-1").unwrap(),
        };
        assert_eq!(stream_bucket(&sid), stream_bucket(&sid));
    }

    #[test]
    fn fuse8_empty_single_small_large_and_duplicates_have_zero_false_negatives() {
        let empty = Fuse8::build(&[]).unwrap();
        let mut enc_empty = Vec::new();
        empty.encode_into(&mut enc_empty);
        let (dec_empty, used_empty) = Fuse8::decode_slice(&enc_empty).unwrap();
        assert_eq!(used_empty, enc_empty.len());
        assert_eq!(dec_empty, empty);

        for n in [1usize, 4, 50, 500, 1_000, 10_000, 50_000, 100_000] {
            let keys: Vec<u64> = (0..n as u64).map(|i| splitmix64(i ^ 0xfeed_face)).collect();
            let filter = Fuse8::build(&keys).unwrap();
            for &key in &keys {
                assert!(filter.might_contain(key));
            }
            let mut encoded = Vec::new();
            filter.encode_into(&mut encoded);
            let (decoded, used) = Fuse8::decode_slice(&encoded).unwrap();
            assert_eq!(used, encoded.len());
            assert_eq!(decoded, filter);
        }

        let dup_keys = vec![42u64, 7, 42, 99, 7, 1, 99, 99, 42];
        let dup_filter = Fuse8::build(&dup_keys).unwrap();
        for key in [1u64, 7, 42, 99] {
            assert!(dup_filter.might_contain(key));
        }
    }

    #[test]
    fn fuse8_fpr_is_near_one_over_256() {
        let n = 50_000usize;
        let keys: Vec<u64> = (0..n as u64).map(|i| splitmix64(i + 1)).collect();
        let filter = Fuse8::build(&keys).unwrap();
        for &k in &keys {
            assert!(filter.might_contain(k));
        }
        let probes = 100_000u64;
        let mut false_positives = 0usize;
        for i in 0..probes {
            let absent = splitmix64(0x9000_0000_0000_0000 ^ i);
            if filter.might_contain(absent) {
                false_positives += 1;
            }
        }
        assert!(
            (250..=550).contains(&false_positives),
            "unexpected Fuse8 false positives: {false_positives} / {probes}"
        );
    }

    #[test]
    fn fuse8_seed_retry_and_corruption_rejection() {
        let mut retried_filter = None;
        for start in 0..64u64 {
            let keys: Vec<u64> = (0..40u64)
                .map(|i| splitmix64(i.wrapping_add(start.wrapping_mul(100))))
                .collect();
            if let Some(f) = Fuse8::build_with_layout(&keys, 4, 16, 48, 0)
                && f.seed != splitmix64(0)
            {
                for &k in &keys {
                    assert!(f.might_contain(k));
                }
                retried_filter = Some(f);
                break;
            }
        }
        let tight = retried_filter.expect("expected at least one tight layout to exercise retry");

        let impossible_keys: Vec<u64> = (0..49u64).map(splitmix64).collect();
        assert!(Fuse8::build_with_layout(&impossible_keys, 4, 16, 48, 0).is_none());

        let mut encoded = Vec::new();
        tight.encode_into(&mut encoded);
        assert!(Fuse8::decode_slice(&encoded[..encoded.len() - 1]).is_none());
        assert!(Fuse8::decode_slice(&encoded[..12]).is_none());

        let mut bad_log2_lo = encoded.clone();
        bad_log2_lo[8] = 3;
        assert!(Fuse8::decode_slice(&bad_log2_lo).is_none());

        let mut bad_log2_hi = encoded.clone();
        bad_log2_hi[8] = 19;
        assert!(Fuse8::decode_slice(&bad_log2_hi).is_none());

        let mut bad_zero_len = encoded.clone();
        bad_zero_len[9..13].copy_from_slice(&0u32.to_le_bytes());
        assert!(Fuse8::decode_slice(&bad_zero_len).is_none());

        let mut bad_misaligned = encoded.clone();
        bad_misaligned[9..13].copy_from_slice(&17u32.to_le_bytes());
        assert!(Fuse8::decode_slice(&bad_misaligned).is_none());

        let mut bad_oversized = encoded.clone();
        bad_oversized[8] = 18;
        bad_oversized[9..13].copy_from_slice(&(1u32 << 25).to_le_bytes());
        assert!(Fuse8::decode_slice(&bad_oversized).is_none());
    }

    #[test]
    fn unigram_bigram_trigram_domains_are_disjoint_and_short_terms_fold_accurately() {
        let u = pack_unigram('a');
        let b = pack_bigram('a', '\0');
        let t = pack_trigram('a', '\0', '\0');
        assert_ne!(u, b);
        assert_ne!(u, t);
        assert_ne!(b, t);

        assert_eq!(short_query_term(""), None);
        assert_eq!(short_query_term("\n"), Some(pack_unigram('\n')));
        assert_eq!(short_query_term("A"), Some(pack_unigram('a')));
        assert_eq!(short_query_term("\\n"), Some(pack_bigram('\\', 'n')));
        assert_eq!(short_query_term("abc"), None);
        assert_eq!(short_query_term("ㅤ"), Some(pack_unigram('ㅤ')));
        assert_eq!(short_query_term("ㅤㅤ"), Some(pack_bigram('ㅤ', 'ㅤ')));
        assert_eq!(short_query_term("ς"), Some(pack_unigram('σ')));
        assert_eq!(short_query_term("Σ"), Some(pack_unigram('σ')));
        assert_eq!(short_query_term("İ"), Some(pack_bigram('i', '\u{0307}')));
        assert_eq!(short_query_term("İa"), None);
        assert_eq!(short_query_term("\u{212a}"), Some(pack_unigram('k')));

        let nl_mask = ascii_query_mask("\n").unwrap();
        assert_eq!(nl_mask, [1u64 << 10, 0]);
        let mixed_case = ascii_query_mask("A_").unwrap();
        assert_eq!(
            mixed_case,
            [0, (1u64 << (b'a' - 64)) | (1u64 << (b'_' - 64))]
        );
        assert!(ascii_query_mask("ㅤ").is_none());
        assert!(ascii_query_mask("").is_none());
    }

    #[test]
    fn unicode_dual_has_exact_parity_across_all_unicode_scalars() {
        let mut preimages: std::collections::HashMap<String, Vec<char>> =
            std::collections::HashMap::new();
        let mut folded = String::new();
        let mut buf = [0u8; 4];
        for cp in 0u32..=0x10_ffff {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            folded.clear();
            fold_str_into(ch.encode_utf8(&mut buf), &mut folded);
            preimages.entry(folded.clone()).or_default().push(ch);
        }

        let mut single_buf = [0u8; 4];
        let mut missed = Vec::new();
        let mut scratch = String::new();
        for (lower_str, chars) in &preimages {
            if let Some(dual) = build_unicode_dual(lower_str) {
                assert_eq!(
                    dual.cp_lens.iter().map(|&b| usize::from(b)).sum::<usize>(),
                    dual.lo.len()
                );
                assert_eq!(dual.lo.len(), dual.hi.len());
                for &src_ch in chars {
                    let s = src_ch.encode_utf8(&mut single_buf).as_bytes();
                    if s != dual.lo.as_slice() && s != dual.hi.as_slice() {
                        missed.push((lower_str.clone(), src_ch, src_ch as u32));
                    }
                }
            }
            if chars.len() > 1 && !lower_str.is_ascii() {
                let matcher = TextMatcher::new(lower_str);
                for &src_ch in chars {
                    let s = src_ch.encode_utf8(&mut single_buf).as_bytes();
                    assert!(
                        matcher.matches_bytes(s, &mut scratch),
                        "TextMatcher missed preimage {src_ch:?} (U+{:04X}) for {lower_str:?}",
                        src_ch as u32
                    );
                }
            }
        }
        assert!(
            missed.is_empty(),
            "build_unicode_dual missed preimages: {missed:?}"
        );
    }

    #[test]
    fn text_matcher_unicode_dual_parity_and_straddles() {
        let needles = [
            "привет",
            "ПРИВЕТ",
            "Ёжик",
            "я",
            "αλφα",
            "βήτα",
            "café",
            "über",
            "žlutý",
            "ω",
            "å",
            "ǆ",
            "ǉ",
            "ǌ",
            "ǳ",
            "你好",
        ];
        let haystacks = [
            "обычный текст ПрИвЕт мир!",
            "встреча ЁжИк в тумане",
            "ловушка \u{046f} не я, а вот Я!",
            "только \u{046f} без буквы",
            "Greek ΑλΦα and ΒΉΤΑ and \u{2126} ohm",
            "Latin CaFÉ and ÜbEr and \u{212b} angstrom",
            "Czech ŽlUtÝ kůň",
            "Croatian ǅ ǈ ǋ ǲ digraphs",
            "CJK 你好世界 end",
            "прив|ет straddle",
        ];
        let mut scratch = String::new();
        for needle in needles {
            let matcher = TextMatcher::new(needle);
            let mut lower = String::new();
            fold_str_into(needle, &mut lower);
            for hay in haystacks {
                let bytes = hay.as_bytes();
                let want = contains_unicode_ci(bytes, &lower, &mut scratch);
                let got = matcher.matches_bytes(bytes, &mut scratch);
                assert_eq!(
                    got, want,
                    "matches_bytes mismatch needle={needle:?} hay={hay:?}"
                );
                if let Some(byte_len) = matcher.byte_len() {
                    let off = matcher.find_byte_offset(bytes);
                    assert_eq!(
                        off.is_some(),
                        want,
                        "find_byte_offset presence mismatch needle={needle:?} hay={hay:?}"
                    );
                    if let Some(pos) = off {
                        let found_str = std::str::from_utf8(&bytes[pos..pos + byte_len]).unwrap();
                        scratch.clear();
                        fold_str_into(found_str, &mut scratch);
                        assert_eq!(scratch, lower);
                    }
                }
            }
        }
        assert!(matches!(
            TextMatcher::new("привет"),
            TextMatcher::UnicodeDual { .. }
        ));
        assert_eq!(TextMatcher::new("привет").byte_len(), Some("привет".len()));
        assert!(matches!(TextMatcher::new("ω"), TextMatcher::Unicode { .. }));
        assert!(matches!(TextMatcher::new("å"), TextMatcher::Unicode { .. }));
        assert!(matches!(TextMatcher::new("ǆ"), TextMatcher::Unicode { .. }));
    }
}
