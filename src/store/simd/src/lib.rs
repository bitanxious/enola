#![allow(clippy::cast_possible_truncation, clippy::inline_always)]

const MODE_EXACT: u8 = 0;
const MODE_MASK1: u8 = 1;
const MODE_DUAL: u8 = 2;

const SAME_ANCHOR_PENALTY: u16 = 128;
const MODE_MASK1_PENALTY: u16 = 8;
const MODE_DUAL_PENALTY: u16 = 24;

const PUNCT_AND_DIGIT_RANKS: [(u8, u8); 29] = [
    (b'\n', 236),
    (b'\r', 180),
    (b'\t', 190),
    (b' ', 249),
    (b'"', 245),
    (b':', 242),
    (b',', 241),
    (b'{', 238),
    (b'}', 238),
    (b'0', 234),
    (b'1', 215),
    (b'2', 210),
    (b'3', 175),
    (b'4', 172),
    (b'5', 170),
    (b'6', 168),
    (b'7', 166),
    (b'8', 164),
    (b'9', 162),
    (b'_', 205),
    (b'.', 202),
    (b'-', 200),
    (b'/', 198),
    (b'[', 150),
    (b']', 150),
    (b'(', 140),
    (b')', 140),
    (b'=', 145),
    (b'\\', 135),
];

const LETTER_RANKS: [(u8, u8); 26] = [
    (b'e', 240),
    (b't', 235),
    (b'a', 232),
    (b'o', 230),
    (b'i', 228),
    (b'n', 226),
    (b's', 224),
    (b'r', 222),
    (b'h', 218),
    (b'l', 208),
    (b'd', 204),
    (b'c', 196),
    (b'u', 194),
    (b'm', 190),
    (b'p', 186),
    (b'f', 182),
    (b'g', 178),
    (b'w', 174),
    (b'y', 170),
    (b'b', 166),
    (b'v', 155),
    (b'k', 145),
    (b'j', 115),
    (b'x', 110),
    (b'q', 100),
    (b'z', 95),
];

const COMMON_CONT_RANKS: [(u8, u8); 8] = [
    (0xbe, 84),
    (0xb5, 82),
    (0xb0, 80),
    (0xb8, 78),
    (0xbd, 76),
    (0x82, 74),
    (0x81, 72),
    (0x80, 70),
];

/// Static byte frequency rank table (lower = rarer = better SIMD anchor).
///
/// Penalizes common English/JSON ASCII bytes and heavily penalizes UTF-8 lead bytes
/// (`0xc2..=0xf4`) so multi-byte UTF-8 needles anchor on informative continuation bytes.
const BYTE_FREQ_RANK: [u8; 256] = build_byte_freq_rank();

const fn build_byte_freq_rank() -> [u8; 256] {
    let mut table = [60u8; 256];
    let mut i = 0usize;
    while i < 32 {
        table[i] = 20;
        i += 1;
    }
    table[0x7f] = 20;
    table[0xc0] = 18;
    table[0xc1] = 18;
    let mut hi = 0xf5usize;
    while hi <= 0xff {
        table[hi] = 18;
        hi += 1;
    }

    let mut pi = 0usize;
    while pi < PUNCT_AND_DIGIT_RANKS.len() {
        let (ch, rank) = PUNCT_AND_DIGIT_RANKS[pi];
        table[ch as usize] = rank;
        pi += 1;
    }

    let mut li = 0usize;
    while li < LETTER_RANKS.len() {
        let (ch, rank) = LETTER_RANKS[li];
        table[ch as usize] = rank;
        table[(ch - 32) as usize] = rank;
        li += 1;
    }

    let mut c = 0x80usize;
    while c <= 0xbf {
        table[c] = 52;
        c += 1;
    }
    let mut ci = 0usize;
    while ci < COMMON_CONT_RANKS.len() {
        let (byte, rank) = COMMON_CONT_RANKS[ci];
        table[byte as usize] = rank;
        ci += 1;
    }

    let mut lead = 0xc2usize;
    while lead <= 0xf4 {
        table[lead] = 250;
        lead += 1;
    }
    let mut cjk_lead = 0xe4usize;
    while cjk_lead <= 0xe9 {
        table[cjk_lead] = 252;
        cjk_lead += 1;
    }
    table[0xce] = 253;
    table[0xcf] = 253;
    table[0xc3] = 254;
    table[0xd1] = 254;
    table[0xd0] = 255;

    table
}

#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "x86_64"
))]
const MAX_4_LANE_VBYTE_SUM: u64 = 4 * ((1u64 << 21) - 1);
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "x86_64"
))]
const MAX_16_ASCII_VBYTE_SUM: u64 = 16 * 127;

#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "x86_64"
))]
#[allow(clippy::large_stack_arrays)]
const fn build_vbyte_123_tables() -> ([[u8; 16]; 4096], [u8; 4096]) {
    let mut shuf = [[0x80u8; 16]; 4096];
    let mut meta = [0u8; 4096];
    let mut mask = 0usize;
    while mask < 4096 {
        let mut pos = 0usize;
        let mut lane = 0usize;
        while lane < 4 {
            if pos < 12 && ((mask >> pos) & 1) == 0 {
                shuf[mask][lane * 4] = pos as u8;
                pos += 1;
                lane += 1;
            } else if pos + 1 < 12 && ((mask >> (pos + 1)) & 1) == 0 {
                shuf[mask][lane * 4] = pos as u8;
                shuf[mask][lane * 4 + 1] = (pos + 1) as u8;
                pos += 2;
                lane += 1;
            } else if pos + 2 < 12 && ((mask >> (pos + 2)) & 1) == 0 {
                shuf[mask][lane * 4] = pos as u8;
                shuf[mask][lane * 4 + 1] = (pos + 1) as u8;
                shuf[mask][lane * 4 + 2] = (pos + 2) as u8;
                pos += 3;
                lane += 1;
            } else {
                break;
            }
        }
        meta[mask] = ((lane as u8) << 4) | (pos as u8);
        mask += 1;
    }
    (shuf, meta)
}

#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "x86_64"
))]
const VBYTE_123_TABLES: ([[u8; 16]; 4096], [u8; 4096]) = build_vbyte_123_tables();
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "x86_64"
))]
const SHUF_123: &[[u8; 16]; 4096] = &VBYTE_123_TABLES.0;
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "x86_64"
))]
const META_123: &[u8; 4096] = &VBYTE_123_TABLES.1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Anchor {
    lo: u8,
    hi: u8,
    mask: u8,
    mode: u8,
}

/// Precompiled frequency-ranked two-anchor SIMD substring finder.
///
/// Supports exact byte matching, ASCII case-insensitive matching, and fixed-width
/// dual-byte UTF-8 case-insensitive matching without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteFinder {
    nlen: usize,
    off0: usize,
    off1: usize,
    a0: Anchor,
    a1: Anchor,
}

impl Anchor {
    const ZERO: Self = Self {
        lo: 0,
        hi: 0,
        mask: 0,
        mode: MODE_EXACT,
    };

    #[inline(always)]
    const fn exact(byte: u8) -> Self {
        Self {
            lo: byte,
            hi: byte,
            mask: 0,
            mode: MODE_EXACT,
        }
    }

    #[inline(always)]
    const fn pair(a: u8, b: u8) -> Self {
        if a == b {
            return Self::exact(a);
        }
        let diff = a ^ b;
        if diff.is_power_of_two() {
            // Since `diff` has exactly one set bit, `(x | diff) == (a | diff)` iff `x == a || x == b`.
            Self {
                lo: a | diff,
                hi: b,
                mask: diff,
                mode: MODE_MASK1,
            }
        } else {
            Self {
                lo: a,
                hi: b,
                mask: 0,
                mode: MODE_DUAL,
            }
        }
    }

    #[inline(always)]
    const fn ascii_ci(byte: u8) -> Self {
        let lower = byte.to_ascii_lowercase();
        if lower.is_ascii_lowercase() {
            Self {
                lo: lower,
                hi: lower - 32,
                mask: 0x20,
                mode: MODE_MASK1,
            }
        } else {
            Self::exact(byte)
        }
    }

    #[inline(always)]
    const fn matches(self, byte: u8) -> bool {
        match self.mode {
            MODE_EXACT => byte == self.lo,
            MODE_MASK1 => (byte | self.mask) == self.lo,
            _ => byte == self.lo || byte == self.hi,
        }
    }

    #[inline(always)]
    const fn mode_penalty(self) -> u16 {
        match self.mode {
            MODE_EXACT => 0,
            MODE_MASK1 => MODE_MASK1_PENALTY,
            _ => MODE_DUAL_PENALTY,
        }
    }

    #[inline(always)]
    const fn hi_or_mask(self) -> u8 {
        match self.mode {
            MODE_MASK1 => self.mask,
            _ => self.hi,
        }
    }
}

impl ByteFinder {
    const EMPTY: Self = Self {
        nlen: 0,
        off0: 0,
        off1: 0,
        a0: Anchor::ZERO,
        a1: Anchor::ZERO,
    };

    /// Precompiles a finder for exact byte-slice matching.
    #[inline]
    pub fn exact(needle: &[u8]) -> Self {
        let nlen = needle.len();
        if nlen == 0 {
            return Self::EMPTY;
        }
        if nlen == 1 {
            let a0 = Anchor::exact(needle[0]);
            return Self {
                nlen: 1,
                off0: 0,
                off1: 0,
                a0,
                a1: a0,
            };
        }
        let mut off0 = 0usize;
        let mut best0 = u16::from(BYTE_FREQ_RANK[usize::from(needle[0])]);
        let mut i = 1usize;
        while i < nlen {
            let score = u16::from(BYTE_FREQ_RANK[usize::from(needle[i])]);
            if score < best0 {
                best0 = score;
                off0 = i;
            }
            i += 1;
        }
        let b0 = needle[off0];
        let mut off1 = usize::from(off0 == 0);
        let mut best1 = u16::MAX;
        let mut j = 0usize;
        while j < nlen {
            if j != off0 {
                let bj = needle[j];
                let penalty = if bj == b0 { SAME_ANCHOR_PENALTY } else { 0 };
                let score = u16::from(BYTE_FREQ_RANK[usize::from(bj)]) + penalty;
                if score < best1 {
                    best1 = score;
                    off1 = j;
                }
            }
            j += 1;
        }
        Self {
            nlen,
            off0,
            off1,
            a0: Anchor::exact(needle[off0]),
            a1: Anchor::exact(needle[off1]),
        }
    }

    /// Precompiles a finder for ASCII case-insensitive matching.
    #[inline]
    pub fn ascii_ci(needle: &[u8]) -> Self {
        let nlen = needle.len();
        if nlen == 0 {
            return Self::EMPTY;
        }
        if nlen == 1 {
            let a0 = Anchor::ascii_ci(needle[0]);
            return Self {
                nlen: 1,
                off0: 0,
                off1: 0,
                a0,
                a1: a0,
            };
        }
        let mut off0 = 0usize;
        let mut best0 = u16::MAX;
        let mut i = 0usize;
        while i < nlen {
            let anchor = Anchor::ascii_ci(needle[i]);
            let score = u16::from(BYTE_FREQ_RANK[usize::from(anchor.lo)]) + anchor.mode_penalty();
            if score < best0 {
                best0 = score;
                off0 = i;
            }
            i += 1;
        }
        let a0 = Anchor::ascii_ci(needle[off0]);
        let mut off1 = usize::from(off0 == 0);
        let mut best1 = u16::MAX;
        let mut j = 0usize;
        while j < nlen {
            if j != off0 {
                let anchor = Anchor::ascii_ci(needle[j]);
                let penalty = if anchor.lo == a0.lo && anchor.mode == a0.mode {
                    SAME_ANCHOR_PENALTY
                } else {
                    0
                };
                let score = u16::from(BYTE_FREQ_RANK[usize::from(anchor.lo)])
                    + anchor.mode_penalty()
                    + penalty;
                if score < best1 {
                    best1 = score;
                    off1 = j;
                }
            }
            j += 1;
        }
        let a1 = Anchor::ascii_ci(needle[off1]);
        Self {
            nlen,
            off0,
            off1,
            a0,
            a1,
        }
    }

    /// Precompiles a finder for equal-length dual-byte (lowercase/uppercase) UTF-8 needles.
    #[inline]
    pub fn dual(lo: &[u8], hi: &[u8]) -> Self {
        let nlen = lo.len();
        if nlen == 0 || nlen != hi.len() {
            return Self::EMPTY;
        }
        if nlen == 1 {
            let a0 = Anchor::pair(lo[0], hi[0]);
            return Self {
                nlen: 1,
                off0: 0,
                off1: 0,
                a0,
                a1: a0,
            };
        }
        let mut off0 = 0usize;
        let mut best0 = u16::MAX;
        let mut i = 0usize;
        while i < nlen {
            let anchor = Anchor::pair(lo[i], hi[i]);
            let base = BYTE_FREQ_RANK[usize::from(lo[i])].max(BYTE_FREQ_RANK[usize::from(hi[i])]);
            let score = u16::from(base) + anchor.mode_penalty();
            if score < best0 {
                best0 = score;
                off0 = i;
            }
            i += 1;
        }
        let first_pair = (lo[off0].min(hi[off0]), lo[off0].max(hi[off0]));
        let mut off1 = usize::from(off0 == 0);
        let mut best1 = u16::MAX;
        let mut j = 0usize;
        while j < nlen {
            if j != off0 {
                let anchor = Anchor::pair(lo[j], hi[j]);
                let base =
                    BYTE_FREQ_RANK[usize::from(lo[j])].max(BYTE_FREQ_RANK[usize::from(hi[j])]);
                let cand_pair = (lo[j].min(hi[j]), lo[j].max(hi[j]));
                let penalty = if cand_pair == first_pair {
                    SAME_ANCHOR_PENALTY
                } else {
                    0
                };
                let score = u16::from(base) + anchor.mode_penalty() + penalty;
                if score < best1 {
                    best1 = score;
                    off1 = j;
                }
            }
            j += 1;
        }
        Self {
            nlen,
            off0,
            off1,
            a0: Anchor::pair(lo[off0], hi[off0]),
            a1: Anchor::pair(lo[off1], hi[off1]),
        }
    }

    /// Returns the byte offset of the first exact occurrence of `needle` in `haystack`.
    #[inline(always)]
    pub fn find_exact(&self, haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() != self.nlen || haystack.len() < self.nlen {
            return None;
        }
        self.find_with_verifier(haystack, |pos| scalar::verify_exact(haystack, pos, needle))
    }

    /// Returns the byte offset of the first ASCII case-insensitive occurrence of `needle` in `haystack`.
    #[inline(always)]
    pub fn find_ascii_ci(&self, haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() != self.nlen || haystack.len() < self.nlen {
            return None;
        }
        self.find_with_verifier(haystack, |pos| {
            scalar::verify_ascii_ci(haystack, pos, needle)
        })
    }

    /// Returns the byte offset of the first per-codepoint dual-case match in `haystack`.
    ///
    /// `cp_lens` stores the UTF-8 byte length (`1..=4`) of each codepoint in `lo`/`hi` so
    /// cross-mixed byte sequences (such as `"я"` vs `"\u{046f}"`) are rejected without allocation.
    #[inline(always)]
    pub fn find_dual(
        &self,
        haystack: &[u8],
        lo: &[u8],
        hi: &[u8],
        cp_lens: &[u8],
    ) -> Option<usize> {
        if lo.is_empty() && hi.is_empty() && cp_lens.is_empty() {
            return Some(0);
        }
        if lo.len() != hi.len()
            || lo.len() != self.nlen
            || self.nlen == 0
            || haystack.len() < self.nlen
        {
            return None;
        }
        self.find_with_verifier(haystack, |pos| {
            scalar::verify_dual(haystack, pos, lo, hi, cp_lens)
        })
    }

    #[inline(always)]
    fn find_with_verifier<V>(&self, haystack: &[u8], verify: V) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        {
            return unsafe { neon::find_with_verifier(*self, haystack, verify) };
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return unsafe { avx2::find_with_verifier(*self, haystack, verify) };
            }
        }
        #[allow(unreachable_code)]
        scalar::find_with_verifier(*self, haystack, verify)
    }
}

/// Return the byte offset of the first exact occurrence of `needle` in `haystack`.
#[inline(always)]
pub fn find_exact(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    ByteFinder::exact(needle).find_exact(haystack, needle)
}

/// Return the byte offset of the first ASCII case-insensitive occurrence of `needle` in `haystack`.
#[inline(always)]
pub fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    ByteFinder::ascii_ci(needle).find_ascii_ci(haystack, needle)
}

/// Returns a 128-bit bitmask where bit `i` is `1` iff `(words[i] & mask) == mask`
/// for each `i` in `0..words.len().min(128)`.
#[inline]
pub fn probe_u64_mask_128(words: &[u64], mask: u64) -> u128 {
    let n = words.len().min(128);
    if n == 0 {
        return 0;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        return unsafe { neon::probe_u64_mask_128(&words[..n], mask) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { avx2::probe_u64_mask_128(&words[..n], mask) };
        }
    }
    #[allow(unreachable_code)]
    scalar::probe_u64_mask_128(&words[..n], mask)
}

/// Decodes exactly `out.len()` unsigned varints fitting in `u32` from `src`,
/// returning the number of consumed bytes on success.
#[inline]
pub fn decode_uvarint_u32_slice(src: &[u8], out: &mut [u32]) -> Option<usize> {
    if out.is_empty() {
        return Some(0);
    }
    if src.len() < out.len() {
        return None;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        return unsafe { neon::decode_uvarint_u32_slice(src, out) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { avx2::decode_uvarint_u32_slice(src, out) };
        }
    }
    #[allow(unreachable_code)]
    scalar::decode_uvarint_u32_slice(src, out)
}

/// Decodes all delta-encoded `u32` varints in `src` and appends them to `out`.
///
/// Rejects truncation, malformed varints, and `u32::checked_add` overflow, rolling back `out`
/// to its original length and returning `false` on any error.
#[inline]
pub fn decode_delta_u32_all(src: &[u8], out: &mut Vec<u32>) -> bool {
    if src.is_empty() {
        return true;
    }
    let orig_len = out.len();
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    let ok = unsafe { neon::decode_delta_u32_all(src, out) };
    #[cfg(target_arch = "x86_64")]
    let ok = if std::arch::is_x86_feature_detected!("avx2") {
        unsafe { avx2::decode_delta_u32_all(src, out) }
    } else {
        scalar::decode_delta_u32_all(src, out)
    };
    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        target_arch = "x86_64"
    )))]
    let ok = scalar::decode_delta_u32_all(src, out);
    if !ok {
        out.truncate(orig_len);
    }
    ok
}

/// Decodes exactly `out.len()` delta-encoded `i64` timestamps from `src`, returning the
/// consumed byte count on success.
///
/// When `unsigned` is `true`, each varint is multiplied by `scale` using checked arithmetic
/// and added to `prev` with `i64::checked_add`. When `unsigned` is `false`, each varint is
/// zigzag-decoded and accumulated with `i64::wrapping_add`.
#[inline]
pub fn decode_uvarint_u64_delta_i64(
    src: &[u8],
    init_prev: i64,
    scale: u64,
    unsigned: bool,
    out: &mut [i64],
) -> Option<usize> {
    if out.is_empty() {
        return Some(0);
    }
    if src.len() < out.len() {
        return None;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        return unsafe { neon::decode_uvarint_u64_delta_i64(src, init_prev, scale, unsigned, out) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe {
                avx2::decode_uvarint_u64_delta_i64(src, init_prev, scale, unsigned, out)
            };
        }
    }
    #[allow(unreachable_code)]
    scalar::decode_uvarint_u64_delta_i64(src, init_prev, scale, unsigned, out)
}

/// Decodes exactly `out.len()` zigzag-delta-encoded non-zero `u64` values from `src`,
/// rejecting any decoded value equal to `0` and returning the consumed byte count on success.
#[inline]
pub fn decode_zigzag_u64_delta_nonzero(
    src: &[u8],
    init_prev: u64,
    out: &mut [u64],
) -> Option<usize> {
    if out.is_empty() {
        return Some(0);
    }
    if src.len() < out.len() {
        return None;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        return unsafe { neon::decode_zigzag_u64_delta_nonzero(src, init_prev, out) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { avx2::decode_zigzag_u64_delta_nonzero(src, init_prev, out) };
        }
    }
    #[allow(unreachable_code)]
    scalar::decode_zigzag_u64_delta_nonzero(src, init_prev, out)
}

/// Returns a 64-bit mask where bit `i` is `1` iff `values[i] >= threshold`
/// for each `i` in `0..values.len().min(64)`.
#[inline]
pub fn mask_ge_i64(values: &[i64], threshold: i64) -> u64 {
    let n = values.len().min(64);
    if n == 0 {
        return 0;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        return unsafe { neon::mask_ge_i64(&values[..n], threshold) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { avx2::mask_ge_i64(&values[..n], threshold) };
        }
    }
    #[allow(unreachable_code)]
    scalar::mask_ge_i64(&values[..n], threshold)
}

/// Returns a 64-bit mask where bit `i` is `1` iff `values[i] <= threshold`
/// for each `i` in `0..values.len().min(64)`.
#[inline]
pub fn mask_le_i64(values: &[i64], threshold: i64) -> u64 {
    let n = values.len().min(64);
    if n == 0 {
        return 0;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        return unsafe { neon::mask_le_i64(&values[..n], threshold) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { avx2::mask_le_i64(&values[..n], threshold) };
        }
    }
    #[allow(unreachable_code)]
    scalar::mask_le_i64(&values[..n], threshold)
}

mod scalar {
    use super::ByteFinder;

    #[inline(always)]
    pub(super) fn verify_exact(haystack: &[u8], pos: usize, needle: &[u8]) -> bool {
        let nlen = needle.len();
        if nlen <= 2 {
            return true;
        }
        &haystack[pos..pos + nlen] == needle
    }

    #[inline(always)]
    pub(super) fn verify_ascii_ci(haystack: &[u8], pos: usize, needle: &[u8]) -> bool {
        let nlen = needle.len();
        if nlen <= 2 {
            return true;
        }
        haystack[pos..pos + nlen].eq_ignore_ascii_case(needle)
    }

    #[inline(always)]
    pub(super) fn verify_dual(
        haystack: &[u8],
        pos: usize,
        lo: &[u8],
        hi: &[u8],
        cp_lens: &[u8],
    ) -> bool {
        let nlen = lo.len();
        let cand = &haystack[pos..pos + nlen];
        let mut off = 0usize;
        for &clen in cp_lens {
            let step = usize::from(clen);
            let end = off + step;
            if end > nlen {
                return false;
            }
            match step {
                1 => {
                    let b = cand[off];
                    if b != lo[off] && b != hi[off] {
                        return false;
                    }
                }
                2 => {
                    if (cand[off] != lo[off] || cand[off + 1] != lo[off + 1])
                        && (cand[off] != hi[off] || cand[off + 1] != hi[off + 1])
                    {
                        return false;
                    }
                }
                _ => {
                    let slice = &cand[off..end];
                    if slice != &lo[off..end] && slice != &hi[off..end] {
                        return false;
                    }
                }
            }
            off = end;
        }
        off == nlen
    }

    pub(super) fn find_with_verifier<V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len() - finder.nlen + 1;
        if finder.nlen == 1 {
            let mut i = 0usize;
            while i < search_len {
                if finder.a0.matches(haystack[i]) && verify(i) {
                    return Some(i);
                }
                i += 1;
            }
            return None;
        }
        let off0 = finder.off0;
        let off1 = finder.off1;
        let mut i = 0usize;
        while i < search_len {
            if finder.a0.matches(haystack[i + off0])
                && finder.a1.matches(haystack[i + off1])
                && verify(i)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub(super) fn probe_u64_mask_128(words: &[u64], mask: u64) -> u128 {
        let n = words.len().min(128);
        let mut out = 0u128;
        let mut i = 0usize;
        while i < n {
            if (words[i] & mask) == mask {
                out |= 1u128 << i;
            }
            i += 1;
        }
        out
    }

    #[inline(always)]
    pub(super) fn decode_uvarint_u64_one(src: &[u8], at: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let &byte = src.get(*at)?;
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

    #[inline(always)]
    pub(super) fn decode_uvarint_u32_one(src: &[u8], at: &mut usize) -> Option<u32> {
        let v = decode_uvarint_u64_one(src, at)?;
        u32::try_from(v).ok()
    }

    #[inline(always)]
    pub(super) const fn zigzag_decode_u64(value: u64) -> i64 {
        (value >> 1).cast_signed() ^ -((value & 1).cast_signed())
    }

    pub(super) fn decode_uvarint_u32_tail(
        src: &[u8],
        mut pos: usize,
        out: &mut [u32],
    ) -> Option<usize> {
        for slot in out {
            *slot = decode_uvarint_u32_one(src, &mut pos)?;
        }
        Some(pos)
    }

    pub(super) fn decode_uvarint_u32_slice(src: &[u8], out: &mut [u32]) -> Option<usize> {
        decode_uvarint_u32_tail(src, 0, out)
    }

    pub(super) fn decode_delta_u32_tail(
        src: &[u8],
        mut pos: usize,
        mut prev: u32,
        out: &mut Vec<u32>,
    ) -> bool {
        while pos < src.len() {
            let Some(delta) = decode_uvarint_u32_one(src, &mut pos) else {
                return false;
            };
            let Some(next) = prev.checked_add(delta) else {
                return false;
            };
            prev = next;
            out.push(prev);
        }
        true
    }

    #[cfg(any(
        test,
        not(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))
    ))]
    pub(super) fn decode_delta_u32_all(src: &[u8], out: &mut Vec<u32>) -> bool {
        decode_delta_u32_tail(src, 0, 0, out)
    }

    pub(super) fn decode_uvarint_u64_delta_i64_tail(
        src: &[u8],
        mut pos: usize,
        mut prev: i64,
        scale: u64,
        unsigned: bool,
        out: &mut [i64],
    ) -> Option<usize> {
        if unsigned {
            for slot in out {
                let raw = decode_uvarint_u64_one(src, &mut pos)?;
                let scaled = if scale == 1 {
                    raw
                } else {
                    raw.checked_mul(scale)?
                };
                let delta = i64::try_from(scaled).ok()?;
                prev = prev.checked_add(delta)?;
                *slot = prev;
            }
        } else {
            for slot in out {
                let raw = decode_uvarint_u64_one(src, &mut pos)?;
                let delta = zigzag_decode_u64(raw);
                prev = prev.wrapping_add(delta);
                *slot = prev;
            }
        }
        Some(pos)
    }

    pub(super) fn decode_uvarint_u64_delta_i64(
        src: &[u8],
        init_prev: i64,
        scale: u64,
        unsigned: bool,
        out: &mut [i64],
    ) -> Option<usize> {
        decode_uvarint_u64_delta_i64_tail(src, 0, init_prev, scale, unsigned, out)
    }

    pub(super) fn decode_zigzag_u64_delta_nonzero_tail(
        src: &[u8],
        mut pos: usize,
        mut prev: u64,
        out: &mut [u64],
    ) -> Option<usize> {
        for slot in out {
            let raw = decode_uvarint_u64_one(src, &mut pos)?;
            let delta = zigzag_decode_u64(raw);
            prev = prev.wrapping_add(delta.cast_unsigned());
            if prev == 0 {
                return None;
            }
            *slot = prev;
        }
        Some(pos)
    }

    pub(super) fn decode_zigzag_u64_delta_nonzero(
        src: &[u8],
        init_prev: u64,
        out: &mut [u64],
    ) -> Option<usize> {
        decode_zigzag_u64_delta_nonzero_tail(src, 0, init_prev, out)
    }

    pub(super) fn mask_ge_i64(values: &[i64], threshold: i64) -> u64 {
        let n = values.len().min(64);
        let mut out = 0u64;
        let mut i = 0usize;
        while i < n {
            if values[i] >= threshold {
                out |= 1u64 << i;
            }
            i += 1;
        }
        out
    }

    pub(super) fn mask_le_i64(values: &[i64], threshold: i64) -> u64 {
        let n = values.len().min(64);
        let mut out = 0u64;
        let mut i = 0usize;
        while i < n {
            if values[i] <= threshold {
                out |= 1u64 << i;
            }
            i += 1;
        }
        out
    }

    #[cfg(test)]
    pub(super) fn find_bytes_ref(haystack: &[u8], needle: &[u8], ascii_ci: bool) -> Option<usize> {
        let nlen = needle.len();
        if nlen == 0 {
            return Some(0);
        }
        if haystack.len() < nlen {
            return None;
        }
        let search_len = haystack.len() - nlen + 1;
        for pos in 0..search_len {
            let slice = &haystack[pos..pos + nlen];
            let matched = if ascii_ci {
                slice.eq_ignore_ascii_case(needle)
            } else {
                slice == needle
            };
            if matched {
                return Some(pos);
            }
        }
        None
    }

    #[cfg(test)]
    pub(super) fn find_dual_ref(
        haystack: &[u8],
        lo: &[u8],
        hi: &[u8],
        cp_lens: &[u8],
    ) -> Option<usize> {
        let nlen = lo.len();
        if nlen == 0 && hi.is_empty() && cp_lens.is_empty() {
            return Some(0);
        }
        if nlen != hi.len() || nlen == 0 || haystack.len() < nlen {
            return None;
        }
        let search_len = haystack.len() - nlen + 1;
        (0..search_len).find(|&pos| verify_dual(haystack, pos, lo, hi, cp_lens))
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod neon {
    use core::arch::aarch64::{
        int32x4_t, uint8x16_t, uint32x4_t, vaddq_s32, vaddq_s64, vaddq_u32, vaddq_u64, vaddv_u8,
        vaddvq_u64, vandq_u8, vandq_u32, vandq_u64, vceqq_u8, vceqq_u64, vceqzq_u64, vcgeq_s64,
        vcleq_s64, vcltq_s8, vdup_n_u32, vdupq_n_s8, vdupq_n_s32, vdupq_n_s64, vdupq_n_u8,
        vdupq_n_u32, vdupq_n_u64, veorq_s32, vextq_s32, vextq_u32, vget_high_s32, vget_high_u8,
        vget_high_u16, vget_high_u32, vget_lane_u64, vget_low_s32, vget_low_u8, vget_low_u16,
        vget_low_u32, vgetq_lane_s64, vgetq_lane_u32, vgetq_lane_u64, vld1q_s64, vld1q_u8,
        vld1q_u64, vmaxvq_u8, vmaxvq_u32, vmovl_s32, vmovl_u8, vmovl_u16, vmovl_u32, vmull_u32,
        vnegq_s32, vorrq_u8, vorrq_u32, vorrq_u64, vqtbl1q_u8, vreinterpret_u64_u8,
        vreinterpretq_s8_u8, vreinterpretq_s32_u32, vreinterpretq_s64_u64, vreinterpretq_u16_u8,
        vreinterpretq_u32_u8, vreinterpretq_u32_u64, vreinterpretq_u64_s64, vshrn_n_u16,
        vshrq_n_u32, vst1q_s64, vst1q_u32, vst1q_u64,
    };

    use super::{
        ByteFinder, MAX_4_LANE_VBYTE_SUM, MAX_16_ASCII_VBYTE_SUM, META_123, MODE_DUAL, MODE_EXACT,
        MODE_MASK1, SHUF_123, scalar,
    };

    const MSB_WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];

    #[inline(always)]
    unsafe fn movemask_msb_16(v: uint8x16_t, weights: uint8x16_t) -> u16 {
        unsafe {
            let msb = vcltq_s8(vreinterpretq_s8_u8(v), vdupq_n_s8(0));
            let w = vandq_u8(msb, weights);
            let lo = vaddv_u8(vget_low_u8(w));
            let hi = vaddv_u8(vget_high_u8(w));
            u16::from(lo) | (u16::from(hi) << 8)
        }
    }

    #[inline(always)]
    unsafe fn unpack_vbyte_4(
        v: uint8x16_t,
        shuf_idx: usize,
        m_lo: uint32x4_t,
        m_mid: uint32x4_t,
        m_hi: uint32x4_t,
    ) -> uint32x4_t {
        unsafe {
            let shuf = vld1q_u8(SHUF_123[shuf_idx].as_ptr());
            let lanes = vreinterpretq_u32_u8(vqtbl1q_u8(v, shuf));
            let lo = vandq_u32(lanes, m_lo);
            let mid = vshrq_n_u32::<1>(vandq_u32(lanes, m_mid));
            let hi = vshrq_n_u32::<2>(vandq_u32(lanes, m_hi));
            vorrq_u32(vorrq_u32(lo, mid), hi)
        }
    }

    #[inline(always)]
    unsafe fn prefix_sum_u32x4(v: uint32x4_t) -> uint32x4_t {
        unsafe {
            let zero = vdupq_n_u32(0);
            let s1 = vaddq_u32(v, vextq_u32::<3>(zero, v));
            vaddq_u32(s1, vextq_u32::<2>(zero, s1))
        }
    }

    #[inline(always)]
    unsafe fn prefix_sum_s32x4(v: int32x4_t) -> int32x4_t {
        unsafe {
            let zero = vdupq_n_s32(0);
            let s1 = vaddq_s32(v, vextq_s32::<3>(zero, v));
            vaddq_s32(s1, vextq_s32::<2>(zero, s1))
        }
    }

    #[inline(always)]
    unsafe fn zigzag_u32x4_to_s32x4(v: uint32x4_t) -> int32x4_t {
        unsafe {
            let half = vreinterpretq_s32_u32(vshrq_n_u32::<1>(v));
            let lsb = vreinterpretq_s32_u32(vandq_u32(v, vdupq_n_u32(1)));
            veorq_s32(half, vnegq_s32(lsb))
        }
    }

    #[inline(always)]
    unsafe fn store_delta_u32x4(deltas: uint32x4_t, prev: &mut u32, dst: *mut u32) {
        unsafe {
            let psum = prefix_sum_u32x4(deltas);
            let res = vaddq_u32(psum, vdupq_n_u32(*prev));
            vst1q_u32(dst, res);
            *prev = vgetq_lane_u32::<3>(res);
        }
    }

    #[inline(always)]
    unsafe fn store_unsigned_i64x4(
        deltas: uint32x4_t,
        scale_u32: u32,
        prev: &mut i64,
        dst: *mut i64,
    ) {
        unsafe {
            let psum = prefix_sum_u32x4(deltas);
            let (d_lo, d_hi) = if scale_u32 == 1 {
                (
                    vreinterpretq_s64_u64(vmovl_u32(vget_low_u32(psum))),
                    vreinterpretq_s64_u64(vmovl_u32(vget_high_u32(psum))),
                )
            } else {
                let vs = vdup_n_u32(scale_u32);
                (
                    vreinterpretq_s64_u64(vmull_u32(vget_low_u32(psum), vs)),
                    vreinterpretq_s64_u64(vmull_u32(vget_high_u32(psum), vs)),
                )
            };
            let vprev = vdupq_n_s64(*prev);
            let r_lo = vaddq_s64(vprev, d_lo);
            let r_hi = vaddq_s64(vprev, d_hi);
            vst1q_s64(dst, r_lo);
            vst1q_s64(dst.add(2), r_hi);
            *prev = vgetq_lane_s64::<1>(r_hi);
        }
    }

    #[inline(always)]
    unsafe fn store_zigzag_i64x4(deltas: uint32x4_t, prev: &mut i64, dst: *mut i64) {
        unsafe {
            let psum = prefix_sum_s32x4(zigzag_u32x4_to_s32x4(deltas));
            let vprev = vdupq_n_s64(*prev);
            let r_lo = vaddq_s64(vprev, vmovl_s32(vget_low_s32(psum)));
            let r_hi = vaddq_s64(vprev, vmovl_s32(vget_high_s32(psum)));
            vst1q_s64(dst, r_lo);
            vst1q_s64(dst.add(2), r_hi);
            *prev = vgetq_lane_s64::<1>(r_hi);
        }
    }

    #[inline(always)]
    unsafe fn store_zigzag_u64x4_nonzero(
        deltas: uint32x4_t,
        prev: &mut u64,
        dst: *mut u64,
    ) -> bool {
        unsafe {
            let psum = prefix_sum_s32x4(zigzag_u32x4_to_s32x4(deltas));
            let vprev = vdupq_n_u64(*prev);
            let r_lo = vaddq_u64(vprev, vreinterpretq_u64_s64(vmovl_s32(vget_low_s32(psum))));
            let r_hi = vaddq_u64(vprev, vreinterpretq_u64_s64(vmovl_s32(vget_high_s32(psum))));
            let any_zero = vorrq_u64(vceqzq_u64(r_lo), vceqzq_u64(r_hi));
            if vmaxvq_u32(vreinterpretq_u32_u64(any_zero)) != 0 {
                return false;
            }
            vst1q_u64(dst, r_lo);
            vst1q_u64(dst.add(2), r_hi);
            *prev = vgetq_lane_u64::<1>(r_hi);
            true
        }
    }

    pub(super) unsafe fn decode_uvarint_u32_slice(src: &[u8], out: &mut [u32]) -> Option<usize> {
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        unsafe {
            let weights = vld1q_u8(MSB_WEIGHTS.as_ptr());
            let m_lo = vdupq_n_u32(0x0000_007f);
            let m_mid = vdupq_n_u32(0x0000_7f00);
            let m_hi = vdupq_n_u32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = vld1q_u8(src_ptr.add(pos));
                let m16 = movemask_msb_16(v, weights);
                if m16 == 0 && out_idx + 16 <= n {
                    let lo16 = vmovl_u8(vget_low_u8(v));
                    let hi16 = vmovl_u8(vget_high_u8(v));
                    vst1q_u32(out_ptr.add(out_idx), vmovl_u16(vget_low_u16(lo16)));
                    vst1q_u32(out_ptr.add(out_idx + 4), vmovl_u16(vget_high_u16(lo16)));
                    vst1q_u32(out_ptr.add(out_idx + 8), vmovl_u16(vget_low_u16(hi16)));
                    vst1q_u32(out_ptr.add(out_idx + 12), vmovl_u16(vget_high_u16(hi16)));
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    *out_ptr.add(out_idx) = scalar::decode_uvarint_u32_one(src, &mut pos)?;
                    out_idx += 1;
                    continue;
                }
                let vals = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                vst1q_u32(out_ptr.add(out_idx), vals);
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_uvarint_u32_tail(src, pos, &mut out[out_idx..])
    }

    pub(super) unsafe fn decode_delta_u32_all(src: &[u8], out: &mut Vec<u32>) -> bool {
        let src_len = src.len();
        let src_ptr = src.as_ptr();
        let mut pos = 0usize;
        let mut prev = 0u32;
        let mut buf = [0u32; 128];
        let mut buf_len = 0usize;
        let max_safe_4 = u32::MAX - MAX_4_LANE_VBYTE_SUM as u32;
        let max_safe_16 = u32::MAX - MAX_16_ASCII_VBYTE_SUM as u32;
        out.reserve((src_len / 2).min(4096));
        unsafe {
            let weights = vld1q_u8(MSB_WEIGHTS.as_ptr());
            let m_lo = vdupq_n_u32(0x0000_007f);
            let m_mid = vdupq_n_u32(0x0000_7f00);
            let m_hi = vdupq_n_u32(0x007f_0000);
            let buf_ptr = buf.as_mut_ptr();
            while pos + 16 <= src_len {
                if buf_len > 112 {
                    out.extend_from_slice(&buf[..buf_len]);
                    buf_len = 0;
                }
                let v = vld1q_u8(src_ptr.add(pos));
                let m16 = movemask_msb_16(v, weights);
                if m16 == 0 {
                    if prev > max_safe_16 {
                        break;
                    }
                    let lo16 = vmovl_u8(vget_low_u8(v));
                    let hi16 = vmovl_u8(vget_high_u8(v));
                    store_delta_u32x4(
                        vmovl_u16(vget_low_u16(lo16)),
                        &mut prev,
                        buf_ptr.add(buf_len),
                    );
                    store_delta_u32x4(
                        vmovl_u16(vget_high_u16(lo16)),
                        &mut prev,
                        buf_ptr.add(buf_len + 4),
                    );
                    store_delta_u32x4(
                        vmovl_u16(vget_low_u16(hi16)),
                        &mut prev,
                        buf_ptr.add(buf_len + 8),
                    );
                    store_delta_u32x4(
                        vmovl_u16(vget_high_u16(hi16)),
                        &mut prev,
                        buf_ptr.add(buf_len + 12),
                    );
                    buf_len += 16;
                    pos += 16;
                    continue;
                }
                if prev > max_safe_4 {
                    break;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let Some(delta) = scalar::decode_uvarint_u32_one(src, &mut pos) else {
                        return false;
                    };
                    let Some(next) = prev.checked_add(delta) else {
                        return false;
                    };
                    prev = next;
                    buf[buf_len] = prev;
                    buf_len += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                store_delta_u32x4(deltas, &mut prev, buf_ptr.add(buf_len));
                buf_len += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        if buf_len > 0 {
            out.extend_from_slice(&buf[..buf_len]);
        }
        scalar::decode_delta_u32_tail(src, pos, prev, out)
    }

    unsafe fn decode_unsigned_delta_i64(
        src: &[u8],
        init_prev: i64,
        scale: u64,
        out: &mut [i64],
    ) -> Option<usize> {
        let Some(scale_u32) = u32::try_from(scale).ok() else {
            return scalar::decode_uvarint_u64_delta_i64_tail(src, 0, init_prev, scale, true, out);
        };
        let max_safe_4 = MAX_4_LANE_VBYTE_SUM
            .checked_mul(scale)
            .and_then(|v| i64::try_from(v).ok())
            .map(|v| i64::MAX - v);
        let max_safe_16 = MAX_16_ASCII_VBYTE_SUM
            .checked_mul(scale)
            .and_then(|v| i64::try_from(v).ok())
            .map(|v| i64::MAX - v);
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        let mut prev = init_prev;
        unsafe {
            let weights = vld1q_u8(MSB_WEIGHTS.as_ptr());
            let m_lo = vdupq_n_u32(0x0000_007f);
            let m_mid = vdupq_n_u32(0x0000_7f00);
            let m_hi = vdupq_n_u32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = vld1q_u8(src_ptr.add(pos));
                let m16 = movemask_msb_16(v, weights);
                if m16 == 0 && out_idx + 16 <= n {
                    let Some(limit) = max_safe_16 else {
                        break;
                    };
                    if prev > limit {
                        break;
                    }
                    let lo16 = vmovl_u8(vget_low_u8(v));
                    let hi16 = vmovl_u8(vget_high_u8(v));
                    store_unsigned_i64x4(
                        vmovl_u16(vget_low_u16(lo16)),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx),
                    );
                    store_unsigned_i64x4(
                        vmovl_u16(vget_high_u16(lo16)),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx + 4),
                    );
                    store_unsigned_i64x4(
                        vmovl_u16(vget_low_u16(hi16)),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx + 8),
                    );
                    store_unsigned_i64x4(
                        vmovl_u16(vget_high_u16(hi16)),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx + 12),
                    );
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                if max_safe_4.is_none_or(|limit| prev > limit) {
                    break;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let raw = scalar::decode_uvarint_u64_one(src, &mut pos)?;
                    let scaled = if scale == 1 {
                        raw
                    } else {
                        raw.checked_mul(scale)?
                    };
                    prev = prev.checked_add(i64::try_from(scaled).ok()?)?;
                    *out_ptr.add(out_idx) = prev;
                    out_idx += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                store_unsigned_i64x4(deltas, scale_u32, &mut prev, out_ptr.add(out_idx));
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_uvarint_u64_delta_i64_tail(src, pos, prev, scale, true, &mut out[out_idx..])
    }

    unsafe fn decode_zigzag_delta_i64(
        src: &[u8],
        init_prev: i64,
        out: &mut [i64],
    ) -> Option<usize> {
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        let mut prev = init_prev;
        unsafe {
            let weights = vld1q_u8(MSB_WEIGHTS.as_ptr());
            let m_lo = vdupq_n_u32(0x0000_007f);
            let m_mid = vdupq_n_u32(0x0000_7f00);
            let m_hi = vdupq_n_u32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = vld1q_u8(src_ptr.add(pos));
                let m16 = movemask_msb_16(v, weights);
                if m16 == 0 && out_idx + 16 <= n {
                    let lo16 = vmovl_u8(vget_low_u8(v));
                    let hi16 = vmovl_u8(vget_high_u8(v));
                    store_zigzag_i64x4(
                        vmovl_u16(vget_low_u16(lo16)),
                        &mut prev,
                        out_ptr.add(out_idx),
                    );
                    store_zigzag_i64x4(
                        vmovl_u16(vget_high_u16(lo16)),
                        &mut prev,
                        out_ptr.add(out_idx + 4),
                    );
                    store_zigzag_i64x4(
                        vmovl_u16(vget_low_u16(hi16)),
                        &mut prev,
                        out_ptr.add(out_idx + 8),
                    );
                    store_zigzag_i64x4(
                        vmovl_u16(vget_high_u16(hi16)),
                        &mut prev,
                        out_ptr.add(out_idx + 12),
                    );
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let raw = scalar::decode_uvarint_u64_one(src, &mut pos)?;
                    prev = prev.wrapping_add(scalar::zigzag_decode_u64(raw));
                    *out_ptr.add(out_idx) = prev;
                    out_idx += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                store_zigzag_i64x4(deltas, &mut prev, out_ptr.add(out_idx));
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_uvarint_u64_delta_i64_tail(src, pos, prev, 1, false, &mut out[out_idx..])
    }

    pub(super) unsafe fn decode_uvarint_u64_delta_i64(
        src: &[u8],
        init_prev: i64,
        scale: u64,
        unsigned: bool,
        out: &mut [i64],
    ) -> Option<usize> {
        unsafe {
            if unsigned {
                decode_unsigned_delta_i64(src, init_prev, scale, out)
            } else {
                decode_zigzag_delta_i64(src, init_prev, out)
            }
        }
    }

    pub(super) unsafe fn decode_zigzag_u64_delta_nonzero(
        src: &[u8],
        init_prev: u64,
        out: &mut [u64],
    ) -> Option<usize> {
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        let mut prev = init_prev;
        unsafe {
            let weights = vld1q_u8(MSB_WEIGHTS.as_ptr());
            let m_lo = vdupq_n_u32(0x0000_007f);
            let m_mid = vdupq_n_u32(0x0000_7f00);
            let m_hi = vdupq_n_u32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = vld1q_u8(src_ptr.add(pos));
                let m16 = movemask_msb_16(v, weights);
                if m16 == 0 && out_idx + 16 <= n {
                    let lo16 = vmovl_u8(vget_low_u8(v));
                    let hi16 = vmovl_u8(vget_high_u8(v));
                    if !store_zigzag_u64x4_nonzero(
                        vmovl_u16(vget_low_u16(lo16)),
                        &mut prev,
                        out_ptr.add(out_idx),
                    ) || !store_zigzag_u64x4_nonzero(
                        vmovl_u16(vget_high_u16(lo16)),
                        &mut prev,
                        out_ptr.add(out_idx + 4),
                    ) || !store_zigzag_u64x4_nonzero(
                        vmovl_u16(vget_low_u16(hi16)),
                        &mut prev,
                        out_ptr.add(out_idx + 8),
                    ) || !store_zigzag_u64x4_nonzero(
                        vmovl_u16(vget_high_u16(hi16)),
                        &mut prev,
                        out_ptr.add(out_idx + 12),
                    ) {
                        return None;
                    }
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let raw = scalar::decode_uvarint_u64_one(src, &mut pos)?;
                    prev = prev.wrapping_add(scalar::zigzag_decode_u64(raw).cast_unsigned());
                    if prev == 0 {
                        return None;
                    }
                    *out_ptr.add(out_idx) = prev;
                    out_idx += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                if !store_zigzag_u64x4_nonzero(deltas, &mut prev, out_ptr.add(out_idx)) {
                    return None;
                }
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_zigzag_u64_delta_nonzero_tail(src, pos, prev, &mut out[out_idx..])
    }

    #[inline(always)]
    unsafe fn mask_cmp_i64<const GE: bool>(values: &[i64], threshold: i64) -> u64 {
        const W0: [u64; 2] = [1, 2];
        const W1: [u64; 2] = [4, 8];
        const W2: [u64; 2] = [16, 32];
        const W3: [u64; 2] = [64, 128];

        let n = values.len().min(64);
        let ptr = values.as_ptr();
        let mut out = 0u64;
        let mut i = 0usize;
        unsafe {
            let vthresh = vdupq_n_s64(threshold);
            let w0 = vld1q_u64(W0.as_ptr());
            let w1 = vld1q_u64(W1.as_ptr());
            let w2 = vld1q_u64(W2.as_ptr());
            let w3 = vld1q_u64(W3.as_ptr());
            while i + 8 <= n {
                let (c0, c1, c2, c3) = if GE {
                    (
                        vcgeq_s64(vld1q_s64(ptr.add(i)), vthresh),
                        vcgeq_s64(vld1q_s64(ptr.add(i + 2)), vthresh),
                        vcgeq_s64(vld1q_s64(ptr.add(i + 4)), vthresh),
                        vcgeq_s64(vld1q_s64(ptr.add(i + 6)), vthresh),
                    )
                } else {
                    (
                        vcleq_s64(vld1q_s64(ptr.add(i)), vthresh),
                        vcleq_s64(vld1q_s64(ptr.add(i + 2)), vthresh),
                        vcleq_s64(vld1q_s64(ptr.add(i + 4)), vthresh),
                        vcleq_s64(vld1q_s64(ptr.add(i + 6)), vthresh),
                    )
                };
                let acc = vorrq_u64(
                    vorrq_u64(vandq_u64(c0, w0), vandq_u64(c1, w1)),
                    vorrq_u64(vandq_u64(c2, w2), vandq_u64(c3, w3)),
                );
                out |= vaddvq_u64(acc) << i;
                i += 8;
            }
            while i + 2 <= n {
                let c = if GE {
                    vcgeq_s64(vld1q_s64(ptr.add(i)), vthresh)
                } else {
                    vcleq_s64(vld1q_s64(ptr.add(i)), vthresh)
                };
                out |= vaddvq_u64(vandq_u64(c, w0)) << i;
                i += 2;
            }
            if i < n {
                let v = *ptr.add(i);
                let ok = if GE { v >= threshold } else { v <= threshold };
                if ok {
                    out |= 1u64 << i;
                }
            }
        }
        out
    }

    pub(super) unsafe fn mask_ge_i64(values: &[i64], threshold: i64) -> u64 {
        unsafe { mask_cmp_i64::<true>(values, threshold) }
    }

    pub(super) unsafe fn mask_le_i64(values: &[i64], threshold: i64) -> u64 {
        unsafe { mask_cmp_i64::<false>(values, threshold) }
    }

    pub(super) unsafe fn probe_u64_mask_128(words: &[u64], mask: u64) -> u128 {
        const W0: [u64; 2] = [1, 2];
        const W1: [u64; 2] = [4, 8];
        const W2: [u64; 2] = [16, 32];
        const W3: [u64; 2] = [64, 128];

        let n = words.len().min(128);
        let ptr = words.as_ptr();
        let mut out = 0u128;
        let mut i = 0usize;
        unsafe {
            let vmask = vdupq_n_u64(mask);
            let w0 = vld1q_u64(W0.as_ptr());
            let w1 = vld1q_u64(W1.as_ptr());
            let w2 = vld1q_u64(W2.as_ptr());
            let w3 = vld1q_u64(W3.as_ptr());
            while i + 8 <= n {
                let e0 = vceqq_u64(vandq_u64(vld1q_u64(ptr.add(i)), vmask), vmask);
                let e1 = vceqq_u64(vandq_u64(vld1q_u64(ptr.add(i + 2)), vmask), vmask);
                let e2 = vceqq_u64(vandq_u64(vld1q_u64(ptr.add(i + 4)), vmask), vmask);
                let e3 = vceqq_u64(vandq_u64(vld1q_u64(ptr.add(i + 6)), vmask), vmask);
                let acc = vorrq_u64(
                    vorrq_u64(vandq_u64(e0, w0), vandq_u64(e1, w1)),
                    vorrq_u64(vandq_u64(e2, w2), vandq_u64(e3, w3)),
                );
                out |= u128::from(vaddvq_u64(acc)) << i;
                i += 8;
            }
            while i + 2 <= n {
                let e = vceqq_u64(vandq_u64(vld1q_u64(ptr.add(i)), vmask), vmask);
                out |= u128::from(vaddvq_u64(vandq_u64(e, w0))) << i;
                i += 2;
            }
            if i < n && (*ptr.add(i) & mask) == mask {
                out |= 1u128 << i;
            }
        }
        out
    }

    #[inline(always)]
    unsafe fn nibble_mask(cmp: uint8x16_t) -> u64 {
        unsafe {
            let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4);
            vget_lane_u64(vreinterpret_u64_u8(narrowed), 0)
        }
    }

    #[inline(always)]
    unsafe fn check_vec_masked<V>(
        cmp: uint8x16_t,
        base: usize,
        lane_mask: u64,
        verify: &V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let mut bits = unsafe { nibble_mask(cmp) } & lane_mask;
        while bits != 0 {
            let lane = (bits.trailing_zeros() as usize) >> 2;
            bits &= !(0xfu64 << (lane << 2));
            let pos = base + lane;
            if verify(pos) {
                return Some(pos);
            }
        }
        None
    }

    #[inline(always)]
    unsafe fn cmp_anchor<const MODE: u8>(
        v: uint8x16_t,
        lo: uint8x16_t,
        hi_or_mask: uint8x16_t,
    ) -> uint8x16_t {
        unsafe {
            match MODE {
                MODE_EXACT => vceqq_u8(v, lo),
                MODE_MASK1 => vceqq_u8(vorrq_u8(v, hi_or_mask), lo),
                _ => vorrq_u8(vceqq_u8(v, lo), vceqq_u8(v, hi_or_mask)),
            }
        }
    }

    #[inline(always)]
    unsafe fn find_single<const MODE0: u8, V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: &V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len();
        let ptr = haystack.as_ptr();
        unsafe {
            let lo0 = vdupq_n_u8(finder.a0.lo);
            let hm0 = vdupq_n_u8(finder.a0.hi_or_mask());
            let mut i = 0usize;
            while i + 64 <= search_len {
                let h0 = cmp_anchor::<MODE0>(vld1q_u8(ptr.add(i)), lo0, hm0);
                let h1 = cmp_anchor::<MODE0>(vld1q_u8(ptr.add(i + 16)), lo0, hm0);
                let h2 = cmp_anchor::<MODE0>(vld1q_u8(ptr.add(i + 32)), lo0, hm0);
                let h3 = cmp_anchor::<MODE0>(vld1q_u8(ptr.add(i + 48)), lo0, hm0);
                let any = vorrq_u8(vorrq_u8(h0, h1), vorrq_u8(h2, h3));
                if vmaxvq_u8(any) != 0 {
                    if let Some(p) = check_vec_masked(h0, i, u64::MAX, verify) {
                        return Some(p);
                    }
                    if let Some(p) = check_vec_masked(h1, i + 16, u64::MAX, verify) {
                        return Some(p);
                    }
                    if let Some(p) = check_vec_masked(h2, i + 32, u64::MAX, verify) {
                        return Some(p);
                    }
                    if let Some(p) = check_vec_masked(h3, i + 48, u64::MAX, verify) {
                        return Some(p);
                    }
                }
                i += 64;
            }
            while i + 16 <= search_len {
                let h = cmp_anchor::<MODE0>(vld1q_u8(ptr.add(i)), lo0, hm0);
                if vmaxvq_u8(h) != 0
                    && let Some(p) = check_vec_masked(h, i, u64::MAX, verify)
                {
                    return Some(p);
                }
                i += 16;
            }
            if i < search_len {
                let tail_base = search_len - 16;
                let skip = i - tail_base;
                let h = cmp_anchor::<MODE0>(vld1q_u8(ptr.add(tail_base)), lo0, hm0);
                if vmaxvq_u8(h) != 0 {
                    let lane_mask = u64::MAX << (skip << 2);
                    if let Some(p) = check_vec_masked(h, tail_base, lane_mask, verify) {
                        return Some(p);
                    }
                }
            }
            None
        }
    }

    #[derive(Clone, Copy)]
    struct PairVecs {
        off0: usize,
        off1: usize,
        lo0: uint8x16_t,
        hm0: uint8x16_t,
        lo1: uint8x16_t,
        hm1: uint8x16_t,
    }

    #[inline(always)]
    unsafe fn match_16_pair<const MODE0: u8, const MODE1: u8>(
        ptr: *const u8,
        base: usize,
        vecs: PairVecs,
    ) -> uint8x16_t {
        unsafe {
            let v0 = vld1q_u8(ptr.add(base + vecs.off0));
            let v1 = vld1q_u8(ptr.add(base + vecs.off1));
            let c0 = cmp_anchor::<MODE0>(v0, vecs.lo0, vecs.hm0);
            let c1 = cmp_anchor::<MODE1>(v1, vecs.lo1, vecs.hm1);
            vandq_u8(c0, c1)
        }
    }

    #[inline(always)]
    unsafe fn find_pair<const MODE0: u8, const MODE1: u8, V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: &V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len() - finder.nlen + 1;
        let ptr = haystack.as_ptr();
        unsafe {
            let vecs = PairVecs {
                off0: finder.off0,
                off1: finder.off1,
                lo0: vdupq_n_u8(finder.a0.lo),
                hm0: vdupq_n_u8(finder.a0.hi_or_mask()),
                lo1: vdupq_n_u8(finder.a1.lo),
                hm1: vdupq_n_u8(finder.a1.hi_or_mask()),
            };
            let mut i = 0usize;
            while i + 64 <= search_len {
                let h0 = match_16_pair::<MODE0, MODE1>(ptr, i, vecs);
                let h1 = match_16_pair::<MODE0, MODE1>(ptr, i + 16, vecs);
                let h2 = match_16_pair::<MODE0, MODE1>(ptr, i + 32, vecs);
                let h3 = match_16_pair::<MODE0, MODE1>(ptr, i + 48, vecs);
                let any = vorrq_u8(vorrq_u8(h0, h1), vorrq_u8(h2, h3));
                if vmaxvq_u8(any) != 0 {
                    if let Some(p) = check_vec_masked(h0, i, u64::MAX, verify) {
                        return Some(p);
                    }
                    if let Some(p) = check_vec_masked(h1, i + 16, u64::MAX, verify) {
                        return Some(p);
                    }
                    if let Some(p) = check_vec_masked(h2, i + 32, u64::MAX, verify) {
                        return Some(p);
                    }
                    if let Some(p) = check_vec_masked(h3, i + 48, u64::MAX, verify) {
                        return Some(p);
                    }
                }
                i += 64;
            }
            while i + 16 <= search_len {
                let h = match_16_pair::<MODE0, MODE1>(ptr, i, vecs);
                if vmaxvq_u8(h) != 0
                    && let Some(p) = check_vec_masked(h, i, u64::MAX, verify)
                {
                    return Some(p);
                }
                i += 16;
            }
            if i < search_len {
                let tail_base = search_len - 16;
                let skip = i - tail_base;
                let h = match_16_pair::<MODE0, MODE1>(ptr, tail_base, vecs);
                if vmaxvq_u8(h) != 0 {
                    let lane_mask = u64::MAX << (skip << 2);
                    if let Some(p) = check_vec_masked(h, tail_base, lane_mask, verify) {
                        return Some(p);
                    }
                }
            }
            None
        }
    }

    pub(super) unsafe fn find_with_verifier<V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len() - finder.nlen + 1;
        if search_len < 16 {
            return scalar::find_with_verifier(finder, haystack, verify);
        }
        unsafe {
            if finder.nlen == 1 {
                return match finder.a0.mode {
                    MODE_EXACT => find_single::<MODE_EXACT, _>(finder, haystack, &verify),
                    MODE_MASK1 => find_single::<MODE_MASK1, _>(finder, haystack, &verify),
                    _ => find_single::<MODE_DUAL, _>(finder, haystack, &verify),
                };
            }
            match (finder.a0.mode, finder.a1.mode) {
                (MODE_EXACT, MODE_EXACT) => {
                    find_pair::<MODE_EXACT, MODE_EXACT, _>(finder, haystack, &verify)
                }
                (MODE_EXACT, MODE_MASK1) => {
                    find_pair::<MODE_EXACT, MODE_MASK1, _>(finder, haystack, &verify)
                }
                (MODE_EXACT, _) => find_pair::<MODE_EXACT, MODE_DUAL, _>(finder, haystack, &verify),
                (MODE_MASK1, MODE_EXACT) => {
                    find_pair::<MODE_MASK1, MODE_EXACT, _>(finder, haystack, &verify)
                }
                (MODE_MASK1, MODE_MASK1) => {
                    find_pair::<MODE_MASK1, MODE_MASK1, _>(finder, haystack, &verify)
                }
                (MODE_MASK1, _) => find_pair::<MODE_MASK1, MODE_DUAL, _>(finder, haystack, &verify),
                (_, MODE_EXACT) => find_pair::<MODE_DUAL, MODE_EXACT, _>(finder, haystack, &verify),
                (_, MODE_MASK1) => find_pair::<MODE_DUAL, MODE_MASK1, _>(finder, haystack, &verify),
                _ => find_pair::<MODE_DUAL, MODE_DUAL, _>(finder, haystack, &verify),
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(clippy::cast_ptr_alignment)]
mod avx2 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_add_epi32, _mm_and_si128, _mm_extract_epi32, _mm_extract_epi64,
        _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi32, _mm_setzero_si128,
        _mm_shuffle_epi8, _mm_slli_si128, _mm_srli_epi32, _mm_srli_si128, _mm_storeu_si128,
        _mm_sub_epi32, _mm_xor_si128, _mm256_add_epi64, _mm256_and_si256, _mm256_castsi256_pd,
        _mm256_cmpeq_epi8, _mm256_cmpeq_epi64, _mm256_cmpgt_epi64, _mm256_cvtepi32_epi64,
        _mm256_cvtepu8_epi32, _mm256_cvtepu32_epi64, _mm256_extracti128_si256, _mm256_loadu_si256,
        _mm256_movemask_epi8, _mm256_movemask_pd, _mm256_mul_epu32, _mm256_or_si256,
        _mm256_set1_epi8, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_storeu_si256,
    };

    use super::{
        ByteFinder, MAX_4_LANE_VBYTE_SUM, MAX_16_ASCII_VBYTE_SUM, META_123, MODE_DUAL, MODE_EXACT,
        MODE_MASK1, SHUF_123, scalar,
    };

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn unpack_vbyte_4(
        v: __m128i,
        shuf_idx: usize,
        m_lo: __m128i,
        m_mid: __m128i,
        m_hi: __m128i,
    ) -> __m128i {
        unsafe {
            let shuf = _mm_loadu_si128(SHUF_123[shuf_idx].as_ptr().cast::<__m128i>());
            let lanes = _mm_shuffle_epi8(v, shuf);
            let lo = _mm_and_si128(lanes, m_lo);
            let mid = _mm_srli_epi32::<1>(_mm_and_si128(lanes, m_mid));
            let hi = _mm_srli_epi32::<2>(_mm_and_si128(lanes, m_hi));
            _mm_or_si128(_mm_or_si128(lo, mid), hi)
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn prefix_sum_epi32(v: __m128i) -> __m128i {
        let s1 = _mm_add_epi32(v, _mm_slli_si128::<4>(v));
        _mm_add_epi32(s1, _mm_slli_si128::<8>(s1))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn zigzag_epi32(v: __m128i) -> __m128i {
        let half = _mm_srli_epi32::<1>(v);
        let lsb = _mm_and_si128(v, _mm_set1_epi32(1));
        let sign = _mm_sub_epi32(_mm_setzero_si128(), lsb);
        _mm_xor_si128(half, sign)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn store_delta_u32x4(deltas: __m128i, prev: &mut u32, dst: *mut u32) {
        unsafe {
            let psum = prefix_sum_epi32(deltas);
            let res = _mm_add_epi32(psum, _mm_set1_epi32((*prev).cast_signed()));
            _mm_storeu_si128(dst.cast::<__m128i>(), res);
            *prev = _mm_extract_epi32::<3>(res).cast_unsigned();
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn store_unsigned_i64x4(deltas: __m128i, scale_u32: u32, prev: &mut i64, dst: *mut i64) {
        unsafe {
            let psum = prefix_sum_epi32(deltas);
            let wide = _mm256_cvtepu32_epi64(psum);
            let scaled = if scale_u32 == 1 {
                wide
            } else {
                _mm256_mul_epu32(wide, _mm256_set1_epi64x(i64::from(scale_u32)))
            };
            let res = _mm256_add_epi64(_mm256_set1_epi64x(*prev), scaled);
            _mm256_storeu_si256(dst.cast::<__m256i>(), res);
            *prev = _mm_extract_epi64::<1>(_mm256_extracti128_si256::<1>(res));
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn store_zigzag_i64x4(deltas: __m128i, prev: &mut i64, dst: *mut i64) {
        unsafe {
            let psum = prefix_sum_epi32(zigzag_epi32(deltas));
            let wide = _mm256_cvtepi32_epi64(psum);
            let res = _mm256_add_epi64(_mm256_set1_epi64x(*prev), wide);
            _mm256_storeu_si256(dst.cast::<__m256i>(), res);
            *prev = _mm_extract_epi64::<1>(_mm256_extracti128_si256::<1>(res));
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn store_zigzag_u64x4_nonzero(deltas: __m128i, prev: &mut u64, dst: *mut u64) -> bool {
        unsafe {
            let psum = prefix_sum_epi32(zigzag_epi32(deltas));
            let wide = _mm256_cvtepi32_epi64(psum);
            let res = _mm256_add_epi64(_mm256_set1_epi64x((*prev).cast_signed()), wide);
            let eq = _mm256_cmpeq_epi64(res, _mm256_setzero_si256());
            if _mm256_movemask_pd(_mm256_castsi256_pd(eq)) != 0 {
                return false;
            }
            _mm256_storeu_si256(dst.cast::<__m256i>(), res);
            *prev = _mm_extract_epi64::<1>(_mm256_extracti128_si256::<1>(res)).cast_unsigned();
            true
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn decode_uvarint_u32_slice(src: &[u8], out: &mut [u32]) -> Option<usize> {
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        unsafe {
            let m_lo = _mm_set1_epi32(0x0000_007f);
            let m_mid = _mm_set1_epi32(0x0000_7f00);
            let m_hi = _mm_set1_epi32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = _mm_loadu_si128(src_ptr.add(pos).cast::<__m128i>());
                let m16 = _mm_movemask_epi8(v).cast_unsigned() as u16;
                if m16 == 0 && out_idx + 16 <= n {
                    let lo8 = _mm256_cvtepu8_epi32(v);
                    let hi8 = _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(v));
                    _mm256_storeu_si256(out_ptr.add(out_idx).cast::<__m256i>(), lo8);
                    _mm256_storeu_si256(out_ptr.add(out_idx + 8).cast::<__m256i>(), hi8);
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    *out_ptr.add(out_idx) = scalar::decode_uvarint_u32_one(src, &mut pos)?;
                    out_idx += 1;
                    continue;
                }
                let vals = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                _mm_storeu_si128(out_ptr.add(out_idx).cast::<__m128i>(), vals);
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_uvarint_u32_tail(src, pos, &mut out[out_idx..])
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn decode_delta_u32_all(src: &[u8], out: &mut Vec<u32>) -> bool {
        let src_len = src.len();
        let src_ptr = src.as_ptr();
        let mut pos = 0usize;
        let mut prev = 0u32;
        let mut buf = [0u32; 128];
        let mut buf_len = 0usize;
        let max_safe_4 = u32::MAX - MAX_4_LANE_VBYTE_SUM as u32;
        let max_safe_16 = u32::MAX - MAX_16_ASCII_VBYTE_SUM as u32;
        out.reserve((src_len / 2).min(4096));
        unsafe {
            let m_lo = _mm_set1_epi32(0x0000_007f);
            let m_mid = _mm_set1_epi32(0x0000_7f00);
            let m_hi = _mm_set1_epi32(0x007f_0000);
            let buf_ptr = buf.as_mut_ptr();
            while pos + 16 <= src_len {
                if buf_len > 112 {
                    out.extend_from_slice(&buf[..buf_len]);
                    buf_len = 0;
                }
                let v = _mm_loadu_si128(src_ptr.add(pos).cast::<__m128i>());
                let m16 = _mm_movemask_epi8(v).cast_unsigned() as u16;
                if m16 == 0 {
                    if prev > max_safe_16 {
                        break;
                    }
                    let lo8 = _mm256_cvtepu8_epi32(v);
                    let hi8 = _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(v));
                    store_delta_u32x4(
                        _mm256_extracti128_si256::<0>(lo8),
                        &mut prev,
                        buf_ptr.add(buf_len),
                    );
                    store_delta_u32x4(
                        _mm256_extracti128_si256::<1>(lo8),
                        &mut prev,
                        buf_ptr.add(buf_len + 4),
                    );
                    store_delta_u32x4(
                        _mm256_extracti128_si256::<0>(hi8),
                        &mut prev,
                        buf_ptr.add(buf_len + 8),
                    );
                    store_delta_u32x4(
                        _mm256_extracti128_si256::<1>(hi8),
                        &mut prev,
                        buf_ptr.add(buf_len + 12),
                    );
                    buf_len += 16;
                    pos += 16;
                    continue;
                }
                if prev > max_safe_4 {
                    break;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let Some(delta) = scalar::decode_uvarint_u32_one(src, &mut pos) else {
                        return false;
                    };
                    let Some(next) = prev.checked_add(delta) else {
                        return false;
                    };
                    prev = next;
                    buf[buf_len] = prev;
                    buf_len += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                store_delta_u32x4(deltas, &mut prev, buf_ptr.add(buf_len));
                buf_len += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        if buf_len > 0 {
            out.extend_from_slice(&buf[..buf_len]);
        }
        scalar::decode_delta_u32_tail(src, pos, prev, out)
    }

    #[target_feature(enable = "avx2")]
    unsafe fn decode_unsigned_delta_i64(
        src: &[u8],
        init_prev: i64,
        scale: u64,
        out: &mut [i64],
    ) -> Option<usize> {
        let Some(scale_u32) = u32::try_from(scale).ok() else {
            return scalar::decode_uvarint_u64_delta_i64_tail(src, 0, init_prev, scale, true, out);
        };
        let max_safe_4 = MAX_4_LANE_VBYTE_SUM
            .checked_mul(scale)
            .and_then(|v| i64::try_from(v).ok())
            .map(|v| i64::MAX - v);
        let max_safe_16 = MAX_16_ASCII_VBYTE_SUM
            .checked_mul(scale)
            .and_then(|v| i64::try_from(v).ok())
            .map(|v| i64::MAX - v);
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        let mut prev = init_prev;
        unsafe {
            let m_lo = _mm_set1_epi32(0x0000_007f);
            let m_mid = _mm_set1_epi32(0x0000_7f00);
            let m_hi = _mm_set1_epi32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = _mm_loadu_si128(src_ptr.add(pos).cast::<__m128i>());
                let m16 = _mm_movemask_epi8(v).cast_unsigned() as u16;
                if m16 == 0 && out_idx + 16 <= n {
                    let Some(limit) = max_safe_16 else {
                        break;
                    };
                    if prev > limit {
                        break;
                    }
                    let lo8 = _mm256_cvtepu8_epi32(v);
                    let hi8 = _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(v));
                    store_unsigned_i64x4(
                        _mm256_extracti128_si256::<0>(lo8),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx),
                    );
                    store_unsigned_i64x4(
                        _mm256_extracti128_si256::<1>(lo8),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx + 4),
                    );
                    store_unsigned_i64x4(
                        _mm256_extracti128_si256::<0>(hi8),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx + 8),
                    );
                    store_unsigned_i64x4(
                        _mm256_extracti128_si256::<1>(hi8),
                        scale_u32,
                        &mut prev,
                        out_ptr.add(out_idx + 12),
                    );
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                if max_safe_4.is_none_or(|limit| prev > limit) {
                    break;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let raw = scalar::decode_uvarint_u64_one(src, &mut pos)?;
                    let scaled = if scale == 1 {
                        raw
                    } else {
                        raw.checked_mul(scale)?
                    };
                    prev = prev.checked_add(i64::try_from(scaled).ok()?)?;
                    *out_ptr.add(out_idx) = prev;
                    out_idx += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                store_unsigned_i64x4(deltas, scale_u32, &mut prev, out_ptr.add(out_idx));
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_uvarint_u64_delta_i64_tail(src, pos, prev, scale, true, &mut out[out_idx..])
    }

    #[target_feature(enable = "avx2")]
    unsafe fn decode_zigzag_delta_i64(
        src: &[u8],
        init_prev: i64,
        out: &mut [i64],
    ) -> Option<usize> {
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        let mut prev = init_prev;
        unsafe {
            let m_lo = _mm_set1_epi32(0x0000_007f);
            let m_mid = _mm_set1_epi32(0x0000_7f00);
            let m_hi = _mm_set1_epi32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = _mm_loadu_si128(src_ptr.add(pos).cast::<__m128i>());
                let m16 = _mm_movemask_epi8(v).cast_unsigned() as u16;
                if m16 == 0 && out_idx + 16 <= n {
                    let lo8 = _mm256_cvtepu8_epi32(v);
                    let hi8 = _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(v));
                    store_zigzag_i64x4(
                        _mm256_extracti128_si256::<0>(lo8),
                        &mut prev,
                        out_ptr.add(out_idx),
                    );
                    store_zigzag_i64x4(
                        _mm256_extracti128_si256::<1>(lo8),
                        &mut prev,
                        out_ptr.add(out_idx + 4),
                    );
                    store_zigzag_i64x4(
                        _mm256_extracti128_si256::<0>(hi8),
                        &mut prev,
                        out_ptr.add(out_idx + 8),
                    );
                    store_zigzag_i64x4(
                        _mm256_extracti128_si256::<1>(hi8),
                        &mut prev,
                        out_ptr.add(out_idx + 12),
                    );
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let raw = scalar::decode_uvarint_u64_one(src, &mut pos)?;
                    prev = prev.wrapping_add(scalar::zigzag_decode_u64(raw));
                    *out_ptr.add(out_idx) = prev;
                    out_idx += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                store_zigzag_i64x4(deltas, &mut prev, out_ptr.add(out_idx));
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_uvarint_u64_delta_i64_tail(src, pos, prev, 1, false, &mut out[out_idx..])
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn decode_uvarint_u64_delta_i64(
        src: &[u8],
        init_prev: i64,
        scale: u64,
        unsigned: bool,
        out: &mut [i64],
    ) -> Option<usize> {
        unsafe {
            if unsigned {
                decode_unsigned_delta_i64(src, init_prev, scale, out)
            } else {
                decode_zigzag_delta_i64(src, init_prev, out)
            }
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn decode_zigzag_u64_delta_nonzero(
        src: &[u8],
        init_prev: u64,
        out: &mut [u64],
    ) -> Option<usize> {
        let src_len = src.len();
        let n = out.len();
        let src_ptr = src.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut pos = 0usize;
        let mut out_idx = 0usize;
        let mut prev = init_prev;
        unsafe {
            let m_lo = _mm_set1_epi32(0x0000_007f);
            let m_mid = _mm_set1_epi32(0x0000_7f00);
            let m_hi = _mm_set1_epi32(0x007f_0000);
            while pos + 16 <= src_len && out_idx + 4 <= n {
                let v = _mm_loadu_si128(src_ptr.add(pos).cast::<__m128i>());
                let m16 = _mm_movemask_epi8(v).cast_unsigned() as u16;
                if m16 == 0 && out_idx + 16 <= n {
                    let lo8 = _mm256_cvtepu8_epi32(v);
                    let hi8 = _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(v));
                    if !store_zigzag_u64x4_nonzero(
                        _mm256_extracti128_si256::<0>(lo8),
                        &mut prev,
                        out_ptr.add(out_idx),
                    ) || !store_zigzag_u64x4_nonzero(
                        _mm256_extracti128_si256::<1>(lo8),
                        &mut prev,
                        out_ptr.add(out_idx + 4),
                    ) || !store_zigzag_u64x4_nonzero(
                        _mm256_extracti128_si256::<0>(hi8),
                        &mut prev,
                        out_ptr.add(out_idx + 8),
                    ) || !store_zigzag_u64x4_nonzero(
                        _mm256_extracti128_si256::<1>(hi8),
                        &mut prev,
                        out_ptr.add(out_idx + 12),
                    ) {
                        return None;
                    }
                    pos += 16;
                    out_idx += 16;
                    continue;
                }
                let idx = usize::from(m16 & 0x0fff);
                let meta = META_123[idx];
                if meta == 0 {
                    let raw = scalar::decode_uvarint_u64_one(src, &mut pos)?;
                    prev = prev.wrapping_add(scalar::zigzag_decode_u64(raw).cast_unsigned());
                    if prev == 0 {
                        return None;
                    }
                    *out_ptr.add(out_idx) = prev;
                    out_idx += 1;
                    continue;
                }
                let deltas = unpack_vbyte_4(v, idx, m_lo, m_mid, m_hi);
                if !store_zigzag_u64x4_nonzero(deltas, &mut prev, out_ptr.add(out_idx)) {
                    return None;
                }
                out_idx += usize::from(meta >> 4);
                pos += usize::from(meta & 0x0f);
            }
        }
        scalar::decode_zigzag_u64_delta_nonzero_tail(src, pos, prev, &mut out[out_idx..])
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn mask_cmp_i64<const GE: bool>(values: &[i64], threshold: i64) -> u64 {
        let n = values.len().min(64);
        let ptr = values.as_ptr();
        let mut out = 0u64;
        let mut i = 0usize;
        unsafe {
            let vthresh = _mm256_set1_epi64x(threshold);
            while i + 16 <= n {
                let v0 = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let v1 = _mm256_loadu_si256(ptr.add(i + 4).cast::<__m256i>());
                let v2 = _mm256_loadu_si256(ptr.add(i + 8).cast::<__m256i>());
                let v3 = _mm256_loadu_si256(ptr.add(i + 12).cast::<__m256i>());
                let (g0, g1, g2, g3) = if GE {
                    (
                        _mm256_cmpgt_epi64(vthresh, v0),
                        _mm256_cmpgt_epi64(vthresh, v1),
                        _mm256_cmpgt_epi64(vthresh, v2),
                        _mm256_cmpgt_epi64(vthresh, v3),
                    )
                } else {
                    (
                        _mm256_cmpgt_epi64(v0, vthresh),
                        _mm256_cmpgt_epi64(v1, vthresh),
                        _mm256_cmpgt_epi64(v2, vthresh),
                        _mm256_cmpgt_epi64(v3, vthresh),
                    )
                };
                let m0 = (!_mm256_movemask_pd(_mm256_castsi256_pd(g0)).cast_unsigned()) & 0xf;
                let m1 = (!_mm256_movemask_pd(_mm256_castsi256_pd(g1)).cast_unsigned()) & 0xf;
                let m2 = (!_mm256_movemask_pd(_mm256_castsi256_pd(g2)).cast_unsigned()) & 0xf;
                let m3 = (!_mm256_movemask_pd(_mm256_castsi256_pd(g3)).cast_unsigned()) & 0xf;
                out |= u64::from(m0 | (m1 << 4) | (m2 << 8) | (m3 << 12)) << i;
                i += 16;
            }
            while i + 4 <= n {
                let vec = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let cmp = if GE {
                    _mm256_cmpgt_epi64(vthresh, vec)
                } else {
                    _mm256_cmpgt_epi64(vec, vthresh)
                };
                let bits = (!_mm256_movemask_pd(_mm256_castsi256_pd(cmp)).cast_unsigned()) & 0xf;
                out |= u64::from(bits) << i;
                i += 4;
            }
            while i < n {
                let val = *ptr.add(i);
                let ok = if GE {
                    val >= threshold
                } else {
                    val <= threshold
                };
                if ok {
                    out |= 1u64 << i;
                }
                i += 1;
            }
        }
        out
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn mask_ge_i64(values: &[i64], threshold: i64) -> u64 {
        unsafe { mask_cmp_i64::<true>(values, threshold) }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn mask_le_i64(values: &[i64], threshold: i64) -> u64 {
        unsafe { mask_cmp_i64::<false>(values, threshold) }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn probe_u64_mask_128(words: &[u64], mask: u64) -> u128 {
        let n = words.len().min(128);
        let ptr = words.as_ptr();
        let mut out = 0u128;
        let mut i = 0usize;
        unsafe {
            let vmask = _mm256_set1_epi64x(mask.cast_signed());
            while i + 16 <= n {
                let e0 = _mm256_cmpeq_epi64(
                    _mm256_and_si256(_mm256_loadu_si256(ptr.add(i).cast::<__m256i>()), vmask),
                    vmask,
                );
                let e1 = _mm256_cmpeq_epi64(
                    _mm256_and_si256(_mm256_loadu_si256(ptr.add(i + 4).cast::<__m256i>()), vmask),
                    vmask,
                );
                let e2 = _mm256_cmpeq_epi64(
                    _mm256_and_si256(_mm256_loadu_si256(ptr.add(i + 8).cast::<__m256i>()), vmask),
                    vmask,
                );
                let e3 = _mm256_cmpeq_epi64(
                    _mm256_and_si256(_mm256_loadu_si256(ptr.add(i + 12).cast::<__m256i>()), vmask),
                    vmask,
                );
                let m0 = _mm256_movemask_pd(_mm256_castsi256_pd(e0)).cast_unsigned();
                let m1 = _mm256_movemask_pd(_mm256_castsi256_pd(e1)).cast_unsigned();
                let m2 = _mm256_movemask_pd(_mm256_castsi256_pd(e2)).cast_unsigned();
                let m3 = _mm256_movemask_pd(_mm256_castsi256_pd(e3)).cast_unsigned();
                let chunk = u128::from(m0 | (m1 << 4) | (m2 << 8) | (m3 << 12));
                out |= chunk << i;
                i += 16;
            }
            while i + 4 <= n {
                let eq = _mm256_cmpeq_epi64(
                    _mm256_and_si256(_mm256_loadu_si256(ptr.add(i).cast::<__m256i>()), vmask),
                    vmask,
                );
                let m = _mm256_movemask_pd(_mm256_castsi256_pd(eq)).cast_unsigned();
                out |= u128::from(m) << i;
                i += 4;
            }
            while i < n {
                if (*ptr.add(i) & mask) == mask {
                    out |= 1u128 << i;
                }
                i += 1;
            }
        }
        out
    }

    #[inline(always)]
    fn check_mask<V>(mut mask: u32, base: usize, verify: &V) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let pos = base + lane;
            if verify(pos) {
                return Some(pos);
            }
        }
        None
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn cmp_anchor<const MODE: u8>(v: __m256i, lo: __m256i, hi_or_mask: __m256i) -> __m256i {
        match MODE {
            MODE_EXACT => _mm256_cmpeq_epi8(v, lo),
            MODE_MASK1 => _mm256_cmpeq_epi8(_mm256_or_si256(v, hi_or_mask), lo),
            _ => _mm256_or_si256(_mm256_cmpeq_epi8(v, lo), _mm256_cmpeq_epi8(v, hi_or_mask)),
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn find_single<const MODE0: u8, V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: &V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len();
        let ptr = haystack.as_ptr();
        unsafe {
            let lo0 = _mm256_set1_epi8(finder.a0.lo.cast_signed());
            let hm0 = _mm256_set1_epi8(finder.a0.hi_or_mask().cast_signed());
            let mut i = 0usize;
            while i + 64 <= search_len {
                let a0 = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let a1 = _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>());
                let h0 = cmp_anchor::<MODE0>(a0, lo0, hm0);
                let h1 = cmp_anchor::<MODE0>(a1, lo0, hm0);
                if _mm256_movemask_epi8(_mm256_or_si256(h0, h1)) != 0 {
                    let m0 = _mm256_movemask_epi8(h0).cast_unsigned();
                    if let Some(p) = check_mask(m0, i, verify) {
                        return Some(p);
                    }
                    let m1 = _mm256_movemask_epi8(h1).cast_unsigned();
                    if let Some(p) = check_mask(m1, i + 32, verify) {
                        return Some(p);
                    }
                }
                i += 64;
            }
            while i + 32 <= search_len {
                let a = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let h = cmp_anchor::<MODE0>(a, lo0, hm0);
                let mbits = _mm256_movemask_epi8(h).cast_unsigned();
                if mbits != 0
                    && let Some(p) = check_mask(mbits, i, verify)
                {
                    return Some(p);
                }
                i += 32;
            }
            if i < search_len {
                let tail_base = search_len - 32;
                let skip = i - tail_base;
                let a = _mm256_loadu_si256(ptr.add(tail_base).cast::<__m256i>());
                let h = cmp_anchor::<MODE0>(a, lo0, hm0);
                let mbits = _mm256_movemask_epi8(h).cast_unsigned() & (u32::MAX << skip);
                if mbits != 0
                    && let Some(p) = check_mask(mbits, tail_base, verify)
                {
                    return Some(p);
                }
            }
            None
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn find_pair<const MODE0: u8, const MODE1: u8, V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: &V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len() - finder.nlen + 1;
        let ptr = haystack.as_ptr();
        let off0 = finder.off0;
        let off1 = finder.off1;
        unsafe {
            let lo0 = _mm256_set1_epi8(finder.a0.lo.cast_signed());
            let hm0 = _mm256_set1_epi8(finder.a0.hi_or_mask().cast_signed());
            let lo1 = _mm256_set1_epi8(finder.a1.lo.cast_signed());
            let hm1 = _mm256_set1_epi8(finder.a1.hi_or_mask().cast_signed());
            let mut i = 0usize;
            while i + 64 <= search_len {
                let v0a = _mm256_loadu_si256(ptr.add(i + off0).cast::<__m256i>());
                let v1a = _mm256_loadu_si256(ptr.add(i + off1).cast::<__m256i>());
                let v0b = _mm256_loadu_si256(ptr.add(i + 32 + off0).cast::<__m256i>());
                let v1b = _mm256_loadu_si256(ptr.add(i + 32 + off1).cast::<__m256i>());
                let h0 = _mm256_and_si256(
                    cmp_anchor::<MODE0>(v0a, lo0, hm0),
                    cmp_anchor::<MODE1>(v1a, lo1, hm1),
                );
                let h1 = _mm256_and_si256(
                    cmp_anchor::<MODE0>(v0b, lo0, hm0),
                    cmp_anchor::<MODE1>(v1b, lo1, hm1),
                );
                if _mm256_movemask_epi8(_mm256_or_si256(h0, h1)) != 0 {
                    let m0 = _mm256_movemask_epi8(h0).cast_unsigned();
                    if let Some(p) = check_mask(m0, i, verify) {
                        return Some(p);
                    }
                    let m1 = _mm256_movemask_epi8(h1).cast_unsigned();
                    if let Some(p) = check_mask(m1, i + 32, verify) {
                        return Some(p);
                    }
                }
                i += 64;
            }
            while i + 32 <= search_len {
                let v0 = _mm256_loadu_si256(ptr.add(i + off0).cast::<__m256i>());
                let v1 = _mm256_loadu_si256(ptr.add(i + off1).cast::<__m256i>());
                let h = _mm256_and_si256(
                    cmp_anchor::<MODE0>(v0, lo0, hm0),
                    cmp_anchor::<MODE1>(v1, lo1, hm1),
                );
                let mbits = _mm256_movemask_epi8(h).cast_unsigned();
                if mbits != 0
                    && let Some(p) = check_mask(mbits, i, verify)
                {
                    return Some(p);
                }
                i += 32;
            }
            if i < search_len {
                let tail_base = search_len - 32;
                let skip = i - tail_base;
                let v0 = _mm256_loadu_si256(ptr.add(tail_base + off0).cast::<__m256i>());
                let v1 = _mm256_loadu_si256(ptr.add(tail_base + off1).cast::<__m256i>());
                let h = _mm256_and_si256(
                    cmp_anchor::<MODE0>(v0, lo0, hm0),
                    cmp_anchor::<MODE1>(v1, lo1, hm1),
                );
                let mbits = _mm256_movemask_epi8(h).cast_unsigned() & (u32::MAX << skip);
                if mbits != 0
                    && let Some(p) = check_mask(mbits, tail_base, verify)
                {
                    return Some(p);
                }
            }
            None
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn find_with_verifier<V>(
        finder: ByteFinder,
        haystack: &[u8],
        verify: V,
    ) -> Option<usize>
    where
        V: Fn(usize) -> bool,
    {
        let search_len = haystack.len() - finder.nlen + 1;
        if search_len < 32 {
            return scalar::find_with_verifier(finder, haystack, verify);
        }
        unsafe {
            if finder.nlen == 1 {
                return match finder.a0.mode {
                    MODE_EXACT => find_single::<MODE_EXACT, _>(finder, haystack, &verify),
                    MODE_MASK1 => find_single::<MODE_MASK1, _>(finder, haystack, &verify),
                    _ => find_single::<MODE_DUAL, _>(finder, haystack, &verify),
                };
            }
            match (finder.a0.mode, finder.a1.mode) {
                (MODE_EXACT, MODE_EXACT) => {
                    find_pair::<MODE_EXACT, MODE_EXACT, _>(finder, haystack, &verify)
                }
                (MODE_EXACT, MODE_MASK1) => {
                    find_pair::<MODE_EXACT, MODE_MASK1, _>(finder, haystack, &verify)
                }
                (MODE_EXACT, _) => find_pair::<MODE_EXACT, MODE_DUAL, _>(finder, haystack, &verify),
                (MODE_MASK1, MODE_EXACT) => {
                    find_pair::<MODE_MASK1, MODE_EXACT, _>(finder, haystack, &verify)
                }
                (MODE_MASK1, MODE_MASK1) => {
                    find_pair::<MODE_MASK1, MODE_MASK1, _>(finder, haystack, &verify)
                }
                (MODE_MASK1, _) => find_pair::<MODE_MASK1, MODE_DUAL, _>(finder, haystack, &verify),
                (_, MODE_EXACT) => find_pair::<MODE_DUAL, MODE_EXACT, _>(finder, haystack, &verify),
                (_, MODE_MASK1) => find_pair::<MODE_DUAL, MODE_MASK1, _>(finder, haystack, &verify),
                _ => find_pair::<MODE_DUAL, MODE_DUAL, _>(finder, haystack, &verify),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_FUZZ_SEED: u64 = 0x51a7_9b3c_d4e5_f607;
    const DEFAULT_FUZZ_CASES: usize = 2_500;
    const BOUNDARY_LENS: [usize; 17] = [
        0, 1, 2, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 127, 128, 257, 512,
    ];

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
            (self.next_u64() as usize) % upper
        }

        fn gen_bool(&mut self) -> bool {
            (self.next_u64() & 1) != 0
        }
    }

    fn fuzz_seed() -> u64 {
        std::env::var("ENOLA_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_FUZZ_SEED)
    }

    fn fuzz_cases(default: usize) -> usize {
        std::env::var("ENOLA_FUZZ_CASES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default)
    }

    fn build_dual_spec(text: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut lo = Vec::new();
        let mut hi = Vec::new();
        let mut cp_lens = Vec::new();
        let mut lo_buf = [0u8; 4];
        let mut hi_buf = [0u8; 4];
        for ch in text.chars() {
            let lch = ch.to_lowercase().next().unwrap();
            let uch = lch.to_uppercase().next().unwrap();
            let ls = lch.encode_utf8(&mut lo_buf).as_bytes();
            let hs = uch.encode_utf8(&mut hi_buf).as_bytes();
            assert_eq!(ls.len(), hs.len());
            lo.extend_from_slice(ls);
            hi.extend_from_slice(hs);
            cp_lens.push(ls.len() as u8);
        }
        (lo, hi, cp_lens)
    }

    fn fill_alphabet(rng: &mut SplitMix64, mode: usize, len: usize, out: &mut Vec<u8>) {
        const CASE_EDGES: &[u8] = b"@AZ[\\]^_`az{|}~0123456789";
        const UTF8_CHUNKS: &[&str] = &[
            "привет",
            "ПРИВЕТ",
            "мир",
            "ёж",
            "ЁЖ",
            "яблоко",
            "\u{046f}",
            "αλφα",
            "ΑΛΦΑ",
            "café",
            "CAFÉ",
            "žlutý",
            "ŽLUTÝ",
            "你好",
            "世界",
            "🚀",
            "🤝",
            "AbCd",
            "@[`{",
        ];
        out.clear();
        out.reserve(len);
        match mode {
            0 => {
                for _ in 0..len {
                    out.push(CASE_EDGES[rng.gen_range(CASE_EDGES.len())]);
                }
            }
            1 => {
                let a = CASE_EDGES[rng.gen_range(CASE_EDGES.len())];
                let b = CASE_EDGES[rng.gen_range(CASE_EDGES.len())];
                for _ in 0..len {
                    out.push(if rng.gen_range(5) == 0 { b } else { a });
                }
            }
            2 => {
                while out.len() < len {
                    let chunk = UTF8_CHUNKS[rng.gen_range(UTF8_CHUNKS.len())].as_bytes();
                    let take = chunk.len().min(len - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            3 => {
                for _ in 0..len {
                    out.push((rng.next_u64() & 0xff) as u8);
                }
            }
            _ => {
                for _ in 0..len {
                    out.push((rng.next_u64() % 95) as u8 + 32);
                }
            }
        }
    }

    #[test]
    fn utf8_lead_bytes_are_penalized_below_continuation_bytes() {
        let (lo, hi, _) = build_dual_spec("привет");
        let finder = ByteFinder::dual(&lo, &hi);
        // UTF-8 continuation bytes occupy odd offsets in 2-byte Cyrillic strings.
        assert_eq!(finder.off0 % 2, 1, "expected continuation byte for off0");
        assert_eq!(finder.off1 % 2, 1, "expected continuation byte for off1");
        assert_ne!(finder.off0, finder.off1);
        assert_eq!(finder.a0.mode, MODE_MASK1);
        assert_eq!(finder.a1.mode, MODE_MASK1);

        let cjk = "你好世界".as_bytes();
        let cjk_finder = ByteFinder::exact(cjk);
        assert_ne!(cjk_finder.off0 % 3, 0, "CJK off0 should avoid 3-byte lead");
        assert_ne!(cjk_finder.off1 % 3, 0, "CJK off1 should avoid 3-byte lead");
        assert_eq!(cjk_finder.a0.mode, MODE_EXACT);
        assert_eq!(cjk_finder.a1.mode, MODE_EXACT);

        // `ž` (`c5 be`) vs `Ž` (`c5 bd`) exercises MODE_DUAL on byte 1 (`be ^ bd = 3`, 2 bits).
        let (zlo, zhi, zlens) = build_dual_spec("ž");
        let zfinder = ByteFinder::dual(&zlo, &zhi);
        assert_eq!(zfinder.off0, 1);
        assert_eq!(zfinder.a0.mode, MODE_DUAL);
        assert_eq!(
            zfinder.find_dual("prefix Ž suffix".as_bytes(), &zlo, &zhi, &zlens),
            Some(7)
        );
        assert_eq!(
            zfinder.find_dual("prefix ž suffix".as_bytes(), &zlo, &zhi, &zlens),
            Some(7)
        );
    }

    #[test]
    fn dual_rejects_cross_mixed_utf8_and_matches_mixed_case_across_tails() {
        let (lo, hi, cp_lens) = build_dual_spec("я");
        let finder = ByteFinder::dual(&lo, &hi);
        for pad in [0usize, 1, 7, 15, 16, 17, 31, 32, 47, 63, 64] {
            let mut trap = vec![b'x'; pad];
            trap.extend_from_slice("\u{046f}".as_bytes());
            trap.extend_from_slice(&vec![b'y'; pad]);
            assert_eq!(finder.find_dual(&trap, &lo, &hi, &cp_lens), None);

            let mut valid = trap.clone();
            let pos = valid.len();
            valid.extend_from_slice("Я".as_bytes());
            assert_eq!(finder.find_dual(&valid, &lo, &hi, &cp_lens), Some(pos));
        }

        let words = [
            ("привет", "ПрИвЕт"),
            ("ёжик", "ЁжИк"),
            ("αλφα", "ΑλΦα"),
            ("café", "CaFÉ"),
            ("žlutý", "ŽlUtÝ"),
            ("aяb", "AЯB"),
        ];
        for (needle, mixed) in words {
            let (nlo, nhi, nlens) = build_dual_spec(needle);
            let f = ByteFinder::dual(&nlo, &nhi);
            for len in BOUNDARY_LENS {
                if len < mixed.len() {
                    continue;
                }
                for pos in [0usize, len - mixed.len(), (len - mixed.len()) / 2] {
                    let mut hay = vec![b' '; len];
                    hay[pos..pos + mixed.len()].copy_from_slice(mixed.as_bytes());
                    assert_eq!(
                        f.find_dual(&hay, &nlo, &nhi, &nlens),
                        scalar::find_dual_ref(&hay, &nlo, &nhi, &nlens),
                        "dual mismatch for {needle} at pos={pos}, len={len}"
                    );
                }
            }
        }
    }

    #[test]
    fn differential_find_exact_and_ascii_ci_match_scalar_across_alignments() {
        let mut rng = SplitMix64::new(0x1357_2468_abcd_ef01);
        let needles: [&[u8]; 12] = [
            b"",
            b"a",
            b"@",
            b"\n",
            b"qq",
            b"aaaa",
            b"MM",
            b"SOLD",
            b"binance",
            b"a_b@123!",
            "你好🤝".as_bytes(),
            "привет".as_bytes(),
        ];
        for len in BOUNDARY_LENS {
            let mut hay: Vec<u8> = (0..len).map(|_| (rng.next_u64() % 95) as u8 + 32).collect();
            for &needle in &needles {
                let f_exact = ByteFinder::exact(needle);
                let f_ci = ByteFinder::ascii_ci(needle);
                assert_eq!(
                    f_exact.find_exact(&hay, needle),
                    scalar::find_bytes_ref(&hay, needle, false)
                );
                assert_eq!(
                    find_exact(&hay, needle),
                    scalar::find_bytes_ref(&hay, needle, false)
                );
                assert_eq!(
                    f_ci.find_ascii_ci(&hay, needle),
                    scalar::find_bytes_ref(&hay, needle, true)
                );
                assert_eq!(
                    find_ascii_ci(&hay, needle),
                    scalar::find_bytes_ref(&hay, needle, true)
                );
                if !needle.is_empty() && len >= needle.len() {
                    for pos in [0usize, len - needle.len(), (len - needle.len()) / 2] {
                        let mut planted = hay.clone();
                        for (k, &b) in needle.iter().enumerate() {
                            planted[pos + k] = if k % 2 == 0 {
                                b.to_ascii_uppercase()
                            } else {
                                b.to_ascii_lowercase()
                            };
                        }
                        assert_eq!(
                            f_exact.find_exact(&planted, needle),
                            scalar::find_bytes_ref(&planted, needle, false)
                        );
                        assert_eq!(
                            f_ci.find_ascii_ci(&planted, needle),
                            scalar::find_bytes_ref(&planted, needle, true)
                        );
                    }
                }
            }
            if len >= 20 {
                hay[15] = b'`';
                assert_eq!(
                    find_ascii_ci(&hay, b"@"),
                    scalar::find_bytes_ref(&hay, b"@", true)
                );
                hay[16] = b'{';
                assert_eq!(
                    find_ascii_ci(&hay, b"["),
                    scalar::find_bytes_ref(&hay, b"[", true)
                );
            }
        }
    }

    fn gen_random_needle(rng: &mut SplitMix64, mode: usize, hay: &[u8], needle: &mut Vec<u8>) {
        needle.clear();
        match rng.gen_range(7) {
            0 => {
                let nlen = rng.gen_range(18);
                fill_alphabet(rng, mode, nlen, needle);
            }
            1 => {
                let rep = rng.gen_range(33) + 1;
                let ch = if rng.gen_bool() { b'a' } else { b'[' };
                needle.resize(rep, ch);
                if let Some(last) = needle.last_mut()
                    && rng.gen_bool()
                {
                    *last = if rng.gen_bool() { b'b' } else { b'{' };
                }
            }
            2 => {
                const EDGE_NEEDLES: [&[u8]; 8] =
                    [b"@", b"[", b"`", b"{", b"@[`{", b"A@Z[a`z{", b"\\", b"^_~"];
                needle.extend_from_slice(EDGE_NEEDLES[rng.gen_range(EDGE_NEEDLES.len())]);
            }
            3 => {
                const UTF8_NEEDLES: [&str; 6] =
                    ["привет", "ПРИВЕТ", "你好世界", "🚀🤝", "AbCd🚀", "мир@123"];
                needle
                    .extend_from_slice(UTF8_NEEDLES[rng.gen_range(UTF8_NEEDLES.len())].as_bytes());
            }
            4 => {
                let nlen = rng.gen_range(68) + 1;
                fill_alphabet(rng, 3, nlen, needle);
            }
            5 => {
                needle.resize(rng.gen_range(8) + 1, b'z');
            }
            _ => {
                if !hay.is_empty() {
                    let start = rng.gen_range(hay.len());
                    let max_len = (hay.len() - start).min(48);
                    let nlen = rng.gen_range(max_len + 1);
                    needle.extend_from_slice(&hay[start..start + nlen]);
                }
            }
        }
    }

    #[test]
    fn prop_find_exact_ascii_ci_and_dual_match_scalar_randomized() {
        const DUAL_NEEDLES: [&str; 12] = [
            "я",
            "ё",
            "ž",
            "привет",
            "москва",
            "ёжик",
            "αλφα",
            "βήτα",
            "café",
            "über",
            "žlutý",
            "аааа",
        ];
        let seed = fuzz_seed();
        let cases = fuzz_cases(DEFAULT_FUZZ_CASES);
        let mut rng = SplitMix64::new(seed);
        let mut hay = Vec::with_capacity(512);
        let mut needle = Vec::with_capacity(80);

        for case in 0..cases {
            let hay_len = if case < BOUNDARY_LENS.len() * 16 {
                BOUNDARY_LENS[case % BOUNDARY_LENS.len()]
            } else {
                rng.gen_range(513)
            };
            let mode = rng.gen_range(5);
            fill_alphabet(&mut rng, mode, hay_len, &mut hay);
            gen_random_needle(&mut rng, mode, &hay, &mut needle);

            if !needle.is_empty() && hay.len() >= needle.len() && rng.gen_bool() {
                let max_pos = hay.len() - needle.len();
                let pos = match rng.gen_range(7) {
                    0 => 0,
                    1 => max_pos,
                    2 => 15.min(max_pos),
                    3 => 16.min(max_pos),
                    4 => 31.min(max_pos),
                    5 => 32.min(max_pos),
                    _ => rng.gen_range(max_pos + 1),
                };
                for (offset, &b) in needle.iter().enumerate() {
                    let planted = match rng.gen_range(3) {
                        0 => b,
                        1 => b.to_ascii_uppercase(),
                        _ => b.to_ascii_lowercase(),
                    };
                    hay[pos + offset] = planted;
                }
            }

            let f_exact = ByteFinder::exact(&needle);
            let want_exact = scalar::find_bytes_ref(&hay, &needle, false);
            assert_eq!(
                f_exact.find_exact(&hay, &needle),
                want_exact,
                "ByteFinder::find_exact mismatch (seed={seed}, case={case}, hay_len={}, needle_len={})",
                hay.len(),
                needle.len()
            );
            assert_eq!(find_exact(&hay, &needle), want_exact);

            let f_ci = ByteFinder::ascii_ci(&needle);
            let want_ci = scalar::find_bytes_ref(&hay, &needle, true);
            assert_eq!(
                f_ci.find_ascii_ci(&hay, &needle),
                want_ci,
                "ByteFinder::find_ascii_ci mismatch (seed={seed}, case={case}, hay_len={}, needle_len={})",
                hay.len(),
                needle.len()
            );
            assert_eq!(find_ascii_ci(&hay, &needle), want_ci);

            let dual_word = DUAL_NEEDLES[rng.gen_range(DUAL_NEEDLES.len())];
            let (dlo, dhi, dlens) = build_dual_spec(dual_word);
            let f_dual = ByteFinder::dual(&dlo, &dhi);
            if hay.len() >= dlo.len() && rng.gen_bool() {
                let max_pos = hay.len() - dlo.len();
                let pos = match rng.gen_range(5) {
                    0 => 0,
                    1 => max_pos,
                    2 => 15.min(max_pos),
                    3 => 31.min(max_pos),
                    _ => rng.gen_range(max_pos + 1),
                };
                let mut off = 0usize;
                for &clen in &dlens {
                    let step = usize::from(clen);
                    let src = if rng.gen_bool() { &dlo } else { &dhi };
                    hay[pos + off..pos + off + step].copy_from_slice(&src[off..off + step]);
                    off += step;
                }
            }
            assert_eq!(
                f_dual.find_dual(&hay, &dlo, &dhi, &dlens),
                scalar::find_dual_ref(&hay, &dlo, &dhi, &dlens),
                "ByteFinder::find_dual mismatch (seed={seed}, case={case}, word={dual_word}, hay_len={})",
                hay.len()
            );
        }
    }

    #[test]
    fn prop_probe_u64_mask_128_matches_scalar_across_lengths_and_masks() {
        let seed = fuzz_seed().wrapping_add(0x128);
        let cases = fuzz_cases(DEFAULT_FUZZ_CASES);
        let mut rng = SplitMix64::new(seed);
        let edge_masks: [u64; 10] = [
            0,
            1,
            1u64 << 63,
            u64::MAX,
            0x5555_5555_5555_5555,
            0xaaaa_aaaa_aaaa_aaaa,
            0x0000_0000_ffff_ffff,
            0xffff_ffff_0000_0000,
            (1u64 << 0) | (1u64 << 13) | (1u64 << 31) | (1u64 << 47) | (1u64 << 63),
            (1u64 << 5) | (1u64 << 19) | (1u64 << 27) | (1u64 << 41) | (1u64 << 59),
        ];

        let mut words = Vec::with_capacity(140);
        // Exhaustively verify every length 0..=128 plus over-128 clamping on edge masks.
        for len in (0usize..=128).chain([129usize, 130, 140]) {
            words.clear();
            for _ in 0..len {
                words.push(rng.next_u64());
            }
            for &mask in &edge_masks {
                let got = probe_u64_mask_128(&words, mask);
                let want = scalar::probe_u64_mask_128(&words, mask);
                assert_eq!(got, want, "edge mask mismatch len={len} mask={mask:#x}");
                if len < 128 {
                    assert_eq!(got >> len, 0, "high bits leaked above len={len}");
                }
            }
            // Plant exact hits at lane 0, mid, and last lane.
            if len > 0 {
                let bloom_mask = edge_masks[8];
                let capped = len.min(128);
                words[0] |= bloom_mask;
                words[capped / 2] |= bloom_mask;
                words[capped - 1] |= bloom_mask;
                if capped > 1 {
                    words[capped - 1] &= !1u64;
                    words[capped - 1] |= bloom_mask & !1u64;
                }
                assert_eq!(
                    probe_u64_mask_128(&words, bloom_mask),
                    scalar::probe_u64_mask_128(&words, bloom_mask),
                    "planted mismatch len={len}"
                );
            }
        }

        // Randomized prop-tests with realistic 5-bit Bloom4096 masks and near-miss words.
        for case in 0..cases {
            let len = rng.gen_range(135);
            let mask = if case % 4 == 0 {
                rng.next_u64()
            } else {
                let h = rng.next_u64();
                (1u64 << (h & 63))
                    | (1u64 << ((h >> 6) & 63))
                    | (1u64 << ((h >> 12) & 63))
                    | (1u64 << ((h >> 18) & 63))
                    | (1u64 << ((h >> 24) & 63))
            };
            words.clear();
            for _ in 0..len {
                let w = match rng.gen_range(5) {
                    0 => mask,
                    1 => mask | rng.next_u64(),
                    2 => mask & !(1u64 << rng.gen_range(64)),
                    3 => 0,
                    _ => rng.next_u64(),
                };
                words.push(w);
            }
            let got = probe_u64_mask_128(&words, mask);
            let want = scalar::probe_u64_mask_128(&words, mask);
            assert_eq!(
                got, want,
                "prop mismatch seed={seed} case={case} len={len} mask={mask:#x}"
            );
        }
    }

    fn encode_uvarint_test(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn zigzag_encode_test(v: i64) -> u64 {
        ((v << 1) ^ (v >> 63)).cast_unsigned()
    }

    fn gen_varint_u64(rng: &mut SplitMix64, width_mode: usize) -> u64 {
        match width_mode {
            0 => rng.next_u64() & 0x7f,
            1 => rng.next_u64() & 0x3fff,
            2 => rng.next_u64() & 0x001f_ffff,
            3 => rng.next_u64() & 0x0fff_ffff,
            4 => u64::from(rng.next_u64() as u32),
            5 => rng.next_u64() & 0x0003_ffff_ffff_ffff,
            _ => rng.next_u64(),
        }
    }

    #[test]
    fn differential_vbyte_u32_and_delta_u32_boundaries_and_overflow() {
        let mut rng = SplitMix64::new(fuzz_seed().wrapping_add(0x2001));

        for len in 0usize..=65 {
            for mode in [0usize, 1, 2, 4] {
                let mut src = Vec::with_capacity(len * 5);
                for _ in 0..len {
                    encode_uvarint_test(gen_varint_u64(&mut rng, mode), &mut src);
                }
                let mut got = vec![0u32; len];
                let mut want = vec![0u32; len];
                assert_eq!(
                    decode_uvarint_u32_slice(&src, &mut got),
                    scalar::decode_uvarint_u32_slice(&src, &mut want),
                    "u32 slice mismatch len={len} mode={mode}"
                );
                assert_eq!(got, want);

                let mut got_d = vec![77u32];
                let mut want_d = vec![77u32];
                let ok_got = decode_delta_u32_all(&src, &mut got_d);
                let ok_want = scalar::decode_delta_u32_all(&src, &mut want_d);
                assert_eq!(
                    ok_got, ok_want,
                    "delta u32 ok mismatch len={len} mode={mode}"
                );
                if ok_got {
                    assert_eq!(got_d, want_d);
                } else {
                    assert_eq!(
                        got_d,
                        vec![77u32],
                        "failed decode_delta_u32_all must roll back"
                    );
                }
            }
        }

        let mut ovf = Vec::new();
        for _ in 0..20 {
            encode_uvarint_test(1, &mut ovf);
        }
        encode_uvarint_test(u64::from(u32::MAX - 25), &mut ovf);
        for _ in 0..20 {
            encode_uvarint_test(1, &mut ovf);
        }
        let mut got_ovf = vec![99u32];
        let mut want_ovf = vec![99u32];
        assert!(!decode_delta_u32_all(&ovf, &mut got_ovf));
        assert!(!scalar::decode_delta_u32_all(&ovf, &mut want_ovf));
        assert_eq!(got_ovf, vec![99u32]);

        for prefix in 0..=20 {
            let mut src = vec![5u8; prefix];
            encode_uvarint_test(1u64 << 32, &mut src);
            src.extend_from_slice(&[1u8; 20]);
            let mut got = vec![0u32; prefix + 5];
            let mut want = vec![0u32; prefix + 5];
            assert_eq!(decode_uvarint_u32_slice(&src, &mut got), None);
            assert_eq!(scalar::decode_uvarint_u32_slice(&src, &mut want), None);
            let mut d = Vec::new();
            assert!(!decode_delta_u32_all(&src, &mut d));
            assert!(d.is_empty());
        }
    }

    #[test]
    fn prop_vbyte_u32_and_delta_u32_match_scalar() {
        let cases = fuzz_cases(1_000);
        let mut rng = SplitMix64::new(fuzz_seed().wrapping_add(0x2011));
        for case in 0..cases {
            let count = rng.gen_range(96);
            let mut src = Vec::new();
            let mix = case % 6;
            for _ in 0..count {
                let v = match mix {
                    0 => rng.next_u64() & 0x7f,
                    1 => {
                        let w = rng.gen_range(3);
                        gen_varint_u64(&mut rng, w)
                    }
                    2 => {
                        let w = rng.gen_range(5);
                        gen_varint_u64(&mut rng, w)
                    }
                    3 => {
                        let w = rng.gen_range(7);
                        gen_varint_u64(&mut rng, w)
                    }
                    4 => u64::from(u32::MAX),
                    _ => {
                        if rng.gen_range(8) == 0 {
                            u64::MAX
                        } else {
                            rng.next_u64() & 0x3fff
                        }
                    }
                };
                encode_uvarint_test(v, &mut src);
            }
            if case % 7 == 0 && !src.is_empty() {
                let trunc = rng.gen_range(src.len());
                src.truncate(trunc);
            } else if case % 7 == 1 {
                src.extend_from_slice(&[0xff; 11]);
            }
            let out_len = rng.gen_range(count + 4);
            let mut got = vec![0u32; out_len];
            let mut want = vec![0u32; out_len];
            let r_got = decode_uvarint_u32_slice(&src, &mut got);
            let r_want = scalar::decode_uvarint_u32_slice(&src, &mut want);
            assert_eq!(r_got, r_want, "u32 slice case={case}");
            if r_got.is_some() {
                assert_eq!(got, want, "u32 slice values case={case}");
            }

            let mut gd = Vec::new();
            let mut wd = Vec::new();
            let ok_g = decode_delta_u32_all(&src, &mut gd);
            let ok_w = scalar::decode_delta_u32_all(&src, &mut wd);
            assert_eq!(ok_g, ok_w, "delta u32 ok case={case}");
            if ok_g {
                assert_eq!(gd, wd, "delta u32 values case={case}");
            } else {
                assert!(gd.is_empty());
            }
        }
    }

    #[test]
    fn differential_delta_i64_and_zigzag_nonzero_boundaries() {
        let mut rng = SplitMix64::new(fuzz_seed().wrapping_add(0x2002));
        let init_i64s = [
            i64::MIN,
            i64::MIN + 100,
            -1_000_000,
            0,
            1_700_000_000_000,
            i64::MAX - 10_000_000,
            i64::MAX - 10,
            i64::MAX,
        ];
        let scales = [0u64, 1, 1_000, 1_000_000, u64::from(u32::MAX), 1u64 << 40];

        for len in 0usize..=65 {
            for &unsigned in &[true, false] {
                let scale = if unsigned {
                    scales[len % scales.len()]
                } else {
                    1
                };
                let init = init_i64s[len % init_i64s.len()];
                let mut src = Vec::new();
                for j in 0..len {
                    let v = if len % 3 == 0 {
                        rng.next_u64() & 0x7f
                    } else if j % 9 == 0 {
                        gen_varint_u64(&mut rng, 6)
                    } else {
                        let w = rng.gen_range(3);
                        gen_varint_u64(&mut rng, w)
                    };
                    encode_uvarint_test(v, &mut src);
                }
                let mut got = vec![0i64; len];
                let mut want = vec![0i64; len];
                let rg = decode_uvarint_u64_delta_i64(&src, init, scale, unsigned, &mut got);
                let rw =
                    scalar::decode_uvarint_u64_delta_i64(&src, init, scale, unsigned, &mut want);
                assert_eq!(
                    rg, rw,
                    "delta_i64 len={len} unsigned={unsigned} scale={scale}"
                );
                if rg.is_some() {
                    assert_eq!(got, want);
                }

                let init_u = init.cast_unsigned();
                let mut got_u = vec![0u64; len];
                let mut want_u = vec![0u64; len];
                let rgu = decode_zigzag_u64_delta_nonzero(&src, init_u, &mut got_u);
                let rwu = scalar::decode_zigzag_u64_delta_nonzero(&src, init_u, &mut want_u);
                assert_eq!(rgu, rwu, "zigzag_nonzero len={len}");
                if rgu.is_some() {
                    assert_eq!(got_u, want_u);
                }
            }
        }

        for zero_pos in 0usize..=24 {
            let len = 32usize;
            let mut src = Vec::new();
            let mut acc = 10u64;
            for i in 0..len {
                let delta: i64 = if i == zero_pos { -acc.cast_signed() } else { 1 };
                acc = acc.wrapping_add(delta.cast_unsigned());
                encode_uvarint_test(zigzag_encode_test(delta), &mut src);
            }
            let mut got = vec![0u64; len];
            let mut want = vec![0u64; len];
            assert_eq!(decode_zigzag_u64_delta_nonzero(&src, 10, &mut got), None);
            assert_eq!(
                scalar::decode_zigzag_u64_delta_nonzero(&src, 10, &mut want),
                None
            );
        }
    }

    #[test]
    fn prop_delta_i64_and_zigzag_nonzero_match_scalar() {
        let cases = fuzz_cases(1_000);
        let mut rng = SplitMix64::new(fuzz_seed().wrapping_add(0x2012));
        let init_i64s = [
            i64::MIN,
            i64::MIN + 100,
            -1_000_000,
            0,
            1_700_000_000_000,
            i64::MAX - 10_000_000,
            i64::MAX - 10,
            i64::MAX,
        ];
        let scales = [0u64, 1, 1_000, 1_000_000, u64::from(u32::MAX), 1u64 << 40];

        for case in 0..cases {
            let len = rng.gen_range(80);
            let unsigned = rng.gen_bool();
            let scale = scales[rng.gen_range(scales.len())];
            let init = if case % 4 == 0 {
                init_i64s[rng.gen_range(init_i64s.len())]
            } else {
                rng.next_u64().cast_signed()
            };
            let mut src = Vec::new();
            for _ in 0..len {
                let raw = match case % 5 {
                    0 => rng.next_u64() & 0x7f,
                    1 => {
                        let w = rng.gen_range(3);
                        gen_varint_u64(&mut rng, w)
                    }
                    2 => {
                        let w = rng.gen_range(7);
                        gen_varint_u64(&mut rng, w)
                    }
                    3 => zigzag_encode_test((rng.next_u64() % 200).cast_signed() - 100),
                    _ => u64::MAX,
                };
                encode_uvarint_test(raw, &mut src);
            }
            if case % 9 == 0 && !src.is_empty() {
                let t = rng.gen_range(src.len());
                src.truncate(t);
            }
            let mut got = vec![0i64; len];
            let mut want = vec![0i64; len];
            let rg = decode_uvarint_u64_delta_i64(&src, init, scale, unsigned, &mut got);
            let rw = scalar::decode_uvarint_u64_delta_i64(&src, init, scale, unsigned, &mut want);
            assert_eq!(rg, rw, "rand delta_i64 case={case}");
            if rg.is_some() {
                assert_eq!(got, want, "rand delta_i64 vals case={case}");
            }

            let init_u = if case % 5 == 0 {
                0
            } else {
                init.cast_unsigned()
            };
            let mut got_u = vec![0u64; len];
            let mut want_u = vec![0u64; len];
            let rgu = decode_zigzag_u64_delta_nonzero(&src, init_u, &mut got_u);
            let rwu = scalar::decode_zigzag_u64_delta_nonzero(&src, init_u, &mut want_u);
            assert_eq!(rgu, rwu, "rand zigzag_nonzero case={case}");
            if rgu.is_some() {
                assert_eq!(got_u, want_u, "rand zigzag_nonzero vals case={case}");
            }
        }
    }

    #[test]
    fn differential_mask_ge_and_le_i64_match_scalar_across_extremes() {
        let seed = fuzz_seed().wrapping_add(0x2003);
        let cases = fuzz_cases(1_500);
        let mut rng = SplitMix64::new(seed);
        let extremes = [
            i64::MIN,
            i64::MIN + 1,
            -1_000_000_000,
            -1,
            0,
            1,
            1_000_000_000,
            i64::MAX - 1,
            i64::MAX,
        ];

        let mut vals = Vec::with_capacity(72);
        for len in (0usize..=65).chain([70usize]) {
            vals.clear();
            for i in 0..len {
                vals.push(extremes[i % extremes.len()]);
            }
            for &thresh in &extremes {
                let ge = mask_ge_i64(&vals, thresh);
                let ge_w = scalar::mask_ge_i64(&vals, thresh);
                assert_eq!(ge, ge_w, "mask_ge mismatch len={len} thresh={thresh}");
                let le = mask_le_i64(&vals, thresh);
                let le_w = scalar::mask_le_i64(&vals, thresh);
                assert_eq!(le, le_w, "mask_le mismatch len={len} thresh={thresh}");
                if len < 64 {
                    assert_eq!(ge >> len, 0);
                    assert_eq!(le >> len, 0);
                }
            }
        }

        for case in 0..cases {
            let len = rng.gen_range(70);
            vals.clear();
            for _ in 0..len {
                let v = match rng.gen_range(4) {
                    0 => extremes[rng.gen_range(extremes.len())],
                    _ => rng.next_u64().cast_signed(),
                };
                vals.push(v);
            }
            let thresh = if case % 3 == 0 {
                extremes[rng.gen_range(extremes.len())]
            } else {
                rng.next_u64().cast_signed()
            };
            assert_eq!(
                mask_ge_i64(&vals, thresh),
                scalar::mask_ge_i64(&vals, thresh),
                "prop mask_ge case={case}"
            );
            assert_eq!(
                mask_le_i64(&vals, thresh),
                scalar::mask_le_i64(&vals, thresh),
                "prop mask_le case={case}"
            );
        }
    }
}
