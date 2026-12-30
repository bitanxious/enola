use crate::general::decompress_zstd_bounded;

pub(crate) const GROUPS: usize = 16;
pub(crate) const AFTER_COPY: usize = GROUPS - 1;
pub(crate) const RARE: usize = GROUPS;
pub(crate) const LENGTH: usize = GROUPS + 1;
pub(crate) const DISTANCE: usize = GROUPS + 2;
pub(crate) const CLASSES: usize = GROUPS + 3;
pub(crate) const NUMBER_CODES: usize = 72;
pub(crate) const PHRASE_BYTES: usize = 32;

pub(crate) const BITS: u32 = 12;
pub(crate) const SLOTS: usize = 1 << BITS;

pub(crate) const DICT_V2_MAGIC: [u8; 8] = *b"ENODCT\0\x02";
const MAX_PHRASES: usize = 1 << 17;
const MAX_BUCKET_BITS: u8 = 15;
const MAX_DICT_RAW_BYTES: usize = 32 << 20;
const DICT_COMP_RAW: u8 = 0;
const DICT_COMP_ZSTD: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TableError {
    #[error("table file ends too early")]
    Truncated,
    #[error("table file is invalid: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bucket {
    pub(crate) first: u32,
    pub(crate) bits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Weight {
    pub(crate) symbol: u32,
    pub(crate) frequency: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    pub(crate) phrase_bytes: Vec<u8>,
    pub(crate) phrase_offsets: Vec<u32>,
    pub(crate) groups: Vec<u8>,
    pub(crate) buckets: Vec<Bucket>,
    pub(crate) classes: Vec<Vec<Weight>>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl Table {
    #[inline(always)]
    pub(crate) const fn phrase_count(&self) -> usize {
        self.phrase_offsets.len().saturating_sub(1)
    }

    #[inline(always)]
    pub(crate) fn phrase(&self, id: usize) -> &[u8] {
        let start = self.phrase_offsets[id] as usize;
        let end = self.phrase_offsets[id + 1] as usize;
        &self.phrase_bytes[start..end]
    }

    pub(crate) fn parse_any(bytes: &[u8]) -> Result<Self, TableError> {
        if let Some(rest) = bytes.strip_prefix(&DICT_V2_MAGIC) {
            return Self::parse_v2_body(rest);
        }
        Self::parse(bytes)
    }

    pub(crate) fn encode_v2(&self, zstd_level: Option<i32>) -> Result<Vec<u8>, TableError> {
        let count = self.phrase_count();
        if self.groups.len() != count {
            return Err(TableError::Invalid("phrase group"));
        }
        if self.phrase_offsets.first() != Some(&0)
            || self.phrase_offsets.last().map(|&end| end as usize) != Some(self.phrase_bytes.len())
        {
            return Err(TableError::Invalid("phrase offsets"));
        }
        let mut raw = Vec::with_capacity(count * 2 + self.phrase_bytes.len() + 4096);
        raw.push(BITS as u8);
        raw.push(GROUPS as u8);
        write_varint(&mut raw, count);
        for pair in self.phrase_offsets.windows(2) {
            let span = pair[1]
                .checked_sub(pair[0])
                .ok_or(TableError::Invalid("phrase offsets"))?;
            let len = u8::try_from(span).map_err(|_| TableError::Invalid("phrase length"))?;
            raw.push(len);
        }
        raw.extend_from_slice(&self.groups);
        raw.extend_from_slice(&self.phrase_bytes);
        write_varint(&mut raw, self.buckets.len());
        for bucket in &self.buckets {
            raw.push(bucket.bits as u8);
        }
        if self.classes.len() != CLASSES {
            return Err(TableError::Invalid("class count"));
        }
        for class in &self.classes {
            write_varint(&mut raw, class.len());
            for weight in class {
                write_varint(&mut raw, weight.symbol as usize);
                write_varint(&mut raw, weight.frequency as usize);
            }
        }
        let mut out = Vec::with_capacity(DICT_V2_MAGIC.len() + 1 + raw.len());
        out.extend_from_slice(&DICT_V2_MAGIC);
        if let Some(level) = zstd_level
            && let Ok(compressed) = zstd::bulk::compress(&raw, level)
            && compressed.len() < raw.len()
        {
            out.push(DICT_COMP_ZSTD);
            write_varint(&mut out, raw.len());
            out.extend_from_slice(&compressed);
        } else {
            out.push(DICT_COMP_RAW);
            out.extend_from_slice(&raw);
        }
        Ok(out)
    }

    fn parse_v2_body(body: &[u8]) -> Result<Self, TableError> {
        let (&comp, rest) = body.split_first().ok_or(TableError::Truncated)?;
        let owned;
        let payload = match comp {
            DICT_COMP_RAW => rest,
            DICT_COMP_ZSTD => {
                let (raw_len, used) = read_varint(rest).ok_or(TableError::Truncated)?;
                if raw_len > MAX_DICT_RAW_BYTES {
                    return Err(TableError::Invalid("dictionary too large"));
                }
                owned = decompress_zstd_bounded(&rest[used..], raw_len)
                    .ok_or(TableError::Invalid("zstd dictionary body"))?;
                if owned.len() != raw_len {
                    return Err(TableError::Invalid("dictionary size mismatch"));
                }
                &owned
            }
            _ => return Err(TableError::Invalid("dictionary compression")),
        };
        let mut cursor = Cursor { bytes: payload };
        if u32::from(cursor.byte()?) != BITS {
            return Err(TableError::Invalid("probability precision"));
        }
        if usize::from(cursor.byte()?) != GROUPS {
            return Err(TableError::Invalid("group count"));
        }
        Self::parse_after_header(&mut cursor)
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, TableError> {
        let mut cursor = Cursor { bytes };
        if u32::from(cursor.byte()?) != BITS {
            return Err(TableError::Invalid("probability precision"));
        }
        Self::parse_after_header(&mut cursor)
    }

    fn parse_after_header(cursor: &mut Cursor<'_>) -> Result<Self, TableError> {
        let count = cursor.number()?;
        if !(2..=MAX_PHRASES).contains(&count) {
            return Err(TableError::Invalid("phrase count"));
        }
        let lengths = cursor.take(count)?;
        let groups = cursor.take(count)?.to_vec();
        check_phrases(lengths, &groups)?;
        let mut phrase_offsets = Vec::with_capacity(count + 1);
        phrase_offsets.push(0);
        let mut total_bytes = 0usize;
        for &length in lengths {
            total_bytes = total_bytes
                .checked_add(usize::from(length))
                .ok_or(TableError::Invalid("phrase text is too large"))?;
            let offset = u32::try_from(total_bytes)
                .map_err(|_| TableError::Invalid("phrase text is too large"))?;
            phrase_offsets.push(offset);
        }
        let phrase_bytes = cursor.take(total_bytes)?.to_vec();
        let buckets = read_buckets(cursor, count)?;
        let symbols = count + 1 + buckets.len() + 2 * NUMBER_CODES;
        let classes = (0..CLASSES)
            .map(|_| read_class(cursor, symbols, SLOTS))
            .collect::<Result<_, _>>()?;
        if !cursor.bytes.is_empty() {
            return Err(TableError::Invalid("trailing bytes"));
        }
        Ok(Self {
            phrase_bytes,
            phrase_offsets,
            groups,
            buckets,
            classes,
        })
    }
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], TableError> {
        let (taken, rest) = self
            .bytes
            .split_at_checked(count)
            .ok_or(TableError::Truncated)?;
        self.bytes = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, TableError> {
        self.take(1)?.first().copied().ok_or(TableError::Truncated)
    }

    fn number(&mut self) -> Result<usize, TableError> {
        let (value, used) = read_varint(self.bytes).ok_or(TableError::Truncated)?;
        self.take(used)?;
        Ok(value)
    }
}

pub(crate) fn read_varint(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0;
    for (used, &byte) in bytes.iter().take(4).enumerate() {
        value |= usize::from(byte & 127) << (7 * used);
        if byte < 128 {
            return Some((value, used + 1));
        }
    }
    None
}

pub(crate) fn write_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        out.push((value & 127) as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

fn check_phrases(lengths: &[u8], groups: &[u8]) -> Result<(), TableError> {
    let Some((&copy_len, ordinary)) = lengths.split_last() else {
        return Err(TableError::Invalid("phrase count"));
    };
    if copy_len != 0 {
        return Err(TableError::Invalid("copy phrase length"));
    }
    let fits = |&length: &u8| (1..=PHRASE_BYTES).contains(&usize::from(length));
    if !ordinary.iter().all(fits) {
        return Err(TableError::Invalid("phrase length"));
    }
    if groups.iter().any(|&group| usize::from(group) >= GROUPS) {
        return Err(TableError::Invalid("phrase group"));
    }
    Ok(())
}

fn read_buckets(cursor: &mut Cursor<'_>, phrases: usize) -> Result<Vec<Bucket>, TableError> {
    let count = cursor.number()?;
    let mut first = 0u32;
    let mut buckets = Vec::new();
    for &bits in cursor.take(count)? {
        if bits > MAX_BUCKET_BITS || first as usize > phrases {
            return Err(TableError::Invalid("bucket size"));
        }
        let bits = u32::from(bits);
        buckets.push(Bucket { first, bits });
        first += 1 << bits;
    }
    let copy_is_alone = buckets.last().is_some_and(|bucket| bucket.bits == 0);
    if first as usize != phrases || !copy_is_alone {
        return Err(TableError::Invalid("bucket total"));
    }
    Ok(buckets)
}

fn read_class(
    cursor: &mut Cursor<'_>,
    symbols: usize,
    total: usize,
) -> Result<Vec<Weight>, TableError> {
    let count = cursor.number()?;
    let mut weights = Vec::new();
    let mut seen = vec![false; symbols];
    let mut sum = 0usize;
    for _ in 0..count {
        let (symbol, frequency) = (cursor.number()?, cursor.number()?);
        let known = seen
            .get_mut(symbol)
            .ok_or(TableError::Invalid("unknown symbol"))?;
        if std::mem::replace(known, true) || frequency == 0 {
            return Err(TableError::Invalid("symbol weight"));
        }
        sum = sum
            .checked_add(frequency)
            .filter(|&s| s <= total)
            .ok_or(TableError::Invalid("class total"))?;
        weights.push(Weight {
            symbol: symbol as u32,
            frequency: frequency as u32,
        });
    }
    if sum != total {
        return Err(TableError::Invalid("class total"));
    }
    Ok(weights)
}
