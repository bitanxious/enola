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

const MAX_PHRASES: usize = 1 << 17;
const MAX_BUCKET_BITS: u8 = 15;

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
    pub(crate) phrases: Vec<Vec<u8>>,
    pub(crate) groups: Vec<u8>,
    pub(crate) buckets: Vec<Bucket>,
    pub(crate) classes: Vec<Vec<Weight>>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl Table {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, TableError> {
        let mut cursor = Cursor { bytes };
        if u32::from(cursor.byte()?) != BITS {
            return Err(TableError::Invalid("probability precision"));
        }
        let count = cursor.number()?;
        if !(2..=MAX_PHRASES).contains(&count) {
            return Err(TableError::Invalid("phrase count"));
        }
        let lengths = cursor.take(count)?;
        let groups = cursor.take(count)?.to_vec();
        check_phrases(lengths, &groups)?;
        let phrases = lengths
            .iter()
            .map(|&length| cursor.take(usize::from(length)).map(<[u8]>::to_vec))
            .collect::<Result<_, _>>()?;
        let buckets = read_buckets(&mut cursor, count)?;
        let symbols = count + 1 + buckets.len() + 2 * NUMBER_CODES;
        let classes = (0..CLASSES)
            .map(|_| read_class(&mut cursor, symbols, SLOTS))
            .collect::<Result<_, _>>()?;
        if !cursor.bytes.is_empty() {
            return Err(TableError::Invalid("trailing bytes"));
        }
        Ok(Self {
            phrases,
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
    let ordinary = lengths.split_last().map_or(&[][..], |(_, rest)| rest);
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
    let mut sum = 0;
    for _ in 0..count {
        let (symbol, frequency) = (cursor.number()?, cursor.number()?);
        let known = seen
            .get_mut(symbol)
            .ok_or(TableError::Invalid("unknown symbol"))?;
        if std::mem::replace(known, true) || frequency == 0 {
            return Err(TableError::Invalid("symbol weight"));
        }
        sum += frequency;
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
