use std::cell::RefCell;
use std::hint::select_unpredictable;

use crate::encode::{CLASS_BITS, CLASS_BYTES, LANES};
use crate::model::{COPY_MARK, Decoder};
use crate::table::{BITS, CLASSES, PHRASE_BYTES, SLOTS, read_varint};

const STATE_BYTES: usize = LANES * 4;
const HIDDEN_LANES: usize = 4;
const SLACK_BYTES: usize = PHRASE_BYTES;
const MAX_SYMBOLS_PER_BYTE: usize = 64;
const MAX_BYTES_PER_SYMBOL: usize = 65_536;
const MAX_BLOCK_BYTES: usize = 1 << 24;
const SCRATCH_RETENTION_CAP: usize = 1 << 18;

thread_local! {
    static DECODE_SYMBOLS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct Hidden {
    pub(crate) checksum: u32,
    pub(crate) size: usize,
}

pub(crate) struct LaneCursor<'a> {
    pub(crate) table: &'a [[u64; SLOTS]; CLASSES],
    pub(crate) packed: &'a [u8],
    pub(crate) states: [u32; LANES],
    pub(crate) classes: [usize; LANES],
    pub(crate) at: usize,
    pub(crate) end: usize,
}

pub(crate) struct BitReader<'a> {
    packed: &'a [u8],
    bit: usize,
    buf: u64,
    avail: u32,
}

struct Values<'a> {
    symbols: &'a [u32],
    bits: BitReader<'a>,
    pos: usize,
    left: usize,
}

impl<'a> LaneCursor<'a> {
    fn start(decoder: &'a Decoder, packed: &'a [u8], raw_size: usize) -> Option<(Self, usize)> {
        let (symbols, first) = read_varint(packed)?;
        let (words, second) = read_varint(packed.get(first..)?)?;
        let at = first.checked_add(second)?.checked_add(CLASS_BYTES)?;
        let mut marks = [0u8; 8];
        marks[..CLASS_BYTES].copy_from_slice(packed.get(first + second..at)?);
        let marks = u64::from_le_bytes(marks);
        let mut classes = [0usize; LANES];
        for (lane, class) in classes.iter_mut().enumerate().skip(1) {
            let parsed = (marks >> (CLASS_BITS * (lane - 1))) as usize & 31;
            if parsed >= CLASSES {
                return None;
            }
            *class = parsed;
        }
        let end = at.checked_add(words.checked_mul(2)?)?;
        let tail = packed.len().checked_sub(STATE_BYTES)?;
        let mut states = [0u32; LANES];
        for (state, bytes) in states.iter_mut().zip(packed[tail..].as_chunks::<4>().0) {
            *state = u32::from_le_bytes(*bytes);
        }
        let max_from_raw = raw_size.saturating_mul(2).saturating_add(4);
        let max_from_packed = packed
            .len()
            .saturating_add(1)
            .saturating_mul(MAX_SYMBOLS_PER_BYTE);
        let plausible = end <= tail && symbols <= max_from_raw.min(max_from_packed);
        let lanes = Self {
            table: &decoder.table,
            packed,
            states,
            classes,
            at,
            end,
        };
        plausible.then_some((lanes, symbols))
    }

    #[inline(always)]
    fn decode_round_8(&mut self, buf: &mut [u32], stride: usize, index: usize) -> Option<()> {
        let table = self.table;
        let mut nexts = [0u32; LANES];
        let mut lows = [false; LANES];
        for lane in 0..LANES {
            let state = self.states[lane];
            let slot = state as usize & (SLOTS - 1);
            let entry = table[self.classes[lane]][slot];
            let coding = entry as u32;
            let next = ((coding & 0xfff) + 1)
                .wrapping_mul(state >> BITS)
                .wrapping_add(slot as u32)
                .wrapping_sub((coding >> BITS) & 0xfff);
            self.classes[lane] = (coding >> (2 * BITS)) as usize;
            nexts[lane] = next;
            lows[lane] = next < (1 << 16);
            buf[lane * stride + index] = (entry >> 32) as u32;
        }
        if let Some(chunk) = self
            .packed
            .get(self.at..)
            .and_then(<[u8]>::first_chunk::<16>)
        {
            let window = u128::from_le_bytes(*chunk);
            let mut shift = 0u32;
            for lane in 0..LANES {
                let next = nexts[lane];
                let low = lows[lane];
                let word = ((window >> (shift & 127)) & 0xffff) as u32;
                let refilled = (next << 16) | word;
                self.states[lane] = select_unpredictable(low, refilled, next);
                shift += u32::from(low) * 16;
            }
            self.at += (shift >> 3) as usize;
        } else {
            for lane in 0..LANES {
                let next = nexts[lane];
                if lows[lane] {
                    let bytes: [u8; 2] = *self.packed.get(self.at..)?.first_chunk()?;
                    self.states[lane] = (next << 16) | u32::from(u16::from_le_bytes(bytes));
                    self.at += 2;
                } else {
                    self.states[lane] = next;
                }
            }
        }
        Some(())
    }

    #[inline(always)]
    fn decode_tail_step(&mut self, lane: usize, target: &mut u32) -> Option<()> {
        let state = self.states[lane];
        let slot = state as usize & (SLOTS - 1);
        let entry = self.table[self.classes[lane]][slot];
        let coding = entry as u32;
        let next = ((coding & 0xfff) + 1)
            .wrapping_mul(state >> BITS)
            .wrapping_add(slot as u32)
            .wrapping_sub((coding >> BITS) & 0xfff);
        self.classes[lane] = (coding >> (2 * BITS)) as usize;
        let low = next < (1 << 16);
        if let Some(refill) = self
            .packed
            .get(self.at..)
            .and_then(<[u8]>::first_chunk::<2>)
        {
            let refilled = (next << 16) | u32::from(u16::from_le_bytes(*refill));
            self.states[lane] = select_unpredictable(low, refilled, next);
            self.at += usize::from(low) * 2;
        } else if low {
            return None;
        } else {
            self.states[lane] = next;
        }
        *target = (entry >> 32) as u32;
        Some(())
    }

    pub(crate) fn decode_chunk(&mut self, count: usize, buf: &mut [u32]) -> Option<()> {
        let each = count.div_ceil(LANES);
        let needed = each.checked_mul(LANES)?;
        if buf.len() < needed {
            return None;
        }
        let full = count.saturating_sub(each * (LANES - 1));
        for index in 0..full {
            self.decode_round_8(buf, each, index)?;
        }
        for index in full..each {
            for lane in 0..LANES {
                let target = lane * each + index;
                if target >= count {
                    break;
                }
                self.decode_tail_step(lane, &mut buf[target])?;
            }
        }
        Some(())
    }

    fn run_into(&mut self, count: usize, buf: &mut Vec<u32>) -> Option<()> {
        let total = count.div_ceil(LANES).checked_mul(LANES)?;
        buf.clear();
        buf.resize(total, 0);
        self.decode_chunk(count, buf)?;
        (self.at == self.end).then_some(())
    }

    pub(crate) fn hidden(&self, count: usize) -> Option<Hidden> {
        let settled = self.states.iter().all(|state| state >> 16 == 1);
        let unused = self.states[HIDDEN_LANES..]
            .iter()
            .all(|&state| state == 1 << 16);
        let low = |lane: usize| self.states[lane] & 0xffff;
        let size = (low(2) | low(3) << 16) as usize;
        let allowed = size <= MAX_BLOCK_BYTES && size <= count.saturating_mul(MAX_BYTES_PER_SYMBOL);
        (settled && unused && allowed).then(|| Hidden {
            checksum: low(0) | low(1) << 16,
            size,
        })
    }
}

impl<'a> BitReader<'a> {
    pub(crate) const fn new(packed: &'a [u8], byte_offset: usize) -> Self {
        Self {
            packed,
            bit: byte_offset * 8,
            buf: 0,
            avail: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn value(&mut self, symbol: u32) -> Option<usize> {
        let bits = symbol & 15;
        if bits == 0 {
            return Some((symbol >> 10) as usize);
        }
        if self.avail < bits {
            self.refill(bits)?;
        }
        let extra = (self.buf & ((1u64 << bits) - 1)) as usize;
        self.buf >>= bits;
        self.avail -= bits;
        self.bit += bits as usize;
        Some((symbol >> 10) as usize + extra * ((symbol >> 4) & 63) as usize)
    }

    #[cold]
    fn refill(&mut self, needed: u32) -> Option<()> {
        let byte_pos = self.bit >> 3;
        let bit_off = (self.bit & 7) as u32;
        if let Some(chunk) = self
            .packed
            .get(byte_pos..)
            .and_then(<[u8]>::first_chunk::<8>)
        {
            self.buf = u64::from_le_bytes(*chunk) >> bit_off;
            self.avail = 64 - bit_off;
            return Some(());
        }
        let tail = self.packed.get(byte_pos..)?;
        let avail_bits = (tail.len() * 8).saturating_sub(bit_off as usize);
        if avail_bits < needed as usize {
            return None;
        }
        let mut bytes = [0u8; 8];
        bytes[..tail.len()].copy_from_slice(tail);
        self.buf = u64::from_le_bytes(bytes) >> bit_off;
        self.avail = avail_bits as u32;
        Some(())
    }
}

impl Values<'_> {
    #[inline(always)]
    fn next(&mut self) -> Option<usize> {
        self.left = self.left.checked_sub(1)?;
        let symbol = *self.symbols.get(self.pos)?;
        self.pos += 1;
        self.bits.value(symbol)
    }
}

impl Decoder {
    pub(crate) fn decode(&self, packed: &[u8], raw_size: usize) -> Option<Vec<u8>> {
        let (mut lanes, count) = LaneCursor::start(self, packed, raw_size)?;
        DECODE_SYMBOLS.with(|cell| {
            let mut buf = cell.borrow_mut();
            let result = (|| {
                lanes.run_into(count, &mut buf)?;
                let hidden = lanes.hidden(count)?;
                if hidden.size != raw_size {
                    return None;
                }
                let values = Values {
                    symbols: &buf[..count],
                    bits: BitReader::new(packed, lanes.end),
                    pos: 0,
                    left: count,
                };
                let block = self.assemble(values, hidden.size)?;
                (crc32c::crc32c(&block) == hidden.checksum).then_some(block)
            })();
            if buf.capacity() > SCRATCH_RETENTION_CAP {
                buf.clear();
                buf.shrink_to(SCRATCH_RETENTION_CAP);
            }
            result
        })
    }

    pub(crate) fn decode_prefix_into(
        &self,
        packed: &[u8],
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        let want = prefix_size.min(raw_size);
        if want >= raw_size {
            *out = self.decode(packed, raw_size)?;
            return Some(());
        }
        let (mut lanes, count) = LaneCursor::start(self, packed, raw_size)?;
        DECODE_SYMBOLS.with(|cell| {
            let mut buf = cell.borrow_mut();
            let result = (|| {
                lanes.run_into(count, &mut buf)?;
                let hidden = lanes.hidden(count)?;
                if hidden.size != raw_size {
                    return None;
                }
                let values = Values {
                    symbols: &buf[..count],
                    bits: BitReader::new(packed, lanes.end),
                    pos: 0,
                    left: count,
                };
                self.assemble_prefix_into(values, hidden.size, want, out)
            })();
            if buf.capacity() > SCRATCH_RETENTION_CAP {
                buf.clear();
                buf.shrink_to(SCRATCH_RETENTION_CAP);
            }
            result
        })
    }

    fn assemble(&self, mut values: Values<'_>, size: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; size + SLACK_BYTES];
        let mut to = 0;
        while values.left > 0 {
            let at = values.next()?;
            let entry: &[u8; PHRASE_BYTES + 1] = self.text.get(at..)?.first_chunk()?;
            let (&mark, phrase) = entry.split_first()?;
            if usize::from(mark) <= PHRASE_BYTES {
                let phrase: &[u8; PHRASE_BYTES] = phrase.first_chunk()?;
                *out.get_mut(to..)?.first_chunk_mut()? = *phrase;
                to += usize::from(mark);
                continue;
            }
            if mark != COPY_MARK {
                return None;
            }
            let (length, distance) = (values.next()?, values.next()?);
            if distance == 0 || distance > to || length > size.checked_sub(to)? {
                return None;
            }
            copy_back(&mut out, to, length, distance)?;
            to += length;
        }
        out.truncate(size);
        (to == size).then_some(out)
    }

    fn assemble_prefix_into(
        &self,
        mut values: Values<'_>,
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        out.clear();
        out.resize(prefix_size + SLACK_BYTES, 0);
        let mut to = 0usize;
        while values.left > 0 && to < prefix_size {
            let at = values.next()?;
            let entry: &[u8; PHRASE_BYTES + 1] = self.text.get(at..)?.first_chunk()?;
            let (&mark, phrase) = entry.split_first()?;
            if usize::from(mark) <= PHRASE_BYTES {
                let phrase: &[u8; PHRASE_BYTES] = phrase.first_chunk()?;
                *out.get_mut(to..)?.first_chunk_mut()? = *phrase;
                to += usize::from(mark);
                if to > raw_size {
                    return None;
                }
                continue;
            }
            if mark != COPY_MARK {
                return None;
            }
            let (length, distance) = (values.next()?, values.next()?);
            if distance == 0 || distance > to || length > raw_size.checked_sub(to)? {
                return None;
            }
            let emit = length.min(prefix_size - to);
            copy_back(out, to, emit, distance)?;
            to += emit;
        }
        if to < prefix_size {
            return None;
        }
        out.truncate(prefix_size);
        Some(())
    }
}

#[inline(always)]
pub(crate) fn copy_back(out: &mut [u8], at: usize, length: usize, distance: usize) -> Option<()> {
    let source = at.checked_sub(distance)?;
    if distance >= length {
        out.copy_within(source..source + length, at);
        return Some(());
    }
    let mut done = 0;
    while done < length {
        let take = (length - done).min(distance + done);
        out.copy_within(source..source + take, at + done);
        done += take;
    }
    Some(())
}
