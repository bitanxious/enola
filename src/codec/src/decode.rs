use std::cell::RefCell;
use std::hint::select_unpredictable;

use crate::encode::{CLASS_BITS, CLASS_BYTES, LANES};
use crate::model::{COPY_MARK, Decoder};
use crate::table::{BITS, PHRASE_BYTES, SLOTS, read_varint};

const STATE_BYTES: usize = LANES * 4;
const HIDDEN_LANES: usize = 4;
const SLACK_BYTES: usize = PHRASE_BYTES;
const MAX_SYMBOLS_PER_BYTE: usize = 64;
const MAX_BYTES_PER_SYMBOL: usize = 65_536;
const MAX_BLOCK_BYTES: usize = 1 << 24;
const WORDS_PER_ROUND: usize = LANES * 2;
const SCRATCH_RETENTION_CAP: usize = 1 << 18;

thread_local! {
    static DECODE_SYMBOLS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

struct Lanes<'a> {
    decoder: &'a Decoder,
    packed: &'a [u8],
    states: [u32; LANES],
    classes: [usize; LANES],
    at: usize,
    end: usize,
}

struct Values<'a> {
    symbols: &'a [u32],
    packed: &'a [u8],
    bit: usize,
    pos: usize,
    left: usize,
}

struct Hidden {
    checksum: u32,
    size: usize,
}

impl<'a> Lanes<'a> {
    fn start(decoder: &'a Decoder, packed: &'a [u8], raw_size: usize) -> Option<(Self, usize)> {
        let (symbols, first) = read_varint(packed)?;
        let (words, second) = read_varint(packed.get(first..)?)?;
        let at = first.checked_add(second)?.checked_add(CLASS_BYTES)?;
        let mut marks = [0; 8];
        marks[..CLASS_BYTES].copy_from_slice(packed.get(first + second..at)?);
        let marks = u64::from_le_bytes(marks);
        let mut classes = [0; LANES];
        for (lane, class) in classes.iter_mut().enumerate().skip(1) {
            *class = (marks >> (CLASS_BITS * (lane - 1))) as usize & 31;
        }
        let end = at.checked_add(words.checked_mul(2)?)?;
        let tail = packed.len().checked_sub(STATE_BYTES)?;
        let mut states = [0; LANES];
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
            decoder,
            packed,
            states,
            classes,
            at,
            end,
        };
        plausible.then_some((lanes, symbols))
    }

    #[inline(always)]
    fn step(&mut self, lane: usize, refill: [u8; 2]) -> Option<(u32, bool)> {
        let state = self.states[lane];
        let slot = state as usize & (SLOTS - 1);
        let row = self.decoder.slots.get(self.classes[lane])?[slot];
        let entry = *self.decoder.rows.get(usize::from(row))?;
        let coding = (entry & 0xffff_ffff) as u32;
        let next = ((coding & 0xfff) + 1)
            .wrapping_mul(state >> BITS)
            .wrapping_add(slot as u32)
            .wrapping_sub(coding >> BITS & 0xfff);
        self.classes[lane] = (coding >> (2 * BITS)) as usize;
        let low = next < 1 << 16;
        let refilled = next << 16 | u32::from(u16::from_le_bytes(refill));
        self.states[lane] = select_unpredictable(low, refilled, next);
        Some(((entry >> 32) as u32, low))
    }

    fn run_into(&mut self, count: usize, buf: &mut Vec<u32>) -> Option<()> {
        let each = count.div_ceil(LANES);
        let total = each.checked_mul(LANES)?;
        buf.clear();
        buf.resize(total, 0);
        let full = count.saturating_sub(each * (LANES - 1));
        for index in 0..full {
            let window: [u8; WORDS_PER_ROUND] = *self.packed.get(self.at..)?.first_chunk()?;
            let mut used = 0;
            for lane in 0..LANES {
                let refill = [
                    window[used % WORDS_PER_ROUND],
                    window[(used + 1) % WORDS_PER_ROUND],
                ];
                let (value, low) = self.step(lane, refill)?;
                buf[lane * each + index] = value;
                used += usize::from(low) * 2;
            }
            self.at += used;
        }
        for index in full..each {
            for lane in 0..LANES {
                let target = lane * each + index;
                if target >= count {
                    break;
                }
                let refill = *self.packed.get(self.at..)?.first_chunk()?;
                let (value, low) = self.step(lane, refill)?;
                buf[target] = value;
                self.at += usize::from(low) * 2;
            }
        }
        (self.at == self.end).then_some(())
    }

    fn hidden(&self, count: usize) -> Option<Hidden> {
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

impl Values<'_> {
    #[inline(always)]
    fn next(&mut self) -> Option<usize> {
        self.left = self.left.checked_sub(1)?;
        let symbol = *self.symbols.get(self.pos)?;
        self.pos += 1;
        let bits = symbol & 15;
        let bytes = self.packed.get(self.bit >> 3..)?.first_chunk()?;
        let window = u64::from_le_bytes(*bytes) >> (self.bit & 7);
        self.bit += bits as usize;
        let extra = (window & ((1 << bits) - 1)) as usize;
        Some((symbol >> 10) as usize + extra * (symbol >> 4 & 63) as usize)
    }
}

impl Decoder {
    pub(crate) fn decode(&self, packed: &[u8], raw_size: usize) -> Option<Vec<u8>> {
        let (mut lanes, count) = Lanes::start(self, packed, raw_size)?;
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
                    packed,
                    bit: lanes.end * 8,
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
