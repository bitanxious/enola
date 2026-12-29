use std::hint::select_unpredictable;
use std::sync::Arc;

use kernel::{Codec, CodecError, CodecId};
use parking_lot::RwLock;

use crate::CHAT_2;
use crate::chat::{Mode, decode_plain, encode_fallback_plain};
use crate::decode::copy_back;
use crate::dict::{DictId, DictStore};
use crate::encode::{CLASS_BITS, CLASS_BYTES, LANES, TILE_SYMS};
use crate::model::{COPY_MARK, Decoder};
use crate::table::{BITS, PHRASE_BYTES, SLOTS, read_varint};

const MAX_BLOCK_BYTES: usize = 1 << 24;
const STATE_BYTES: usize = LANES * 4;
const HIDDEN_LANES: usize = 4;
const SLACK_BYTES: usize = PHRASE_BYTES;
const MAX_SYMBOLS_PER_BYTE: usize = 64;
const MAX_BYTES_PER_SYMBOL: usize = 65_536;
const WORDS_PER_ROUND: usize = LANES * 2;
const DICT_ID_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingCopy {
    None,
    Length,
    Distance(usize),
}

struct TiledLanes<'a> {
    decoder: &'a Decoder,
    packed: &'a [u8],
    states: [u32; LANES],
    classes: [usize; LANES],
    tile_classes_at: usize,
    at: usize,
    end: usize,
    num_tiles: usize,
}

struct BitStream<'a> {
    packed: &'a [u8],
    bit: usize,
}

struct Hidden {
    checksum: u32,
    size: usize,
}

pub struct Chat2 {
    dicts: Arc<DictStore>,
    active: RwLock<Option<DictId>>,
}

impl Chat2 {
    pub fn new(dicts: Arc<DictStore>, active: Option<DictId>) -> Self {
        Self {
            dicts,
            active: RwLock::new(active),
        }
    }

    pub fn dicts(&self) -> &Arc<DictStore> {
        &self.dicts
    }

    pub fn active_dict(&self) -> Option<DictId> {
        *self.active.read()
    }

    pub fn set_active_dict(&self, id: Option<DictId>) {
        *self.active.write() = id;
    }

    fn phrases(&self, block: &[u8], fast: bool) -> Option<Vec<u8>> {
        let dict_id = *self.active.read();
        let dict_id = dict_id?;
        let compiled = self.dicts.resolve(dict_id).ok()?;
        let body = if fast {
            compiled.encoder.encode_tiled_fast(block)?
        } else {
            compiled.encoder.encode_tiled(block)?
        };
        #[cfg(debug_assertions)]
        if decode_tiled(&compiled.decoder, &body, block.len())? != block {
            return None;
        }
        let mut packed = Vec::with_capacity(1 + DICT_ID_BYTES + body.len());
        packed.push(Mode::Phrases as u8);
        packed.extend_from_slice(compiled.id.as_bytes());
        packed.extend_from_slice(&body);
        Some(packed)
    }

    fn encode_with_mode(&self, block: &[u8], fast: bool) -> Result<Vec<u8>, CodecError> {
        if block.len() > MAX_BLOCK_BYTES {
            return Err(CodecError::TooLarge(block.len()));
        }
        match self.phrases(block, fast) {
            Some(packed) if packed.len().saturating_mul(4) <= block.len() => Ok(packed),
            phrased => {
                let plain = encode_fallback_plain(block)?;
                Ok(phrased
                    .filter(|packed| packed.len() < plain.len())
                    .unwrap_or(plain))
            }
        }
    }
}

impl Codec for Chat2 {
    fn id(&self) -> CodecId {
        CHAT_2
    }

    fn name(&self) -> &'static str {
        "chat-2"
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
        self.encode_with_mode(block, false)
    }

    fn encode_fast(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
        self.encode_with_mode(block, true)
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError> {
        if raw_size > MAX_BLOCK_BYTES {
            return Err(CodecError::TooLarge(raw_size));
        }
        let short = CodecError::Damaged("block is too short");
        let (&mode, rest) = packed.split_first().ok_or(short)?;
        let block = match Mode::try_from(mode)? {
            Mode::Phrases => {
                let (id_bytes, body) = rest
                    .split_first_chunk::<DICT_ID_BYTES>()
                    .ok_or(CodecError::Damaged("missing dictionary header"))?;
                let compiled = self.dicts.resolve(DictId(*id_bytes))?;
                decode_tiled(&compiled.decoder, body, raw_size)
                    .ok_or(CodecError::Damaged("phrase body"))?
            }
            mode => decode_plain(mode, rest, raw_size)?,
        };
        if block.len() == raw_size {
            return Ok(block);
        }
        Err(CodecError::Damaged("size does not match"))
    }
}

impl<'a> TiledLanes<'a> {
    fn start(decoder: &'a Decoder, packed: &'a [u8], raw_size: usize) -> Option<(Self, usize)> {
        let (symbols, first) = read_varint(packed)?;
        let (words, second) = read_varint(packed.get(first..)?)?;
        let num_tiles = symbols.div_ceil(TILE_SYMS).max(1);
        let tile_classes_at = first.checked_add(second)?;
        let classes_len = num_tiles.checked_mul(CLASS_BYTES)?;
        let at = tile_classes_at.checked_add(classes_len)?;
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
        let plausible = end <= tail
            && symbols <= max_from_raw.min(max_from_packed)
            && raw_size <= symbols.saturating_mul(MAX_BYTES_PER_SYMBOL);
        let lanes = Self {
            decoder,
            packed,
            states,
            classes: [0; LANES],
            tile_classes_at,
            at,
            end,
            num_tiles,
        };
        plausible.then_some((lanes, symbols))
    }

    fn load_tile_classes(&mut self, tile_idx: usize) -> Option<()> {
        let offset = self.tile_classes_at + tile_idx * CLASS_BYTES;
        let mut marks = [0u8; 8];
        marks[..CLASS_BYTES].copy_from_slice(self.packed.get(offset..offset + CLASS_BYTES)?);
        let marks = u64::from_le_bytes(marks);
        if tile_idx == 0 {
            self.classes[0] = 0;
        } else {
            self.classes[0] = self.classes[LANES - 1];
        }
        for (lane, class) in self.classes.iter_mut().enumerate().skip(1) {
            *class = (marks >> (CLASS_BITS * (lane - 1))) as usize & 31;
        }
        Some(())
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

    fn decode_tile(&mut self, tile_len: usize, buf: &mut [u32; TILE_SYMS]) -> Option<()> {
        let depth = tile_len.div_ceil(LANES);
        let full = tile_len.saturating_sub(depth * (LANES - 1));
        for index in 0..full {
            let window: [u8; WORDS_PER_ROUND] = *self.packed.get(self.at..)?.first_chunk()?;
            let mut used = 0;
            for lane in 0..LANES {
                let refill = [
                    window[used % WORDS_PER_ROUND],
                    window[(used + 1) % WORDS_PER_ROUND],
                ];
                let (value, low) = self.step(lane, refill)?;
                buf[lane * depth + index] = value;
                used += usize::from(low) * 2;
            }
            self.at += used;
        }
        for index in full..depth {
            for lane in 0..LANES {
                let target = lane * depth + index;
                if target >= tile_len {
                    break;
                }
                let refill = *self.packed.get(self.at..)?.first_chunk()?;
                let (value, low) = self.step(lane, refill)?;
                buf[target] = value;
                self.at += usize::from(low) * 2;
            }
        }
        Some(())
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

impl BitStream<'_> {
    #[inline(always)]
    fn value(&mut self, symbol: u32) -> Option<usize> {
        let bits = symbol & 15;
        let bytes = self.packed.get(self.bit >> 3..)?.first_chunk()?;
        let window = u64::from_le_bytes(*bytes) >> (self.bit & 7);
        self.bit += bits as usize;
        let extra = (window & ((1 << bits) - 1)) as usize;
        Some((symbol >> 10) as usize + extra * (symbol >> 4 & 63) as usize)
    }
}

fn decode_tiled(decoder: &Decoder, packed: &[u8], raw_size: usize) -> Option<Vec<u8>> {
    let (mut lanes, count) = TiledLanes::start(decoder, packed, raw_size)?;
    let mut out = vec![0u8; raw_size + SLACK_BYTES];
    let mut to = 0usize;
    let mut bits = BitStream {
        packed,
        bit: lanes.end * 8,
    };
    let mut pending = PendingCopy::None;
    let mut tile_buf = [0u32; TILE_SYMS];
    let mut remaining = count;

    for tile_idx in 0..lanes.num_tiles {
        let tile_len = remaining.min(TILE_SYMS);
        lanes.load_tile_classes(tile_idx)?;
        lanes.decode_tile(tile_len, &mut tile_buf)?;
        remaining -= tile_len;
        assemble_tile(
            decoder,
            &tile_buf[..tile_len],
            &mut bits,
            &mut out,
            raw_size,
            &mut to,
            &mut pending,
        )?;
    }

    if lanes.at != lanes.end || pending != PendingCopy::None || to != raw_size {
        return None;
    }
    let hidden = lanes.hidden(count)?;
    if hidden.size != raw_size {
        return None;
    }
    out.truncate(raw_size);
    (crc32c::crc32c(&out) == hidden.checksum).then_some(out)
}

#[inline(always)]
fn assemble_tile(
    decoder: &Decoder,
    symbols: &[u32],
    bits: &mut BitStream<'_>,
    out: &mut [u8],
    size: usize,
    to: &mut usize,
    pending: &mut PendingCopy,
) -> Option<()> {
    let mut idx = 0usize;
    let len = symbols.len();
    if *pending != PendingCopy::None {
        match *pending {
            PendingCopy::Length => {
                if idx >= len {
                    return Some(());
                }
                let copy_len = bits.value(symbols[idx])?;
                idx += 1;
                if idx >= len {
                    *pending = PendingCopy::Distance(copy_len);
                    return Some(());
                }
                let distance = bits.value(symbols[idx])?;
                idx += 1;
                if distance == 0 || distance > *to || copy_len > size.checked_sub(*to)? {
                    return None;
                }
                copy_back(out, *to, copy_len, distance)?;
                *to += copy_len;
                *pending = PendingCopy::None;
            }
            PendingCopy::Distance(copy_len) => {
                if idx >= len {
                    return Some(());
                }
                let distance = bits.value(symbols[idx])?;
                idx += 1;
                if distance == 0 || distance > *to || copy_len > size.checked_sub(*to)? {
                    return None;
                }
                copy_back(out, *to, copy_len, distance)?;
                *to += copy_len;
                *pending = PendingCopy::None;
            }
            PendingCopy::None => {}
        }
    }

    let text = decoder.text.as_slice();
    let mut out_pos = *to;
    while idx < len {
        let at = bits.value(symbols[idx])?;
        idx += 1;
        let entry: &[u8; PHRASE_BYTES + 1] = text.get(at..)?.first_chunk()?;
        let (&mark, phrase) = entry.split_first()?;
        if usize::from(mark) <= PHRASE_BYTES {
            let phrase: &[u8; PHRASE_BYTES] = phrase.first_chunk()?;
            *out.get_mut(out_pos..)?.first_chunk_mut()? = *phrase;
            out_pos += usize::from(mark);
            continue;
        }
        if mark != COPY_MARK {
            return None;
        }
        if idx >= len {
            *pending = PendingCopy::Length;
            break;
        }
        let copy_len = bits.value(symbols[idx])?;
        idx += 1;
        if idx >= len {
            *pending = PendingCopy::Distance(copy_len);
            break;
        }
        let distance = bits.value(symbols[idx])?;
        idx += 1;
        if distance == 0 || distance > out_pos || copy_len > size.checked_sub(out_pos)? {
            return None;
        }
        copy_back(out, out_pos, copy_len, distance)?;
        out_pos += copy_len;
    }
    if out_pos > size {
        return None;
    }
    *to = out_pos;
    Some(())
}
