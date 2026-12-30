use std::sync::Arc;

use kernel::{Codec, CodecError, CodecId};
use parking_lot::RwLock;

use crate::CHAT_2;
use crate::chat::{Mode, decode_plain, decode_plain_prefix_into, encode_fallback_plain};
use crate::decode::{BitReader, LaneCursor, copy_back};
use crate::dict::{DictId, DictStore};
use crate::encode::{CLASS_BITS, CLASS_BYTES, LANES, TILE_SYMS};
use crate::model::{COPY_MARK, Decoder};
use crate::table::{CLASSES, PHRASE_BYTES, read_varint};

const MAX_BLOCK_BYTES: usize = 1 << 24;
const STATE_BYTES: usize = LANES * 4;
const SLACK_BYTES: usize = PHRASE_BYTES;
const MAX_SYMBOLS_PER_BYTE: usize = 64;
const MAX_BYTES_PER_SYMBOL: usize = 65_536;
const DICT_ID_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingCopy {
    None,
    Length,
    Distance(usize),
}

struct TiledLanes<'a> {
    cursor: LaneCursor<'a>,
    tile_classes_at: usize,
    num_tiles: usize,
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
        let encoder = compiled.encoder()?;
        let body = if fast {
            encoder.encode_tiled_fast(block)?
        } else {
            encoder.encode_tiled(block)?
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

    fn decode_prefix_into(
        &self,
        packed: &[u8],
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        if raw_size > MAX_BLOCK_BYTES {
            out.clear();
            return Err(CodecError::TooLarge(raw_size));
        }
        let want = prefix_size.min(raw_size);
        if want >= raw_size {
            let block = self.decode(packed, raw_size)?;
            *out = block;
            return Ok(());
        }
        let short = CodecError::Damaged("block is too short");
        let (&mode, rest) = packed.split_first().ok_or_else(|| {
            out.clear();
            short
        })?;
        match Mode::try_from(mode)? {
            Mode::Phrases => {
                let (id_bytes, body) =
                    rest.split_first_chunk::<DICT_ID_BYTES>().ok_or_else(|| {
                        out.clear();
                        CodecError::Damaged("missing dictionary header")
                    })?;
                let compiled = self
                    .dicts
                    .resolve(DictId(*id_bytes))
                    .inspect_err(|_| out.clear())?;
                if want == 0 {
                    out.clear();
                    return Ok(());
                }
                if decode_tiled_prefix_into(&compiled.decoder, body, raw_size, want, out).is_some()
                {
                    Ok(())
                } else {
                    out.clear();
                    Err(CodecError::Damaged("phrase body"))
                }
            }
            mode => decode_plain_prefix_into(mode, rest, raw_size, want, out),
        }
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
        let mut states = [0u32; LANES];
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
            cursor: LaneCursor {
                table: &decoder.table,
                packed,
                states,
                classes: [0; LANES],
                at,
                end,
            },
            tile_classes_at,
            num_tiles,
        };
        plausible.then_some((lanes, symbols))
    }

    fn load_tile_classes(&mut self, tile_idx: usize) -> Option<()> {
        let offset = self.tile_classes_at + tile_idx * CLASS_BYTES;
        let mut marks = [0u8; 8];
        marks[..CLASS_BYTES].copy_from_slice(self.cursor.packed.get(offset..offset + CLASS_BYTES)?);
        let marks = u64::from_le_bytes(marks);
        if tile_idx == 0 {
            self.cursor.classes[0] = 0;
        } else {
            self.cursor.classes[0] = self.cursor.classes[LANES - 1];
        }
        for (lane, class) in self.cursor.classes.iter_mut().enumerate().skip(1) {
            let parsed = (marks >> (CLASS_BITS * (lane - 1))) as usize & 31;
            if parsed >= CLASSES {
                return None;
            }
            *class = parsed;
        }
        Some(())
    }
}

fn decode_tiled(decoder: &Decoder, packed: &[u8], raw_size: usize) -> Option<Vec<u8>> {
    let (mut lanes, count) = TiledLanes::start(decoder, packed, raw_size)?;
    let mut out = vec![0u8; raw_size + SLACK_BYTES];
    let mut to = 0usize;
    let mut bits = BitReader::new(packed, lanes.cursor.end);
    let mut pending = PendingCopy::None;
    let mut tile_buf = [0u32; TILE_SYMS];
    let mut remaining = count;
    let mut crc = 0u32;

    for tile_idx in 0..lanes.num_tiles {
        let tile_len = remaining.min(TILE_SYMS);
        lanes.load_tile_classes(tile_idx)?;
        lanes.cursor.decode_chunk(tile_len, &mut tile_buf)?;
        remaining -= tile_len;
        let tile_start = to;
        assemble_tile::<false>(
            decoder,
            &tile_buf[..tile_len],
            &mut bits,
            &mut out,
            raw_size,
            raw_size,
            &mut to,
            &mut pending,
        )?;
        crc = crc32c::crc32c_append(crc, &out[tile_start..to]);
    }

    if lanes.cursor.at != lanes.cursor.end || pending != PendingCopy::None || to != raw_size {
        return None;
    }
    let hidden = lanes.cursor.hidden(count)?;
    if hidden.size != raw_size {
        return None;
    }
    out.truncate(raw_size);
    (crc == hidden.checksum).then_some(out)
}

fn decode_tiled_prefix_into(
    decoder: &Decoder,
    packed: &[u8],
    raw_size: usize,
    prefix_size: usize,
    out: &mut Vec<u8>,
) -> Option<()> {
    let want = prefix_size.min(raw_size);
    if want >= raw_size {
        *out = decode_tiled(decoder, packed, raw_size)?;
        return Some(());
    }
    let (mut lanes, count) = TiledLanes::start(decoder, packed, raw_size)?;
    out.clear();
    out.resize(want + SLACK_BYTES, 0);
    let mut to = 0usize;
    let mut bits = BitReader::new(packed, lanes.cursor.end);
    let mut pending = PendingCopy::None;
    let mut tile_buf = [0u32; TILE_SYMS];
    let mut remaining = count;

    for tile_idx in 0..lanes.num_tiles {
        let tile_len = remaining.min(TILE_SYMS);
        lanes.load_tile_classes(tile_idx)?;
        lanes.cursor.decode_chunk(tile_len, &mut tile_buf)?;
        remaining -= tile_len;
        assemble_tile::<true>(
            decoder,
            &tile_buf[..tile_len],
            &mut bits,
            out,
            raw_size,
            want,
            &mut to,
            &mut pending,
        )?;
        if to >= want {
            break;
        }
    }

    if to < want {
        return None;
    }
    out.truncate(want);
    Some(())
}

#[inline(always)]
fn apply_copy_back<const PREFIX: bool>(
    out: &mut [u8],
    raw_size: usize,
    stop_at: usize,
    out_pos: &mut usize,
    copy_len: usize,
    distance: usize,
) -> Option<bool> {
    if distance == 0 || distance > *out_pos || copy_len > raw_size.checked_sub(*out_pos)? {
        return None;
    }
    let emit_len = if PREFIX {
        copy_len.min(stop_at.saturating_sub(*out_pos))
    } else {
        copy_len
    };
    copy_back(out, *out_pos, emit_len, distance)?;
    *out_pos += emit_len;
    Some(PREFIX && *out_pos >= stop_at)
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn assemble_tile<const PREFIX: bool>(
    decoder: &Decoder,
    symbols: &[u32],
    bits: &mut BitReader<'_>,
    out: &mut [u8],
    raw_size: usize,
    stop_at: usize,
    to: &mut usize,
    pending: &mut PendingCopy,
) -> Option<()> {
    let mut idx = 0usize;
    let len = symbols.len();
    let mut out_pos = *to;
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
                let done = apply_copy_back::<PREFIX>(
                    out,
                    raw_size,
                    stop_at,
                    &mut out_pos,
                    copy_len,
                    distance,
                )?;
                *pending = PendingCopy::None;
                if done {
                    *to = out_pos;
                    return Some(());
                }
            }
            PendingCopy::Distance(copy_len) => {
                if idx >= len {
                    return Some(());
                }
                let distance = bits.value(symbols[idx])?;
                idx += 1;
                let done = apply_copy_back::<PREFIX>(
                    out,
                    raw_size,
                    stop_at,
                    &mut out_pos,
                    copy_len,
                    distance,
                )?;
                *pending = PendingCopy::None;
                if done {
                    *to = out_pos;
                    return Some(());
                }
            }
            PendingCopy::None => {}
        }
    }

    let text = decoder.text.as_slice();
    while idx < len {
        let at = bits.value(symbols[idx])?;
        idx += 1;
        let entry: &[u8; PHRASE_BYTES + 1] = text.get(at..)?.first_chunk()?;
        let (&mark, phrase) = entry.split_first()?;
        if usize::from(mark) <= PHRASE_BYTES {
            let phrase: &[u8; PHRASE_BYTES] = phrase.first_chunk()?;
            *out.get_mut(out_pos..)?.first_chunk_mut()? = *phrase;
            out_pos += usize::from(mark);
            if PREFIX && out_pos >= stop_at {
                if out_pos > raw_size {
                    return None;
                }
                *to = out_pos;
                return Some(());
            }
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
        if apply_copy_back::<PREFIX>(out, raw_size, stop_at, &mut out_pos, copy_len, distance)? {
            *to = out_pos;
            return Some(());
        }
    }
    if out_pos > raw_size {
        return None;
    }
    *to = out_pos;
    Some(())
}
