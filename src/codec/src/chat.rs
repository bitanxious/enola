use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::OnceLock;

use kernel::{Codec, CodecError, CodecId};
use zstd::bulk::Compressor;

#[cfg(feature = "builtin-chat-1")]
use crate::CHAT_1;
use crate::general::{decompress_zstd_bounded, decompress_zstd_prefix_into};
use crate::model::{Decoder, Encoder, build_decoder, build_encoder};
use crate::table::{Table, TableError, read_varint, write_varint};

#[cfg(feature = "builtin-chat-1")]
const FIRST_TABLE: &[u8] = include_bytes!("../tables/chat-1.bin");
const MAX_BLOCK_BYTES: usize = 1 << 24;
const FALLBACK_LEVEL: i32 = 3;
const CHECKSUM_BYTES: usize = 4;

thread_local! {
    static FALLBACK_COMPRESSOR: RefCell<Option<Compressor<'static>>> = const { RefCell::new(None) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Raw = 0,
    Zstd = 1,
    Phrases = 2,
}

pub struct Chat {
    id: CodecId,
    name: &'static str,
    raw: Cow<'static, [u8]>,
    decoder: Decoder,
    encoder: OnceLock<Option<Encoder>>,
}

impl TryFrom<u8> for Mode {
    type Error = CodecError;

    fn try_from(byte: u8) -> Result<Self, CodecError> {
        match byte {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            2 => Ok(Self::Phrases),
            _ => Err(CodecError::Damaged("unknown mode")),
        }
    }
}

impl Chat {
    #[cfg(feature = "builtin-chat-1")]
    pub fn first() -> Result<Self, TableError> {
        Self::from_cow(CHAT_1, "chat-1", Cow::Borrowed(FIRST_TABLE))
    }

    pub fn with_table(id: CodecId, name: &'static str, table: &[u8]) -> Result<Self, TableError> {
        Self::from_cow(id, name, Cow::Owned(table.to_vec()))
    }

    fn from_cow(
        id: CodecId,
        name: &'static str,
        raw: Cow<'static, [u8]>,
    ) -> Result<Self, TableError> {
        let table = Table::parse(&raw)?;
        let decoder = build_decoder(&table)?;
        Ok(Self {
            id,
            name,
            raw,
            decoder,
            encoder: OnceLock::new(),
        })
    }

    pub const fn decoder_memory(&self) -> usize {
        self.decoder.memory()
    }

    fn encoder(&self) -> Option<&Encoder> {
        self.encoder
            .get_or_init(|| {
                let table = Table::parse(&self.raw).ok()?;
                build_encoder(&table).ok()
            })
            .as_ref()
    }

    fn phrases(&self, block: &[u8], fast: bool) -> Option<Vec<u8>> {
        let encoder = self.encoder()?;
        let body = if fast {
            encoder.encode_fast(block)?
        } else {
            encoder.encode(block)?
        };
        #[cfg(debug_assertions)]
        if self.decoder.decode(&body, block.len())? != block {
            return None;
        }
        let mut packed = Vec::with_capacity(1 + body.len());
        packed.push(Mode::Phrases as u8);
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

impl Codec for Chat {
    fn id(&self) -> CodecId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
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
            Mode::Phrases => self
                .decoder
                .decode(rest, raw_size)
                .ok_or(CodecError::Damaged("phrase body"))?,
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
                if want == 0 {
                    out.clear();
                    return Ok(());
                }
                if self
                    .decoder
                    .decode_prefix_into(rest, raw_size, want, out)
                    .is_some()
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

pub(crate) fn encode_fallback_plain(block: &[u8]) -> Result<Vec<u8>, CodecError> {
    let general = compress_fallback(block)?;
    if general.len() < block.len() {
        Ok(encode_plain(Mode::Zstd, block, &general))
    } else {
        Ok(encode_plain(Mode::Raw, block, block))
    }
}

pub(crate) fn encode_plain(mode: Mode, block: &[u8], body: &[u8]) -> Vec<u8> {
    let mut packed = Vec::with_capacity(body.len() + 9);
    packed.push(mode as u8);
    write_varint(&mut packed, block.len());
    packed.extend(crc32c::crc32c(block).to_le_bytes());
    packed.extend_from_slice(body);
    packed
}

pub(crate) fn decode_plain(
    mode: Mode,
    rest: &[u8],
    expected_size: usize,
) -> Result<Vec<u8>, CodecError> {
    let short = CodecError::Damaged("block is too short");
    let (size, used) = read_varint(rest).ok_or_else(|| short.clone())?;
    let (checksum, body) = rest[used..]
        .split_first_chunk::<CHECKSUM_BYTES>()
        .ok_or(short)?;
    if size > MAX_BLOCK_BYTES {
        return Err(CodecError::TooLarge(size));
    }
    if size != expected_size {
        return Err(CodecError::Damaged("size does not match"));
    }
    let block = if mode == Mode::Zstd {
        decompress_zstd_bounded(body, size).ok_or(CodecError::Damaged("zstd body"))?
    } else {
        if body.len() != size {
            return Err(CodecError::Damaged("size does not match"));
        }
        body.to_vec()
    };
    if block.len() == size && crc32c::crc32c(&block) == u32::from_le_bytes(*checksum) {
        return Ok(block);
    }
    Err(CodecError::Damaged("checksum does not match"))
}

pub(crate) fn decode_plain_prefix_into(
    mode: Mode,
    rest: &[u8],
    expected_size: usize,
    prefix_size: usize,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    let want = prefix_size.min(expected_size);
    if want >= expected_size {
        let block = decode_plain(mode, rest, expected_size)?;
        *out = block;
        return Ok(());
    }
    let short = CodecError::Damaged("block is too short");
    let (size, used) = read_varint(rest).ok_or_else(|| {
        out.clear();
        short.clone()
    })?;
    let (_checksum, body) = rest[used..]
        .split_first_chunk::<CHECKSUM_BYTES>()
        .ok_or_else(|| {
            out.clear();
            short
        })?;
    if size > MAX_BLOCK_BYTES {
        out.clear();
        return Err(CodecError::TooLarge(size));
    }
    if size != expected_size {
        out.clear();
        return Err(CodecError::Damaged("size does not match"));
    }
    if want == 0 {
        out.clear();
        return Ok(());
    }
    if mode == Mode::Zstd {
        if decompress_zstd_prefix_into(body, size, want, out) {
            return Ok(());
        }
        out.clear();
        return Err(CodecError::Damaged("zstd body"));
    }
    if body.len() != size {
        out.clear();
        return Err(CodecError::Damaged("size does not match"));
    }
    out.clear();
    out.extend_from_slice(&body[..want]);
    Ok(())
}

pub(crate) fn compress_fallback(block: &[u8]) -> Result<Vec<u8>, CodecError> {
    let refused = |_| CodecError::Damaged("zstd refused the block");
    FALLBACK_COMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(Compressor::new(FALLBACK_LEVEL).map_err(refused)?);
        }
        let Some(compressor) = slot.as_mut() else {
            return Err(CodecError::Damaged("zstd refused the block"));
        };
        compressor.compress(block).map_err(refused)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::CHAT_1;

    #[test]
    fn chat_builds_decoder_only_until_first_encode() {
        let table = include_bytes!("../tables/chat-1.bin");
        let chat = Chat::with_table(CHAT_1, "chat-1", table).unwrap();
        assert!(chat.encoder.get().is_none());
        assert!(chat.decoder_memory() >= 608 * 1024);

        let sample = b"hey is anyone here\nyeah whats up\n";
        let packed = chat.encode(sample).unwrap();
        assert!(chat.encoder.get().is_some());
        assert_eq!(chat.decode(&packed, sample.len()).unwrap(), sample);
    }
}
