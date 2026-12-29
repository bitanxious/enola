use std::cell::RefCell;

use kernel::{Codec, CodecError, CodecId};
use zstd::bulk::Compressor;

#[cfg(feature = "builtin-chat-1")]
use crate::CHAT_1;
use crate::general::decompress_zstd_bounded;
use crate::model::{Decoder, Encoder, build};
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
    encoder: Encoder,
    decoder: Decoder,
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
        Self::with_table(CHAT_1, "chat-1", FIRST_TABLE)
    }

    pub fn with_table(id: CodecId, name: &'static str, table: &[u8]) -> Result<Self, TableError> {
        let (encoder, decoder) = build(&Table::parse(table)?)?;
        Ok(Self {
            id,
            name,
            encoder,
            decoder,
        })
    }

    pub const fn decoder_memory(&self) -> usize {
        self.decoder.memory()
    }

    fn phrases(&self, block: &[u8], fast: bool) -> Option<Vec<u8>> {
        let body = if fast {
            self.encoder.encode_fast(block)?
        } else {
            self.encoder.encode(block)?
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
