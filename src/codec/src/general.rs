use std::cell::RefCell;

use kernel::{Codec, CodecError, CodecId};
use zstd::bulk::{Compressor, Decompressor};

use crate::ZSTD;

const DEFAULT_LEVEL: i32 = 3;
const MAX_BLOCK_BYTES: usize = 1 << 28;

thread_local! {
    static COMPRESSOR: RefCell<Option<(i32, Compressor<'static>)>> = const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zstd {
    level: i32,
}

impl Zstd {
    pub fn with_level(level: i32) -> Self {
        let allowed = zstd::compression_level_range();
        Self {
            level: level.clamp(*allowed.start(), *allowed.end()),
        }
    }
}

impl Default for Zstd {
    fn default() -> Self {
        Self::with_level(DEFAULT_LEVEL)
    }
}

impl Codec for Zstd {
    fn id(&self) -> CodecId {
        ZSTD
    }

    fn name(&self) -> &'static str {
        "zstd"
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
        if block.len() > MAX_BLOCK_BYTES {
            return Err(CodecError::TooLarge(block.len()));
        }
        let refused = |_| CodecError::Damaged("zstd refused the block");
        COMPRESSOR.with(|cell| {
            let mut slot = cell.borrow_mut();
            let rebuild = slot.as_ref().is_none_or(|(level, _)| *level != self.level);
            if rebuild {
                let mut compressor = Compressor::new(self.level).map_err(refused)?;
                compressor.include_checksum(true).map_err(refused)?;
                *slot = Some((self.level, compressor));
            }
            let Some((_, compressor)) = slot.as_mut() else {
                return Err(CodecError::Damaged("zstd refused the block"));
            };
            compressor.compress(block).map_err(refused)
        })
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError> {
        if raw_size > MAX_BLOCK_BYTES {
            return Err(CodecError::TooLarge(raw_size));
        }
        DECOMPRESSOR.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                let decompressor =
                    Decompressor::new().map_err(|_| CodecError::Damaged("zstd body"))?;
                *slot = Some(decompressor);
            }
            let Some(decompressor) = slot.as_mut() else {
                return Err(CodecError::Damaged("zstd body"));
            };
            decompressor
                .decompress(packed, raw_size)
                .map_err(|_| CodecError::Damaged("zstd body"))
        })
    }
}
