use std::cell::RefCell;
use std::io::Read;

use kernel::{Codec, CodecError, CodecId};
use zstd::bulk::Compressor;

use crate::ZSTD;

const DEFAULT_LEVEL: i32 = 3;
const MAX_BLOCK_BYTES: usize = 1 << 28;
const INITIAL_DECODE_CAP: usize = 64 << 10;

thread_local! {
    static COMPRESSOR: RefCell<Option<(i32, Compressor<'static>)>> = const { RefCell::new(None) };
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
        let out =
            decompress_zstd_bounded(packed, raw_size).ok_or(CodecError::Damaged("zstd body"))?;
        if out.len() != raw_size {
            return Err(CodecError::Damaged("size does not match"));
        }
        Ok(out)
    }
}

pub(crate) fn decompress_zstd_bounded(body: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let decoder = zstd::stream::read::Decoder::new(body).ok()?;
    let limit = u64::try_from(max_bytes).ok()?.checked_add(1)?;
    let mut limited = decoder.take(limit);
    let mut out = Vec::with_capacity(max_bytes.min(INITIAL_DECODE_CAP));
    limited.read_to_end(&mut out).ok()?;
    (out.len() <= max_bytes).then_some(out)
}

#[cfg(test)]
mod tests {
    use kernel::Codecs;

    use super::*;

    #[test]
    fn zstd_codec_and_default_register_round_trip() {
        let mut codecs = Codecs::default();
        crate::register(&mut codecs).unwrap();

        let zstd = codecs.named("zstd").unwrap();
        assert_eq!(zstd.id(), ZSTD);

        for sample in [
            b"".as_slice(),
            b"short",
            &b"enola columnar zstd payload repeated ".repeat(64),
        ] {
            let packed = zstd.encode(sample).unwrap();
            let decoded = codecs.decode(ZSTD, &packed, sample.len()).unwrap();
            assert_eq!(decoded, sample);
        }

        let packed = zstd.encode(b"exact length check").unwrap();
        assert!(matches!(
            codecs.decode(ZSTD, &packed, 4),
            Err(CodecError::Damaged(_))
        ));
        assert!(matches!(
            codecs.decode(ZSTD, b"not-zstd-frame", 10),
            Err(CodecError::Damaged(_))
        ));
    }
}
