use std::cell::RefCell;

use kernel::{Codec, CodecError, CodecId};
use zstd::bulk::{Compressor, Decompressor};
use zstd::stream::raw::{Decoder as StreamDecoder, InBuffer, Operation as _, OutBuffer};

use crate::ZSTD;

const DEFAULT_LEVEL: i32 = 3;
const MAX_BLOCK_BYTES: usize = 1 << 28;
const INITIAL_DECODE_CAP: usize = 64 << 10;
const PREFIX_BULK_LIMIT: usize = 32 << 10;

thread_local! {
    static COMPRESSOR: RefCell<Option<(i32, Compressor<'static>)>> = const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
    static STREAM_DECOMPRESSOR: RefCell<Option<StreamDecoder<'static>>> =
        const { RefCell::new(None) };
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
        if want == 0 {
            out.clear();
            return Ok(());
        }
        if decompress_zstd_prefix_into(packed, raw_size, want, out) {
            Ok(())
        } else {
            out.clear();
            Err(CodecError::Damaged("zstd body"))
        }
    }
}

fn with_stream_decompressor<T>(
    f: impl FnOnce(&mut StreamDecoder<'static>) -> Option<T>,
) -> Option<T> {
    STREAM_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(StreamDecoder::new().ok()?);
        }
        let decoder = slot.as_mut()?;
        decoder.reinit().ok()?;
        f(decoder)
    })
}

pub(crate) fn decompress_zstd_bounded(body: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    match zstd::zstd_safe::get_frame_content_size(body) {
        Ok(Some(size)) => {
            if size > u64::try_from(max_bytes).ok()? {
                return None;
            }
            let cap = usize::try_from(size).ok()?;
            DECOMPRESSOR.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_none() {
                    *slot = Some(Decompressor::new().ok()?);
                }
                let decomp = slot.as_mut()?;
                let out = decomp.decompress(body, cap).ok()?;
                (out.len() <= max_bytes).then_some(out)
            })
        }
        Ok(None) => decompress_zstd_stream_bounded(body, max_bytes),
        Err(_) => None,
    }
}

fn decompress_zstd_exact_into(body: &[u8], raw_size: usize, out: &mut Vec<u8>) -> bool {
    match zstd::zstd_safe::get_frame_content_size(body) {
        Ok(Some(size)) => {
            if size != raw_size as u64 {
                out.clear();
                return false;
            }
            out.resize(raw_size, 0);
            let written = DECOMPRESSOR.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_none() {
                    *slot = Some(Decompressor::new().ok()?);
                }
                slot.as_mut()?
                    .decompress_to_buffer(body, &mut out[..raw_size])
                    .ok()
            });
            if written == Some(raw_size) {
                true
            } else {
                out.clear();
                false
            }
        }
        Ok(None) => {
            if decompress_zstd_stream_bounded_into(body, raw_size, out) && out.len() == raw_size {
                true
            } else {
                out.clear();
                false
            }
        }
        Err(_) => {
            out.clear();
            false
        }
    }
}

fn decompress_zstd_stream_bounded_into(body: &[u8], max_bytes: usize, out: &mut Vec<u8>) -> bool {
    out.clear();
    if body.is_empty() {
        return false;
    }
    let ok = with_stream_decompressor(|decoder| {
        out.reserve(max_bytes.min(INITIAL_DECODE_CAP));
        let mut input = InBuffer::around(body);
        let mut chunk = [0u8; 16 << 10];
        loop {
            let prev_in = input.pos();
            let mut ob = OutBuffer::around(&mut chunk);
            let hint = decoder.run(&mut input, &mut ob).ok()?;
            let produced = ob.as_slice();
            if out.len().saturating_add(produced.len()) > max_bytes {
                return None;
            }
            out.extend_from_slice(produced);
            if hint == 0 {
                if input.pos() >= input.src.len() {
                    return Some(());
                }
            } else if produced.is_empty() && input.pos() == prev_in {
                return None;
            }
        }
    });
    if ok.is_some() {
        true
    } else {
        out.clear();
        false
    }
}

fn decompress_zstd_stream_bounded(body: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    decompress_zstd_stream_bounded_into(body, max_bytes, &mut out).then_some(out)
}

pub(crate) fn decompress_zstd_prefix_into(
    body: &[u8],
    raw_size: usize,
    prefix_size: usize,
    out: &mut Vec<u8>,
) -> bool {
    let want = prefix_size.min(raw_size);
    if want == 0 {
        out.clear();
        return true;
    }
    if want >= raw_size
        || raw_size <= PREFIX_BULK_LIMIT
        || want.saturating_mul(4) >= raw_size.saturating_mul(3)
    {
        if decompress_zstd_exact_into(body, raw_size, out) {
            out.truncate(want);
            return true;
        }
        out.clear();
        return false;
    }
    out.clear();
    if body.is_empty() {
        return false;
    }
    let ok = with_stream_decompressor(|decoder| {
        out.resize(want, 0);
        let mut input = InBuffer::around(body);
        let mut written = 0usize;
        while written < want {
            let prev_in = input.pos();
            let mut ob = OutBuffer::around(&mut out[written..want]);
            let hint = decoder.run(&mut input, &mut ob).ok()?;
            let made = ob.pos();
            written += made;
            if written == want {
                return Some(());
            }
            if (made == 0 && input.pos() == prev_in)
                || (hint == 0 && input.pos() >= input.src.len())
            {
                return None;
            }
        }
        Some(())
    });
    if ok.is_some() {
        true
    } else {
        out.clear();
        false
    }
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

        let big = b"enola prefix zstd verification payload ".repeat(256);
        let packed_big = zstd.encode(&big).unwrap();
        let mut out = Vec::new();
        for prefix in [0, 1, 17, 4096, big.len() - 1, big.len(), big.len() + 32] {
            let want = prefix.min(big.len());
            codecs
                .decode_prefix_into(ZSTD, &packed_big, big.len(), prefix, &mut out)
                .unwrap();
            assert_eq!(out, &big[..want]);
        }

        // Also test > 32 KiB payload so the TLS stream-decoder prefix path is exercised directly.
        let large = b"enola large stream-prefix zstd payload check ".repeat(2_048);
        assert!(large.len() > PREFIX_BULK_LIMIT);
        let packed_large = zstd.encode(&large).unwrap();
        for prefix in [
            0,
            1,
            64,
            4096,
            20_000,
            large.len() / 2,
            large.len() - 1,
            large.len(),
        ] {
            let want = prefix.min(large.len());
            codecs
                .decode_prefix_into(ZSTD, &packed_large, large.len(), prefix, &mut out)
                .unwrap();
            assert_eq!(out, &large[..want]);
        }
        assert!(matches!(
            zstd.decode_prefix_into(
                &packed_large[..packed_large.len() / 4],
                large.len(),
                20_000,
                &mut out
            ),
            Err(CodecError::Damaged(_))
        ));
        assert!(matches!(
            zstd.decode_prefix_into(
                &packed_big[..packed_big.len() / 2],
                big.len(),
                big.len() - 1,
                &mut out
            ),
            Err(CodecError::Damaged(_))
        ));
        assert!(matches!(
            zstd.decode_prefix_into(b"not-zstd", 64, 16, &mut out),
            Err(CodecError::Damaged(_))
        ));
    }

    #[test]
    fn decompress_zstd_bounded_handles_bulk_tls_and_unknown_size_streaming_fallback() {
        let zstd = Zstd::default();
        let payload = b"known-size bulk TLS zstd frame payload ".repeat(128);
        let bulk_frame = zstd.encode(&payload).unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&bulk_frame).unwrap(),
            Some(payload.len() as u64)
        );
        // Repeated calls exercise the TLS Decompressor reuse path.
        for _ in 0..4 {
            assert_eq!(
                decompress_zstd_bounded(&bulk_frame, payload.len()).as_deref(),
                Some(payload.as_slice())
            );
        }
        assert_eq!(
            decompress_zstd_bounded(&bulk_frame, payload.len() - 1),
            None
        );

        // Empty bulk frame (content size == 0).
        let empty_frame = zstd.encode(b"").unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&empty_frame).unwrap(),
            Some(0)
        );
        assert_eq!(decompress_zstd_bounded(&empty_frame, 0), Some(Vec::new()));

        // Streaming frame with unknown content size exercises the bounded Decoder fallback.
        let streamed_frame = zstd::stream::encode_all(payload.as_slice(), 1).unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&streamed_frame).unwrap(),
            None
        );
        assert_eq!(
            decompress_zstd_bounded(&streamed_frame, payload.len()).as_deref(),
            Some(payload.as_slice())
        );
        assert_eq!(
            decompress_zstd_bounded(&streamed_frame, payload.len() - 1),
            None
        );

        // Corrupt / empty input returns None without panicking.
        assert_eq!(decompress_zstd_bounded(b"", 64), None);
        assert_eq!(decompress_zstd_bounded(b"not-valid-zstd", 64), None);
    }
}
