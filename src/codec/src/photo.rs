mod coder;
mod container;
mod curves;
mod huffman;
mod jpeg;
mod mixer;
mod model;
mod network;
mod predictor;
mod scan;
mod tables;
pub(crate) mod v2;

use std::sync::{Arc, OnceLock};

use kernel::{Codec, CodecError, CodecId};

use crate::PHOTO_1;
use coder::{Decoder, Encoder};
use container::{STORED, Skeleton};
use model::code_frame;
use tables::{TableError, Tables};

const MAX_JPEG_BYTES: usize = 1 << 26;
const CHECKSUM_BYTES: usize = 4;
const LEAST_BITS_PER_BLOCK: usize = 1;

#[derive(Default)]
pub struct Photo {
    tables: OnceLock<Result<Arc<Tables>, TableError>>,
}

impl Photo {
    pub fn is_stored(packed: &[u8]) -> bool {
        packed.get(CHECKSUM_BYTES) == Some(&STORED)
    }

    fn tables(&self) -> Result<&Tables, CodecError> {
        let tables = self.tables.get_or_init(Tables::builtin);
        tables
            .as_deref()
            .map_err(|_| CodecError::Damaged("built-in photo table"))
    }

    fn model(&self, jpeg: &[u8]) -> Result<Option<Vec<u8>>, CodecError> {
        let tables = self.tables()?;
        Ok(model(tables, jpeg))
    }

    fn rebuild(&self, mut body: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError> {
        let skeleton = Skeleton::read(&mut body).ok_or(CodecError::Damaged("header"))?;
        let headers = skeleton.headers().ok_or(CodecError::Damaged("markers"));
        let mut headers = headers?;
        if body.is_empty() || headers.frame.block_count() * LEAST_BITS_PER_BLOCK > raw_size * 8 {
            return Err(CodecError::Damaged("size does not match"));
        }
        headers.frame.allocate();
        let mut decoder = Decoder::new(body);
        code_frame(self.tables()?, &mut decoder, &mut headers.frame)
            .ok_or(CodecError::Damaged("coefficients"))?;
        let jpeg = skeleton.render(&headers, raw_size);
        let jpeg = jpeg.ok_or(CodecError::Damaged("scan"))?;
        if jpeg.len() != raw_size {
            return Err(CodecError::Damaged("size does not match"));
        }
        Ok(jpeg)
    }
}

impl Codec for Photo {
    fn id(&self) -> CodecId {
        PHOTO_1
    }

    fn name(&self) -> &'static str {
        "photo-1"
    }

    fn encode(&self, jpeg: &[u8]) -> Result<Vec<u8>, CodecError> {
        if jpeg.len() > MAX_JPEG_BYTES {
            return Err(CodecError::TooLarge(jpeg.len()));
        }
        let modelled = self.model(jpeg)?.filter(|packed| {
            let smaller = packed.len() <= jpeg.len() + CHECKSUM_BYTES;
            smaller && self.decode(packed, jpeg.len()).as_deref() == Ok(jpeg)
        });
        Ok(modelled.unwrap_or_else(|| {
            let mut packed = checksum(jpeg).to_vec();
            packed.push(STORED);
            packed.extend_from_slice(jpeg);
            packed
        }))
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError> {
        if raw_size > MAX_JPEG_BYTES {
            return Err(CodecError::TooLarge(raw_size));
        }
        let short = CodecError::Damaged("file is too short");
        let (expected, body) = packed
            .split_first_chunk::<CHECKSUM_BYTES>()
            .ok_or_else(|| short.clone())?;
        let jpeg = match body.split_first().ok_or(short)? {
            (&STORED, jpeg) if jpeg.len() == raw_size => jpeg.to_vec(),
            (&STORED, _) => return Err(CodecError::Damaged("size does not match")),
            _ => self.rebuild(body, raw_size)?,
        };
        if checksum(&jpeg) != *expected {
            return Err(CodecError::Damaged("checksum does not match"));
        }
        Ok(jpeg)
    }
}

fn model(tables: &Tables, jpeg: &[u8]) -> Option<Vec<u8>> {
    let (skeleton, mut headers) = Skeleton::split(jpeg)?;
    let mut packed = checksum(jpeg).to_vec();
    packed.extend(skeleton.write(&headers.frame));
    let mut encoder = Encoder::new();
    code_frame(tables, &mut encoder, &mut headers.frame)?;
    packed.extend(encoder.finish());
    Some(packed)
}

fn checksum(jpeg: &[u8]) -> [u8; CHECKSUM_BYTES] {
    crc32c::crc32c(jpeg).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLES: [&[u8]; 3] = [
        include_bytes!("../tests/photos/portrait.jpg"),
        include_bytes!("../tests/photos/progressive.jpg"),
        include_bytes!("../tests/photos/restarts.jpg"),
    ];

    #[test]
    fn survives_damage_with_a_repaired_checksum() {
        let photo = Photo::default();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |limit: usize| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (state >> 33) as usize % limit
        };
        let mut repaired = 0;
        for jpeg in SAMPLES {
            let packed = photo.encode(jpeg).unwrap();
            assert!(!Photo::is_stored(&packed));
            for round in 0..400 {
                let mut damaged = packed.clone();
                let reach = if round % 2 == 0 { 40 } else { packed.len() };
                let at = CHECKSUM_BYTES + random(reach - CHECKSUM_BYTES);
                damaged[at] ^= 1 << random(8);
                if round % 5 == 0 {
                    damaged.truncate(at + 1);
                }
                let changed = photo.rebuild(&damaged[CHECKSUM_BYTES..], jpeg.len());
                let Ok(changed) = changed else {
                    continue;
                };
                damaged[..CHECKSUM_BYTES].copy_from_slice(&checksum(&changed));
                assert_eq!(photo.decode(&damaged, jpeg.len()), Ok(changed));
                repaired += 1;
            }
        }
        assert!(repaired > 0);
    }
}
