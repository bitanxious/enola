#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::precedence,
    clippy::similar_names,
    clippy::unreadable_literal
)]

#[cfg(panic = "abort")]
compile_error!("media crate requires panic = \"unwind\" to isolate third-party decoder panics");

mod choice;
mod colour;
mod container;
mod encoder;
mod obu;
mod orientation;
mod planes;
mod profile;
mod source;
mod stored;

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use mixing::{Coder, Knowledge};
use rav1d::src::packed::{self, Picture};

pub use choice::Judge;
pub use encoder::{Format, Settings};
pub use mixing::TableError;
pub use still::{Effort, EncodeError, Quality};
pub use stored::{STILL_1, StillCodec, configure_max_threads, register};

pub const MOST_PIXELS: usize = 2_560 * 2_560;

const TILE_PADDING: [u8; 16] = [0x80; 16];

thread_local! {
    static CONTAINED: Cell<bool> = const { Cell::new(false) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Colour {
    Opponent = 0,
    Video = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MediaError {
    #[error("still image is damaged: {0}")]
    Damaged(&'static str),
    #[error("still image uses unknown version {0}")]
    UnknownVersion(u8),
    #[error("jpeg cannot be read")]
    Source,
    #[error("jpeg colours cannot be converted to srgb")]
    Colours,
    #[error("image of {width} by {height} is too large")]
    TooLarge { width: usize, height: usize },
    #[error("av1 stream cannot be packed: {0}")]
    Unpackable(&'static str),
    #[error("av1 encoding failed")]
    Encode(#[from] EncodeError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub width: usize,
    pub height: usize,
    pub rgb: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Still {
    knowledge: Arc<Knowledge>,
}

impl Still {
    pub fn load() -> Result<Self, TableError> {
        Ok(Self {
            knowledge: Arc::new(Knowledge::load()?),
        })
    }

    pub fn decode(&self, file: &[u8]) -> Result<Image, MediaError> {
        let (colour, picture) = self.unpack(file)?;
        let rgb = contained(|| {
            Some(match colour {
                Colour::Opponent => colour::rgb_from_opponent(&picture),
                Colour::Video => colour::rgb_from_video(&picture),
            })
        })
        .ok_or(MediaError::Damaged("colour decode"))?;
        Ok(Image {
            width: picture.width,
            height: picture.height,
            rgb,
        })
    }

    fn unpack(&self, file: &[u8]) -> Result<(Colour, Picture), MediaError> {
        let (colour, payload) = container::open(file)?;
        let picture = contained(|| self.read(payload)).ok_or(MediaError::Damaged("contents"))?;
        let fits = match colour {
            Colour::Opponent => picture.halved == (true, true),
            Colour::Video => picture.halved.0 == picture.halved.1,
        };
        if fits && !picture.planes[1].is_empty() {
            Ok((colour, picture))
        } else {
            Err(MediaError::Damaged("colour layout"))
        }
    }

    fn read(&self, payload: &[u8]) -> Option<Picture> {
        let (mut coder, [sequence, mut frame]) = Coder::decoder(&self.knowledge, payload.to_vec());
        if coder.is_exhausted() {
            return None;
        }
        let (width, height) = obu::dimensions(&sequence)?;
        if width.checked_mul(height)? > payload.len().saturating_mul(16_384).max(16_384) {
            return None;
        }
        coder.resize(width, height);
        frame.extend(TILE_PADDING);
        let stream = obu::join(&sequence, &frame);
        let (picture, coder) = packed::decode(&stream, Some(coder)).ok()?;
        coder.filter(|c| !c.is_exhausted()).map(|_| picture)
    }
}

pub fn is_contained() -> bool {
    CONTAINED.get()
}

fn contained<T>(work: impl FnOnce() -> Option<T>) -> Option<T> {
    let before = CONTAINED.replace(true);
    let outcome = catch_unwind(AssertUnwindSafe(work));
    CONTAINED.set(before);
    outcome.ok().flatten()
}
