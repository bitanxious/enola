#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::inline_always,
    clippy::needless_range_loop
)]

mod chat;
mod decode;
mod encode;
mod general;
mod model;
mod photo;
mod table;

pub use chat::Chat;
pub use general::Zstd;
pub use photo::Photo;
pub use table::TableError;

use kernel::{CodecError, CodecId, Codecs};

pub const ZSTD: CodecId = CodecId(1);
pub const CHAT_1: CodecId = CodecId(2);
pub const PHOTO_1: CodecId = CodecId(3);

pub fn register(codecs: &mut Codecs) -> Result<(), RegisterError> {
    codecs.add(Zstd::default())?;
    #[cfg(feature = "builtin-chat-1")]
    codecs.add(Chat::first()?)?;
    codecs.add(Photo::default())?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegisterError {
    #[error("failed to load a built-in table")]
    Table(#[from] TableError),
    #[error("failed to register a codec")]
    Codec(#[from] CodecError),
}
