#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::inline_always,
    clippy::needless_range_loop
)]

mod chat;
mod chat2;
mod decode;
mod dict;
mod encode;
mod general;
mod model;
mod photo;
mod table;
mod train;

use std::sync::Arc;

use kernel::{CodecError, CodecId, Codecs};

pub use chat::Chat;
pub use chat2::Chat2;
pub use dict::{DictFetcher, DictId, DictStore, DictStoreError};
pub use general::Zstd;
pub use photo::Photo;
pub use photo::v2::{DEFAULT_STRIP_MCU_ROWS, Photo2, configure_max_threads};
pub use table::TableError;
pub use train::{TrainConfig, train_chat_dict};

pub const ZSTD: CodecId = CodecId(1);
pub const CHAT_1: CodecId = CodecId(2);
pub const PHOTO_1: CodecId = CodecId(3);
pub const CHAT_2: CodecId = CodecId(5);
pub const PHOTO_2: CodecId = CodecId(6);

pub fn register(codecs: &mut Codecs) -> Result<(), RegisterError> {
    let dicts = Arc::new(DictStore::default());
    #[cfg(feature = "builtin-chat-1")]
    let active = Some(dicts.register_bytes(include_bytes!("../tables/chat-1.bin"))?);
    #[cfg(not(feature = "builtin-chat-1"))]
    let active = None;
    register_with_dicts(codecs, dicts, active, Photo2::new())
}

pub fn register_with_dicts(
    codecs: &mut Codecs,
    dicts: Arc<DictStore>,
    active_chat2_dict: Option<DictId>,
    photo2: Photo2,
) -> Result<(), RegisterError> {
    codecs.add(Zstd::default())?;
    if let Ok(chat1) = dicts.load_chat_1() {
        codecs.add(chat1)?;
    }
    codecs.add(Photo::default())?;
    codecs.add(Chat2::new(dicts, active_chat2_dict))?;
    codecs.add(photo2)?;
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
