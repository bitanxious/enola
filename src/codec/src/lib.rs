#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::inline_always,
    clippy::needless_range_loop
)]

#[cfg(feature = "chat-codecs")]
mod chat;
#[cfg(feature = "chat-codecs")]
mod chat2;
#[cfg(feature = "chat-codecs")]
mod decode;
#[cfg(feature = "chat-codecs")]
mod dict;
#[cfg(feature = "chat-codecs")]
mod encode;
mod general;
#[cfg(feature = "chat-codecs")]
mod model;
#[cfg(feature = "chat-codecs")]
mod table;
#[cfg(feature = "chat-codecs")]
mod train;

#[cfg(feature = "chat-codecs")]
use std::sync::Arc;

use kernel::{CodecError, CodecId, Codecs};

#[cfg(feature = "chat-codecs")]
pub use chat::Chat;
#[cfg(feature = "chat-codecs")]
pub use chat2::Chat2;
#[cfg(feature = "chat-codecs")]
pub use dict::{DictFetcher, DictId, DictStore, DictStoreError};
pub use general::Zstd;
#[cfg(feature = "chat-codecs")]
pub use table::TableError;
#[cfg(feature = "chat-codecs")]
pub use train::{TrainConfig, train_chat_dict};

pub const ZSTD: CodecId = CodecId(1);
#[cfg(feature = "chat-codecs")]
pub const CHAT_1: CodecId = CodecId(2);
#[cfg(feature = "chat-codecs")]
pub const CHAT_2: CodecId = CodecId(5);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegisterError {
    #[cfg(feature = "chat-codecs")]
    #[error("failed to load a built-in table")]
    Table(#[from] TableError),
    #[error("failed to register a codec")]
    Codec(#[from] CodecError),
}

pub fn register(codecs: &mut Codecs) -> Result<(), RegisterError> {
    #[cfg(feature = "chat-codecs")]
    {
        let dicts = Arc::new(DictStore::default());
        #[cfg(feature = "builtin-chat-1")]
        let active = Some(dicts.register_bytes(include_bytes!("../tables/chat-1.bin"))?);
        #[cfg(not(feature = "builtin-chat-1"))]
        let active = None;
        register_with_dicts(codecs, dicts, active)
    }
    #[cfg(not(feature = "chat-codecs"))]
    {
        codecs.add(Zstd::default())?;
        Ok(())
    }
}

#[cfg(feature = "chat-codecs")]
pub fn register_with_dicts(
    codecs: &mut Codecs,
    dicts: Arc<DictStore>,
    active_chat2_dict: Option<DictId>,
) -> Result<(), RegisterError> {
    codecs.add(Zstd::default())?;
    if let Ok(chat1) = dicts.load_chat_1() {
        codecs.add(chat1)?;
    }
    codecs.add(Chat2::new(dicts, active_chat2_dict))?;
    Ok(())
}
