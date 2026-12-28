use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_NAME_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 256;

pub const MAX_PAYLOAD_BYTES: usize = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid name {name:?}: use 1 to 64 lowercase letters, digits, dots, dashes or underscores"
)]
pub struct NameError {
    name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("label must be 1 to 256 bytes, not {length}")]
pub struct LabelError {
    length: usize,
}

macro_rules! label_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Arc<str>);

        impl TryFrom<&str> for $name {
            type Error = LabelError;

            fn try_from(label: &str) -> Result<Self, LabelError> {
                if (1..=MAX_LABEL_BYTES).contains(&label.len()) {
                    return Ok(Self(Arc::from(label)));
                }
                Err(LabelError {
                    length: label.len(),
                })
            }
        }

        impl From<i64> for $name {
            fn from(number: i64) -> Self {
                Self(Arc::from(number.to_string()))
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

macro_rules! name_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(Arc<str>);

        impl TryFrom<&str> for $name {
            type Error = NameError;

            fn try_from(name: &str) -> Result<Self, NameError> {
                check_name(name)?;
                Ok(Self(Arc::from(name)))
            }
        }

        impl TryFrom<String> for $name {
            type Error = NameError;

            fn try_from(name: String) -> Result<Self, NameError> {
                Self::try_from(name.as_str())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

name_type!(InstanceName);
name_type!(Kind);
label_type!(Stream);
label_type!(Key);

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId([u8; 16]);

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DedupKey([u8; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Sequence(NonZeroU64);

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Timestamp(i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Origin {
    pub node: NodeId,
    pub sequence: Sequence,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId {
    pub source: InstanceName,
    pub stream: Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor {
    pub at: Timestamp,
    pub sequence: Sequence,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Payload(Arc<[u8]>);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KindVersion {
    pub kind: Cow<'static, str>,
    pub version: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IngressLane {
    #[default]
    Live,
    Backfill,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub kind: Kind,
    pub version: u16,
    pub stream: Stream,
    pub key: Option<Key>,
    pub at: Timestamp,
    pub ingested_at: Option<Timestamp>,
    pub origin: Option<Origin>,
    pub parent: Option<Origin>,
    pub dedup_key: Option<DedupKey>,
    pub payload: Payload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub source: InstanceName,
    pub kind: Kind,
    pub version: u16,
    pub stream: Stream,
    pub key: Option<Key>,
    pub at: Timestamp,
    pub ingested_at: Timestamp,
    pub origin: Option<Origin>,
    pub parent: Option<Origin>,
    pub dedup_key: Option<DedupKey>,
    pub payload: Payload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEvent {
    pub sequence: Sequence,
    pub event: Event,
}

impl NodeId {
    pub fn from_public_key(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Self(id)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for NodeId {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "NodeId({self})")
    }
}

impl DedupKey {
    pub fn of(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        Self(key)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for DedupKey {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for DedupKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl fmt::Debug for DedupKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DedupKey({self})")
    }
}

impl Sequence {
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }

    #[must_use]
    pub const fn plus(self, offset: u64) -> Self {
        Self(self.0.saturating_add(offset))
    }
}

impl From<NonZeroU64> for Sequence {
    fn from(value: NonZeroU64) -> Self {
        Self(value)
    }
}

impl fmt::Display for Sequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Timestamp {
    pub fn now() -> Self {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self(i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
    }

    pub const fn from_millis(millis: i64) -> Self {
        Self(millis)
    }

    pub const fn as_millis(self) -> i64 {
        self.0
    }
}

impl Event {
    pub const fn ingest_lag_ms(&self) -> i64 {
        self.ingested_at
            .as_millis()
            .saturating_sub(self.at.as_millis())
    }
}

impl Cursor {
    pub const fn of(stored: &StoredEvent) -> Self {
        Self {
            at: stored.event.at,
            sequence: stored.sequence,
        }
    }
}

impl StreamId {
    pub fn of(event: &Event) -> Self {
        Self {
            source: event.source.clone(),
            stream: event.stream.clone(),
        }
    }

    pub fn holds(&self, event: &Event) -> bool {
        self.stream == event.stream && self.source == event.source
    }
}

impl KindVersion {
    pub const fn static_new(kind: &'static str, version: u16) -> Self {
        Self {
            kind: Cow::Borrowed(kind),
            version,
        }
    }

    pub fn owned(kind: String, version: u16) -> Self {
        Self {
            kind: Cow::Owned(kind),
            version,
        }
    }

    pub fn matches(&self, kind: &Kind, version: u16) -> bool {
        self.kind.as_ref() == kind.as_ref() && self.version == version
    }
}

impl From<Vec<u8>> for Payload {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Arc::from(bytes))
    }
}

impl From<&[u8]> for Payload {
    fn from(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Draft {
    pub(crate) fn into_event(self, source: InstanceName, fallback_ingested_at: Timestamp) -> Event {
        Event {
            source,
            kind: self.kind,
            version: self.version,
            stream: self.stream,
            key: self.key,
            at: self.at,
            ingested_at: self.ingested_at.unwrap_or(fallback_ingested_at),
            origin: self.origin,
            parent: self.parent,
            dedup_key: self.dedup_key,
            payload: self.payload,
        }
    }
}

pub fn check_name(name: &str) -> Result<(), NameError> {
    let allowed = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
    };
    let ok = (1..=MAX_NAME_BYTES).contains(&name.len()) && name.bytes().all(allowed);
    if ok {
        return Ok(());
    }
    Err(NameError {
        name: name.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_labels_validate_bounds() {
        assert!(InstanceName::try_from("node_1.a-b").is_ok());
        assert!(InstanceName::try_from("").is_err());
        assert!(InstanceName::try_from("Bad/Name").is_err());
        assert!(Stream::try_from("general").is_ok());
        assert!(Stream::try_from("").is_err());
        let id = NodeId::from_public_key(b"public-key");
        assert_eq!(id.to_string().len(), 32);
    }
}
