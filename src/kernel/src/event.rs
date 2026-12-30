use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::{NonZeroU8, NonZeroU64};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_NAME_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 256;
const INLINE_STR_CAP: usize = 22;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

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

#[derive(Clone)]
enum SmallStr {
    Inline {
        len: NonZeroU8,
        bytes: [u8; INLINE_STR_CAP],
    },
    Heap(Arc<str>),
}

impl SmallStr {
    fn from_nonempty(text: &str) -> Self {
        if let Ok(len_u8) = u8::try_from(text.len())
            && text.len() <= INLINE_STR_CAP
            && let Some(len) = NonZeroU8::new(len_u8)
        {
            let mut bytes = [0u8; INLINE_STR_CAP];
            bytes[..text.len()].copy_from_slice(text.as_bytes());
            return Self::Inline { len, bytes };
        }
        Self::Heap(Arc::from(text))
    }

    fn from_i64(value: i64) -> Self {
        let mut rev = [0u8; INLINE_STR_CAP];
        let mut pos = 0usize;
        let negative = value < 0;
        let mut mag = value.unsigned_abs();
        loop {
            rev[pos] = b'0' + u8::try_from(mag % 10).unwrap_or(0);
            pos += 1;
            mag /= 10;
            if mag == 0 {
                break;
            }
        }
        if negative {
            rev[pos] = b'-';
            pos += 1;
        }
        let mut bytes = [0u8; INLINE_STR_CAP];
        for i in 0..pos {
            bytes[i] = rev[pos - 1 - i];
        }
        let len = u8::try_from(pos)
            .ok()
            .and_then(NonZeroU8::new)
            .unwrap_or(NonZeroU8::MIN);
        Self::Inline { len, bytes }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(len.get()).min(INLINE_STR_CAP)],
            Self::Heap(arc) => arc.as_bytes(),
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Inline { .. } => std::str::from_utf8(self.as_bytes()).unwrap_or(""),
            Self::Heap(arc) => arc.as_ref(),
        }
    }
}

impl PartialEq for SmallStr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Inline {
                    len: a_len,
                    bytes: a_bytes,
                },
                Self::Inline {
                    len: b_len,
                    bytes: b_bytes,
                },
            ) => a_len == b_len && a_bytes == b_bytes,
            _ => self.as_bytes() == other.as_bytes(),
        }
    }
}

impl Eq for SmallStr {}

impl PartialOrd for SmallStr {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SmallStr {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl Hash for SmallStr {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(self.as_bytes());
        state.write_u8(0xff);
    }
}

impl fmt::Debug for SmallStr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), formatter)
    }
}

impl fmt::Display for SmallStr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

macro_rules! label_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(SmallStr);

        impl TryFrom<&str> for $name {
            type Error = LabelError;

            fn try_from(label: &str) -> Result<Self, LabelError> {
                if (1..=MAX_LABEL_BYTES).contains(&label.len()) {
                    return Ok(Self(SmallStr::from_nonempty(label)));
                }
                Err(LabelError {
                    length: label.len(),
                })
            }
        }

        impl TryFrom<String> for $name {
            type Error = LabelError;

            fn try_from(label: String) -> Result<Self, LabelError> {
                Self::try_from(label.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_ref())
            }
        }

        impl From<i64> for $name {
            fn from(number: i64) -> Self {
                Self(SmallStr::from_i64(number))
            }
        }

        impl $name {
            /// Returns the underlying UTF-8 bytes without re-validating.
            #[inline]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.0.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.0.as_str())
            }
        }
    };
}

macro_rules! name_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(SmallStr);

        impl TryFrom<&str> for $name {
            type Error = NameError;

            fn try_from(name: &str) -> Result<Self, NameError> {
                check_name(name)?;
                Ok(Self(SmallStr::from_nonempty(name)))
            }
        }

        impl TryFrom<String> for $name {
            type Error = NameError;

            fn try_from(name: String) -> Result<Self, NameError> {
                Self::try_from(name.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_ref())
            }
        }

        impl $name {
            /// Returns the underlying UTF-8 bytes without re-validating.
            #[inline]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.0.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.0.as_str())
            }
        }
    };
}

name_type!(InstanceName);
name_type!(Kind);
label_type!(Stream);
label_type!(Key);

impl Kind {
    /// Returns `true` when this event kind represents a deletion tombstone (`*deleted`).
    #[inline]
    pub fn is_tombstone(&self) -> bool {
        self.as_bytes().ends_with(b"deleted")
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamId {
    pub source: InstanceName,
    pub stream: Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor {
    pub at: Timestamp,
    pub sequence: Sequence,
}

#[derive(Clone)]
enum PayloadRepr {
    Slice {
        buf: Arc<[u8]>,
        start: u32,
        len: u32,
    },
    VecSlice {
        buf: Arc<Vec<u8>>,
        start: u32,
        len: u32,
    },
}

#[derive(Clone)]
pub struct Payload(PayloadRepr);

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

/// Borrowed zero-copy view of a stored journal event emitted by streaming visitors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredEventRef<'a> {
    pub sequence: Sequence,
    pub source: &'a InstanceName,
    pub kind: &'a Kind,
    pub version: u16,
    pub stream: &'a Stream,
    pub key: Option<&'a str>,
    pub at: Timestamp,
    pub ingested_at: Timestamp,
    pub origin: Option<Origin>,
    pub parent: Option<Origin>,
    pub dedup_key: Option<DedupKey>,
    pub payload: &'a [u8],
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
    /// Creates an event with schema version 1, current source and ingest timestamps, and empty optional metadata.
    pub fn new(
        source: InstanceName,
        stream: Stream,
        kind: Kind,
        payload: impl Into<Payload>,
    ) -> Self {
        let now = Timestamp::now();
        Self {
            source,
            kind,
            version: 1,
            stream,
            key: None,
            at: now,
            ingested_at: now,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: payload.into(),
        }
    }

    /// Sets the optional per-stream lookup key for this event.
    #[must_use]
    pub fn with_key(mut self, key: Key) -> Self {
        self.key = Some(key);
        self
    }

    /// Sets the event's source timestamp.
    #[must_use]
    pub const fn with_at(mut self, at: Timestamp) -> Self {
        self.at = at;
        self
    }

    /// Sets the originating node and sequence for provenance tracking.
    #[must_use]
    pub const fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Sets the parent origin for derived events.
    #[must_use]
    pub const fn with_parent(mut self, parent: Origin) -> Self {
        self.parent = Some(parent);
        self
    }

    /// Sets the semantic deduplication key for relay and ingest idempotency.
    #[must_use]
    pub const fn with_dedup_key(mut self, dedup_key: DedupKey) -> Self {
        self.dedup_key = Some(dedup_key);
        self
    }

    /// Sets the schema version of the event kind.
    #[must_use]
    pub const fn with_version(mut self, version: u16) -> Self {
        self.version = version;
        self
    }

    pub const fn ingest_lag_ms(&self) -> i64 {
        self.ingested_at
            .as_millis()
            .saturating_sub(self.at.as_millis())
    }
}

impl StoredEvent {
    /// Returns a borrowed zero-copy view of this stored event.
    #[inline]
    pub fn as_ref(&self) -> StoredEventRef<'_> {
        StoredEventRef::from_parts(self.sequence, &self.event)
    }
}

impl<'a> StoredEventRef<'a> {
    /// Borrows a [`StoredEventRef`] from a sequence number and an [`Event`].
    #[inline]
    pub fn from_parts(sequence: Sequence, event: &'a Event) -> Self {
        Self {
            sequence,
            source: &event.source,
            kind: &event.kind,
            version: event.version,
            stream: &event.stream,
            key: event.key.as_ref().map(AsRef::as_ref),
            at: event.at,
            ingested_at: event.ingested_at,
            origin: event.origin,
            parent: event.parent,
            dedup_key: event.dedup_key,
            payload: event.payload.as_slice(),
        }
    }

    /// Clones this borrowed view into an owned [`StoredEvent`].
    pub fn to_owned(self) -> StoredEvent {
        StoredEvent {
            sequence: self.sequence,
            event: Event {
                source: self.source.clone(),
                kind: self.kind.clone(),
                version: self.version,
                stream: self.stream.clone(),
                key: self.key.and_then(|k| Key::try_from(k).ok()),
                at: self.at,
                ingested_at: self.ingested_at,
                origin: self.origin,
                parent: self.parent,
                dedup_key: self.dedup_key,
                payload: Payload::from(self.payload),
            },
        }
    }
}

impl Cursor {
    pub const fn of(stored: &StoredEvent) -> Self {
        Self {
            at: stored.event.at,
            sequence: stored.sequence,
        }
    }

    /// Builds a cursor from a borrowed [`StoredEventRef`].
    pub const fn of_ref(stored: StoredEventRef<'_>) -> Self {
        Self {
            at: stored.at,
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

impl fmt::Display for StreamId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.source, self.stream)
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
        self.version == version && self.kind.as_bytes() == kind.as_bytes()
    }
}

impl Payload {
    pub fn from_shared_slice(buf: Arc<[u8]>, start: usize, len: usize) -> Option<Self> {
        let end = start.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let start = u32::try_from(start).ok()?;
        let len = u32::try_from(len).ok()?;
        Some(Self(PayloadRepr::Slice { buf, start, len }))
    }

    pub fn from_shared_vec(buf: Arc<Vec<u8>>, start: usize, len: usize) -> Option<Self> {
        let end = start.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let start = u32::try_from(start).ok()?;
        let len = u32::try_from(len).ok()?;
        Some(Self(PayloadRepr::VecSlice { buf, start, len }))
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            PayloadRepr::Slice { buf, start, len } => {
                let s = *start as usize;
                let e = s + (*len as usize);
                buf.get(s..e).unwrap_or(&[])
            }
            PayloadRepr::VecSlice { buf, start, len } => {
                let s = *start as usize;
                let e = s + (*len as usize);
                buf.get(s..e).unwrap_or(&[])
            }
        }
    }

    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn backing_capacity(&self) -> usize {
        match &self.0 {
            PayloadRepr::Slice { buf, .. } => buf.len(),
            PayloadRepr::VecSlice { buf, .. } => buf.capacity(),
        }
    }
}

impl Default for Payload {
    fn default() -> Self {
        static EMPTY: OnceLock<Arc<[u8]>> = OnceLock::new();
        let buf = EMPTY.get_or_init(|| Arc::from(&[][..]));
        Self(PayloadRepr::Slice {
            buf: Arc::clone(buf),
            start: 0,
            len: 0,
        })
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), formatter)
    }
}

impl PartialEq for Payload {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Payload {}

impl From<Vec<u8>> for Payload {
    fn from(bytes: Vec<u8>) -> Self {
        if let Ok(len) = u32::try_from(bytes.len()) {
            Self(PayloadRepr::VecSlice {
                buf: Arc::new(bytes),
                start: 0,
                len,
            })
        } else {
            Self(PayloadRepr::Slice {
                buf: Arc::from(bytes),
                start: 0,
                len: u32::MAX,
            })
        }
    }
}

impl From<&[u8]> for Payload {
    fn from(bytes: &[u8]) -> Self {
        Self::from(Arc::<[u8]>::from(bytes))
    }
}

impl From<Arc<[u8]>> for Payload {
    fn from(bytes: Arc<[u8]>) -> Self {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        Self(PayloadRepr::Slice {
            buf: bytes,
            start: 0,
            len,
        })
    }
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Draft {
    /// Converts this draft into a full [`Event`] using `source` and `fallback_ingested_at` when unset.
    pub fn into_event(self, source: InstanceName, fallback_ingested_at: Timestamp) -> Event {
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

/// Computes the canonical 0..=255 routing bucket for a `(source, stream)` pair.
#[inline]
pub fn stream_bucket_parts(source: &str, stream: &str) -> u8 {
    let mut h = fnv64(FNV_OFFSET, source.as_bytes());
    h = fnv64(h, &[0u8]);
    h = fnv64(h, stream.as_bytes());
    u8::try_from(splitmix64_bucket(h) & 0xff).unwrap_or(0)
}

/// Computes the canonical 0..=255 routing bucket for `stream`.
#[inline]
pub fn stream_bucket(stream: &StreamId) -> u8 {
    stream_bucket_parts(stream.source.as_ref(), stream.stream.as_ref())
}

#[inline]
fn fnv64(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
const fn splitmix64_bucket(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_labels_validate_bounds() {
        assert_eq!(std::mem::size_of::<Key>(), 24);
        assert_eq!(std::mem::size_of::<Option<Key>>(), 24);
        assert_eq!(std::mem::size_of::<Payload>(), 24);
        assert!(InstanceName::try_from("node_1.a-b").is_ok());
        assert!(InstanceName::try_from("").is_err());
        assert!(InstanceName::try_from("Bad/Name").is_err());
        assert!(Stream::try_from("general").is_ok());
        assert!(Stream::try_from("").is_err());
        assert_eq!(Key::from(i64::MIN).as_ref(), i64::MIN.to_string());
        assert_eq!(Key::from(0i64).as_ref(), "0");
        assert_eq!(Key::from(42i64).as_ref(), "42");
        let long = "a".repeat(64);
        assert_eq!(Stream::try_from(long.as_str()).unwrap().as_ref(), long);
        let slab: Arc<[u8]> = Arc::from(b"hello world".as_slice());
        let slice = Payload::from_shared_slice(slab, 6, 5).unwrap();
        assert_eq!(slice.as_ref(), b"world");

        let vec_slab = Arc::new(b"zero-copy shared vec payload".to_vec());
        let vec_slice = Payload::from_shared_vec(Arc::clone(&vec_slab), 10, 10).unwrap();
        assert_eq!(vec_slice.as_ref(), b"shared vec");
        assert!(Payload::from_shared_vec(Arc::clone(&vec_slab), 25, 10).is_none());
        let owned_vec = Payload::from(b"direct vec move".to_vec());
        assert_eq!(owned_vec.as_ref(), b"direct vec move");
        assert_eq!(owned_vec, Payload::from(b"direct vec move".as_slice()));

        let id = NodeId::from_public_key(b"public-key");
        assert_eq!(id.to_string().len(), 32);
    }

    #[test]
    fn event_builder_sets_defaults_and_optional_metadata() {
        let origin = Origin {
            node: NodeId::from_public_key(b"origin"),
            sequence: Sequence::FIRST,
        };
        let parent = Origin {
            node: NodeId::from_public_key(b"parent"),
            sequence: Sequence::FIRST.plus(4),
        };
        let dedup = DedupKey::of(b"dedup");
        let base = Event::new(
            InstanceName::try_from("app").unwrap(),
            Stream::try_from("chat-1").unwrap(),
            Kind::try_from("message").unwrap(),
            b"hello".as_slice(),
        );
        assert_eq!(base.version, 1);
        assert_eq!(base.at, base.ingested_at);
        assert!(base.key.is_none());
        assert!(base.origin.is_none());
        assert!(base.parent.is_none());
        assert!(base.dedup_key.is_none());

        let built = base
            .with_key(Key::try_from("k-1").unwrap())
            .with_at(Timestamp::from_millis(1_700_000_000_000))
            .with_origin(origin)
            .with_parent(parent)
            .with_dedup_key(dedup)
            .with_version(2);
        assert_eq!(built.key.as_ref().unwrap().as_ref(), "k-1");
        assert_eq!(built.at.as_millis(), 1_700_000_000_000);
        assert_eq!(built.origin, Some(origin));
        assert_eq!(built.parent, Some(parent));
        assert_eq!(built.dedup_key, Some(dedup));
        assert_eq!(built.version, 2);

        let stored = StoredEvent {
            sequence: Sequence::FIRST.plus(9),
            event: built,
        };
        let borrowed = stored.as_ref();
        assert_eq!(borrowed.sequence, stored.sequence);
        assert_eq!(borrowed.source, &stored.event.source);
        assert_eq!(borrowed.kind, &stored.event.kind);
        assert_eq!(borrowed.version, stored.event.version);
        assert_eq!(borrowed.stream, &stored.event.stream);
        assert_eq!(borrowed.key, Some("k-1"));
        assert_eq!(borrowed.payload, b"hello");
        assert_eq!(Cursor::of_ref(borrowed), Cursor::of(&stored));
        assert_eq!(borrowed.to_owned(), stored);
    }

    #[test]
    fn small_str_byte_domain_hash_eq_and_ord_match_str() {
        use std::collections::hash_map::DefaultHasher;

        fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        }

        let long_a = "x".repeat(23);
        let long_b = format!("{}y", "x".repeat(22));
        let long_c = "z".repeat(64);
        let samples = [
            "a",
            "0",
            "42",
            "-9223372036854775808",
            "exactly-22-bytes-long!",
            "привет-мир",
            long_a.as_str(),
            long_b.as_str(),
            long_c.as_str(),
        ];

        for &sample in &samples {
            let key = Key::try_from(sample).unwrap();
            assert_eq!(key.as_bytes(), sample.as_bytes());
            assert_eq!(hash_of(&key), hash_of(key.as_ref()));

            let stream = Stream::try_from(sample).unwrap();
            assert_eq!(stream.as_bytes(), sample.as_bytes());
            assert_eq!(hash_of(&stream), hash_of(stream.as_ref()));
        }

        for num in [i64::MIN, -1, 0, 1, 42, i64::MAX] {
            let from_int = Key::from(num);
            let s = num.to_string();
            let from_str = Key::try_from(s.as_str()).unwrap();
            assert_eq!(from_int, from_str);
            assert_eq!(from_int.as_bytes(), s.as_bytes());
            assert_eq!(hash_of(&from_int), hash_of(from_int.as_ref()));
            assert_eq!(hash_of(&from_int), hash_of(&from_str));
        }

        for &name in &["node_1.a-b", "msg.deleted", "a".repeat(32).as_str()] {
            let inst = InstanceName::try_from(name).unwrap();
            let kind = Kind::try_from(name).unwrap();
            assert_eq!(inst.as_bytes(), name.as_bytes());
            assert_eq!(kind.as_bytes(), name.as_bytes());
            assert_eq!(hash_of(&inst), hash_of(inst.as_ref()));
            assert_eq!(hash_of(&kind), hash_of(kind.as_ref()));
            assert!(KindVersion::owned(name.to_owned(), 3).matches(&kind, 3));
            assert!(!KindVersion::owned(name.to_owned(), 3).matches(&kind, 2));
        }

        for &a in &samples {
            for &b in &samples {
                let ka = Key::try_from(a).unwrap();
                let kb = Key::try_from(b).unwrap();
                assert_eq!(ka == kb, a == b);
                assert_eq!(ka.cmp(&kb), a.cmp(b));
            }
        }
    }
}
