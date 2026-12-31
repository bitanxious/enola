use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use crate::event::{DedupKey, KindVersion};
use crate::files::FileHash;

const MAX_BLOCK_BYTES: usize = 1 << 28;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CodecError {
    #[error("codec id {id} is already used by {name}")]
    DuplicateId { id: CodecId, name: &'static str },
    #[error("codec name {0} is already registered")]
    DuplicateName(&'static str),
    #[error("{}", UnknownCodecMessage(*.0))]
    UnknownId(CodecId),
    #[error("block of {0} bytes is too large")]
    TooLarge(usize),
    #[error("block is damaged: {0}")]
    Damaged(&'static str),
    #[error("file does not suit this codec: {0}")]
    Unsuitable(&'static str),
    #[error("missing external dictionary {0:02x?}")]
    MissingDictionary([u8; 8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CodecId(pub u16);

struct UnknownCodecMessage(CodecId);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Raw;

#[derive(Clone)]
pub struct Codecs {
    exact_by_id: BTreeMap<CodecId, Arc<dyn Codec>>,
    close_by_id: BTreeMap<CodecId, Arc<dyn CloseCodec>>,
    by_name: HashMap<&'static str, CodecId>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Extracted {
    pub text_spans: Vec<Range<usize>>,
    pub sender: Option<i64>,
    pub file_hashes: Vec<FileHash>,
    pub dedup_key: Option<DedupKey>,
}

pub trait Codec: Send + Sync + 'static {
    fn id(&self) -> CodecId;

    fn name(&self) -> &'static str;

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError>;

    fn encode_fast(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
        self.encode(block)
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError>;

    fn decode_prefix_into(
        &self,
        packed: &[u8],
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        let mut block = self.decode(packed, raw_size)?;
        if block.len() != raw_size {
            out.clear();
            return Err(CodecError::Damaged("size does not match"));
        }
        block.truncate(prefix_size.min(raw_size));
        *out = block;
        Ok(())
    }
}

pub trait CloseCodec: Send + Sync + 'static {
    fn id(&self) -> CodecId;

    fn name(&self) -> &'static str;

    fn shrink(&self, file: &[u8]) -> Result<Vec<u8>, CodecError>;

    fn restore(&self, packed: &[u8]) -> Result<Vec<u8>, CodecError>;
}

pub trait Shape: Send + Sync + 'static {
    fn kind(&self) -> KindVersion;

    fn extract(&self, payload: &[u8], out: &mut Extracted);

    fn has_file_hash_fields(&self) -> bool {
        true
    }

    fn has_sender_extractor(&self) -> bool {
        true
    }

    fn extract_sender(&self, payload: &[u8]) -> Option<i64> {
        let mut extracted = Extracted::default();
        self.extract(payload, &mut extracted);
        extracted.sender
    }
}

impl Extracted {
    pub fn clear(&mut self) {
        self.text_spans.clear();
        self.sender = None;
        self.file_hashes.clear();
        self.dedup_key = None;
    }
}

impl fmt::Display for CodecId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl fmt::Display for UnknownCodecMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.0 {
            2 => formatter.write_str(
                "no codec has id 2 (chat-1); enable --features chat-codecs (or codec/chat-codecs)",
            ),
            5 => formatter.write_str(
                "no codec has id 5 (chat-2); enable --features chat-codecs (or codec/chat-codecs)",
            ),
            3 => formatter.write_str("no codec has id 3 (photo-1); register mycroft codecs"),
            4 => formatter.write_str("no codec has id 4 (still-1); register mycroft codecs"),
            6 => formatter.write_str("no codec has id 6 (photo-2); register mycroft codecs"),
            other => write!(formatter, "no codec has id {other}"),
        }
    }
}

impl Codec for Raw {
    fn id(&self) -> CodecId {
        CodecId(0)
    }

    fn name(&self) -> &'static str {
        "raw"
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
        Ok(block.to_vec())
    }

    fn decode(&self, packed: &[u8], _raw_size: usize) -> Result<Vec<u8>, CodecError> {
        Ok(packed.to_vec())
    }

    fn decode_prefix_into(
        &self,
        packed: &[u8],
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        if packed.len() != raw_size {
            out.clear();
            return Err(CodecError::Damaged("size does not match"));
        }
        let want = prefix_size.min(raw_size);
        out.clear();
        out.extend_from_slice(&packed[..want]);
        Ok(())
    }
}

impl Default for Codecs {
    fn default() -> Self {
        let raw = Raw;
        Self {
            by_name: HashMap::from([(raw.name(), raw.id())]),
            exact_by_id: BTreeMap::from([(raw.id(), Arc::new(raw) as Arc<dyn Codec>)]),
            close_by_id: BTreeMap::new(),
        }
    }
}

impl Codecs {
    pub fn add(&mut self, codec: impl Codec) -> Result<(), CodecError> {
        let (id, name) = (codec.id(), codec.name());
        self.check_free(id, name)?;
        self.by_name.insert(name, id);
        self.exact_by_id.insert(id, Arc::new(codec));
        Ok(())
    }

    pub fn add_close(&mut self, codec: impl CloseCodec) -> Result<(), CodecError> {
        let (id, name) = (codec.id(), codec.name());
        self.check_free(id, name)?;
        self.by_name.insert(name, id);
        self.close_by_id.insert(id, Arc::new(codec));
        Ok(())
    }

    pub fn named(&self, name: &str) -> Option<&Arc<dyn Codec>> {
        self.by_name
            .get(name)
            .and_then(|id| self.exact_by_id.get(id))
    }

    pub fn close_named(&self, name: &str) -> Option<&Arc<dyn CloseCodec>> {
        self.by_name
            .get(name)
            .and_then(|id| self.close_by_id.get(id))
    }

    pub fn close_by_id(&self, id: CodecId) -> Option<&Arc<dyn CloseCodec>> {
        self.close_by_id.get(&id)
    }

    pub fn decode(
        &self,
        id: CodecId,
        packed: &[u8],
        raw_size: usize,
    ) -> Result<Vec<u8>, CodecError> {
        if raw_size > MAX_BLOCK_BYTES {
            return Err(CodecError::TooLarge(raw_size));
        }
        let codec = self.exact_by_id.get(&id).ok_or(CodecError::UnknownId(id))?;
        let block = codec.decode(packed, raw_size)?;
        if block.len() == raw_size {
            Ok(block)
        } else {
            Err(CodecError::Damaged("size does not match"))
        }
    }

    pub fn decode_prefix_into(
        &self,
        id: CodecId,
        packed: &[u8],
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        if raw_size > MAX_BLOCK_BYTES {
            out.clear();
            return Err(CodecError::TooLarge(raw_size));
        }
        let codec = self.exact_by_id.get(&id).ok_or(CodecError::UnknownId(id))?;
        let want = prefix_size.min(raw_size);
        if want == 0 {
            out.clear();
            return Ok(());
        }
        codec.decode_prefix_into(packed, raw_size, want, out)?;
        if out.len() == want {
            Ok(())
        } else {
            out.clear();
            Err(CodecError::Damaged("size does not match"))
        }
    }

    fn check_free(&self, id: CodecId, name: &'static str) -> Result<(), CodecError> {
        if let Some(existing) = self.exact_by_id.get(&id) {
            return Err(CodecError::DuplicateId {
                id,
                name: existing.name(),
            });
        }
        if let Some(existing) = self.close_by_id.get(&id) {
            return Err(CodecError::DuplicateId {
                id,
                name: existing.name(),
            });
        }
        if self.by_name.contains_key(name) {
            return Err(CodecError::DuplicateName(name));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reversed(u16, &'static str);

    impl Codec for Reversed {
        fn id(&self) -> CodecId {
            CodecId(self.0)
        }

        fn name(&self) -> &'static str {
            self.1
        }

        fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
            Ok(block.iter().rev().copied().collect())
        }

        fn decode(&self, packed: &[u8], _raw_size: usize) -> Result<Vec<u8>, CodecError> {
            self.encode(packed)
        }
    }

    #[test]
    fn old_blocks_stay_readable_by_id() {
        let mut codecs = Codecs::default();
        codecs.add(Reversed(7, "reversed")).unwrap();
        let packed = codecs.named("reversed").unwrap().encode(b"abc").unwrap();
        assert_eq!(codecs.decode(CodecId(7), &packed, 3).unwrap(), b"abc");
        assert_eq!(codecs.decode(CodecId(0), b"abc", 3).unwrap(), b"abc");
    }

    #[test]
    fn clashes_and_bad_blocks_are_errors() {
        let mut codecs = Codecs::default();
        assert!(matches!(
            codecs.add(Reversed(0, "x")),
            Err(CodecError::DuplicateId { .. })
        ));
        assert_eq!(
            codecs.add(Reversed(1, "raw")),
            Err(CodecError::DuplicateName("raw"))
        );
        assert_eq!(
            codecs.decode(CodecId(9), b"", 0),
            Err(CodecError::UnknownId(CodecId(9)))
        );
    }

    #[test]
    fn unknown_codec_id_display_gives_actionable_hints() {
        let chat1 = CodecError::UnknownId(CodecId(2)).to_string();
        assert!(chat1.contains("chat-1"));
        assert!(chat1.contains("chat-codecs"));

        let chat2 = CodecError::UnknownId(CodecId(5)).to_string();
        assert!(chat2.contains("chat-2"));
        assert!(chat2.contains("chat-codecs"));

        for (id, name) in [(3, "photo-1"), (4, "still-1"), (6, "photo-2")] {
            let msg = CodecError::UnknownId(CodecId(id)).to_string();
            assert!(msg.contains(name), "{msg}");
            assert!(msg.contains("mycroft"), "{msg}");
        }

        assert_eq!(
            CodecError::UnknownId(CodecId(99)).to_string(),
            "no codec has id 99"
        );
    }

    #[test]
    fn decode_prefix_into_works_for_raw_and_default_codecs() {
        let mut codecs = Codecs::default();
        codecs.add(Reversed(7, "reversed")).unwrap();
        let raw_payload = b"hello world prefix test";
        let packed_rev = codecs
            .named("reversed")
            .unwrap()
            .encode(raw_payload)
            .unwrap();

        let mut out = Vec::new();
        for prefix in [0, 1, 5, raw_payload.len() - 1, raw_payload.len(), 100] {
            let want = prefix.min(raw_payload.len());
            codecs
                .decode_prefix_into(CodecId(0), raw_payload, raw_payload.len(), prefix, &mut out)
                .unwrap();
            assert_eq!(out, &raw_payload[..want]);

            codecs
                .decode_prefix_into(CodecId(7), &packed_rev, raw_payload.len(), prefix, &mut out)
                .unwrap();
            assert_eq!(out, &raw_payload[..want]);
        }

        assert_eq!(
            codecs.decode_prefix_into(CodecId(9), raw_payload, raw_payload.len(), 0, &mut out),
            Err(CodecError::UnknownId(CodecId(9)))
        );
        assert_eq!(
            codecs.decode_prefix_into(CodecId(0), raw_payload, MAX_BLOCK_BYTES + 1, 4, &mut out),
            Err(CodecError::TooLarge(MAX_BLOCK_BYTES + 1))
        );
        assert_eq!(
            codecs.decode_prefix_into(CodecId(0), raw_payload, raw_payload.len() + 1, 4, &mut out),
            Err(CodecError::Damaged("size does not match"))
        );
    }

    #[test]
    fn shape_default_sender_methods_delegate_to_extract() {
        struct SenderPrefixShape;

        impl Shape for SenderPrefixShape {
            fn kind(&self) -> KindVersion {
                KindVersion::static_new("msg", 1)
            }

            fn extract(&self, payload: &[u8], out: &mut Extracted) {
                if let Ok(text) = std::str::from_utf8(payload)
                    && let Some(rest) = text.strip_prefix("sender=")
                    && let Ok(id) = rest.parse::<i64>()
                {
                    out.sender = Some(id);
                }
            }
        }

        let shape = SenderPrefixShape;
        assert!(shape.has_sender_extractor());
        assert_eq!(shape.extract_sender(b"sender=42"), Some(42));
        assert_eq!(shape.extract_sender(b"sender=-99"), Some(-99));
        assert_eq!(shape.extract_sender(b"other=42"), None);
    }
}
