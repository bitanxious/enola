use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::event::{InstanceName, Key, Kind, NodeId, Origin, Sequence, Stream, Timestamp};
use crate::filter::{serde_opt_origin, serde_origin};

/// `StateDb` area storing Hub `(origin_node, origin_seq / ORIGIN_SEQ_STRIDE)` -> `[min_hub_seq, max_hub_seq]`.
pub const ORIGIN_SEQ_STRIDE_AREA: &str = "origin_seq_stride";
/// Stride width in origin sequence numbers for reverse Hub provenance lookup.
pub const ORIGIN_SEQ_STRIDE: u64 = 4_096;
/// Default maximum provenance hop depth.
pub const DEFAULT_LINEAGE_MAX_DEPTH: usize = 8;
/// Hard maximum provenance hop depth.
pub const MAX_LINEAGE_DEPTH: usize = 32;
/// Default maximum number of nodes returned in a lineage graph.
pub const DEFAULT_LINEAGE_MAX_NODES: usize = 1_000;
/// Hard maximum number of nodes returned in a lineage graph.
pub const MAX_LINEAGE_NODES: usize = 10_000;
/// Default provenance traversal timeout in milliseconds.
pub const DEFAULT_LINEAGE_TIMEOUT_MS: u64 = 5_000;

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Errors returned while validating or executing a provenance [`LineageQuery`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LineageError {
    #[error("lineage maxDepth {requested} exceeds limit of {max}")]
    InvalidMaxDepth { requested: usize, max: usize },
    #[error("lineage maxNodes {requested} must be between 1 and {max}")]
    InvalidMaxNodes { requested: usize, max: usize },
    #[error("lineage traversal exceeded timeout of {timeout_ms}ms")]
    TimedOut { timeout_ms: u64 },
    #[error("lineage root source is not allowed")]
    ForbiddenRoot,
}

/// Traversal direction for a provenance lineage walk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LineageDirection {
    #[default]
    Descendants,
    Ancestors,
    Both,
}

/// Parameters controlling a bounded provenance lineage traversal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineageQuery {
    #[serde(with = "serde_origin")]
    pub root: Origin,
    #[serde(default)]
    pub direction: LineageDirection,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_max_nodes")]
    pub max_nodes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub include_payload: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sources: Option<Vec<InstanceName>>,
}

/// One discovered event (or unresolved placeholder) in a [`LineageGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineageNode {
    #[serde(with = "serde_origin")]
    pub origin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<Sequence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<InstanceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<Stream>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Key>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingested_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_origin"
    )]
    pub parent: Option<Origin>,
    #[serde(
        rename = "payloadBase64",
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_base64"
    )]
    pub payload: Option<Vec<u8>>,
    pub depth: usize,
    #[serde(default)]
    pub missing: bool,
}

/// Directed parent -> child provenance edge between two [`Origin`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineageEdge {
    #[serde(with = "serde_origin")]
    pub parent: Origin,
    #[serde(with = "serde_origin")]
    pub child: Origin,
}

/// Bounded provenance DAG rooted at `root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineageGraph {
    #[serde(with = "serde_origin")]
    pub root: Origin,
    pub truncated: bool,
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<LineageEdge>,
}

const fn default_max_depth() -> usize {
    DEFAULT_LINEAGE_MAX_DEPTH
}

const fn default_max_nodes() -> usize {
    DEFAULT_LINEAGE_MAX_NODES
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_LINEAGE_TIMEOUT_MS
}

impl LineageQuery {
    /// Creates a lineage query with default depth, node, and timeout caps.
    pub const fn new(root: Origin, direction: LineageDirection) -> Self {
        Self {
            root,
            direction,
            max_depth: DEFAULT_LINEAGE_MAX_DEPTH,
            max_nodes: DEFAULT_LINEAGE_MAX_NODES,
            timeout_ms: DEFAULT_LINEAGE_TIMEOUT_MS,
            include_payload: false,
            allowed_sources: None,
        }
    }

    /// Returns `true` when `source` is allowed by this query's optional `allowed_sources` scope.
    pub fn allows_source(&self, source: &InstanceName) -> bool {
        self.allowed_sources
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|s| s == source))
    }

    /// Validates depth and node bounds against hard limits.
    pub fn validate(&self) -> Result<(), LineageError> {
        if self.max_depth > MAX_LINEAGE_DEPTH {
            return Err(LineageError::InvalidMaxDepth {
                requested: self.max_depth,
                max: MAX_LINEAGE_DEPTH,
            });
        }
        if self.max_nodes == 0 || self.max_nodes > MAX_LINEAGE_NODES {
            return Err(LineageError::InvalidMaxNodes {
                requested: self.max_nodes,
                max: MAX_LINEAGE_NODES,
            });
        }
        Ok(())
    }
}

impl LineageNode {
    /// Builds a placeholder node for a referenced [`Origin`] not present in local storage.
    pub const fn missing(origin: Origin, depth: usize) -> Self {
        Self {
            origin,
            sequence: None,
            source: None,
            stream: None,
            kind: None,
            version: None,
            key: None,
            at: None,
            ingested_at: None,
            parent: None,
            payload: None,
            depth,
            missing: true,
        }
    }
}

/// Formats the canonical `StateDb` key for `(node, origin_seq / ORIGIN_SEQ_STRIDE)`.
pub fn origin_stride_key(node: NodeId, origin_seq: Sequence) -> String {
    let stride = origin_seq.get() / ORIGIN_SEQ_STRIDE;
    format!("{node}/{stride:016x}")
}

/// Formats the canonical `StateDb` key for `(node, stride)`.
pub fn origin_stride_key_raw(node: NodeId, stride: u64) -> String {
    format!("{node}/{stride:016x}")
}

/// Encodes `[min_hub_seq: u64 BE, max_hub_seq: u64 BE]` for [`ORIGIN_SEQ_STRIDE_AREA`].
pub fn encode_stride_span(min_hub_seq: Sequence, max_hub_seq: Sequence) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&min_hub_seq.get().to_be_bytes());
    out[8..16].copy_from_slice(&max_hub_seq.get().to_be_bytes());
    out
}

/// Decodes `[min_hub_seq: u64 BE, max_hub_seq: u64 BE]` from [`ORIGIN_SEQ_STRIDE_AREA`].
pub fn decode_stride_span(bytes: &[u8]) -> Option<(Sequence, Sequence)> {
    let arr: [u8; 16] = bytes.try_into().ok()?;
    let min_raw = u64::from_be_bytes([
        arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7],
    ]);
    let max_raw = u64::from_be_bytes([
        arr[8], arr[9], arr[10], arr[11], arr[12], arr[13], arr[14], arr[15],
    ]);
    let min_seq = NonZeroU64::new(min_raw).map(Sequence::new)?;
    let max_seq = NonZeroU64::new(max_raw).map(Sequence::new)?;
    (min_seq <= max_seq).then_some((min_seq, max_seq))
}

mod serde_opt_base64 {
    use super::{B64_TABLE, Deserialize, Deserializer, Serializer, de};

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&encode_base64(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(encoded) => decode_base64(&encoded).map(Some).map_err(de::Error::custom),
            None => Ok(None),
        }
    }

    fn encode_base64(input: &[u8]) -> String {
        let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
        let mut chunks = input.chunks_exact(3);
        for chunk in &mut chunks {
            let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
            out.extend_from_slice(&[
                B64_TABLE[((n >> 18) & 0x3f) as usize],
                B64_TABLE[((n >> 12) & 0x3f) as usize],
                B64_TABLE[((n >> 6) & 0x3f) as usize],
                B64_TABLE[(n & 0x3f) as usize],
            ]);
        }
        let rem = chunks.remainder();
        if rem.len() == 1 {
            let n = u32::from(rem[0]) << 16;
            out.extend_from_slice(&[
                B64_TABLE[((n >> 18) & 0x3f) as usize],
                B64_TABLE[((n >> 12) & 0x3f) as usize],
                b'=',
                b'=',
            ]);
        } else if rem.len() == 2 {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.extend_from_slice(&[
                B64_TABLE[((n >> 18) & 0x3f) as usize],
                B64_TABLE[((n >> 12) & 0x3f) as usize],
                B64_TABLE[((n >> 6) & 0x3f) as usize],
                b'=',
            ]);
        }
        String::from_utf8(out).unwrap_or_default()
    }

    fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
        let bytes = input.as_bytes();
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if !bytes.len().is_multiple_of(4) {
            return Err("invalid base64 length");
        }
        let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
        for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
            let is_last = (idx + 1) * 4 == bytes.len();
            let a = decode_char(chunk[0]).ok_or("invalid base64 character")?;
            let b = decode_char(chunk[1]).ok_or("invalid base64 character")?;
            if chunk[2] == b'=' {
                if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                    return Err("invalid base64 padding");
                }
                out.push((a << 2) | (b >> 4));
            } else {
                let c = decode_char(chunk[2]).ok_or("invalid base64 character")?;
                if chunk[3] == b'=' {
                    if !is_last || (c & 0x03) != 0 {
                        return Err("invalid base64 padding");
                    }
                    out.push((a << 2) | (b >> 4));
                    out.push((b << 4) | (c >> 2));
                } else {
                    let d = decode_char(chunk[3]).ok_or("invalid base64 character")?;
                    out.push((a << 2) | (b >> 4));
                    out.push((b << 4) | (c >> 2));
                    out.push((c << 6) | d);
                }
            }
        }
        Ok(out)
    }

    const fn decode_char(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_query_validation_and_stride_encoding_round_trip() {
        let node = NodeId::from_public_key(b"hub-node");
        let root = Origin {
            node,
            sequence: Sequence::FIRST.plus(ORIGIN_SEQ_STRIDE * 2 + 7),
        };
        assert!(
            LineageQuery::new(root, LineageDirection::Both)
                .validate()
                .is_ok()
        );

        let mut bad_depth = LineageQuery::new(root, LineageDirection::Descendants);
        bad_depth.max_depth = MAX_LINEAGE_DEPTH + 1;
        assert!(matches!(
            bad_depth.validate(),
            Err(LineageError::InvalidMaxDepth { .. })
        ));

        let mut bad_nodes = LineageQuery::new(root, LineageDirection::Ancestors);
        bad_nodes.max_nodes = 0;
        assert!(matches!(
            bad_nodes.validate(),
            Err(LineageError::InvalidMaxNodes { .. })
        ));

        let key = origin_stride_key(node, root.sequence);
        assert_eq!(key, format!("{node}/0000000000000002"));

        let lo = Sequence::FIRST.plus(10);
        let hi = Sequence::FIRST.plus(99);
        let encoded = encode_stride_span(lo, hi);
        assert_eq!(decode_stride_span(&encoded), Some((lo, hi)));
        assert_eq!(decode_stride_span(&encoded[..8]), None);
    }
}
