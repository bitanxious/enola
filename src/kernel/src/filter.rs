use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::codec::{Extracted, Shape};
use crate::event::{
    InstanceName, Kind, NodeId, Origin, Sequence, StoredEvent, StoredEventRef, StreamId, Timestamp,
};
use crate::journal::Query;

/// Maximum AST node count permitted in a [`FilterExpr`].
pub const MAX_FILTER_NODES: usize = 64;
/// Maximum AST nesting depth permitted in a [`FilterExpr`].
pub const MAX_FILTER_DEPTH: usize = 8;
/// Maximum byte length permitted for a [`FilterExpr::TextRegex`] pattern.
pub const MAX_REGEX_PATTERN_BYTES: usize = 1_024;
/// Maximum byte length permitted for a [`FilterExpr::StreamPrefix`] prefix.
pub const MAX_STREAM_PREFIX_BYTES: usize = 256;
/// Maximum number of before/after context events per hit in [`ContextQuery`].
pub const MAX_FILTER_CONTEXT: usize = 25;
/// Default maximum rows scanned before aborting a query with [`FilterError::BudgetExceeded`].
pub const DEFAULT_MAX_SCAN_ROWS: u64 = 5_000_000;
/// Default wall-clock query timeout in milliseconds.
pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 10_000;
/// Default and maximum total rows returned across all windows of a [`ContextQuery`].
pub const DEFAULT_CONTEXT_MAX_TOTAL_ROWS: usize = 10_000;

/// Errors returned while validating, compiling, or executing a filter or context query.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FilterError {
    #[error("filter expression has {count} nodes, exceeding limit of {max}")]
    TooManyNodes { count: usize, max: usize },
    #[error("filter expression depth {depth} exceeds limit of {max}")]
    TooDeep { depth: usize, max: usize },
    #[error("regex pattern length {len} bytes exceeds limit of {max}")]
    RegexTooLong { len: usize, max: usize },
    #[error("regex pattern cannot be empty")]
    EmptyRegex,
    #[error("invalid regex pattern: {0}")]
    InvalidRegex(String),
    #[error("stream prefix length {len} bytes must be between 1 and {max}")]
    InvalidStreamPrefix { len: usize, max: usize },
    #[error("time range since ({since:?}) is after until ({until:?})")]
    InvalidTimeRange { since: Timestamp, until: Timestamp },
    #[error("ingested range since ({since:?}) is after until ({until:?})")]
    InvalidIngestedRange { since: Timestamp, until: Timestamp },
    #[error("context window size {requested} exceeds limit of {max}")]
    ContextTooLarge { requested: usize, max: usize },
    #[error("query scanned {scanned_rows} rows, exceeding budget of {max_scan_rows}")]
    BudgetExceeded {
        scanned_rows: u64,
        max_scan_rows: u64,
    },
    #[error("query exceeded timeout of {timeout_ms}ms")]
    TimedOut { timeout_ms: u64 },
    #[error("final view tracked {tracked_keys} keys, exceeding limit of {max_keys}")]
    FinalKeyLimitExceeded {
        tracked_keys: usize,
        max_keys: usize,
    },
}

/// Composable boolean filter AST evaluated over stored journal events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum FilterExpr {
    And {
        items: Vec<Self>,
    },
    Or {
        items: Vec<Self>,
    },
    Not {
        expr: Box<Self>,
    },
    Source {
        source: InstanceName,
    },
    Stream {
        stream: StreamId,
    },
    StreamPrefix {
        source: InstanceName,
        prefix: String,
    },
    Kind {
        kind: Kind,
    },
    Sender {
        sender: i64,
    },
    Parent {
        #[serde(with = "serde_origin")]
        parent: Origin,
    },
    TimeRange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
    },
    IngestedRange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
    },
    TextContains {
        text: String,
    },
    TextRegex {
        pattern: String,
        #[serde(default, alias = "case_insensitive")]
        case_insensitive: bool,
    },
}

/// Bi-temporal visibility controls for snapshot (`as_of_ingested`) and `FINAL` deduplication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BiTemporalView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ingested: Option<Timestamp>,
    #[serde(default)]
    pub final_view: bool,
}

/// Execution budget caps preventing runaway scans or unbounded latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueryBudget {
    #[serde(default = "default_max_scan_rows")]
    pub max_scan_rows: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// Structured filter query with bi-temporal view and execution budget.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<FilterExpr>,
    #[serde(default)]
    pub view: BiTemporalView,
    #[serde(default)]
    pub limit: usize,
    #[serde(default)]
    pub budget: QueryBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sources: Option<Vec<InstanceName>>,
}

/// Context-window search specification (`grep -C N`) over matching events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextQuery {
    pub query: FilterQuery,
    #[serde(default)]
    pub before: usize,
    #[serde(default)]
    pub after: usize,
    #[serde(default = "default_context_max_total_rows")]
    pub max_total_rows: usize,
}

/// Merged contiguous context window of events within one stream with matching hit indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextWindow {
    pub stream: StreamId,
    pub events: Vec<StoredEvent>,
    pub hit_indices: Vec<usize>,
}

const fn default_max_scan_rows() -> u64 {
    DEFAULT_MAX_SCAN_ROWS
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_QUERY_TIMEOUT_MS
}

const fn default_context_max_total_rows() -> usize {
    DEFAULT_CONTEXT_MAX_TOTAL_ROWS
}

impl Default for QueryBudget {
    fn default() -> Self {
        Self {
            max_scan_rows: DEFAULT_MAX_SCAN_ROWS,
            timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
        }
    }
}

impl Default for ContextQuery {
    fn default() -> Self {
        Self {
            query: FilterQuery::default(),
            before: 0,
            after: 0,
            max_total_rows: DEFAULT_CONTEXT_MAX_TOTAL_ROWS,
        }
    }
}

impl FilterQuery {
    /// Validates the nested filter AST, if any.
    pub fn validate(&self) -> Result<(), FilterError> {
        if let Some(expr) = &self.filter {
            expr.validate()?;
        }
        Ok(())
    }

    /// Returns `true` when `source` is allowed by this query's optional `allowed_sources` scope.
    pub fn allows_source(&self, source: &InstanceName) -> bool {
        self.allowed_sources
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|s| s == source))
    }
}

impl ContextQuery {
    /// Validates the inner query and enforces context window bounds.
    pub fn validate(&self) -> Result<(), FilterError> {
        self.query.validate()?;
        if self.before > MAX_FILTER_CONTEXT {
            return Err(FilterError::ContextTooLarge {
                requested: self.before,
                max: MAX_FILTER_CONTEXT,
            });
        }
        if self.after > MAX_FILTER_CONTEXT {
            return Err(FilterError::ContextTooLarge {
                requested: self.after,
                max: MAX_FILTER_CONTEXT,
            });
        }
        Ok(())
    }

    /// Returns the effective total row cap clamped to `1..=DEFAULT_CONTEXT_MAX_TOTAL_ROWS`.
    pub const fn effective_max_total_rows(&self) -> usize {
        if self.max_total_rows == 0 || self.max_total_rows > DEFAULT_CONTEXT_MAX_TOTAL_ROWS {
            DEFAULT_CONTEXT_MAX_TOTAL_ROWS
        } else {
            self.max_total_rows
        }
    }
}

impl FilterExpr {
    /// Converts a flat [`Query`] into an equivalent [`FilterExpr`], or `None` when unfiltered.
    pub fn from_query(query: &Query) -> Option<Self> {
        let mut items = Vec::new();
        if let Some(source) = &query.source {
            items.push(Self::Source {
                source: source.clone(),
            });
        }
        if let Some(stream) = &query.stream {
            items.push(Self::Stream {
                stream: stream.clone(),
            });
        }
        if let Some(kind) = &query.kind {
            items.push(Self::Kind { kind: kind.clone() });
        }
        if let Some(sender) = query.sender {
            items.push(Self::Sender { sender });
        }
        if let Some(parent) = query.parent {
            items.push(Self::Parent { parent });
        }
        if query.since.is_some() || query.until.is_some() {
            items.push(Self::TimeRange {
                since: query.since,
                until: query.until,
            });
        }
        if query.ingested_since.is_some() || query.ingested_until.is_some() {
            items.push(Self::IngestedRange {
                since: query.ingested_since,
                until: query.ingested_until,
            });
        }
        if let Some(text) = &query.text {
            items.push(Self::TextContains { text: text.clone() });
        }
        Self::and_all(items)
    }

    /// Combines a list of filter clauses into a conjunction, simplifying 0- and 1-item lists.
    pub fn and_all(mut items: Vec<Self>) -> Option<Self> {
        match items.len() {
            0 => None,
            1 => items.pop(),
            _ => Some(Self::And { items }),
        }
    }

    /// Combines an optional filter with a required guard clause via `And`.
    pub fn intersect(existing: Option<Self>, guard: Self) -> Self {
        match existing {
            None => guard,
            Some(Self::And { mut items }) => {
                items.push(guard);
                Self::And { items }
            }
            Some(other) => Self::And {
                items: vec![guard, other],
            },
        }
    }

    /// Returns `true` if any node in this expression is [`FilterExpr::TextRegex`].
    pub fn contains_regex(&self) -> bool {
        match self {
            Self::TextRegex { .. } => true,
            Self::And { items } | Self::Or { items } => items.iter().any(Self::contains_regex),
            Self::Not { expr } => expr.contains_regex(),
            _ => false,
        }
    }

    /// Validates AST node count, nesting depth, regex length, prefix length, and range ordering.
    pub fn validate(&self) -> Result<(), FilterError> {
        let mut nodes = 0usize;
        self.validate_walk(1, &mut nodes)
    }

    fn validate_walk(&self, depth: usize, nodes: &mut usize) -> Result<(), FilterError> {
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_FILTER_NODES {
            return Err(FilterError::TooManyNodes {
                count: *nodes,
                max: MAX_FILTER_NODES,
            });
        }
        if depth > MAX_FILTER_DEPTH {
            return Err(FilterError::TooDeep {
                depth,
                max: MAX_FILTER_DEPTH,
            });
        }
        match self {
            Self::And { items } | Self::Or { items } => {
                for item in items {
                    item.validate_walk(depth + 1, nodes)?;
                }
            }
            Self::Not { expr } => expr.validate_walk(depth + 1, nodes)?,
            Self::StreamPrefix { prefix, .. } => {
                if prefix.is_empty() || prefix.len() > MAX_STREAM_PREFIX_BYTES {
                    return Err(FilterError::InvalidStreamPrefix {
                        len: prefix.len(),
                        max: MAX_STREAM_PREFIX_BYTES,
                    });
                }
            }
            Self::TimeRange {
                since: Some(since),
                until: Some(until),
            } if since > until => {
                return Err(FilterError::InvalidTimeRange {
                    since: *since,
                    until: *until,
                });
            }
            Self::IngestedRange {
                since: Some(since),
                until: Some(until),
            } if since > until => {
                return Err(FilterError::InvalidIngestedRange {
                    since: *since,
                    until: *until,
                });
            }
            Self::TextRegex { pattern, .. } => {
                if pattern.is_empty() {
                    return Err(FilterError::EmptyRegex);
                }
                if pattern.len() > MAX_REGEX_PATTERN_BYTES {
                    return Err(FilterError::RegexTooLong {
                        len: pattern.len(),
                        max: MAX_REGEX_PATTERN_BYTES,
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Evaluates this filter canonically against `event` using optional shape extraction and regex callback.
    pub fn matches_ref_with<F>(
        &self,
        event: StoredEventRef<'_>,
        shapes: &[Arc<dyn Shape>],
        extracted_cache: &mut Option<Extracted>,
        eval_regex: &mut F,
    ) -> bool
    where
        F: FnMut(&str, bool, &[u8]) -> bool,
    {
        match self {
            Self::And { items } => items
                .iter()
                .all(|item| item.matches_ref_with(event, shapes, extracted_cache, eval_regex)),
            Self::Or { items } => items
                .iter()
                .any(|item| item.matches_ref_with(event, shapes, extracted_cache, eval_regex)),
            Self::Not { expr } => {
                !expr.matches_ref_with(event, shapes, extracted_cache, eval_regex)
            }
            Self::Source { source } => event.source == source,
            Self::Stream { stream } => {
                event.stream == &stream.stream && event.source == &stream.source
            }
            Self::StreamPrefix { source, prefix } => {
                event.source == source && event.stream.as_ref().starts_with(prefix.as_str())
            }
            Self::Kind { kind } => event.kind == kind,
            Self::Sender { sender } => ensure_extracted(event, shapes, extracted_cache)
                .is_some_and(|ext| ext.sender == Some(*sender)),
            Self::Parent { parent } => event.parent == Some(*parent),
            Self::TimeRange { since, until } => {
                since.is_none_or(|s| event.at >= s) && until.is_none_or(|u| event.at <= u)
            }
            Self::IngestedRange { since, until } => {
                since.is_none_or(|s| event.ingested_at >= s)
                    && until.is_none_or(|u| event.ingested_at <= u)
            }
            Self::TextContains { text } => {
                match_text_predicate(event, shapes, extracted_cache, |slice| {
                    contains_ci_bytes(slice, text)
                })
            }
            Self::TextRegex {
                pattern,
                case_insensitive,
            } => match_text_predicate(event, shapes, extracted_cache, |slice| {
                eval_regex(pattern, *case_insensitive, slice)
            }),
        }
    }
}

fn ensure_extracted<'a>(
    event: StoredEventRef<'_>,
    shapes: &[Arc<dyn Shape>],
    cache: &'a mut Option<Extracted>,
) -> Option<&'a Extracted> {
    if cache.is_some() {
        return cache.as_ref();
    }
    let shape = shapes
        .iter()
        .find(|shape| shape.kind().matches(event.kind, event.version))?;
    let mut extracted = Extracted::default();
    shape.extract(event.payload, &mut extracted);
    *cache = Some(extracted);
    cache.as_ref()
}

fn match_text_predicate(
    event: StoredEventRef<'_>,
    shapes: &[Arc<dyn Shape>],
    cache: &mut Option<Extracted>,
    mut predicate: impl FnMut(&[u8]) -> bool,
) -> bool {
    if let Some(ext) = ensure_extracted(event, shapes, cache) {
        return ext
            .text_spans
            .iter()
            .any(|span| event.payload.get(span.clone()).is_some_and(&mut predicate));
    }
    predicate(event.payload)
}

fn contains_ci_bytes(haystack: &[u8], needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.is_ascii() {
        let needle_bytes = needle.as_bytes();
        return haystack
            .windows(needle_bytes.len())
            .any(|window| window.eq_ignore_ascii_case(needle_bytes));
    }
    let Ok(text) = std::str::from_utf8(haystack) else {
        return false;
    };
    if text.contains(needle) {
        return true;
    }
    let folded_hay = fold_unicode_ci(text);
    let folded_needle = fold_unicode_ci(needle);
    folded_hay.contains(folded_needle.as_str())
}

fn fold_unicode_ci(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_lowercase());
        } else {
            for lower in ch.to_lowercase() {
                out.push(if lower == 'ς' { 'σ' } else { lower });
            }
        }
    }
    out
}

/// Parses a 32-character hexadecimal [`NodeId`].
pub fn parse_node_id_hex(hex: &str) -> Result<NodeId, String> {
    if hex.len() != 32 {
        return Err("node id must be 32 hex characters".to_owned());
    }
    let mut bytes = [0u8; 16];
    let raw = hex.as_bytes();
    for (idx, slot) in bytes.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2]).ok_or_else(|| "invalid hex in node id".to_owned())?;
        let lo = hex_nibble(raw[idx * 2 + 1]).ok_or_else(|| "invalid hex in node id".to_owned())?;
        *slot = (hi << 4) | lo;
    }
    Ok(NodeId::from(bytes))
}

/// Parses an [`Origin`] formatted as `<32-hex-node>:<sequence>`.
pub fn parse_origin_str(raw: &str) -> Result<Origin, String> {
    let (node_hex, seq_raw) = raw
        .split_once(':')
        .ok_or_else(|| "origin must use <32-hex-node>:<sequence> format".to_owned())?;
    let node = parse_node_id_hex(node_hex)?;
    let seq_u64 = seq_raw
        .parse::<u64>()
        .map_err(|_| "invalid origin sequence".to_owned())?;
    let sequence = NonZeroU64::new(seq_u64)
        .map(Sequence::new)
        .ok_or_else(|| "origin sequence must be >= 1".to_owned())?;
    Ok(Origin { node, sequence })
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Custom serde module encoding [`Origin`] as `{"node":"<32-hex>","sequence":<u64>}` while
/// accepting both the object form and `"<32-hex>:<u64>"` during deserialization.
pub mod serde_origin {
    use super::{
        Deserializer, Origin, Sequence, Serialize, Serializer, de, fmt, parse_node_id_hex,
        parse_origin_str,
    };

    #[derive(Serialize)]
    struct OriginWire {
        node: String,
        sequence: Sequence,
    }

    pub fn serialize<S: Serializer>(origin: &Origin, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = OriginWire {
            node: origin.node.to_string(),
            sequence: origin.sequence,
        };
        wire.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Origin, D::Error> {
        struct OriginVisitor;

        impl<'de> de::Visitor<'de> for OriginVisitor {
            type Value = Origin;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("origin object {node, sequence} or <32-hex>:<sequence> string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Origin, E> {
                parse_origin_str(value).map_err(E::custom)
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Origin, M::Error> {
                let mut node: Option<String> = None;
                let mut sequence: Option<Sequence> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "node" => {
                            if node.is_some() {
                                return Err(de::Error::duplicate_field("node"));
                            }
                            node = Some(map.next_value()?);
                        }
                        "sequence" => {
                            if sequence.is_some() {
                                return Err(de::Error::duplicate_field("sequence"));
                            }
                            sequence = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["node", "sequence"]));
                        }
                    }
                }
                let node_hex = node.ok_or_else(|| de::Error::missing_field("node"))?;
                let parsed_node = parse_node_id_hex(&node_hex).map_err(de::Error::custom)?;
                let parsed_seq = sequence.ok_or_else(|| de::Error::missing_field("sequence"))?;
                Ok(Origin {
                    node: parsed_node,
                    sequence: parsed_seq,
                })
            }
        }

        deserializer.deserialize_any(OriginVisitor)
    }
}

/// Custom serde module for `Option<Origin>` using [`serde_origin`] hex+sequence encoding.
pub mod serde_opt_origin {
    use super::{Deserialize, Deserializer, Origin, Serialize, Serializer, serde_origin};

    #[derive(Serialize)]
    struct Helper<'a>(#[serde(with = "serde_origin")] &'a Origin);

    #[derive(Deserialize)]
    struct DeHelper(#[serde(with = "serde_origin")] Origin);

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        origin: &Option<Origin>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match origin {
            Some(val) => serializer.serialize_some(&Helper(val)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Origin>, D::Error> {
        let opt = Option::<DeHelper>::deserialize(deserializer)?;
        Ok(opt.map(|DeHelper(val)| val))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, Stream};

    #[test]
    fn filter_validation_enforces_nodes_depth_regex_prefix_and_ranges() {
        let ok_expr = FilterExpr::And {
            items: vec![
                FilterExpr::Source {
                    source: InstanceName::try_from("app").unwrap(),
                },
                FilterExpr::StreamPrefix {
                    source: InstanceName::try_from("app").unwrap(),
                    prefix: "room-".to_owned(),
                },
                FilterExpr::TextRegex {
                    pattern: "hello.*world".to_owned(),
                    case_insensitive: true,
                },
            ],
        };
        assert!(ok_expr.validate().is_ok());

        let too_many = FilterExpr::Or {
            items: (0..MAX_FILTER_NODES)
                .map(|_| FilterExpr::Sender { sender: 1 })
                .collect(),
        };
        assert!(matches!(
            too_many.validate(),
            Err(FilterError::TooManyNodes { .. })
        ));

        let mut deep = FilterExpr::Sender { sender: 1 };
        for _ in 0..MAX_FILTER_DEPTH {
            deep = FilterExpr::Not {
                expr: Box::new(deep),
            };
        }
        assert!(matches!(deep.validate(), Err(FilterError::TooDeep { .. })));

        let long_re = FilterExpr::TextRegex {
            pattern: "a".repeat(MAX_REGEX_PATTERN_BYTES + 1),
            case_insensitive: false,
        };
        assert!(matches!(
            long_re.validate(),
            Err(FilterError::RegexTooLong { .. })
        ));

        let empty_re = FilterExpr::TextRegex {
            pattern: String::new(),
            case_insensitive: false,
        };
        assert_eq!(empty_re.validate(), Err(FilterError::EmptyRegex));

        let empty_prefix = FilterExpr::StreamPrefix {
            source: InstanceName::try_from("app").unwrap(),
            prefix: String::new(),
        };
        assert!(matches!(
            empty_prefix.validate(),
            Err(FilterError::InvalidStreamPrefix { .. })
        ));

        let bad_time = FilterExpr::TimeRange {
            since: Some(Timestamp::from_millis(200)),
            until: Some(Timestamp::from_millis(100)),
        };
        assert!(matches!(
            bad_time.validate(),
            Err(FilterError::InvalidTimeRange { .. })
        ));

        let bad_ing = FilterExpr::IngestedRange {
            since: Some(Timestamp::from_millis(200)),
            until: Some(Timestamp::from_millis(100)),
        };
        assert!(matches!(
            bad_ing.validate(),
            Err(FilterError::InvalidIngestedRange { .. })
        ));

        let bad_ctx = ContextQuery {
            before: MAX_FILTER_CONTEXT + 1,
            ..ContextQuery::default()
        };
        assert!(matches!(
            bad_ctx.validate(),
            Err(FilterError::ContextTooLarge { .. })
        ));
    }

    #[test]
    fn filter_matches_and_converts_from_query() {
        let origin = Origin {
            node: NodeId::from_public_key(b"n1"),
            sequence: Sequence::FIRST,
        };
        let event = Event::new(
            InstanceName::try_from("chat").unwrap(),
            Stream::try_from("room-42").unwrap(),
            Kind::try_from("msg").unwrap(),
            b"Hello World".as_slice(),
        )
        .with_at(Timestamp::from_millis(1_000))
        .with_parent(origin);
        let stored = StoredEvent {
            sequence: Sequence::FIRST.plus(2),
            event,
        };
        let query = Query {
            source: Some(InstanceName::try_from("chat").unwrap()),
            text: Some("hello".to_owned()),
            since: Some(Timestamp::from_millis(500)),
            until: Some(Timestamp::from_millis(1_500)),
            parent: Some(origin),
            ..Query::default()
        };
        let expr = FilterExpr::from_query(&query).unwrap();
        let mut cache = None;
        assert!(expr.matches_ref_with(stored.as_ref(), &[], &mut cache, &mut |_, _, _| false));

        let negated = FilterExpr::Not {
            expr: Box::new(FilterExpr::TextContains {
                text: "missing".to_owned(),
            }),
        };
        assert!(negated.matches_ref_with(stored.as_ref(), &[], &mut cache, &mut |_, _, _| false));

        let prefix = FilterExpr::StreamPrefix {
            source: InstanceName::try_from("chat").unwrap(),
            prefix: "room-".to_owned(),
        };
        assert!(prefix.matches_ref_with(stored.as_ref(), &[], &mut cache, &mut |_, _, _| false));
    }
}
