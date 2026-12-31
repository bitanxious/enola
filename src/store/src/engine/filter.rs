//! Compiled [`FilterExpr`] matcher, HIR literal anchor extraction, `PruneNode` compiler,
//! segment posting planner, and budgeted filter execution.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use kernel::{
    Extracted, FilterError, FilterExpr, FilterQuery, InstanceName, Kind, Origin, QueryBudget,
    Sequence, Shape, StorageError, StoredEvent, StoredEventRef, StreamId, Timestamp, stream_bucket,
};
use regex_automata::meta::{Config as RegexMetaConfig, Regex as MetaRegex};
use regex_automata::util::syntax::Config as RegexSyntaxConfig;
use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};

use crate::index::{
    FastBuildHasher, QueryTerms, TextMatcher, ascii_query_mask, fts_posting_key, hash_i64_u64,
    hash_origin, sender_posting_key, short_query_term,
};
use crate::manifest::SegmentId;
use crate::postings::{DeltaIds, LeapfrogDeltaIter, MINI_GROUP_BITS, PostingGranularity};
use crate::segment::{
    BlockMeta, BlockReadHint, CachedBlock, LazyBlock, LazyScratch, PostingSectionKind,
    SegmentReader,
};

use super::bitemporal::visit_bitemporal_filter_with_snapshot;
use super::catalog::LiveCatalog;
use super::query::{IngestedWindowProbes, build_ingested_window_probes};
use super::write::{HotSnapshot, HotState};
use super::{SegmentWalkErr, StoreError, StoreInner, hash_seg_u32, to_storage_err};

const REGEX_NEST_LIMIT: u32 = 64;
const REGEX_NFA_SIZE_LIMIT: usize = 1 << 20;
const REGEX_HYBRID_CACHE_CAP: usize = 2 << 20;
const MAX_ALT_PRUNE_BRANCHES: usize = 8;
const HOT_BUDGET_CHECK_STRIDE: u64 = 512;

/// Reusable scratch buffers for evaluating a [`CompiledFilter`] against events with zero per-row allocations.
#[derive(Default)]
pub struct FilterEvalScratch {
    extracted: Extracted,
    matched_shape: bool,
    extracted_ready: bool,
    fast_sender: Option<i64>,
    sender_ready: bool,
    lower: String,
    pub(super) payload_buf: Vec<u8>,
}

/// Pre-compiled, thread-safe filter matcher reusable across queries, SSE streams, and declarative rules.
#[derive(Clone)]
pub struct CompiledFilter {
    inner: Arc<CompiledFilterInner>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HotSenderConstraint {
    Unconstrained,
    Unsatisfiable,
    Exact(i64),
}

struct CompiledFilterInner {
    node: CompiledNode,
    prune: PruneNode,
    hot_sender: HotSenderConstraint,
}

enum CompiledNode {
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    Source(InstanceName),
    AllowedSources(HashSet<InstanceName, FastBuildHasher>),
    Stream(StreamId),
    StreamPrefix {
        source: InstanceName,
        prefix: String,
    },
    Kind(Kind),
    Sender(i64),
    Parent(Origin),
    TimeRange {
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    },
    IngestedRange {
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    },
    TextContains {
        matcher: Arc<TextMatcher>,
    },
    TextRegex {
        regex: Arc<MetaRegex>,
    },
}

/// Strictly positive pruning plan derived from a [`FilterExpr`].
///
/// Negations (`Not`) ALWAYS lower to [`PruneNode::All`] and evaluate strictly at row level so
/// bloom, trigram, and min/max false positives can never drop matching rows.
#[derive(Debug, Clone)]
pub(super) enum PruneNode {
    All,
    None,
    And(Vec<Self>),
    Or(Vec<Self>),
    Source(InstanceName),
    Stream(StreamId),
    StreamPrefix {
        source: InstanceName,
        prefix: String,
    },
    Kind(Kind),
    Sender {
        hash: u64,
    },
    Parent {
        hash: u64,
    },
    TimeRange {
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    },
    IngestedRange {
        since: Option<Timestamp>,
        until: Option<Timestamp>,
        probes: IngestedWindowProbes,
    },
    TextTerms {
        fts_terms: Vec<u64>,
        short_term: Option<u64>,
        ascii_chars_mask: Option<[u64; 2]>,
    },
}

/// Per-segment candidate set produced by evaluating [`PruneNode`] against posting indexes.
pub(super) enum PostingPlan {
    All,
    Empty,
    Blocks(Vec<u32>),
    MiniGroups(Vec<u32>),
    Docs(Vec<u32>),
}

/// Tracks scanned rows and wall-clock deadline for [`QueryBudget`] enforcement.
pub(super) struct BudgetTracker {
    scanned_rows: u64,
    shared_scanned: Option<Arc<AtomicU64>>,
    aborted: Option<Arc<AtomicBool>>,
    max_scan_rows: u64,
    timeout_ms: u64,
    deadline: Option<Instant>,
    next_time_check: u64,
}

impl FilterEvalScratch {
    /// Creates empty scratch buffers for repeated filter evaluation.
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(super) fn reset_row(&mut self) {
        self.extracted_ready = false;
        self.matched_shape = false;
        self.sender_ready = false;
        self.fast_sender = None;
    }

    #[inline]
    fn reset_row_with_known_sender(&mut self, sender: Option<i64>) {
        self.extracted_ready = false;
        self.matched_shape = false;
        self.sender_ready = true;
        self.fast_sender = sender;
    }

    #[inline]
    fn ensure_sender(
        &mut self,
        event: StoredEventRef<'_>,
        shapes: &[Arc<dyn Shape>],
    ) -> Option<i64> {
        if self.sender_ready {
            return self.fast_sender;
        }
        if self.extracted_ready {
            self.fast_sender = self.extracted.sender;
            self.sender_ready = true;
            return self.fast_sender;
        }
        let mut found = None;
        for shape in shapes {
            if shape.kind().matches(event.kind, event.version) {
                if shape.has_sender_extractor() {
                    found = shape.extract_sender(event.payload);
                }
                break;
            }
        }
        self.fast_sender = found;
        self.sender_ready = true;
        found
    }

    fn ensure_extracted(&mut self, event: StoredEventRef<'_>, shapes: &[Arc<dyn Shape>]) {
        if self.extracted_ready {
            return;
        }
        self.extracted.clear();
        self.matched_shape = false;
        for shape in shapes {
            if shape.kind().matches(event.kind, event.version) {
                shape.extract(event.payload, &mut self.extracted);
                self.matched_shape = true;
                break;
            }
        }
        self.extracted_ready = true;
        if !self.sender_ready {
            self.fast_sender = self.extracted.sender;
            self.sender_ready = true;
        }
    }
}

impl BudgetTracker {
    pub(super) fn new(budget: QueryBudget) -> Self {
        let deadline = (budget.timeout_ms > 0)
            .then(|| Instant::now().checked_add(Duration::from_millis(budget.timeout_ms)))
            .flatten();
        Self {
            scanned_rows: 0,
            shared_scanned: None,
            aborted: None,
            max_scan_rows: budget.max_scan_rows,
            timeout_ms: budget.timeout_ms,
            deadline,
            next_time_check: HOT_BUDGET_CHECK_STRIDE,
        }
    }

    pub(super) fn with_shared_counter(
        budget: QueryBudget,
        deadline: Option<Instant>,
        shared: Arc<AtomicU64>,
        aborted: Arc<AtomicBool>,
    ) -> Self {
        Self {
            scanned_rows: 0,
            shared_scanned: Some(shared),
            aborted: Some(aborted),
            max_scan_rows: budget.max_scan_rows,
            timeout_ms: budget.timeout_ms,
            deadline,
            next_time_check: HOT_BUDGET_CHECK_STRIDE,
        }
    }

    #[inline]
    pub(super) const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    #[inline]
    pub(super) fn is_aborted(&self) -> bool {
        self.aborted
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    #[inline]
    fn mark_aborted(&self) {
        if let Some(flag) = &self.aborted {
            flag.store(true, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) const fn scanned_rows(&self) -> u64 {
        self.scanned_rows
    }

    #[inline]
    pub(super) fn sync_from_shared(&mut self, shared: &AtomicU64) {
        self.scanned_rows = shared.load(Ordering::Relaxed);
    }

    pub(super) fn charge_block(&mut self, rows: u64) -> Result<(), FilterError> {
        self.scanned_rows = self.scanned_rows.saturating_add(rows);
        let total = match &self.shared_scanned {
            Some(counter) => counter
                .fetch_add(rows, Ordering::Relaxed)
                .saturating_add(rows),
            None => self.scanned_rows,
        };
        if self.max_scan_rows > 0 && total > self.max_scan_rows {
            self.mark_aborted();
            return Err(FilterError::BudgetExceeded {
                scanned_rows: total,
                max_scan_rows: self.max_scan_rows,
            });
        }
        self.check_deadline()
    }

    #[inline]
    pub(super) fn charge_hot_row(&mut self) -> Result<(), FilterError> {
        self.scanned_rows = self.scanned_rows.saturating_add(1);
        let total = match &self.shared_scanned {
            Some(counter) => counter.fetch_add(1, Ordering::Relaxed).saturating_add(1),
            None => self.scanned_rows,
        };
        if self.max_scan_rows > 0 && total > self.max_scan_rows {
            self.mark_aborted();
            return Err(FilterError::BudgetExceeded {
                scanned_rows: total,
                max_scan_rows: self.max_scan_rows,
            });
        }
        if self.scanned_rows >= self.next_time_check {
            self.next_time_check = self.scanned_rows.saturating_add(HOT_BUDGET_CHECK_STRIDE);
            self.check_deadline()?;
        }
        Ok(())
    }

    #[inline]
    pub(super) fn check_deadline(&self) -> Result<(), FilterError> {
        if let Some(limit_at) = self.deadline
            && Instant::now() > limit_at
        {
            self.mark_aborted();
            return Err(FilterError::TimedOut {
                timeout_ms: self.timeout_ms,
            });
        }
        Ok(())
    }
}

impl CompiledFilter {
    /// Validates and compiles `expr` into an executable row matcher and positive pruning plan.
    pub fn compile(expr: &FilterExpr) -> Result<Self, FilterError> {
        expr.validate()?;
        let (node, prune) = compile_expr(expr)?;
        let hot_sender = hot_sender_constraint(&node);
        Ok(Self {
            inner: Arc::new(CompiledFilterInner {
                node,
                prune,
                hot_sender,
            }),
        })
    }

    /// Validates only the user-supplied `user_expr` and compiles it together with optional
    /// internal system guards (`allowed_sources` and `as_of_ingested`) without counting those
    /// guards against `MAX_FILTER_NODES` or `MAX_FILTER_DEPTH`.
    pub fn compile_with_guards(
        user_expr: Option<&FilterExpr>,
        allowed_sources: Option<&[InstanceName]>,
        as_of_ingested: Option<Timestamp>,
    ) -> Result<Option<Self>, FilterError> {
        let mut nodes = Vec::with_capacity(3);
        let mut prunes = Vec::with_capacity(3);

        if let Some(expr) = user_expr {
            expr.validate()?;
            let (n, p) = compile_expr(expr)?;
            nodes.push(n);
            prunes.push(p);
        }

        if let Some(sources) = allowed_sources {
            match sources.len() {
                0 => {
                    nodes.push(CompiledNode::Or(Vec::new()));
                    prunes.push(PruneNode::None);
                }
                1 => {
                    nodes.push(CompiledNode::Source(sources[0].clone()));
                    prunes.push(PruneNode::Source(sources[0].clone()));
                }
                _ => {
                    let mut set = HashSet::with_capacity_and_hasher(sources.len(), FastBuildHasher);
                    let mut src_prunes = Vec::with_capacity(sources.len());
                    for src in sources {
                        if set.insert(src.clone()) {
                            src_prunes.push(PruneNode::Source(src.clone()));
                        }
                    }
                    nodes.push(CompiledNode::AllowedSources(set));
                    prunes.push(PruneNode::or_nodes(src_prunes));
                }
            }
        }

        if let Some(as_of) = as_of_ingested {
            nodes.push(CompiledNode::IngestedRange {
                since: None,
                until: Some(as_of),
            });
            prunes.push(PruneNode::IngestedRange {
                since: None,
                until: Some(as_of),
                probes: build_ingested_window_probes(None, Some(as_of)),
            });
        }

        let node = match nodes.len() {
            0 => return Ok(None),
            1 => nodes.pop().unwrap_or(CompiledNode::And(Vec::new())),
            _ => CompiledNode::And(nodes),
        };
        let prune = PruneNode::and_nodes(prunes);
        let hot_sender = hot_sender_constraint(&node);
        Ok(Some(Self {
            inner: Arc::new(CompiledFilterInner {
                node,
                prune,
                hot_sender,
            }),
        }))
    }

    /// Evaluates this compiled filter against `event`, extracting shape spans lazily at most once.
    pub fn matches_event(
        &self,
        event: StoredEventRef<'_>,
        shapes: &[Arc<dyn Shape>],
        scratch: &mut FilterEvalScratch,
    ) -> bool {
        scratch.reset_row();
        eval_node(&self.inner.node, event, shapes, scratch)
    }

    #[inline]
    fn matches_event_prepared(
        &self,
        event: StoredEventRef<'_>,
        shapes: &[Arc<dyn Shape>],
        scratch: &mut FilterEvalScratch,
    ) -> bool {
        eval_node(&self.inner.node, event, shapes, scratch)
    }

    #[inline]
    fn hot_sender_constraint(&self) -> HotSenderConstraint {
        self.inner.hot_sender
    }

    pub(super) fn prune_node(&self) -> &PruneNode {
        &self.inner.prune
    }
}

fn hot_sender_constraint(node: &CompiledNode) -> HotSenderConstraint {
    match node {
        CompiledNode::Sender(target) => HotSenderConstraint::Exact(*target),
        CompiledNode::And(items) => {
            let mut acc = HotSenderConstraint::Unconstrained;
            for item in items {
                match (acc, hot_sender_constraint(item)) {
                    (HotSenderConstraint::Unsatisfiable, _)
                    | (_, HotSenderConstraint::Unsatisfiable) => {
                        return HotSenderConstraint::Unsatisfiable;
                    }
                    (HotSenderConstraint::Unconstrained, next) => acc = next,
                    (HotSenderConstraint::Exact(a), HotSenderConstraint::Exact(b)) => {
                        if a != b {
                            return HotSenderConstraint::Unsatisfiable;
                        }
                    }
                    (HotSenderConstraint::Exact(_), HotSenderConstraint::Unconstrained) => {}
                }
            }
            acc
        }
        CompiledNode::Or(items) => {
            if items.is_empty() {
                return HotSenderConstraint::Unsatisfiable;
            }
            let mut shared: Option<i64> = None;
            for item in items {
                match hot_sender_constraint(item) {
                    HotSenderConstraint::Unconstrained => {
                        return HotSenderConstraint::Unconstrained;
                    }
                    HotSenderConstraint::Unsatisfiable => {}
                    HotSenderConstraint::Exact(target) => match shared {
                        None => shared = Some(target),
                        Some(prev) if prev == target => {}
                        Some(_) => return HotSenderConstraint::Unconstrained,
                    },
                }
            }
            shared.map_or(
                HotSenderConstraint::Unsatisfiable,
                HotSenderConstraint::Exact,
            )
        }
        _ => HotSenderConstraint::Unconstrained,
    }
}

impl PruneNode {
    pub(crate) fn and_nodes(items: Vec<Self>) -> Self {
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Self::All => {}
                Self::None => return Self::None,
                Self::And(sub) => flat.extend(sub),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => Self::All,
            1 => flat.pop().unwrap_or(Self::All),
            _ => Self::And(flat),
        }
    }

    pub(crate) fn or_nodes(items: Vec<Self>) -> Self {
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Self::None => {}
                Self::All => return Self::All,
                Self::Or(sub) => flat.extend(sub),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => Self::None,
            1 => flat.pop().unwrap_or(Self::None),
            _ => Self::Or(flat),
        }
    }

    /// Returns the exact set of cold buckets (`0..=255`) required by this plan, or `None` for all.
    pub(crate) fn required_buckets(&self) -> Option<Vec<u8>> {
        match self {
            Self::None => Some(Vec::new()),
            Self::Stream(sid) => Some(vec![stream_bucket(sid)]),
            Self::And(items) => {
                let mut acc: Option<Vec<u8>> = None;
                for item in items {
                    let Some(child) = item.required_buckets() else {
                        continue;
                    };
                    acc = Some(match acc {
                        None => child,
                        Some(prev) => prev.into_iter().filter(|b| child.contains(b)).collect(),
                    });
                }
                acc
            }
            Self::Or(items) => {
                let mut out = Vec::new();
                for item in items {
                    let child = item.required_buckets()?;
                    out.extend(child);
                }
                out.sort_unstable();
                out.dedup();
                Some(out)
            }
            _ => None,
        }
    }
}

fn compile_expr(expr: &FilterExpr) -> Result<(CompiledNode, PruneNode), FilterError> {
    match expr {
        FilterExpr::And { items } => {
            let mut nodes = Vec::with_capacity(items.len());
            let mut prunes = Vec::with_capacity(items.len());
            for item in items {
                let (n, p) = compile_expr(item)?;
                nodes.push(n);
                prunes.push(p);
            }
            Ok((CompiledNode::And(nodes), PruneNode::and_nodes(prunes)))
        }
        FilterExpr::Or { items } => {
            let mut nodes = Vec::with_capacity(items.len());
            let mut prunes = Vec::with_capacity(items.len());
            for item in items {
                let (n, p) = compile_expr(item)?;
                nodes.push(n);
                prunes.push(p);
            }
            Ok((CompiledNode::Or(nodes), PruneNode::or_nodes(prunes)))
        }
        FilterExpr::Not { expr: inner } => {
            let (n, _) = compile_expr(inner)?;
            Ok((CompiledNode::Not(Box::new(n)), PruneNode::All))
        }
        FilterExpr::Source { source } => Ok((
            CompiledNode::Source(source.clone()),
            PruneNode::Source(source.clone()),
        )),
        FilterExpr::Stream { stream } => Ok((
            CompiledNode::Stream(stream.clone()),
            PruneNode::Stream(stream.clone()),
        )),
        FilterExpr::StreamPrefix { source, prefix } => Ok((
            CompiledNode::StreamPrefix {
                source: source.clone(),
                prefix: prefix.clone(),
            },
            PruneNode::StreamPrefix {
                source: source.clone(),
                prefix: prefix.clone(),
            },
        )),
        FilterExpr::Kind { kind } => Ok((
            CompiledNode::Kind(kind.clone()),
            PruneNode::Kind(kind.clone()),
        )),
        FilterExpr::Sender { sender } => Ok((
            CompiledNode::Sender(*sender),
            PruneNode::Sender {
                hash: hash_i64_u64(*sender),
            },
        )),
        FilterExpr::Parent { parent } => Ok((
            CompiledNode::Parent(*parent),
            PruneNode::Parent {
                hash: hash_origin(*parent),
            },
        )),
        FilterExpr::TimeRange { since, until } => Ok((
            CompiledNode::TimeRange {
                since: *since,
                until: *until,
            },
            PruneNode::TimeRange {
                since: *since,
                until: *until,
            },
        )),
        FilterExpr::IngestedRange { since, until } => Ok((
            CompiledNode::IngestedRange {
                since: *since,
                until: *until,
            },
            PruneNode::IngestedRange {
                since: *since,
                until: *until,
                probes: build_ingested_window_probes(*since, *until),
            },
        )),
        FilterExpr::TextContains { text } => {
            let matcher = Arc::new(TextMatcher::new(text));
            let prune = prune_from_text_literal(text);
            Ok((CompiledNode::TextContains { matcher }, prune))
        }
        FilterExpr::TextRegex {
            pattern,
            case_insensitive,
        } => compile_regex_node(pattern, *case_insensitive),
        _ => Ok((CompiledNode::And(Vec::new()), PruneNode::All)),
    }
}

fn compile_regex_node(
    pattern: &str,
    case_insensitive: bool,
) -> Result<(CompiledNode, PruneNode), FilterError> {
    let hir = ParserBuilder::new()
        .nest_limit(REGEX_NEST_LIMIT)
        .case_insensitive(case_insensitive)
        .utf8(true)
        .build()
        .parse(pattern)
        .map_err(|err| FilterError::InvalidRegex(err.to_string()))?;

    let regex = MetaRegex::builder()
        .syntax(
            RegexSyntaxConfig::new()
                .nest_limit(REGEX_NEST_LIMIT)
                .case_insensitive(case_insensitive)
                .utf8(true),
        )
        .configure(
            RegexMetaConfig::new()
                .nfa_size_limit(Some(REGEX_NFA_SIZE_LIMIT))
                .hybrid_cache_capacity(REGEX_HYBRID_CACHE_CAP),
        )
        .build(pattern)
        .map_err(|err| FilterError::InvalidRegex(err.to_string()))?;

    let prune = prune_from_hir(&hir);
    Ok((
        CompiledNode::TextRegex {
            regex: Arc::new(regex),
        },
        prune,
    ))
}

fn prune_from_text_literal(literal: &str) -> PruneNode {
    prune_from_text_literal_opts(literal, true)
}

fn prune_from_text_literal_opts(literal: &str, allow_ascii_mask: bool) -> PruneNode {
    if literal.is_empty() {
        return PruneNode::All;
    }
    let fts_terms = QueryTerms::from_needle(literal).as_slice().to_vec();
    let short_term = fts_terms
        .is_empty()
        .then(|| short_query_term(literal))
        .flatten();
    let ascii_chars_mask = allow_ascii_mask
        .then(|| ascii_query_mask(literal))
        .flatten();
    if fts_terms.is_empty() && short_term.is_none() && ascii_chars_mask.is_none() {
        return PruneNode::All;
    }
    PruneNode::TextTerms {
        fts_terms,
        short_term,
        ascii_chars_mask,
    }
}

/// Returns `(folded_char, has_non_ascii_to_ascii_fold)` when every code point in `cls`
/// case-folds to the exact same character.
fn single_folded_char_from_class(cls: &Class) -> Option<(char, bool)> {
    match cls {
        Class::Unicode(u) => {
            if u.ranges().is_empty() || u.ranges().len() > 4 {
                return None;
            }
            let mut target: Option<char> = None;
            let mut has_non_ascii = false;
            let mut total_chars = 0u32;
            for range in u.ranges() {
                let span = u32::from(range.end()).saturating_sub(u32::from(range.start())) + 1;
                total_chars = total_chars.saturating_add(span);
                if total_chars > 4 {
                    return None;
                }
                for cp in u32::from(range.start())..=u32::from(range.end()) {
                    let ch = char::from_u32(cp)?;
                    if !ch.is_ascii() {
                        has_non_ascii = true;
                    }
                    let mut lower = ch.to_lowercase();
                    let first = lower.next()?;
                    if lower.next().is_some() {
                        return None;
                    }
                    let folded = if first == 'ς' { 'σ' } else { first };
                    match target {
                        None => target = Some(folded),
                        Some(prev) if prev == folded => {}
                        Some(_) => return None,
                    }
                }
            }
            target.map(|ch| (ch, has_non_ascii && ch.is_ascii()))
        }
        Class::Bytes(b) => {
            if b.ranges().is_empty() || b.ranges().len() > 4 {
                return None;
            }
            let mut target: Option<u8> = None;
            let mut total = 0u32;
            for range in b.ranges() {
                let span = u32::from(range.end()).saturating_sub(u32::from(range.start())) + 1;
                total = total.saturating_add(span);
                if total > 4 {
                    return None;
                }
                for byte in range.start()..=range.end() {
                    if !byte.is_ascii() {
                        return None;
                    }
                    let folded = byte.to_ascii_lowercase();
                    match target {
                        None => target = Some(folded),
                        Some(prev) if prev == folded => {}
                        Some(_) => return None,
                    }
                }
            }
            target.map(|b| (char::from(b), false))
        }
    }
}

fn prune_from_hir(hir: &Hir) -> PruneNode {
    match hir.kind() {
        HirKind::Literal(lit) => match std::str::from_utf8(&lit.0) {
            Ok(s) => prune_from_text_literal(s),
            Err(_) => PruneNode::All,
        },
        HirKind::Class(cls) => match single_folded_char_from_class(cls) {
            Some((ch, has_non_ascii_fold)) => {
                let mut buf = [0u8; 4];
                prune_from_text_literal_opts(ch.encode_utf8(&mut buf), !has_non_ascii_fold)
            }
            None => PruneNode::All,
        },
        HirKind::Capture(cap) => prune_from_hir(&cap.sub),
        HirKind::Repetition(rep) if rep.min >= 1 => prune_from_hir(&rep.sub),
        HirKind::Concat(subs) => prune_from_hir_concat(subs),
        HirKind::Alternation(alts) if !alts.is_empty() && alts.len() <= MAX_ALT_PRUNE_BRANCHES => {
            let mut branches = Vec::with_capacity(alts.len());
            for alt in alts {
                let p = prune_from_hir(alt);
                if matches!(p, PruneNode::All) {
                    return PruneNode::All;
                }
                branches.push(p);
            }
            PruneNode::or_nodes(branches)
        }
        _ => PruneNode::All,
    }
}

fn prune_from_hir_concat(subs: &[Hir]) -> PruneNode {
    let mut prunes = Vec::new();
    let mut run = String::new();
    let mut run_has_non_ascii_fold = false;
    let flush = |run: &mut String, non_ascii_fold: &mut bool, prunes: &mut Vec<PruneNode>| {
        if !run.is_empty() {
            prunes.push(prune_from_text_literal_opts(run, !*non_ascii_fold));
            run.clear();
            *non_ascii_fold = false;
        }
    };
    for sub in subs {
        match sub.kind() {
            HirKind::Literal(lit) => {
                if let Ok(s) = std::str::from_utf8(&lit.0) {
                    run.push_str(s);
                } else {
                    flush(&mut run, &mut run_has_non_ascii_fold, &mut prunes);
                }
            }
            HirKind::Class(cls) => {
                if let Some((ch, non_ascii_fold)) = single_folded_char_from_class(cls) {
                    run.push(ch);
                    run_has_non_ascii_fold |= non_ascii_fold;
                } else {
                    flush(&mut run, &mut run_has_non_ascii_fold, &mut prunes);
                }
            }
            HirKind::Capture(cap) => {
                if let Some((s, non_ascii_fold)) = extract_pure_hir_string(&cap.sub) {
                    run.push_str(&s);
                    run_has_non_ascii_fold |= non_ascii_fold;
                } else {
                    flush(&mut run, &mut run_has_non_ascii_fold, &mut prunes);
                    prunes.push(prune_from_hir(&cap.sub));
                }
            }
            _ => {
                flush(&mut run, &mut run_has_non_ascii_fold, &mut prunes);
                prunes.push(prune_from_hir(sub));
            }
        }
    }
    flush(&mut run, &mut run_has_non_ascii_fold, &mut prunes);
    PruneNode::and_nodes(prunes)
}

fn extract_pure_hir_string(hir: &Hir) -> Option<(String, bool)> {
    match hir.kind() {
        HirKind::Literal(lit) => std::str::from_utf8(&lit.0)
            .ok()
            .map(|s| (s.to_owned(), false)),
        HirKind::Class(cls) => {
            single_folded_char_from_class(cls).map(|(c, folded)| (c.to_string(), folded))
        }
        HirKind::Capture(cap) => extract_pure_hir_string(&cap.sub),
        HirKind::Concat(subs) => {
            let mut out = String::new();
            let mut non_ascii_fold = false;
            for sub in subs {
                let (part, folded) = extract_pure_hir_string(sub)?;
                out.push_str(&part);
                non_ascii_fold |= folded;
            }
            Some((out, non_ascii_fold))
        }
        _ => None,
    }
}

fn eval_node(
    node: &CompiledNode,
    event: StoredEventRef<'_>,
    shapes: &[Arc<dyn Shape>],
    scratch: &mut FilterEvalScratch,
) -> bool {
    match node {
        CompiledNode::And(items) => items
            .iter()
            .all(|item| eval_node(item, event, shapes, scratch)),
        CompiledNode::Or(items) => items
            .iter()
            .any(|item| eval_node(item, event, shapes, scratch)),
        CompiledNode::Not(inner) => !eval_node(inner, event, shapes, scratch),
        CompiledNode::Source(source) => event.source == source,
        CompiledNode::AllowedSources(allowed) => allowed.contains(event.source),
        CompiledNode::Stream(stream) => {
            event.stream == &stream.stream && event.source == &stream.source
        }
        CompiledNode::StreamPrefix { source, prefix } => {
            event.source == source && event.stream.as_ref().starts_with(prefix.as_str())
        }
        CompiledNode::Kind(kind) => event.kind == kind,
        CompiledNode::Sender(sender) => scratch.ensure_sender(event, shapes) == Some(*sender),
        CompiledNode::Parent(parent) => event.parent == Some(*parent),
        CompiledNode::TimeRange { since, until } => {
            since.is_none_or(|s| event.at >= s) && until.is_none_or(|u| event.at <= u)
        }
        CompiledNode::IngestedRange { since, until } => {
            since.is_none_or(|s| event.ingested_at >= s)
                && until.is_none_or(|u| event.ingested_at <= u)
        }
        CompiledNode::TextContains { matcher } => eval_text(event, shapes, scratch, |slice, lo| {
            matcher.matches_bytes(slice, lo)
        }),
        CompiledNode::TextRegex { regex } => eval_text(event, shapes, scratch, |slice, _| {
            std::str::from_utf8(slice).is_ok_and(|text| regex.is_match(text))
        }),
    }
}

fn eval_text(
    event: StoredEventRef<'_>,
    shapes: &[Arc<dyn Shape>],
    scratch: &mut FilterEvalScratch,
    mut pred: impl FnMut(&[u8], &mut String) -> bool,
) -> bool {
    scratch.ensure_extracted(event, shapes);
    if !scratch.matched_shape {
        return pred(event.payload, &mut scratch.lower);
    }
    let spans = std::mem::take(&mut scratch.extracted.text_spans);
    let hit = spans.iter().any(|span| {
        event
            .payload
            .get(span.clone())
            .is_some_and(|s| pred(s, &mut scratch.lower))
    });
    scratch.extracted.text_spans = spans;
    hit
}

/// Checks block-level metadata bounds against a [`PruneNode`].
pub(super) fn block_matches_prune(
    reader: &SegmentReader,
    meta: &BlockMeta,
    plan: &PruneNode,
) -> bool {
    match plan {
        PruneNode::None => false,
        PruneNode::And(items) => items
            .iter()
            .all(|item| block_matches_prune(reader, meta, item)),
        PruneNode::Or(items) => items
            .iter()
            .any(|item| block_matches_prune(reader, meta, item)),
        PruneNode::Source(source) => reader
            .stream_parts(meta.stream_idx)
            .is_some_and(|(src, _)| src == source),
        PruneNode::Stream(stream) => reader
            .stream_parts(meta.stream_idx)
            .is_some_and(|(src, st)| src == &stream.source && st == stream.stream.as_ref()),
        PruneNode::StreamPrefix { source, prefix } => reader
            .stream_parts(meta.stream_idx)
            .is_some_and(|(src, st)| src == source && st.starts_with(prefix)),
        PruneNode::Kind(kind) => reader
            .kind_index(kind)
            .is_some_and(|kid| meta.may_contain_kind(kid)),
        PruneNode::Parent { .. } => meta.has_parents,
        PruneNode::TimeRange { since, until } => {
            since.is_none_or(|s| meta.latest_at >= s) && until.is_none_or(|u| meta.earliest_at <= u)
        }
        PruneNode::IngestedRange { since, until, .. } => {
            since.is_none_or(|s| meta.latest_ingested_at >= s)
                && until.is_none_or(|u| meta.earliest_ingested_at <= u)
        }
        PruneNode::All | PruneNode::Sender { .. } | PruneNode::TextTerms { .. } => true,
    }
}

type FilterVisitFn<'v> =
    &'v mut dyn FnMut(StoredEventRef<'_>, &mut BudgetTracker) -> Result<bool, StorageError>;

struct FilterScanCtx<'a, 'v> {
    compiled: Option<&'a CompiledFilter>,
    prune: &'a PruneNode,
    limit: usize,
    emitted: usize,
    tracker: &'a mut BudgetTracker,
    scratch: FilterEvalScratch,
    lazy_scratch: LazyScratch,
    visit: FilterVisitFn<'v>,
}

impl StoreInner {
    pub(super) fn query_filter(
        &self,
        query: &FilterQuery,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut out = Vec::new();
        self.visit_filter(query, &mut |stored| {
            out.push(stored.to_owned());
            true
        })?;
        Ok(out)
    }

    pub(super) fn visit_filter(
        &self,
        query: &FilterQuery,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let mut tracker = BudgetTracker::new(query.budget);
        self.visit_filter_with_snapshot(&hot, &catalog, query, &mut tracker, visit)
    }

    pub(super) fn visit_filter_with_snapshot(
        &self,
        hot: &HotSnapshot,
        catalog: &Arc<LiveCatalog>,
        query: &FilterQuery,
        tracker: &mut BudgetTracker,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        query.validate()?;
        if query.view.final_view {
            return visit_bitemporal_filter_with_snapshot(
                self, hot, catalog, query, tracker, visit,
            );
        }
        let compiled = CompiledFilter::compile_with_guards(
            query.filter.as_ref(),
            query.allowed_sources.as_deref(),
            query.view.as_of_ingested,
        )?;
        self.visit_filter_raw_with_snapshot(
            hot,
            catalog,
            compiled.as_ref(),
            query.limit,
            tracker,
            &mut |ev_ref, _| Ok(visit(ev_ref)),
        )
    }

    pub(super) fn visit_filter_raw_with_snapshot(
        &self,
        hot: &HotSnapshot,
        catalog: &LiveCatalog,
        compiled: Option<&CompiledFilter>,
        limit_raw: usize,
        tracker: &mut BudgetTracker,
        visit: FilterVisitFn<'_>,
    ) -> Result<(), StorageError> {
        let limit = if limit_raw == 0 {
            usize::MAX
        } else {
            limit_raw
        };
        let prune = compiled.map_or(&PruneNode::All, CompiledFilter::prune_node);
        if matches!(prune, PruneNode::None) {
            return Ok(());
        }

        let mut ctx = FilterScanCtx {
            compiled,
            prune,
            limit,
            emitted: 0,
            tracker,
            scratch: FilterEvalScratch::new(),
            lazy_scratch: LazyScratch::new(),
            visit,
        };

        let mut overlap_seen: HashSet<Sequence, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let need_hot_dedup = hot.total_events > 0;

        let keep_going =
            self.visit_hot_filter(hot, &mut ctx, need_hot_dedup.then_some(&mut overlap_seen))?;
        if !keep_going || ctx.emitted >= ctx.limit {
            return Ok(());
        }

        let segments = catalog
            .select_plan_segments(prune, self.manifest_opt())
            .map_err(|err| to_storage_err("select filter segments", err))?;

        let hot_min_seq = hot.min_seq;
        for entry in &segments {
            ctx.tracker.check_deadline()?;
            let reader = self
                .open_segment(&entry.meta)
                .map_err(|err| to_storage_err("open filter segment", err))?;
            let check_overlap = hot_min_seq
                .is_some_and(|hmin| entry.meta.max_seq >= hmin && !overlap_seen.is_empty());
            let cont = self.visit_segment_filter(
                entry.meta.seg_id,
                &reader,
                &mut ctx,
                check_overlap.then_some(&overlap_seen),
            )?;
            if !cont || ctx.emitted >= ctx.limit {
                break;
            }
        }
        Ok(())
    }

    fn visit_hot_filter(
        &self,
        hot: &HotState,
        ctx: &mut FilterScanCtx<'_, '_>,
        mut overlap_seen: Option<&mut HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let hot_sender = ctx.compiled.map_or(
            HotSenderConstraint::Unconstrained,
            CompiledFilter::hot_sender_constraint,
        );
        match hot_sender {
            HotSenderConstraint::Unsatisfiable => return Ok(true),
            HotSenderConstraint::Exact(_) if !self.has_sender_shape() => return Ok(true),
            HotSenderConstraint::Unconstrained | HotSenderConstraint::Exact(_) => {}
        }

        // Active tail chunks are newer than sealed hot pages; visit tail first for newest-first order.
        for chunk in hot.tail.chunks.iter().rev() {
            for (idx, event) in chunk.events().iter().enumerate().rev() {
                ctx.tracker.charge_hot_row()?;
                let seq = chunk.first_seq.plus(idx as u64);
                let ev_ref = StoredEventRef::from_parts(seq, event);
                if ctx
                    .compiled
                    .is_none_or(|cf| cf.matches_event(ev_ref, &self.shapes, &mut ctx.scratch))
                {
                    if let Some(seen) = overlap_seen.as_deref_mut() {
                        seen.insert(seq);
                    }
                    ctx.emitted += 1;
                    if !(ctx.visit)(ev_ref, ctx.tracker)? || ctx.emitted >= ctx.limit {
                        return Ok(false);
                    }
                }
            }
        }
        for page in hot.pages.iter().rev() {
            if !page.may_match_prune(ctx.prune) {
                continue;
            }
            if let HotSenderConstraint::Exact(target) = hot_sender {
                let Some(matches) = self.hot_page_sender_rows(page, target) else {
                    continue;
                };
                let events = page.events();
                for &(_, row_u16) in matches.iter().rev() {
                    let idx = usize::from(row_u16);
                    let Some(event) = events.get(idx) else {
                        continue;
                    };
                    ctx.tracker.charge_hot_row()?;
                    let seq = page.first_seq.plus(idx as u64);
                    let ev_ref = StoredEventRef::from_parts(seq, event);
                    ctx.scratch.reset_row_with_known_sender(Some(target));
                    if ctx.compiled.is_none_or(|cf| {
                        cf.matches_event_prepared(ev_ref, &self.shapes, &mut ctx.scratch)
                    }) {
                        if let Some(seen) = overlap_seen.as_deref_mut() {
                            seen.insert(seq);
                        }
                        ctx.emitted += 1;
                        if !(ctx.visit)(ev_ref, ctx.tracker)? || ctx.emitted >= ctx.limit {
                            return Ok(false);
                        }
                    }
                }
                continue;
            }
            for (idx, event) in page.events().iter().enumerate().rev() {
                ctx.tracker.charge_hot_row()?;
                let seq = page.first_seq.plus(idx as u64);
                let ev_ref = StoredEventRef::from_parts(seq, event);
                if ctx
                    .compiled
                    .is_none_or(|cf| cf.matches_event(ev_ref, &self.shapes, &mut ctx.scratch))
                {
                    if let Some(seen) = overlap_seen.as_deref_mut() {
                        seen.insert(seq);
                    }
                    ctx.emitted += 1;
                    if !(ctx.visit)(ev_ref, ctx.tracker)? || ctx.emitted >= ctx.limit {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    fn visit_segment_filter(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let plan = self
            .plan_segment_postings(seg_id, reader, ctx.prune)
            .map_err(|err| to_storage_err("plan segment filter postings", err))?;

        match plan {
            PostingPlan::Empty => Ok(true),
            PostingPlan::All => self.scan_all_blocks_filter(seg_id, reader, ctx, overlap_seen),
            PostingPlan::Blocks(block_ids) => {
                self.scan_block_ids_filter(seg_id, reader, &block_ids, ctx, overlap_seen)
            }
            PostingPlan::MiniGroups(mgs) => {
                self.scan_minigroups_filter(seg_id, reader, &mgs, ctx, overlap_seen)
            }
            PostingPlan::Docs(docs) => {
                self.scan_docs_filter(seg_id, reader, &docs, ctx, overlap_seen)
            }
        }
    }

    fn scan_all_blocks_filter(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let mut cont = true;
        reader
            .for_each_all_blocks(|meta| {
                if !cont || ctx.emitted >= ctx.limit {
                    return Ok::<bool, SegmentWalkErr>(false);
                }
                if !block_matches_prune(reader, meta, ctx.prune) {
                    return Ok(true);
                }
                cont = self.scan_block_filter_all(seg_id, reader, meta, ctx, overlap_seen)?;
                Ok(cont && ctx.emitted < ctx.limit)
            })
            .map_err(|err| err.into_storage("scan filter segment blocks"))?;
        Ok(cont)
    }

    fn scan_block_ids_filter(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        block_ids: &[u32],
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let mut cont = true;
        reader
            .for_each_block_by_ids(block_ids, |meta| {
                if !cont || ctx.emitted >= ctx.limit {
                    return Ok::<bool, SegmentWalkErr>(false);
                }
                if !block_matches_prune(reader, meta, ctx.prune) {
                    return Ok(true);
                }
                cont = self.scan_block_filter_all(seg_id, reader, meta, ctx, overlap_seen)?;
                Ok(cont && ctx.emitted < ctx.limit)
            })
            .map_err(|err| err.into_storage("scan filter segment blocks"))?;
        Ok(cont)
    }

    fn scan_minigroups_filter(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        mgs: &[u32],
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let row_bits = reader.row_bits();
        let mut idx = 0usize;
        let mut rows = Vec::new();
        while idx < mgs.len() && ctx.emitted < ctx.limit {
            let block_id = mgs[idx] >> MINI_GROUP_BITS;
            let mut mg_mask = 0u16;
            while idx < mgs.len() && (mgs[idx] >> MINI_GROUP_BITS) == block_id {
                mg_mask |= 1u16 << (mgs[idx] & 0xf);
                idx += 1;
            }
            let Some(meta) = reader
                .block_meta_by_id(block_id)
                .map_err(|err| to_storage_err("read block meta", err))?
            else {
                continue;
            };
            if !block_matches_prune(reader, &meta, ctx.prune) {
                continue;
            }
            rows.clear();
            expand_mg_mask_rows(meta.event_count as usize, row_bits, mg_mask, &mut rows);
            if rows.is_empty() {
                continue;
            }
            if !self.scan_block_filter_rows(seg_id, reader, &meta, &rows, ctx, overlap_seen)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn scan_docs_filter(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        docs: &[u32],
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let mut idx = 0usize;
        let mut rows = Vec::new();
        while idx < docs.len() && ctx.emitted < ctx.limit {
            let (block_id, first_row) = reader.split_doc_id(docs[idx]);
            rows.clear();
            rows.push(first_row);
            idx += 1;
            while idx < docs.len() {
                let (bid, r) = reader.split_doc_id(docs[idx]);
                if bid != block_id {
                    break;
                }
                rows.push(r);
                idx += 1;
            }
            let Some(meta) = reader
                .block_meta_by_id(block_id)
                .map_err(|err| to_storage_err("read block meta", err))?
            else {
                continue;
            };
            if !block_matches_prune(reader, &meta, ctx.prune) {
                continue;
            }
            if !self.scan_block_filter_rows(seg_id, reader, &meta, &rows, ctx, overlap_seen)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn scan_block_filter_all(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        ctx.tracker.charge_block(u64::from(meta.event_count))?;
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(entry) = self.read.blocks.get(key, hash)
            && let Some(block) = entry.as_block()
        {
            return self.eval_cached_block_all(block, ctx, overlap_seen);
        }
        let block = LazyBlock::open_with_scratch(
            reader,
            meta,
            BlockReadHint::FullOrText,
            &mut ctx.lazy_scratch,
        )
        .and_then(LazyBlock::into_cached_block)
        .map_err(|err| to_storage_err("decode filter block", err))?;
        self.eval_cached_block_all(&block, ctx, overlap_seen)
    }

    fn eval_cached_block_all(
        &self,
        block: &CachedBlock,
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        let mut payload_buf = std::mem::take(&mut ctx.scratch.payload_buf);
        let mut cont = Ok(true);
        for row in 0..block.len() {
            if let Some(seen) = overlap_seen
                && block.sequence_at(row).is_some_and(|s| seen.contains(&s))
            {
                continue;
            }
            let Some(ev_ref) = block.row_ref(row, &mut payload_buf) else {
                continue;
            };
            if ctx
                .compiled
                .is_none_or(|cf| cf.matches_event(ev_ref, &self.shapes, &mut ctx.scratch))
            {
                ctx.emitted += 1;
                match (ctx.visit)(ev_ref, ctx.tracker) {
                    Ok(true) if ctx.emitted < ctx.limit => {}
                    Ok(_) => {
                        cont = Ok(false);
                        break;
                    }
                    Err(err) => {
                        cont = Err(err);
                        break;
                    }
                }
            }
        }
        ctx.scratch.payload_buf = payload_buf;
        cont
    }

    fn scan_block_filter_rows(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        rows: &[usize],
        ctx: &mut FilterScanCtx<'_, '_>,
        overlap_seen: Option<&HashSet<Sequence, FastBuildHasher>>,
    ) -> Result<bool, StorageError> {
        ctx.tracker.charge_block(rows.len() as u64)?;
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(entry) = self.read.blocks.get(key, hash)
            && let Some(block) = entry.as_block()
        {
            let mut payload_buf = std::mem::take(&mut ctx.scratch.payload_buf);
            let mut cont = Ok(true);
            for &row in rows {
                if let Some(seen) = overlap_seen
                    && block.sequence_at(row).is_some_and(|s| seen.contains(&s))
                {
                    continue;
                }
                let Some(ev_ref) = block.row_ref(row, &mut payload_buf) else {
                    continue;
                };
                if ctx
                    .compiled
                    .is_none_or(|cf| cf.matches_event(ev_ref, &self.shapes, &mut ctx.scratch))
                {
                    ctx.emitted += 1;
                    match (ctx.visit)(ev_ref, ctx.tracker) {
                        Ok(true) if ctx.emitted < ctx.limit => {}
                        Ok(_) => {
                            cont = Ok(false);
                            break;
                        }
                        Err(err) => {
                            cont = Err(err);
                            break;
                        }
                    }
                }
            }
            ctx.scratch.payload_buf = payload_buf;
            return cont;
        }

        let lazy = LazyBlock::open_with_scratch(
            reader,
            meta,
            BlockReadHint::MetadataPrefix,
            &mut ctx.lazy_scratch,
        )
        .map_err(|err| to_storage_err("open filter block", err))?;
        let mut decoded = Vec::with_capacity(rows.len());
        lazy.decode_selected_rows(rows, &mut decoded)
            .map_err(|err| to_storage_err("decode filter rows", err))?;
        for stored in &decoded {
            if let Some(seen) = overlap_seen
                && seen.contains(&stored.sequence)
            {
                continue;
            }
            let ev_ref = stored.as_ref();
            if ctx
                .compiled
                .is_none_or(|cf| cf.matches_event(ev_ref, &self.shapes, &mut ctx.scratch))
            {
                ctx.emitted += 1;
                if !(ctx.visit)(ev_ref, ctx.tracker)? || ctx.emitted >= ctx.limit {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn plan_segment_postings(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        plan: &PruneNode,
    ) -> Result<PostingPlan, StoreError> {
        match plan {
            PruneNode::None => Ok(PostingPlan::Empty),
            PruneNode::Source(source) => {
                if !reader.has_source(source) {
                    return Ok(PostingPlan::Empty);
                }
                let mut blocks = Vec::new();
                for (idx, (src, _)) in reader.stream_table().iter_parts().enumerate() {
                    if src == source
                        && let Ok(sidx) = u32::try_from(idx)
                        && let Some((lo, hi)) = reader.stream_idx_block_id_range(sidx)?
                    {
                        blocks.extend(lo..=hi);
                    }
                }
                if blocks.is_empty() {
                    Ok(PostingPlan::Empty)
                } else {
                    blocks.sort_unstable();
                    blocks.dedup();
                    Ok(PostingPlan::Blocks(blocks))
                }
            }
            PruneNode::Stream(stream) => match reader.stream_block_id_range(stream)? {
                Some((lo, hi)) => Ok(PostingPlan::Blocks((lo..=hi).collect())),
                None => Ok(PostingPlan::Empty),
            },
            PruneNode::StreamPrefix { source, prefix } => {
                let range = reader.stream_prefix_indices(source, prefix);
                if range.is_empty() {
                    return Ok(PostingPlan::Empty);
                }
                let mut blocks = Vec::new();
                for idx in range {
                    if let Ok(sidx) = u32::try_from(idx)
                        && let Some((lo, hi)) = reader.stream_idx_block_id_range(sidx)?
                    {
                        blocks.extend(lo..=hi);
                    }
                }
                if blocks.is_empty() {
                    Ok(PostingPlan::Empty)
                } else {
                    blocks.sort_unstable();
                    blocks.dedup();
                    Ok(PostingPlan::Blocks(blocks))
                }
            }
            PruneNode::Kind(kind) => {
                if reader.kind_index(kind).is_none() {
                    return Ok(PostingPlan::Empty);
                }
                Ok(PostingPlan::All)
            }
            PruneNode::All | PruneNode::TimeRange { .. } => Ok(PostingPlan::All),
            PruneNode::IngestedRange { since, until, .. } => {
                self.plan_ingested_range(seg_id, reader, *since, *until)
            }
            PruneNode::Parent { hash } => {
                self.plan_single_posting_term(seg_id, reader, PostingSectionKind::Parents, *hash)
            }
            PruneNode::Sender { hash } => {
                if (reader.trailer_flags() & (1 << 1)) == 0 {
                    return Ok(PostingPlan::All);
                }
                let key = sender_posting_key(*hash, reader.has_canonical_posting_keys());
                self.plan_single_posting_term(seg_id, reader, PostingSectionKind::Senders, key)
            }
            PruneNode::TextTerms {
                fts_terms,
                short_term,
                ..
            } => self.plan_text_terms(seg_id, reader, fts_terms, *short_term),
            PruneNode::And(items) => self.plan_and_postings(seg_id, reader, items),
            PruneNode::Or(items) => self.plan_or_postings(seg_id, reader, items),
        }
    }

    fn plan_ingested_range(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> Result<PostingPlan, StoreError> {
        let Some(dir) = reader.ingested_dir()? else {
            return Ok(PostingPlan::All);
        };
        if dir.pages.is_empty() {
            return Ok(PostingPlan::All);
        }
        let min_ts = dir.pages[0].first_ts;
        let max_ts = dir.pages[dir.pages.len() - 1].last_ts;
        if let Some(s) = since
            && s.as_millis() > max_ts
        {
            return Ok(PostingPlan::Empty);
        }
        if let Some(u) = until
            && u.as_millis() < min_ts
        {
            return Ok(PostingPlan::Empty);
        }
        let covers_all = since.is_none_or(|s| s.as_millis() <= min_ts)
            && until.is_none_or(|u| u.as_millis() >= max_ts);
        if covers_all {
            return Ok(PostingPlan::All);
        }
        let first_page = since.map_or(0, |s| {
            dir.pages.partition_point(|p| p.last_ts < s.as_millis())
        });
        let end_page = until.map_or(dir.pages.len(), |u| {
            dir.pages.partition_point(|p| p.first_ts <= u.as_millis())
        });
        if first_page >= end_page {
            return Ok(PostingPlan::Empty);
        }
        if (end_page - first_page) * 4 >= dir.pages.len().max(1) * 3 {
            return Ok(PostingPlan::All);
        }
        let mut docs = Vec::new();
        for page_idx in first_page..end_page {
            if let Some(page) = self.load_ingested_page(seg_id, reader, page_idx)? {
                page.collect_range(since, until, &mut docs);
            }
        }
        if docs.is_empty() {
            return Ok(PostingPlan::Empty);
        }
        docs.sort_unstable();
        docs.dedup();
        Ok(PostingPlan::Docs(docs))
    }

    fn plan_single_posting_term(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        kind: PostingSectionKind,
        term: u64,
    ) -> Result<PostingPlan, StoreError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(PostingPlan::Empty);
        };
        let Some(page_idx) = dir.find_page(term) else {
            return Ok(PostingPlan::Empty);
        };
        let Some(page) = self.load_posting_page(seg_id, reader, kind, page_idx)? else {
            return Ok(PostingPlan::Empty);
        };
        let Some(entry) = page.lookup_entry(term) else {
            return Ok(PostingPlan::Empty);
        };
        let slice = page.slice(entry);
        match entry.granularity {
            PostingGranularity::Universal => Ok(PostingPlan::All),
            PostingGranularity::Block => {
                let mut ids = Vec::new();
                DeltaIds::new(slice).decode_into(&mut ids);
                Ok(if ids.is_empty() {
                    PostingPlan::Empty
                } else {
                    PostingPlan::Blocks(ids)
                })
            }
            PostingGranularity::MiniGroup16 => {
                let mut ids = Vec::new();
                DeltaIds::new(slice).decode_into(&mut ids);
                Ok(if ids.is_empty() {
                    PostingPlan::Empty
                } else {
                    PostingPlan::MiniGroups(ids)
                })
            }
            PostingGranularity::Row => {
                let mut ids = Vec::new();
                DeltaIds::new(slice).decode_into(&mut ids);
                Ok(if ids.is_empty() {
                    PostingPlan::Empty
                } else {
                    PostingPlan::Docs(ids)
                })
            }
        }
    }

    fn plan_text_terms(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        fts_terms: &[u64],
        short_term: Option<u64>,
    ) -> Result<PostingPlan, StoreError> {
        if (reader.trailer_flags() & 1) == 0 {
            return Ok(PostingPlan::All);
        }
        let short_buf;
        let terms: &[u64] = if !fts_terms.is_empty() {
            fts_terms
        } else if let Some(st) = short_term
            && reader.has_short_text()
        {
            short_buf = [st];
            &short_buf
        } else {
            return Ok(PostingPlan::All);
        };
        let Some(dir) = reader.posting_dir(PostingSectionKind::Fts)? else {
            return Ok(PostingPlan::Empty);
        };

        let mut loaded_pages = Vec::with_capacity(terms.len());
        let mut row_entries = Vec::new();
        let mut mg_entries = Vec::new();
        let mut block_entries = Vec::new();

        let canonical_keys = reader.has_canonical_posting_keys();
        for &term in terms {
            let fts_key = fts_posting_key(term, canonical_keys);
            let Some(page_idx) = dir.find_page(fts_key) else {
                return Ok(PostingPlan::Empty);
            };
            let Some(page) =
                self.load_posting_page(seg_id, reader, PostingSectionKind::Fts, page_idx)?
            else {
                return Ok(PostingPlan::Empty);
            };
            let Some(entry) = page.lookup_entry(fts_key) else {
                return Ok(PostingPlan::Empty);
            };
            let slot = loaded_pages.len();
            loaded_pages.push(page);
            match entry.granularity {
                PostingGranularity::Universal => {}
                PostingGranularity::Row => row_entries.push((slot, entry)),
                PostingGranularity::MiniGroup16 => mg_entries.push((slot, entry)),
                PostingGranularity::Block => block_entries.push((slot, entry)),
            }
        }

        let row_bits = reader.row_bits();
        let mut acc = PostingPlan::All;
        if !block_entries.is_empty() {
            let slices: Vec<&[u8]> = block_entries
                .iter()
                .map(|&(slot, entry)| loaded_pages[slot].slice(entry))
                .collect();
            let blocks: Vec<u32> = LeapfrogDeltaIter::new(&slices, 0, u32::MAX).collect();
            acc = intersect_posting_plans(acc, PostingPlan::Blocks(blocks), row_bits);
            if matches!(acc, PostingPlan::Empty) {
                return Ok(PostingPlan::Empty);
            }
        }
        if !mg_entries.is_empty() {
            let slices: Vec<&[u8]> = mg_entries
                .iter()
                .map(|&(slot, entry)| loaded_pages[slot].slice(entry))
                .collect();
            let mgs: Vec<u32> = LeapfrogDeltaIter::new(&slices, 0, u32::MAX).collect();
            acc = intersect_posting_plans(acc, PostingPlan::MiniGroups(mgs), row_bits);
            if matches!(acc, PostingPlan::Empty) {
                return Ok(PostingPlan::Empty);
            }
        }
        if !row_entries.is_empty() {
            let slices: Vec<&[u8]> = row_entries
                .iter()
                .map(|&(slot, entry)| loaded_pages[slot].slice(entry))
                .collect();
            let docs: Vec<u32> = LeapfrogDeltaIter::new(&slices, 0, u32::MAX).collect();
            acc = intersect_posting_plans(acc, PostingPlan::Docs(docs), row_bits);
        }
        Ok(acc)
    }

    fn plan_and_postings(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        items: &[PruneNode],
    ) -> Result<PostingPlan, StoreError> {
        let row_bits = reader.row_bits();
        let mut acc = PostingPlan::All;
        for item in items {
            let child = self.plan_segment_postings(seg_id, reader, item)?;
            acc = intersect_posting_plans(acc, child, row_bits);
            if matches!(acc, PostingPlan::Empty) {
                return Ok(PostingPlan::Empty);
            }
        }
        Ok(acc)
    }

    fn plan_or_postings(
        &self,
        seg_id: SegmentId,
        reader: &SegmentReader,
        items: &[PruneNode],
    ) -> Result<PostingPlan, StoreError> {
        let row_bits = reader.row_bits();
        let mut parts = Vec::with_capacity(items.len());
        for item in items {
            let child = self.plan_segment_postings(seg_id, reader, item)?;
            match child {
                PostingPlan::All => return Ok(PostingPlan::All),
                PostingPlan::Empty => {}
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            return Ok(PostingPlan::Empty);
        }
        if parts.len() == 1 {
            return Ok(parts.pop().unwrap_or(PostingPlan::Empty));
        }
        Ok(union_posting_plans(parts, row_bits))
    }
}

fn expand_mg_mask_rows(event_count: usize, row_bits: u8, mg_mask: u16, out: &mut Vec<usize>) {
    let shift = row_bits.saturating_sub(MINI_GROUP_BITS);
    let group_size = 1usize << shift;
    let mut mask = mg_mask;
    while mask != 0 {
        let g = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let start = g * group_size;
        if start >= event_count {
            break;
        }
        let end = (start + group_size).min(event_count);
        out.extend(start..end);
    }
}

fn doc_to_mg(doc: u32, row_bits: u8) -> u32 {
    if row_bits >= MINI_GROUP_BITS {
        doc >> (row_bits - MINI_GROUP_BITS)
    } else {
        let row_mask = (1u32 << row_bits) - 1;
        ((doc >> row_bits) << MINI_GROUP_BITS) | (doc & row_mask)
    }
}

fn intersect_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    out
}

fn filter_by_projected(items: Vec<u32>, allowed: &[u32], project: impl Fn(u32) -> u32) -> Vec<u32> {
    if allowed.is_empty() || items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(items.len());
    let mut j = 0usize;
    for item in items {
        let key = project(item);
        while j < allowed.len() && allowed[j] < key {
            j += 1;
        }
        if j >= allowed.len() {
            break;
        }
        if allowed[j] == key {
            out.push(item);
        }
    }
    out
}

fn intersect_posting_plans(left: PostingPlan, right: PostingPlan, row_bits: u8) -> PostingPlan {
    match (left, right) {
        (PostingPlan::Empty, _) | (_, PostingPlan::Empty) => PostingPlan::Empty,
        (PostingPlan::All, other) | (other, PostingPlan::All) => other,
        (PostingPlan::Blocks(lhs), PostingPlan::Blocks(rhs)) => {
            let merged = intersect_sorted_u32(&lhs, &rhs);
            if merged.is_empty() {
                PostingPlan::Empty
            } else {
                PostingPlan::Blocks(merged)
            }
        }
        (PostingPlan::MiniGroups(lhs), PostingPlan::MiniGroups(rhs)) => {
            let merged = intersect_sorted_u32(&lhs, &rhs);
            if merged.is_empty() {
                PostingPlan::Empty
            } else {
                PostingPlan::MiniGroups(merged)
            }
        }
        (PostingPlan::Docs(lhs), PostingPlan::Docs(rhs)) => {
            let merged = intersect_sorted_u32(&lhs, &rhs);
            if merged.is_empty() {
                PostingPlan::Empty
            } else {
                PostingPlan::Docs(merged)
            }
        }
        (PostingPlan::Docs(docs), PostingPlan::Blocks(blocks))
        | (PostingPlan::Blocks(blocks), PostingPlan::Docs(docs)) => {
            let merged = filter_by_projected(docs, &blocks, |doc| doc >> row_bits);
            if merged.is_empty() {
                PostingPlan::Empty
            } else {
                PostingPlan::Docs(merged)
            }
        }
        (PostingPlan::Docs(docs), PostingPlan::MiniGroups(mgs))
        | (PostingPlan::MiniGroups(mgs), PostingPlan::Docs(docs)) => {
            let merged = filter_by_projected(docs, &mgs, |doc| doc_to_mg(doc, row_bits));
            if merged.is_empty() {
                PostingPlan::Empty
            } else {
                PostingPlan::Docs(merged)
            }
        }
        (PostingPlan::MiniGroups(mgs), PostingPlan::Blocks(blocks))
        | (PostingPlan::Blocks(blocks), PostingPlan::MiniGroups(mgs)) => {
            let merged = filter_by_projected(mgs, &blocks, |mg| mg >> MINI_GROUP_BITS);
            if merged.is_empty() {
                PostingPlan::Empty
            } else {
                PostingPlan::MiniGroups(merged)
            }
        }
    }
}

fn union_u32_lists(lists: &[Vec<u32>]) -> Vec<u32> {
    let total: usize = lists.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for list in lists {
        out.extend_from_slice(list);
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn union_posting_plans(parts: Vec<PostingPlan>, row_bits: u8) -> PostingPlan {
    let has_blocks = parts.iter().any(|p| matches!(p, PostingPlan::Blocks(_)));
    let has_mgs = parts
        .iter()
        .any(|p| matches!(p, PostingPlan::MiniGroups(_)));

    if has_blocks {
        let mut lists = Vec::with_capacity(parts.len());
        for part in parts {
            let mut ids = match part {
                PostingPlan::Blocks(v) => v,
                PostingPlan::MiniGroups(v) => {
                    v.into_iter().map(|mg| mg >> MINI_GROUP_BITS).collect()
                }
                PostingPlan::Docs(v) => v.into_iter().map(|d| d >> row_bits).collect(),
                PostingPlan::All => return PostingPlan::All,
                PostingPlan::Empty => Vec::new(),
            };
            ids.dedup();
            if !ids.is_empty() {
                lists.push(ids);
            }
        }
        let merged = union_u32_lists(&lists);
        return if merged.is_empty() {
            PostingPlan::Empty
        } else {
            PostingPlan::Blocks(merged)
        };
    }

    if has_mgs {
        let mut lists = Vec::with_capacity(parts.len());
        for part in parts {
            let mut ids = match part {
                PostingPlan::MiniGroups(v) => v,
                PostingPlan::Docs(v) => v.into_iter().map(|d| doc_to_mg(d, row_bits)).collect(),
                PostingPlan::All => return PostingPlan::All,
                PostingPlan::Empty | PostingPlan::Blocks(_) => Vec::new(),
            };
            ids.dedup();
            if !ids.is_empty() {
                lists.push(ids);
            }
        }
        let merged = union_u32_lists(&lists);
        return if merged.is_empty() {
            PostingPlan::Empty
        } else {
            PostingPlan::MiniGroups(merged)
        };
    }

    let mut lists = Vec::with_capacity(parts.len());
    for part in parts {
        if let PostingPlan::Docs(v) = part
            && !v.is_empty()
        {
            lists.push(v);
        }
    }
    let merged = union_u32_lists(&lists);
    if merged.is_empty() {
        PostingPlan::Empty
    } else {
        PostingPlan::Docs(merged)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kernel::{
        Codecs, Event, Extracted, FilterExpr, FilterQuery, InstanceName, Kind, KindVersion,
        Payload, Sequence, Shape, Stream, Timestamp,
    };

    use super::*;
    use crate::StoreConfig;
    use crate::engine::Store;
    use crate::engine::write::HOT_PAGE_EVENTS;

    struct CountingFilterSenderShape {
        kind: &'static str,
        full_extracts: Arc<AtomicUsize>,
        fast_sender_extracts: Arc<AtomicUsize>,
    }

    impl CountingFilterSenderShape {
        fn parse_sender(payload: &[u8]) -> Option<i64> {
            let text = std::str::from_utf8(payload).ok()?;
            let rest = text.strip_prefix("s=")?;
            let end = rest.find('|').unwrap_or(rest.len());
            rest[..end].parse::<i64>().ok()
        }
    }

    impl Shape for CountingFilterSenderShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new(self.kind, 1)
        }

        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            self.full_extracts.fetch_add(1, Ordering::Relaxed);
            out.sender = Self::parse_sender(payload);
            if let Some(sep) = payload.iter().position(|&b| b == b'|') {
                let start = sep + 1;
                if start < payload.len() {
                    out.text_spans.push(start..payload.len());
                }
            }
        }

        fn has_sender_extractor(&self) -> bool {
            true
        }

        fn extract_sender(&self, payload: &[u8]) -> Option<i64> {
            self.fast_sender_extracts.fetch_add(1, Ordering::Relaxed);
            Self::parse_sender(payload)
        }
    }

    struct NoSenderFilterShape {
        kind: &'static str,
        extracts: Arc<AtomicUsize>,
    }

    impl Shape for NoSenderFilterShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new(self.kind, 1)
        }

        fn extract(&self, _payload: &[u8], _out: &mut Extracted) {
            self.extracts.fetch_add(1, Ordering::Relaxed);
        }

        fn has_sender_extractor(&self) -> bool {
            false
        }
    }

    fn make_event(kind: &str, at_ms: i64, payload: Vec<u8>) -> Event {
        Event {
            source: InstanceName::try_from("src").unwrap(),
            kind: Kind::try_from(kind).unwrap(),
            version: 1,
            stream: Stream::try_from("room").unwrap(),
            key: None,
            at: Timestamp::from_millis(at_ms),
            ingested_at: Timestamp::from_millis(at_ms),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(payload),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hot_filter_sender_index_and_fast_extract_parity_across_pages_and_tail() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 64 << 20;
        cfg.max_hot_bytes = 128 << 20;
        let full_extracts = Arc::new(AtomicUsize::new(0));
        let fast_sender_extracts = Arc::new(AtomicUsize::new(0));
        let no_sender_extracts = Arc::new(AtomicUsize::new(0));
        let shapes: Vec<Arc<dyn Shape>> = vec![
            Arc::new(CountingFilterSenderShape {
                kind: "msg",
                full_extracts: Arc::clone(&full_extracts),
                fast_sender_extracts: Arc::clone(&fast_sender_extracts),
            }),
            Arc::new(NoSenderFilterShape {
                kind: "watch",
                extracts: Arc::clone(&no_sender_extracts),
            }),
        ];
        let store = Store::open(cfg, Arc::new(Codecs::default()), shapes.clone()).unwrap();

        let tail_len = 29usize;
        let total = 3 * HOT_PAGE_EVENTS + tail_len;
        let mut events = Vec::with_capacity(total);
        for i in 0..total {
            let page_idx = i / HOT_PAGE_EVENTS;
            let row = i % HOT_PAGE_EVENTS;
            let (kind, sender, body) = if page_idx == 0 && matches!(row, 5 | 400) {
                ("msg", Some(7002i64), format!("alpha_{i}"))
            } else if page_idx == 1 && matches!(row, 11 | 222) {
                ("msg", Some(7001), format!("alpha_{i}"))
            } else if page_idx == 2 && matches!(row, 0 | 128 | 510) {
                ("msg", Some(7001), format!("beta_{i}"))
            } else if page_idx == 3 && matches!(row, 2 | 21) {
                ("msg", Some(7001), format!("alpha_tail_{i}"))
            } else if i % 4 == 0 {
                ("watch", None, format!("watch_{i}"))
            } else {
                (
                    "msg",
                    Some(500 + i64::try_from(i % 32).unwrap()),
                    format!("filler_{i}"),
                )
            };
            let payload = match sender {
                Some(s) => format!("s={s}|{body}").into_bytes(),
                None => body.into_bytes(),
            };
            events.push(make_event(
                kind,
                10_000 + i64::try_from(i).unwrap() * 10,
                payload,
            ));
        }

        let first_seq = store.append(&events[..3 * HOT_PAGE_EVENTS]).unwrap();
        let _ = store.append(&events[3 * HOT_PAGE_EVENTS..]).unwrap();
        let snap = store.inner.capture_hot_snapshot();
        assert_eq!(snap.pages.len(), 3);
        assert_eq!(snap.tail.event_count, tail_len);

        let exprs = [
            FilterExpr::Sender { sender: 7001 },
            FilterExpr::Sender { sender: 7002 },
            FilterExpr::Sender { sender: 999_999 },
            FilterExpr::And {
                items: vec![
                    FilterExpr::Sender { sender: 7001 },
                    FilterExpr::TextContains {
                        text: "alpha".to_owned(),
                    },
                ],
            },
            FilterExpr::And {
                items: vec![
                    FilterExpr::Sender { sender: 7001 },
                    FilterExpr::Kind {
                        kind: Kind::try_from("msg").unwrap(),
                    },
                    FilterExpr::TimeRange {
                        since: Some(Timestamp::from_millis(10_000 + 600 * 10)),
                        until: Some(Timestamp::from_millis(10_000 + 1_540 * 10)),
                    },
                ],
            },
            FilterExpr::And {
                items: vec![
                    FilterExpr::Sender { sender: 7001 },
                    FilterExpr::Sender { sender: 7002 },
                ],
            },
            FilterExpr::Or {
                items: vec![
                    FilterExpr::Sender { sender: 7001 },
                    FilterExpr::Sender { sender: 7002 },
                ],
            },
            FilterExpr::Not {
                expr: Box::new(FilterExpr::Sender { sender: 7001 }),
            },
            FilterExpr::Or {
                items: vec![
                    FilterExpr::And {
                        items: vec![
                            FilterExpr::Sender { sender: 7001 },
                            FilterExpr::TextContains {
                                text: "alpha".to_owned(),
                            },
                        ],
                    },
                    FilterExpr::And {
                        items: vec![
                            FilterExpr::Sender { sender: 7001 },
                            FilterExpr::TextContains {
                                text: "beta".to_owned(),
                            },
                        ],
                    },
                ],
            },
        ];

        for expr in &exprs {
            let compiled = CompiledFilter::compile(expr).unwrap();
            let mut eval_scratch = FilterEvalScratch::new();
            // Filter hot scan visits newest-first (tail rev, then pages rev).
            let expected: Vec<Sequence> = events
                .iter()
                .enumerate()
                .rev()
                .filter_map(|(i, ev)| {
                    let seq = first_seq.plus(i as u64);
                    compiled
                        .matches_event(
                            StoredEventRef::from_parts(seq, ev),
                            &shapes,
                            &mut eval_scratch,
                        )
                        .then_some(seq)
                })
                .collect();

            let got: Vec<Sequence> = store
                .query_filter(&FilterQuery {
                    filter: Some(expr.clone()),
                    ..FilterQuery::default()
                })
                .unwrap()
                .into_iter()
                .map(|s| s.sequence)
                .collect();
            assert_eq!(got, expected, "hot filter mismatch for {expr:?}");
        }

        // Repeat sender-only filter: zero full Shape::extract calls, and only ActiveHotTail
        // invokes Shape::extract_sender (HotPages use cached HotSenderIndex).
        let full_before = full_extracts.load(Ordering::Relaxed);
        let fast_before = fast_sender_extracts.load(Ordering::Relaxed);
        let tail_msg_count = events[3 * HOT_PAGE_EVENTS..]
            .iter()
            .filter(|ev| ev.kind.as_ref() == "msg")
            .count();
        let repeated = store
            .query_filter(&FilterQuery {
                filter: Some(FilterExpr::Sender { sender: 7001 }),
                ..FilterQuery::default()
            })
            .unwrap();
        assert_eq!(repeated.len(), 7);
        assert_eq!(full_extracts.load(Ordering::Relaxed), full_before);
        assert_eq!(
            fast_sender_extracts.load(Ordering::Relaxed) - fast_before,
            tail_msg_count
        );

        // O(1) short-circuit when no registered shape extracts senders.
        let dir_empty = tempfile::tempdir().unwrap();
        let mut cfg_empty = StoreConfig::new(dir_empty.path());
        cfg_empty.wal_rotate_bytes = 64 << 20;
        cfg_empty.max_hot_bytes = 128 << 20;
        let watch_calls = Arc::new(AtomicUsize::new(0));
        let empty_store = Store::open(
            cfg_empty,
            Arc::new(Codecs::default()),
            vec![Arc::new(NoSenderFilterShape {
                kind: "watch",
                extracts: Arc::clone(&watch_calls),
            })],
        )
        .unwrap();
        let watch_batch: Vec<Event> = (0..(2 * HOT_PAGE_EVENTS + 11))
            .map(|i| make_event("watch", 1_000 + i64::try_from(i).unwrap(), b"{}".to_vec()))
            .collect();
        empty_store.append(&watch_batch).unwrap();
        let got_empty = empty_store
            .query_filter(&FilterQuery {
                filter: Some(FilterExpr::Sender { sender: 42 }),
                ..FilterQuery::default()
            })
            .unwrap();
        assert!(got_empty.is_empty());
        assert_eq!(watch_calls.load(Ordering::Relaxed), 0);
    }
}
