//! Declarative derived-event rules and live-only outbound webhooks.
//!
//! Each enabled `[[rules]]` entry runs as a built-in [`Subscriber`] inside the Enola kernel.
//! Derived events inherit provenance (`parent = Some(trigger_origin)`), carry deterministic
//! `dedup_key`s for idempotent backfill/replay, and halt emission once provenance depth reaches
//! [`MAX_PROVENANCE_DEPTH`]. Outbound webhooks are strictly gated on [`DeliveryMode::Live`] and
//! protected by HMAC-SHA256 signing, SSRF IP filtering, a per-target token-bucket rate limiter, a
//! 3-state circuit breaker, and a bounded dead-letter ring in [`kernel::StateArea`].

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use kernel::{
    BatchView, Capabilities, DedupKey, DeliveryMode, Draft, EmitError, HandleOutcome, IngressLane,
    Interest, JournalReader, Kind, KindFilter, KindVersion, LineageDirection, LineageQuery,
    MAX_PAYLOAD_BYTES, Manifest, ModuleConfig, ModuleContext, ModuleFailure, Origin, Payload,
    Registry, Settings, Shape, StartPosition, StorageError, StoredEvent, Stream, Subscriber,
    Timestamp,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use store::{CompiledFilter, FilterEvalScratch};

use crate::api::write_stored_event_ref_json_into;
use crate::config::{
    RuleConfig, RuleEmitConfig, RuleStartPosition, RuleWebhookConfig, validate_rules,
};
use crate::http::decode_hex_bytes_into;
use crate::http_client::post_json;

/// Maximum provenance ancestor depth permitted before a rule halts further derived emits.
pub const MAX_PROVENANCE_DEPTH: u8 = 8;

const DEPTH_CACHE_CAP: usize = 65_536;
const WH_DLQ_CURSOR_KEY: &str = "wh_dlq/cursor";
const LINEAGE_TIMEOUT_MS: u64 = 2_000;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Dead-letter record written to the bounded `wh_dlq/{slot:06}` ring in subscriber state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookDeadLetter {
    pub rule: String,
    pub sequence: u64,
    pub url: String,
    pub reason: String,
    pub at_ms: i64,
}

struct DepthRingMap {
    cap: usize,
    entries: HashMap<Origin, u8>,
    order: VecDeque<Origin>,
}

struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BreakerState {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant },
    HalfOpen,
}

struct CircuitBreaker {
    state: BreakerState,
    failure_threshold: u32,
    cooldown: Duration,
}

struct WebhookRuntime {
    cfg: RuleWebhookConfig,
    secret: Option<Vec<u8>>,
    limiter: TokenBucket,
    breaker: CircuitBreaker,
    dlq_cursor: Option<u64>,
}

/// Built-in kernel subscriber evaluating a single declarative [`RuleConfig`].
pub struct RuleSubscriber {
    rule_name: String,
    start_position: StartPosition,
    interest_source: Option<kernel::InstanceName>,
    interest_stream: Option<Stream>,
    interest_kinds: Vec<Kind>,
    compiled_filter: Option<CompiledFilter>,
    shapes: Vec<Arc<dyn Shape>>,
    scratch: FilterEvalScratch,
    emit: Option<RuleEmitConfig>,
    webhook: Option<WebhookRuntime>,
    depth_cache: DepthRingMap,
}

impl DepthRingMap {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, origin: &Origin) -> Option<u8> {
        self.entries.get(origin).copied()
    }

    fn insert(&mut self, origin: Origin, depth: u8) {
        if let Some(existing) = self.entries.get_mut(&origin) {
            *existing = depth;
            return;
        }
        while self.entries.len() >= self.cap {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(origin, depth);
        self.order.push_back(origin);
    }
}

impl TokenBucket {
    fn new(max_requests_per_sec: u32, now: Instant) -> Self {
        let cap = f64::from(max_requests_per_sec.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: cap,
            last_refill: now,
        }
    }

    fn try_acquire(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if !elapsed.is_zero() {
            self.tokens =
                (self.tokens + elapsed.as_secs_f64() * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl CircuitBreaker {
    const fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            state: BreakerState::Closed {
                consecutive_failures: 0,
            },
            failure_threshold: if failure_threshold == 0 {
                1
            } else {
                failure_threshold
            },
            cooldown,
        }
    }

    fn allow_request(&mut self, now: Instant) -> bool {
        match self.state {
            BreakerState::Closed { .. } | BreakerState::HalfOpen => true,
            BreakerState::Open { opened_at } => {
                if now.saturating_duration_since(opened_at) >= self.cooldown {
                    self.state = BreakerState::HalfOpen;
                    true
                } else {
                    false
                }
            }
        }
    }

    const fn record_success(&mut self) {
        self.state = BreakerState::Closed {
            consecutive_failures: 0,
        };
    }

    const fn record_failure(&mut self, now: Instant) {
        match self.state {
            BreakerState::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= self.failure_threshold {
                    self.state = BreakerState::Open { opened_at: now };
                } else {
                    self.state = BreakerState::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            BreakerState::HalfOpen | BreakerState::Open { .. } => {
                self.state = BreakerState::Open { opened_at: now };
            }
        }
    }
}

impl WebhookRuntime {
    fn new(cfg: RuleWebhookConfig, secret: Option<Vec<u8>>) -> Self {
        let now = Instant::now();
        let limiter = TokenBucket::new(cfg.max_requests_per_sec, now);
        let breaker = CircuitBreaker::new(
            cfg.circuit_breaker_failures,
            Duration::from_secs(cfg.circuit_breaker_cooldown_secs.max(1)),
        );
        Self {
            cfg,
            secret,
            limiter,
            breaker,
            dlq_cursor: None,
        }
    }

    async fn load_dlq_cursor(&mut self, ctx: &ModuleContext) -> Result<u64, ModuleFailure> {
        if let Some(cur) = self.dlq_cursor {
            return Ok(cur);
        }
        let state = ctx.state().map_err(ModuleFailure::fatal)?;
        let cur = match state.get(WH_DLQ_CURSOR_KEY).await {
            Ok(Some(bytes)) if bytes.len() == 8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                u64::from_be_bytes(arr)
            }
            Ok(_) => 0,
            Err(err) => return Err(ModuleFailure::transient(err)),
        };
        self.dlq_cursor = Some(cur);
        Ok(cur)
    }

    async fn stage_dead_letter(
        &mut self,
        ctx: &ModuleContext,
        rule: &str,
        sequence: u64,
        reason: String,
    ) -> Result<(), ModuleFailure> {
        let cursor = self.load_dlq_cursor(ctx).await?;
        let cap = self.cfg.dlq_max_entries.max(1) as u64;
        let slot = cursor % cap;
        let entry = WebhookDeadLetter {
            rule: rule.to_owned(),
            sequence,
            url: self.cfg.url.clone(),
            reason,
            at_ms: Timestamp::now().as_millis(),
        };
        let encoded = serde_json::to_vec(&entry).map_err(ModuleFailure::fatal)?;
        let key = format!("wh_dlq/{slot:06}");
        ctx.stage_put(key, encoded).map_err(ModuleFailure::fatal)?;
        let next_cursor = cursor.wrapping_add(1);
        ctx.stage_put(WH_DLQ_CURSOR_KEY, next_cursor.to_be_bytes().to_vec())
            .map_err(ModuleFailure::fatal)?;
        self.dlq_cursor = Some(next_cursor);
        Ok(())
    }

    async fn deliver(
        &mut self,
        ctx: &ModuleContext,
        rule: &str,
        stored: &StoredEvent,
    ) -> Result<(), ModuleFailure> {
        let now = Instant::now();
        if !self.breaker.allow_request(now) {
            return self
                .stage_dead_letter(
                    ctx,
                    rule,
                    stored.sequence.get(),
                    "circuit breaker open".to_owned(),
                )
                .await;
        }
        if !self.limiter.try_acquire(now) {
            return self
                .stage_dead_letter(
                    ctx,
                    rule,
                    stored.sequence.get(),
                    "rate limit exceeded".to_owned(),
                )
                .await;
        }

        let body = build_webhook_body(rule, stored);
        let seq_str = stored.sequence.get().to_string();
        let sig = self
            .secret
            .as_deref()
            .map(|secret| sign_webhook_hmac(secret, &body));

        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(3);
        headers.push(("X-Enola-Rule", rule));
        headers.push(("X-Enola-Sequence", seq_str.as_str()));
        if let Some(sig_val) = sig.as_deref() {
            headers.push(("X-Enola-Signature", sig_val));
        }

        let req_timeout = Duration::from_secs(self.cfg.timeout_secs.max(1));
        match post_json(
            &self.cfg.url,
            &headers,
            &body,
            req_timeout,
            self.cfg.allow_private_ips,
        )
        .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                self.breaker.record_success();
                Ok(())
            }
            Ok(resp) => {
                self.breaker.record_failure(Instant::now());
                self.stage_dead_letter(
                    ctx,
                    rule,
                    stored.sequence.get(),
                    format!("http status {}", resp.status),
                )
                .await
            }
            Err(err) => {
                self.breaker.record_failure(Instant::now());
                self.stage_dead_letter(ctx, rule, stored.sequence.get(), err.to_string())
                    .await
            }
        }
    }
}

impl RuleSubscriber {
    /// Builds a [`RuleSubscriber`] from a validated [`RuleConfig`] and optional resolved HMAC secret.
    pub fn from_config(
        rule: &RuleConfig,
        shapes: Vec<Arc<dyn Shape>>,
        webhook_secret: Option<Vec<u8>>,
    ) -> Result<Self> {
        let compiled_filter = rule
            .match_expr
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()
            .with_context(|| format!("failed to compile matchExpr for rule {}", rule.name))?;
        let start_position = match rule.start_position {
            RuleStartPosition::Earliest => StartPosition::Earliest,
            RuleStartPosition::Latest => StartPosition::Latest,
        };
        let webhook = rule
            .webhook
            .clone()
            .map(|cfg| WebhookRuntime::new(cfg, webhook_secret));
        Ok(Self {
            rule_name: rule.name.as_ref().to_owned(),
            start_position,
            interest_source: rule.interest.source.clone(),
            interest_stream: rule.interest.stream.clone(),
            interest_kinds: rule.interest.kinds.clone(),
            compiled_filter,
            shapes,
            scratch: FilterEvalScratch::new(),
            emit: rule.emit.clone(),
            webhook,
            depth_cache: DepthRingMap::new(DEPTH_CACHE_CAP),
        })
    }

    fn matches_rule(&mut self, stored: &StoredEvent) -> bool {
        if !self.interest_kinds.is_empty() && !self.interest_kinds.contains(&stored.event.kind) {
            return false;
        }
        if let Some(filter) = &self.compiled_filter {
            return filter.matches_event(stored.as_ref(), &self.shapes, &mut self.scratch);
        }
        true
    }

    async fn resolve_depth(
        &mut self,
        stored: &StoredEvent,
        trigger_origin: Origin,
        ctx: &ModuleContext,
    ) -> u8 {
        let Some(parent) = stored.event.parent else {
            self.depth_cache.insert(trigger_origin, 0);
            return 0;
        };
        let parent_depth = if let Some(cached) = self.depth_cache.get(&parent) {
            cached
        } else {
            let computed = match ctx.journal() {
                Ok(journal) => lookup_ancestor_depth(Arc::clone(journal), parent)
                    .await
                    .unwrap_or_else(|err| {
                        tracing::warn!(
                            rule = %self.rule_name,
                            sequence = stored.sequence.get(),
                            error = %err,
                            "rule provenance lookup failed; failing closed at max depth"
                        );
                        MAX_PROVENANCE_DEPTH
                    }),
                Err(_) => MAX_PROVENANCE_DEPTH,
            };
            self.depth_cache.insert(parent, computed);
            computed
        };
        let depth = parent_depth.saturating_add(1);
        self.depth_cache.insert(trigger_origin, depth);
        depth
    }
}

#[async_trait]
impl Subscriber for RuleSubscriber {
    fn interest(&self) -> Interest {
        Interest {
            source: self.interest_source.clone(),
            stream: self.interest_stream.clone(),
            // KindFilter::Only matches exact (kind, version); match kind across all versions in handle().
            kinds: KindFilter::All,
        }
    }

    fn start_position(&self) -> StartPosition {
        self.start_position
    }

    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        ctx: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure> {
        let emit_lane = match batch.mode {
            DeliveryMode::Live => IngressLane::Live,
            DeliveryMode::Replay => IngressLane::Backfill,
        };
        let mut drafts = Vec::new();
        let mut webhook_targets: Vec<usize> = Vec::new();

        for (idx, stored) in batch.events.iter().enumerate() {
            if !self.matches_rule(stored) {
                continue;
            }
            let trigger_origin = stored.event.origin.unwrap_or(Origin {
                node: ctx.node_id(),
                sequence: stored.sequence,
            });
            if let Some(emit_cfg) = self.emit.clone() {
                let depth = self.resolve_depth(stored, trigger_origin, ctx).await;
                if depth >= MAX_PROVENANCE_DEPTH {
                    tracing::warn!(
                        rule = %self.rule_name,
                        sequence = stored.sequence.get(),
                        depth,
                        max_depth = MAX_PROVENANCE_DEPTH,
                        "halting derived rule emit because provenance depth limit was reached"
                    );
                } else {
                    let draft =
                        build_derived_draft(&self.rule_name, &emit_cfg, stored, trigger_origin);
                    let payload_len = draft.payload.as_ref().len();
                    if payload_len > MAX_PAYLOAD_BYTES {
                        tracing::warn!(
                            rule = %self.rule_name,
                            sequence = stored.sequence.get(),
                            payload_bytes = payload_len,
                            max_bytes = MAX_PAYLOAD_BYTES,
                            "skipping derived rule emit exceeding max payload size"
                        );
                    } else {
                        drafts.push(draft);
                    }
                }
            }
            if batch.mode == DeliveryMode::Live && self.webhook.is_some() {
                webhook_targets.push(idx);
            }
        }

        if !drafts.is_empty() {
            match ctx.emit_batch(drafts, emit_lane).await {
                Ok(_) => {}
                Err(EmitError::TooLarge(size)) => {
                    tracing::warn!(
                        rule = %self.rule_name,
                        size,
                        max_bytes = MAX_PAYLOAD_BYTES,
                        "skipping derived rule emit rejected as too large"
                    );
                }
                Err(err) => return Err(ModuleFailure::transient(err)),
            }
        }

        if let Some(wh) = self.webhook.as_mut() {
            for idx in webhook_targets {
                if let Some(stored) = batch.events.get(idx) {
                    wh.deliver(ctx, &self.rule_name, stored).await?;
                }
            }
        }

        Ok(HandleOutcome::Ack)
    }
}

/// Registers all enabled declarative [`RuleConfig`] entries as built-in kernel subscribers.
pub fn register_rules(
    rules: &[RuleConfig],
    shapes: &[Arc<dyn Shape>],
    registry: &mut Registry,
    kernel_cfg: &mut kernel::Config,
) -> Result<()> {
    validate_rules(rules)?;
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let secret = resolve_webhook_secret(rule)?;
        let manifest = build_rule_manifest(rule);
        let rule_owned = rule.clone();
        let shapes_owned = shapes.to_vec();
        registry
            .subscriber(manifest, move |_| {
                let sub =
                    RuleSubscriber::from_config(&rule_owned, shapes_owned.clone(), secret.clone())?;
                Ok(Box::new(sub))
            })
            .with_context(|| format!("failed to register declarative rule {}", rule.name))?;
        kernel_cfg
            .modules
            .entry(rule.name.clone())
            .or_insert(ModuleConfig {
                module: Some(rule.name.as_ref().to_owned()),
                enabled: true,
                settings: Settings::default(),
            });
    }
    Ok(())
}

/// Computes the deterministic [`DedupKey`] stamped onto a derived event emitted by `rule_name`.
pub fn rule_emit_dedup_key(rule_name: &str, trigger_origin: Origin) -> DedupKey {
    let mut buf = Vec::with_capacity(16 + rule_name.len() + 24);
    buf.extend_from_slice(b"enola-rule-v1\0");
    buf.extend_from_slice(rule_name.as_bytes());
    buf.push(0);
    buf.extend_from_slice(trigger_origin.node.as_bytes());
    buf.extend_from_slice(&trigger_origin.sequence.get().to_be_bytes());
    DedupKey::of(&buf)
}

/// Computes the `X-Enola-Signature` header value (`sha256=<hex>`) for a webhook payload.
pub fn sign_webhook_hmac(secret: &[u8], body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, body);
    let mut out = String::with_capacity("sha256=".len() + 64);
    out.push_str("sha256=");
    for &b in tag.as_ref() {
        out.push(HEX_LOWER[usize::from(b >> 4)] as char);
        out.push(HEX_LOWER[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Verifies an `X-Enola-Signature` header (`sha256=<64-hex>`) in constant time.
pub fn verify_webhook_hmac(secret: &[u8], body: &[u8], header_value: &str) -> bool {
    let Some(hex) = header_value.strip_prefix("sha256=") else {
        return false;
    };
    let mut sig = [0u8; 32];
    if decode_hex_bytes_into(hex.as_bytes(), &mut sig).is_none() {
        return false;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, body, &sig).is_ok()
}

fn resolve_webhook_secret(rule: &RuleConfig) -> Result<Option<Vec<u8>>> {
    let Some(wh) = &rule.webhook else {
        return Ok(None);
    };
    let Some(env_name) = &wh.secret_env else {
        return Ok(None);
    };
    let raw = env::var(env_name).with_context(|| {
        format!(
            "missing environment variable {env_name} for webhook secret in rule {}",
            rule.name
        )
    })?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(anyhow!(
            "environment variable {env_name} for webhook secret in rule {} is empty",
            rule.name
        ));
    }
    Ok(Some(trimmed.as_bytes().to_vec()))
}

fn build_rule_manifest(rule: &RuleConfig) -> Manifest {
    let mut caps = Capabilities::READ_JOURNAL;
    let mut emits = Vec::new();
    if let Some(emit) = &rule.emit {
        caps = caps.union(Capabilities::EMIT);
        emits.push(KindVersion::owned(
            emit.kind.as_ref().to_owned(),
            emit.version,
        ));
    }
    if rule.webhook.is_some() {
        caps = caps.union(Capabilities::STATE);
    }
    Manifest {
        name: Cow::Owned(rule.name.as_ref().to_owned()),
        version: Cow::Borrowed("1.0.0"),
        capabilities: caps,
        emits: Cow::Owned(emits),
        commands: Cow::Borrowed(&[]),
    }
}

async fn lookup_ancestor_depth(
    journal: Arc<dyn JournalReader>,
    parent: Origin,
) -> Result<u8, StorageError> {
    let query = LineageQuery {
        root: parent,
        direction: LineageDirection::Ancestors,
        max_depth: usize::from(MAX_PROVENANCE_DEPTH),
        max_nodes: usize::from(MAX_PROVENANCE_DEPTH) + 2,
        timeout_ms: LINEAGE_TIMEOUT_MS,
        include_payload: false,
        allowed_sources: None,
    };
    let graph = tokio::task::spawn_blocking(move || journal.lineage(&query))
        .await
        .map_err(|err| StorageError::Failed {
            action: "rule provenance lineage lookup",
            source: Box::new(err),
        })??;
    if graph.truncated || graph.nodes.is_empty() || graph.nodes.iter().any(|n| n.missing) {
        return Ok(MAX_PROVENANCE_DEPTH);
    }
    let max_depth = graph.nodes.iter().map(|n| n.depth).max().unwrap_or(0);
    Ok(u8::try_from(max_depth).unwrap_or(MAX_PROVENANCE_DEPTH))
}

fn build_derived_draft(
    rule_name: &str,
    emit: &RuleEmitConfig,
    stored: &StoredEvent,
    trigger_origin: Origin,
) -> Draft {
    let stream = emit
        .stream
        .clone()
        .unwrap_or_else(|| stored.event.stream.clone());
    let payload_bytes = match &emit.payload_template {
        Some(template) => render_payload_template(template, rule_name, stored, trigger_origin),
        None => build_default_derived_payload(rule_name, stored),
    };
    Draft {
        kind: emit.kind.clone(),
        version: emit.version.max(1),
        stream,
        key: None,
        at: stored.event.at,
        ingested_at: None,
        origin: None,
        parent: Some(trigger_origin),
        dedup_key: Some(rule_emit_dedup_key(rule_name, trigger_origin)),
        payload: Payload::from(payload_bytes),
    }
}

fn build_default_derived_payload(rule_name: &str, stored: &StoredEvent) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + stored.event.payload.len());
    out.extend_from_slice(b"{\"rule\":");
    let _ = serde_json::to_writer(&mut out, rule_name);
    out.extend_from_slice(b",\"trigger\":");
    write_stored_event_ref_json_into(&mut out, stored.as_ref(), false, true);
    out.push(b'}');
    out
}

fn build_webhook_body(rule_name: &str, stored: &StoredEvent) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + stored.event.payload.len());
    out.extend_from_slice(b"{\"rule\":");
    let _ = serde_json::to_writer(&mut out, rule_name);
    out.extend_from_slice(b",\"event\":");
    write_stored_event_ref_json_into(&mut out, stored.as_ref(), false, true);
    out.push(b'}');
    out
}

fn render_payload_template(
    template: &str,
    rule_name: &str,
    stored: &StoredEvent,
    trigger_origin: Origin,
) -> Vec<u8> {
    let trimmed = template.trim_start();
    let json_mode = trimmed.starts_with('{') || trimmed.starts_with('[');
    let seq_str = stored.sequence.get().to_string();
    let ver_str = stored.event.version.to_string();
    let at_str = stored.event.at.as_millis().to_string();
    let ing_str = stored.event.ingested_at.as_millis().to_string();
    let origin_str = format!("{}:{}", trigger_origin.node, trigger_origin.sequence.get());
    let key_str = stored.event.key.as_ref().map_or("", AsRef::as_ref);
    let payload_str = String::from_utf8_lossy(stored.event.payload.as_slice());

    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            out.push_str(&rest[open..]);
            return out.into_bytes();
        };
        let token = after_open[..close].trim();
        let (val, escape_as_json_str) = match token {
            "sequence" => (seq_str.as_str(), false),
            "version" => (ver_str.as_str(), false),
            "at" => (at_str.as_str(), false),
            "ingestedAt" => (ing_str.as_str(), false),
            "source" => (stored.event.source.as_ref(), json_mode),
            "stream" => (stored.event.stream.as_ref(), json_mode),
            "kind" => (stored.event.kind.as_ref(), json_mode),
            "key" => (key_str, json_mode),
            "origin" => (origin_str.as_str(), json_mode),
            "rule" => (rule_name, json_mode),
            "payload" => (payload_str.as_ref(), json_mode),
            _ => {
                out.push_str("{{");
                out.push_str(&after_open[..close]);
                out.push_str("}}");
                rest = &after_open[close + 2..];
                continue;
            }
        };
        if escape_as_json_str {
            push_json_escaped_inner(&mut out, val);
        } else {
            out.push_str(val);
        }
        rest = &after_open[close + 2..];
    }
    out.push_str(rest);
    out.into_bytes()
}

fn push_json_escaped_inner(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::{NodeId, Sequence};
    use std::num::NonZeroU64;

    #[test]
    fn depth_ring_map_evicts_oldest_at_cap() {
        let mut map = DepthRingMap::new(2);
        let o1 = Origin {
            node: NodeId::from([1u8; 16]),
            sequence: Sequence::FIRST,
        };
        let o2 = Origin {
            node: NodeId::from([1u8; 16]),
            sequence: Sequence::new(NonZeroU64::new(2).unwrap()),
        };
        let o3 = Origin {
            node: NodeId::from([1u8; 16]),
            sequence: Sequence::new(NonZeroU64::new(3).unwrap()),
        };
        map.insert(o1, 1);
        map.insert(o2, 2);
        assert_eq!(map.get(&o1), Some(1));
        map.insert(o3, 3);
        assert_eq!(map.get(&o1), None);
        assert_eq!(map.get(&o2), Some(2));
        assert_eq!(map.get(&o3), Some(3));
    }

    #[test]
    fn circuit_breaker_transitions_closed_open_halfopen_closed() {
        let t0 = Instant::now();
        let mut cb = CircuitBreaker::new(2, Duration::from_secs(10));
        assert!(cb.allow_request(t0));
        cb.record_failure(t0);
        assert!(cb.allow_request(t0));
        cb.record_failure(t0);
        // Now Open.
        assert!(!cb.allow_request(t0 + Duration::from_secs(5)));
        // After cooldown -> HalfOpen probe allowed.
        assert!(cb.allow_request(t0 + Duration::from_secs(10)));
        assert_eq!(cb.state, BreakerState::HalfOpen);
        // Probe failure re-opens.
        cb.record_failure(t0 + Duration::from_secs(10));
        assert!(!cb.allow_request(t0 + Duration::from_secs(15)));
        // After cooldown -> HalfOpen -> success closes.
        assert!(cb.allow_request(t0 + Duration::from_secs(20)));
        cb.record_success();
        assert_eq!(
            cb.state,
            BreakerState::Closed {
                consecutive_failures: 0
            }
        );
    }

    #[test]
    fn webhook_hmac_roundtrip_and_tamper_detection() {
        let secret = b"super-secret-hmac-key";
        let body = br#"{"rule":"alerts","event":{"sequence":1}}"#;
        let sig = sign_webhook_hmac(secret, body);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);
        assert!(verify_webhook_hmac(secret, body, &sig));
        assert!(!verify_webhook_hmac(b"wrong-secret", body, &sig));
        assert!(!verify_webhook_hmac(secret, b"tampered", &sig));
        assert!(!verify_webhook_hmac(secret, body, "sha256=deadbeef"));
    }
}
