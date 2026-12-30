mod analytics;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
#[cfg(feature = "files")]
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
#[cfg(feature = "mesh")]
use bus::{QuerySortOrder, ScatterClient, ScatterError, ScatterOutcome, ShardFailure};
use kernel::{
    Capabilities, Cursor, Draft, IngressLane, InstanceName, KernelClient, Key, Kind,
    MAX_PAYLOAD_BYTES, Origin, Payload, Query, Sequence, StoredEvent, StoredEventRef, Stream,
    StreamId, Timestamp, WarmVisit,
};
#[cfg(feature = "files")]
use kernel::{FileHash, MediaHint};
pub use kernel::{parse_node_id_hex, parse_origin_str};
use serde::{Deserialize, Serialize};
#[cfg(feature = "files")]
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, mpsc, oneshot};
#[cfg(feature = "files")]
use tokio::time::timeout;

use crate::config::{
    ApiSection, DEFAULT_API_MAX_STREAM_CONNS, DEFAULT_STREAM_AUTH_RECHECK_SECS,
    DEFAULT_STREAM_MAX_REPLAY_LAG, DEFAULT_STREAM_MAX_TTL_SECS, ResolvedApiToken,
};
use crate::http::{
    BodyError, HttpBody, HttpHandler, HttpResponse, HttpServerConfig, HttpServerHandle,
    HttpTlsConfig, HttpWriter, RequestHead, ct_eq_32, format_chunk_header, sha256_bytes,
};
#[cfg(feature = "files")]
use crate::shapes::parse_file_hash_hex;
use crate::shapes::{
    SWAR_BACKSLASH, SWAR_QUOTE, compact_json_into, parse_dedup_hex, swar_has_byte, swar_has_ctrl,
};
use crate::stream::{StreamContext, handle_stream};

const DEFAULT_QUERY_LIMIT: usize = 100;
const DEFAULT_LATEST_LIMIT: usize = 50;
const MAX_HTTP_QUERY_LIMIT: usize = 10_000;
const MAX_ATOMIC_EVENTS_BYTES: u64 = 16 << 20;
const MAX_NDJSON_LINE_BYTES: usize = MAX_PAYLOAD_BYTES * 2;
const NDJSON_BATCH_EVENTS: usize = 4_096;
const NDJSON_BATCH_BYTES: usize = 4 << 20;
const NDJSON_COMMIT_PIPELINE: usize = 4;
const SLAB_PAYLOAD_MAX: usize = 4_096;
const FIRST_CHUNK_FLUSH_BYTES: usize = 4 << 10;
const STREAM_CHUNK_FLUSH_BYTES: usize = 64 << 10;
const CHUNK_PREFIX_RESERVE: usize = 18;
const QUERY_PIPE_BUFFERS: usize = 4;
#[cfg(feature = "files")]
const STREAM_FILE_CHUNK_BYTES: usize = 64 << 10;
#[cfg(feature = "files")]
const DOWNLOAD_PIPE_BUFFERS: usize = 4;
#[cfg(feature = "files")]
const UPLOAD_PIPE_CHUNKS: usize = 8;
#[cfg(feature = "files")]
const UPLOAD_SEM_TIMEOUT: Duration = Duration::from_secs(5);
const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const EVENT_JSON_SCRATCH_TRIM_CAP: usize = 256 << 10;
const DEFAULT_STREAM_HEARTBEAT: Duration = Duration::from_secs(15);

thread_local! {
    static EVENT_JSON_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone)]
pub struct ApiServerConfig {
    pub bind: SocketAddr,
    pub tls: Option<HttpTlsConfig>,
    pub allow_insecure_non_loopback: bool,
    pub max_connections: usize,
    pub max_concurrent_uploads: usize,
    pub max_events_body_bytes: u64,
    pub max_file_upload_bytes: u64,
    pub max_stream_connections: usize,
    pub stream_max_replay_lag: u64,
    pub stream_max_ttl: Duration,
    pub stream_auth_recheck: Duration,
    pub stream_heartbeat: Duration,
    pub tokens: Vec<ResolvedApiToken>,
    #[cfg(feature = "mesh")]
    pub scatter: Option<Arc<ScatterClient>>,
}

impl Default for ApiServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 128,
            max_concurrent_uploads: 16,
            max_events_body_bytes: 64 << 20,
            max_file_upload_bytes: 2_048 << 20,
            max_stream_connections: DEFAULT_API_MAX_STREAM_CONNS,
            stream_max_replay_lag: DEFAULT_STREAM_MAX_REPLAY_LAG,
            stream_max_ttl: Duration::from_secs(DEFAULT_STREAM_MAX_TTL_SECS),
            stream_auth_recheck: Duration::from_secs(DEFAULT_STREAM_AUTH_RECHECK_SECS),
            stream_heartbeat: DEFAULT_STREAM_HEARTBEAT,
            tokens: Vec::new(),
            #[cfg(feature = "mesh")]
            scatter: None,
        }
    }
}

pub struct ApiServerHandle {
    inner: HttpServerHandle,
    tokens: Arc<ArcSwap<Vec<ResolvedApiToken>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct AuthGrant {
    pub(crate) token: ResolvedApiToken,
    pub(crate) digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Default)]
pub struct IngestDefaults {
    pub source: Option<InstanceName>,
    pub stream: Option<Stream>,
    pub kind: Option<Kind>,
    pub version: u16,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OriginInputRef<'a> {
    #[serde(borrow, deserialize_with = "deserialize_cow")]
    pub node: Cow<'a, str>,
    pub sequence: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestRecordRef<'a> {
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow")]
    pub source: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow")]
    pub stream: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow")]
    pub kind: Option<Cow<'a, str>>,
    pub version: Option<u16>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow")]
    pub key: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub at: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    pub parent: Option<OriginInputRef<'a>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow")]
    pub dedup_key: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub payload: Option<&'a serde_json::value::RawValue>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow")]
    pub payload_base64: Option<Cow<'a, str>>,
}

struct BorrowedJsonStr<'a>(Cow<'a, str>);

enum PayloadBytes<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

pub struct PreparedDraft<'a> {
    source: InstanceName,
    draft: Draft,
    payload: PayloadBytes<'a>,
}

pub struct IngestBatchBuilder {
    cap: usize,
    source: Option<InstanceName>,
    drafts: Vec<Draft>,
    slab: Vec<u8>,
    slab_slots: Vec<(usize, usize, usize)>,
    approx_bytes: usize,
    last_source: Option<InstanceName>,
    last_stream: Option<Stream>,
    last_kind: Option<Kind>,
}

struct InFlightCommit {
    last_line: usize,
    count: u64,
    receipt: oneshot::Receiver<Sequence>,
}

struct FlushedBatch {
    source: InstanceName,
    drafts: Vec<Draft>,
    last_line: usize,
}

enum ChunkScanAction {
    Consumed(usize),
    SubmitBatch {
        consumed: usize,
        batch: FlushedBatch,
    },
    Error {
        consumed: usize,
        status: &'static str,
        message: String,
        failed_line: usize,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IngestSummary {
    accepted: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_sequence: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PartialIngestError {
    error: String,
    failed_line: usize,
    accepted: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_sequence: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorJson<'a> {
    error: &'a str,
}

#[cfg(feature = "files")]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileSavedJson {
    hash: String,
    packed_size: u64,
    is_new: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusJson {
    node_id: String,
    writer: WriterStatusJson,
    store: StoreHealthJson,
    modules: BTreeMap<String, ModuleStatusJson>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WriterStatusJson {
    stored: u64,
    failed_writes: u64,
    last: Option<u64>,
    last_ingest_lag_ms: Option<i64>,
    last_error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoreHealthJson {
    sealed_segments: usize,
    waiting_logs: usize,
    unsealed_events: usize,
    last_seal_error: Option<String>,
    last_merge_error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ModuleStatusJson {
    activity: String,
    restarts: u64,
    dead_letters: u64,
    position: Option<u64>,
    last_error: Option<String>,
}

struct ApiHandler {
    kernel: KernelClient,
    tokens: Arc<ArcSwap<Vec<ResolvedApiToken>>>,
    local_dev_token: Option<ResolvedApiToken>,
    stream_sem: Arc<Semaphore>,
    stream_max_replay_lag: u64,
    stream_max_ttl: Duration,
    stream_auth_recheck: Duration,
    stream_heartbeat: Duration,
    #[cfg(feature = "files")]
    upload_sem: Arc<Semaphore>,
    max_events_body_bytes: u64,
    #[cfg(feature = "files")]
    max_file_upload_bytes: u64,
    #[cfg(feature = "mesh")]
    scatter: Option<Arc<ScatterClient>>,
}

#[cfg(feature = "files")]
enum UploadMsg {
    Chunk(Vec<u8>),
    Finish,
}

#[cfg(feature = "files")]
struct ChannelUploadReader {
    rx: mpsc::Receiver<UploadMsg>,
    current: Vec<u8>,
    offset: usize,
    hasher: Sha256,
    expected_hash: Option<FileHash>,
    finished: bool,
}

#[cfg(feature = "files")]
#[derive(Clone, Copy)]
enum ByteRange {
    Full,
    Partial { start: u64, end: u64 },
}

enum Route<'a> {
    Healthz,
    Status,
    Stream,
    Events,
    EventsSearch,
    EventsAggregate,
    Lineage {
        origin: &'a str,
    },
    Streams,
    StreamLatest {
        source: &'a str,
        stream: &'a str,
    },
    StreamKey {
        source: &'a str,
        stream: &'a str,
        key: &'a str,
    },
    FilesUpload,
    #[cfg(feature = "files")]
    FileByHash {
        hash: &'a str,
    },
    #[cfg(not(feature = "files"))]
    FileByHash,
    NotFound,
}

impl<'de> Deserialize<'de> for BorrowedJsonStr<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_cow(deserializer).map(Self)
    }
}

impl PayloadBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(slice) => slice,
            Self::Owned(bytes) => bytes.as_slice(),
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn into_payload(self) -> Payload {
        match self {
            Self::Borrowed(slice) => Payload::from(slice),
            Self::Owned(bytes) => Payload::from(bytes),
        }
    }
}

impl PreparedDraft<'_> {
    pub const fn source(&self) -> &InstanceName {
        &self.source
    }

    pub fn est_bytes(&self) -> usize {
        self.payload.len().saturating_add(64)
    }

    fn into_owned(mut self) -> (InstanceName, Draft) {
        self.draft.payload = self.payload.into_payload();
        (self.source, self.draft)
    }
}

impl IngestBatchBuilder {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            source: None,
            drafts: Vec::with_capacity(cap),
            slab: Vec::with_capacity(cap.min(4_096).saturating_mul(64)),
            slab_slots: Vec::with_capacity(cap),
            approx_bytes: 0,
            last_source: None,
            last_stream: None,
            last_kind: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.drafts.is_empty()
    }

    pub fn should_flush(
        &self,
        next_source: &InstanceName,
        next_est_bytes: usize,
        max_events: usize,
        max_bytes: usize,
    ) -> bool {
        if self.drafts.is_empty() {
            return false;
        }
        let source_changed = self.source.as_ref().is_some_and(|prev| prev != next_source);
        source_changed
            || self.drafts.len() >= max_events
            || self.approx_bytes.saturating_add(next_est_bytes) > max_bytes
    }

    pub fn prepare_record<'a>(
        &mut self,
        record: IngestRecordRef<'a>,
        defaults: &IngestDefaults,
    ) -> Result<PreparedDraft<'a>, String> {
        let source = self.resolve_source(record.source.as_deref(), defaults)?;
        let stream = self.resolve_stream(record.stream.as_deref(), defaults)?;
        let kind = self.resolve_kind(record.kind.as_deref(), defaults)?;
        let version = record.version.unwrap_or_else(|| defaults.version.max(1));
        let key = record
            .key
            .as_deref()
            .map(|raw| Key::try_from(raw).map_err(|e| e.to_string()))
            .transpose()?;
        let at = parse_at_raw(record.at)?;
        let parent = record
            .parent
            .map(|p| {
                let node = parse_node_id_hex(p.node.as_ref())?;
                let seq = NonZeroU64::new(p.sequence)
                    .map(Sequence::new)
                    .ok_or_else(|| "parent sequence must be >= 1".to_owned())?;
                Ok::<Origin, String>(Origin {
                    node,
                    sequence: seq,
                })
            })
            .transpose()?;
        let dedup_key = record
            .dedup_key
            .as_deref()
            .map(|raw| {
                parse_dedup_hex(raw)
                    .ok_or_else(|| "dedupKey must be 32 lowercase hex characters".to_owned())
            })
            .transpose()?;
        let payload = parse_payload_raw(record.payload, record.payload_base64)?;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(format!(
                "payload of {} bytes exceeds limit of {MAX_PAYLOAD_BYTES}",
                payload.len()
            ));
        }
        Ok(PreparedDraft {
            source,
            draft: Draft {
                kind,
                version,
                stream,
                key,
                at,
                ingested_at: None,
                origin: None,
                parent,
                dedup_key,
                payload: Payload::default(),
            },
            payload,
        })
    }

    pub fn push_prepared(&mut self, mut prepared: PreparedDraft<'_>) {
        let idx = self.drafts.len();
        let est = prepared.est_bytes();
        let len = prepared.payload.len();
        if len <= SLAB_PAYLOAD_MAX {
            if len > 0 {
                let start = self.slab.len();
                self.slab.extend_from_slice(prepared.payload.as_slice());
                self.slab_slots.push((idx, start, len));
            }
        } else {
            prepared.draft.payload = prepared.payload.into_payload();
        }
        self.source = Some(prepared.source);
        self.approx_bytes = self.approx_bytes.saturating_add(est);
        self.drafts.push(prepared.draft);
    }

    pub fn push_plain_text(
        &mut self,
        source: InstanceName,
        stream: Stream,
        kind: Kind,
        version: u16,
        bytes: &[u8],
    ) {
        let prepared = PreparedDraft {
            source,
            draft: Draft {
                kind,
                version,
                stream,
                key: None,
                at: Timestamp::now(),
                ingested_at: None,
                origin: None,
                parent: None,
                dedup_key: None,
                payload: Payload::default(),
            },
            payload: PayloadBytes::Borrowed(bytes),
        };
        self.push_prepared(prepared);
    }

    pub fn take_batch(&mut self) -> Option<(InstanceName, Vec<Draft>)> {
        if self.drafts.is_empty() {
            return None;
        }
        let source = self.source.take()?;
        let mut drafts = std::mem::replace(&mut self.drafts, Vec::with_capacity(self.cap));
        if self.slab_slots.is_empty() {
            self.slab.clear();
            if self.slab.capacity() > NDJSON_BATCH_BYTES.saturating_mul(2) {
                self.slab.shrink_to(NDJSON_BATCH_BYTES);
            }
        } else {
            let shared = if self.slab.len().saturating_mul(2) >= self.slab.capacity() {
                let next_cap = self
                    .slab
                    .len()
                    .clamp(self.cap.min(4_096).saturating_mul(64), NDJSON_BATCH_BYTES);
                Arc::new(std::mem::replace(
                    &mut self.slab,
                    Vec::with_capacity(next_cap),
                ))
            } else {
                let copied = Arc::new(self.slab.as_slice().to_vec());
                self.slab.clear();
                if self.slab.capacity() > NDJSON_BATCH_BYTES.saturating_mul(2) {
                    self.slab.shrink_to(NDJSON_BATCH_BYTES);
                }
                copied
            };
            for (idx, start, len) in self.slab_slots.drain(..) {
                if let Some(payload) = Payload::from_shared_vec(Arc::clone(&shared), start, len) {
                    drafts[idx].payload = payload;
                } else if let Some(slice) = shared.get(start..start.saturating_add(len)) {
                    drafts[idx].payload = Payload::from(slice);
                }
            }
        }
        self.approx_bytes = 0;
        Some((source, drafts))
    }

    fn resolve_source(
        &mut self,
        raw: Option<&str>,
        defaults: &IngestDefaults,
    ) -> Result<InstanceName, String> {
        let Some(text) = raw else {
            return defaults
                .source
                .clone()
                .ok_or_else(|| "missing event source".to_owned());
        };
        if let Some(cached) = &self.last_source
            && cached.as_ref() == text
        {
            return Ok(cached.clone());
        }
        let parsed = InstanceName::try_from(text).map_err(|e| e.to_string())?;
        self.last_source = Some(parsed.clone());
        Ok(parsed)
    }

    fn resolve_stream(
        &mut self,
        raw: Option<&str>,
        defaults: &IngestDefaults,
    ) -> Result<Stream, String> {
        let Some(text) = raw else {
            return defaults
                .stream
                .clone()
                .ok_or_else(|| "missing event stream".to_owned());
        };
        if let Some(cached) = &self.last_stream
            && cached.as_ref() == text
        {
            return Ok(cached.clone());
        }
        let parsed = Stream::try_from(text).map_err(|e| e.to_string())?;
        self.last_stream = Some(parsed.clone());
        Ok(parsed)
    }

    fn resolve_kind(
        &mut self,
        raw: Option<&str>,
        defaults: &IngestDefaults,
    ) -> Result<Kind, String> {
        let Some(text) = raw else {
            return defaults
                .kind
                .clone()
                .ok_or_else(|| "missing event kind".to_owned());
        };
        if let Some(cached) = &self.last_kind
            && cached.as_ref() == text
        {
            return Ok(cached.clone());
        }
        let parsed = Kind::try_from(text).map_err(|e| e.to_string())?;
        self.last_kind = Some(parsed.clone());
        Ok(parsed)
    }
}

impl ApiServerConfig {
    pub fn from_section(
        section: &ApiSection,
        tls: Option<HttpTlsConfig>,
        tokens: Vec<ResolvedApiToken>,
    ) -> Self {
        Self {
            bind: section.listen,
            tls,
            allow_insecure_non_loopback: section.allow_insecure_non_loopback,
            max_connections: section.max_connections,
            max_concurrent_uploads: section.max_concurrent_uploads,
            max_events_body_bytes: section.max_events_body_mib.saturating_mul(1 << 20),
            max_file_upload_bytes: section.max_file_upload_mib.saturating_mul(1 << 20),
            max_stream_connections: section.max_stream_connections,
            stream_max_replay_lag: section.stream_max_replay_lag,
            stream_max_ttl: Duration::from_secs(section.stream_max_ttl_secs),
            stream_auth_recheck: Duration::from_secs(section.stream_auth_recheck_secs),
            stream_heartbeat: DEFAULT_STREAM_HEARTBEAT,
            tokens,
            #[cfg(feature = "mesh")]
            scatter: None,
        }
    }

    /// Clamps `max_concurrent_uploads` so concurrent HTTP uploads preserve Tokio blocking-pool
    /// headroom for queries, `StateDb`, and WAL I/O.
    ///
    /// Returns `Some(previous)` when the configured limit was reduced.
    pub fn clamp_uploads_for_blocking_cap(
        &mut self,
        blocking_cap: usize,
        bus_enabled: bool,
    ) -> Option<usize> {
        let cap = if bus_enabled {
            (blocking_cap / 4).max(1)
        } else {
            (blocking_cap / 2).max(1)
        };
        let previous = self.max_concurrent_uploads;
        let clamped = previous.clamp(1, cap);
        self.max_concurrent_uploads = clamped;
        (clamped < previous).then_some(previous)
    }
}

impl ApiServerHandle {
    pub async fn start(config: ApiServerConfig, kernel: KernelClient) -> Result<Self> {
        if !config.bind.ip().is_loopback() {
            if config.tokens.is_empty() {
                return Err(anyhow!(
                    "refusing to serve unauthenticated api on non-loopback address {}; configure [[api.tokens]]",
                    config.bind
                ));
            }
            if config.tls.is_none() && !config.allow_insecure_non_loopback {
                return Err(anyhow!(
                    "refusing to bind cleartext api on non-loopback address {}; configure tls or set allowInsecureNonLoopback = true",
                    config.bind
                ));
            }
        }
        let local_dev_token = if config.bind.ip().is_loopback() && config.tokens.is_empty() {
            tracing::warn!(
                bind = %config.bind,
                "http api running in unauthenticated loopback dev mode; configure [[api.tokens]] before exposing externally"
            );
            Some(ResolvedApiToken {
                name: "local-dev".to_owned(),
                sha256: [0u8; 32],
                capabilities: Capabilities::ALL,
                allowed_sources: None,
            })
        } else {
            None
        };
        let mut http_cfg = HttpServerConfig::new(config.bind);
        http_cfg.max_connections = config.max_connections;
        http_cfg.tls = config.tls;
        let tokens = Arc::new(ArcSwap::from_pointee(config.tokens));
        let handler = Arc::new(ApiHandler {
            kernel,
            tokens: Arc::clone(&tokens),
            local_dev_token,
            stream_sem: Arc::new(Semaphore::new(config.max_stream_connections.max(1))),
            stream_max_replay_lag: config.stream_max_replay_lag.max(1),
            stream_max_ttl: config.stream_max_ttl,
            stream_auth_recheck: config.stream_auth_recheck,
            stream_heartbeat: config.stream_heartbeat,
            #[cfg(feature = "files")]
            upload_sem: Arc::new(Semaphore::new(config.max_concurrent_uploads.max(1))),
            max_events_body_bytes: config.max_events_body_bytes,
            #[cfg(feature = "files")]
            max_file_upload_bytes: config.max_file_upload_bytes,
            #[cfg(feature = "mesh")]
            scatter: config.scatter,
        });
        let inner = HttpServerHandle::start(http_cfg, handler).await?;
        Ok(Self { inner, tokens })
    }

    pub fn reload_tokens(&self, tokens: Vec<ResolvedApiToken>) {
        self.tokens.store(Arc::new(tokens));
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    pub async fn stop(self) {
        self.inner.stop().await;
    }
}

#[cfg(feature = "files")]
impl Read for ChannelUploadReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished {
            return Ok(0);
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(UploadMsg::Chunk(chunk)) => {
                    if self.expected_hash.is_some() {
                        self.hasher.update(&chunk);
                    }
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(UploadMsg::Finish) => {
                    self.finished = true;
                    if let Some(expected) = self.expected_hash {
                        let digest: [u8; 32] = self.hasher.clone().finalize().into();
                        if FileHash::from(digest) != expected {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "uploaded file checksum does not match X-Enola-Sha256",
                            ));
                        }
                    }
                    return Ok(0);
                }
                None => {
                    self.finished = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upload stream ended prematurely",
                    ));
                }
            }
        }
        let available = &self.current[self.offset..];
        let take = available.len().min(buf.len());
        buf[..take].copy_from_slice(&available[..take]);
        self.offset += take;
        Ok(take)
    }
}

impl ApiHandler {
    fn authenticate(&self, head: &RequestHead<'_>) -> Option<AuthGrant> {
        let tokens = self.tokens.load();
        if tokens.is_empty() {
            return self.local_dev_token.clone().map(|token| AuthGrant {
                token,
                digest: None,
            });
        }
        let raw = head.bearer_token()?;
        let digest = sha256_bytes(raw.as_bytes());
        let mut matched: Option<&ResolvedApiToken> = None;
        for token in tokens.iter() {
            if ct_eq_32(&digest, &token.sha256) {
                matched = Some(token);
            }
        }
        matched.map(|token| AuthGrant {
            token: token.clone(),
            digest: Some(digest),
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn dispatch<'a, 'b>(
        &'a self,
        head: RequestHead<'a>,
        body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> bool {
        let route = match_route(head.path.as_ref());
        if matches!(route, Route::Healthz) {
            if head.method != "GET" && head.method != "HEAD" {
                return send_json_error(
                    writer,
                    "405 Method Not Allowed",
                    "method not allowed",
                    true,
                )
                .await;
            }
            return writer
                .write_response_parts(
                    "200 OK",
                    "application/json; charset=utf-8",
                    &[],
                    br#"{"status":"ok"}"#,
                    false,
                )
                .await
                .is_ok();
        }

        let Some(grant) = self.authenticate(&head) else {
            let resp = json_error_response("401 Unauthorized", "missing or invalid bearer token")
                .with_header("WWW-Authenticate", "Bearer");
            let _ = writer.write_response(&resp, true).await;
            return false;
        };
        let token = &grant.token;

        match route {
            Route::Healthz => false,
            Route::Status => self.handle_status(&head, token, writer).await,
            Route::Stream => {
                let ctx = StreamContext {
                    kernel: &self.kernel,
                    tokens: &self.tokens,
                    stream_sem: &self.stream_sem,
                    max_replay_lag: self.stream_max_replay_lag,
                    max_ttl: self.stream_max_ttl,
                    auth_recheck: self.stream_auth_recheck,
                    heartbeat: self.stream_heartbeat,
                };
                handle_stream(ctx, &head, &grant, writer).await
            }
            Route::Streams => self.handle_streams(&head, token, writer).await,
            Route::Events => match head.method {
                "POST" => self.handle_ingest(&head, token, body, writer).await,
                "GET" | "HEAD" => self.handle_query(&head, token, writer).await,
                _ => {
                    send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                        .await
                }
            },
            Route::EventsSearch => self.handle_search(&head, token, body, writer).await,
            Route::EventsAggregate => self.handle_aggregate(&head, token, body, writer).await,
            Route::Lineage { origin } => self.handle_lineage(&head, token, origin, writer).await,
            Route::StreamLatest { source, stream } => {
                self.handle_latest(&head, token, source, stream, writer)
                    .await
            }
            Route::StreamKey {
                source,
                stream,
                key,
            } => {
                self.handle_find(&head, token, source, stream, key, writer)
                    .await
            }
            Route::FilesUpload => {
                #[cfg(feature = "files")]
                {
                    if head.method != "POST" {
                        return send_json_error(
                            writer,
                            "405 Method Not Allowed",
                            "method not allowed",
                            true,
                        )
                        .await;
                    }
                    self.handle_file_upload(&head, token, body, writer).await
                }
                #[cfg(not(feature = "files"))]
                {
                    send_json_error(
                        writer,
                        "501 Not Implemented",
                        "file storage is disabled; rebuild with --features files",
                        true,
                    )
                    .await
                }
            }
            #[cfg(feature = "files")]
            Route::FileByHash { hash } => match head.method {
                "HEAD" => self.handle_file_head(token, hash, writer).await,
                "GET" => self.handle_file_get(&head, token, hash, writer).await,
                _ => {
                    send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                        .await
                }
            },
            #[cfg(not(feature = "files"))]
            Route::FileByHash => {
                send_json_error(
                    writer,
                    "501 Not Implemented",
                    "file storage is disabled; rebuild with --features files",
                    true,
                )
                .await
            }
            Route::NotFound => send_json_error(writer, "404 Not Found", "not found", true).await,
        }
    }

    async fn handle_status(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if head.method != "GET" && head.method != "HEAD" {
            return send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                .await;
        }
        if !token.capabilities.contains(Capabilities::READ_JOURNAL) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readJournal capability required",
                true,
            )
            .await;
        }
        let status = self.kernel.status();
        let health = self.kernel.journal().health();
        let modules = status
            .modules
            .into_iter()
            .filter(|(name, _)| token_allows_source(token, name))
            .map(|(name, m)| {
                (
                    name.to_string(),
                    ModuleStatusJson {
                        activity: format!("{:?}", m.activity),
                        restarts: m.restarts,
                        dead_letters: m.dead_letters,
                        position: m.position.map(Sequence::get),
                        last_error: m.last_error,
                    },
                )
            })
            .collect();
        let body = StatusJson {
            node_id: status.node_id.to_string(),
            writer: WriterStatusJson {
                stored: status.writer.stored,
                failed_writes: status.writer.failed_writes,
                last: status.writer.last.map(Sequence::get),
                last_ingest_lag_ms: status.writer.last_ingest_lag_ms,
                last_error: status.writer.last_error,
            },
            store: StoreHealthJson {
                sealed_segments: health.sealed_segments,
                waiting_logs: health.waiting_logs,
                unsealed_events: health.unsealed_events,
                last_seal_error: health.last_seal_error,
                last_merge_error: health.last_merge_error,
            },
            modules,
        };
        send_json_ok(writer, &body).await
    }

    async fn handle_streams(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if head.method != "GET" && head.method != "HEAD" {
            return send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                .await;
        }
        if !token.capabilities.contains(Capabilities::READ_JOURNAL) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readJournal capability required",
                true,
            )
            .await;
        }
        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            return send_scattered_streams(scatter, token, writer).await;
        }
        let streams = match self.kernel.journal().try_streams_warm() {
            Ok(Some(list)) => list,
            Ok(None) => {
                let reader = Arc::clone(self.kernel.journal());
                match tokio::task::spawn_blocking(move || reader.streams()).await {
                    Ok(Ok(list)) => list,
                    Ok(Err(err)) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            &err.to_string(),
                            true,
                        )
                        .await;
                    }
                    Err(_) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            "streams task interrupted",
                            true,
                        )
                        .await;
                    }
                }
            }
            Err(err) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    &err.to_string(),
                    true,
                )
                .await;
            }
        };
        let mut out = Vec::with_capacity(64 + streams.len().saturating_mul(48));
        out.extend_from_slice(br#"{"streams":["#);
        let mut first = true;
        for sid in &streams {
            if !token_allows_source(token, &sid.source) {
                continue;
            }
            if !first {
                out.push(b',');
            }
            first = false;
            out.extend_from_slice(br#"{"source":"#);
            write_json_str(&mut out, sid.source.as_ref());
            out.extend_from_slice(br#","stream":"#);
            write_json_str(&mut out, sid.stream.as_ref());
            out.push(b'}');
        }
        out.extend_from_slice(b"]}");
        writer
            .write_response_parts(
                "200 OK",
                "application/json; charset=utf-8",
                &[],
                &out,
                false,
            )
            .await
            .is_ok()
    }

    async fn handle_ingest(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        body: &mut HttpBody<'_>,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if !token.capabilities.contains(Capabilities::EMIT) {
            return send_json_error(writer, "403 Forbidden", "emit capability required", true)
                .await;
        }
        let (defaults, lane, atomic, is_ndjson) = match parse_ingest_params(head) {
            Ok(parsed) => parsed,
            Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, true).await,
        };
        if let Some(ref src) = defaults.source
            && !token_allows_source(token, src)
        {
            return send_json_error(
                writer,
                "403 Forbidden",
                "token is not allowed to write to requested source",
                true,
            )
            .await;
        }

        let max_bytes = if !is_ndjson || atomic {
            self.max_events_body_bytes.min(MAX_ATOMIC_EVENTS_BYTES)
        } else {
            self.max_events_body_bytes
        };
        if let Some(declared) = body.declared_len()
            && declared > max_bytes
        {
            return send_json_error(
                writer,
                "413 Payload Too Large",
                "request body exceeds configured limit",
                true,
            )
            .await;
        }
        body.set_max_bytes(max_bytes);
        if head.expect_continue && writer.send_continue().await.is_err() {
            return false;
        }

        if is_ndjson && !atomic {
            return self
                .ingest_ndjson_streaming(&defaults, lane, token, body, writer)
                .await;
        }

        let raw = match body.read_all().await {
            Ok(bytes) => bytes,
            Err(err) => return send_body_error(writer, &err).await,
        };
        let records = match parse_atomic_records(&raw, is_ndjson) {
            Ok(list) => list,
            Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, false).await,
        };
        let mut builder = IngestBatchBuilder::new(records.len().min(NDJSON_BATCH_EVENTS));
        let mut prepared = Vec::with_capacity(records.len());
        for (idx, rec) in records.into_iter().enumerate() {
            match builder.prepare_record(rec, &defaults) {
                Ok(item) => {
                    if !token_allows_source(token, &item.source) {
                        return send_json_error(
                            writer,
                            "403 Forbidden",
                            &format!(
                                "record {}: token is not allowed to write to source {}",
                                idx + 1,
                                item.source
                            ),
                            false,
                        )
                        .await;
                    }
                    prepared.push(item.into_owned());
                }
                Err(msg) => {
                    return send_json_error(
                        writer,
                        "400 Bad Request",
                        &format!("record {}: {msg}", idx + 1),
                        false,
                    )
                    .await;
                }
            }
        }
        match commit_prepared_runs(&self.kernel, prepared, lane).await {
            Ok(summary) => send_json_ok(writer, &summary).await,
            Err(msg) => send_json_error(writer, "500 Internal Server Error", &msg, true).await,
        }
    }

    async fn ingest_ndjson_streaming(
        &self,
        defaults: &IngestDefaults,
        lane: IngressLane,
        token: &ResolvedApiToken,
        body: &mut HttpBody<'_>,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        let mut pending_line = Vec::<u8>::with_capacity(4 << 10);
        let mut pipe = NdjsonPipeline::new(&self.kernel, lane);
        let mut line_no = 0usize;

        loop {
            let action = match body.fill_buf_chunk().await {
                Ok([]) => None,
                Ok(chunk) => Some(scan_ndjson_chunk(
                    chunk,
                    &mut pending_line,
                    &mut line_no,
                    &mut pipe.batch_last_line,
                    defaults,
                    token,
                    &mut pipe.builder,
                )),
                Err(err) => {
                    let _ = pipe.flush_before_error().await;
                    let _ = pipe.drain_all().await;
                    return send_body_error(writer, &err).await;
                }
            };

            let Some(action) = action else {
                let tail = strip_cr(&pending_line);
                if !is_blank_ascii(tail) {
                    line_no += 1;
                    match parse_and_push_ndjson_line(
                        tail,
                        line_no,
                        defaults,
                        token,
                        &mut pipe.builder,
                        &mut pipe.batch_last_line,
                    ) {
                        Ok(Some(batch)) => {
                            if let Err((failed_line, msg)) = pipe.submit(batch).await {
                                return pipe
                                    .send_partial_error(
                                        writer,
                                        "500 Internal Server Error",
                                        msg,
                                        failed_line,
                                    )
                                    .await;
                            }
                        }
                        Ok(None) => {}
                        Err((status, msg)) => {
                            return pipe
                                .flush_and_send_error(writer, status, msg, line_no)
                                .await;
                        }
                    }
                }
                return match pipe.finish().await {
                    Ok(summary) => send_json_ok(writer, &summary).await,
                    Err((failed_line, msg)) => {
                        pipe.send_partial_error(
                            writer,
                            "500 Internal Server Error",
                            msg,
                            failed_line,
                        )
                        .await
                    }
                };
            };

            match action {
                ChunkScanAction::Consumed(consumed) => body.consume_chunk(consumed),
                ChunkScanAction::SubmitBatch { consumed, batch } => {
                    body.consume_chunk(consumed);
                    if let Err((failed_line, msg)) = pipe.submit(batch).await {
                        return pipe
                            .send_partial_error(
                                writer,
                                "500 Internal Server Error",
                                msg,
                                failed_line,
                            )
                            .await;
                    }
                }
                ChunkScanAction::Error {
                    consumed,
                    status,
                    message,
                    failed_line,
                } => {
                    body.consume_chunk(consumed);
                    return pipe
                        .flush_and_send_error(writer, status, message, failed_line)
                        .await;
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_query(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if !token.capabilities.contains(Capabilities::READ_JOURNAL) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readJournal capability required",
                true,
            )
            .await;
        }
        let (mut query, format_ndjson, raw_b64, parse_json) = match parse_query_params(head) {
            Ok(parsed) => parsed,
            Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, false).await,
        };
        if let Some(ref src) = query.source
            && !token_allows_source(token, src)
        {
            return send_json_error(
                writer,
                "403 Forbidden",
                "token is not allowed to read requested source",
                false,
            )
            .await;
        }
        if let Some(ref sid) = query.stream
            && !token_allows_source(token, &sid.source)
        {
            return send_json_error(
                writer,
                "403 Forbidden",
                "token is not allowed to read requested stream source",
                false,
            )
            .await;
        }
        if analytics::has_extended_query_params(head) {
            return self
                .handle_extended_events_query(
                    head,
                    &query,
                    token,
                    format_ndjson,
                    raw_b64,
                    parse_json,
                    writer,
                )
                .await;
        }
        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            return send_scattered_flat_query(
                scatter,
                &query,
                token,
                format_ndjson,
                raw_b64,
                parse_json,
                writer,
            )
            .await;
        }
        let allowed_filter = apply_source_scope(&mut query, token);
        let target_limit = query.limit;
        if allowed_filter.is_some() {
            query.limit = 0;
        }
        if format_ndjson {
            let reader = Arc::clone(self.kernel.journal());
            return stream_ndjson_query(
                reader,
                query,
                allowed_filter,
                target_limit,
                raw_b64,
                parse_json,
                writer,
            )
            .await;
        }

        let mut out = Vec::with_capacity(target_limit.min(256).saturating_mul(256).max(512));
        out.extend_from_slice(br#"{"events":["#);
        let checkpoint = out.len();
        let mut count = 0usize;
        let started = Instant::now();
        let warm_res = self
            .kernel
            .journal()
            .try_visit_query_warm(&query, &mut |stored| {
                if let Some(allowed) = allowed_filter.as_deref()
                    && !allowed.contains(stored.source)
                {
                    return true;
                }
                if count > 0 {
                    out.push(b',');
                }
                write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
                count += 1;
                count < target_limit
            });

        let (body, query_ns) = match warm_res {
            Ok(WarmVisit::Complete) => {
                let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                out.extend_from_slice(b"]}");
                (out, query_ns)
            }
            Ok(WarmVisit::NeedsBlocking) => {
                out.truncate(checkpoint);
                let reader = Arc::clone(self.kernel.journal());
                match tokio::task::spawn_blocking(move || {
                    encode_query_json_blocking(
                        reader.as_ref(),
                        &query,
                        allowed_filter.as_deref(),
                        target_limit,
                        raw_b64,
                        parse_json,
                        out,
                    )
                })
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            &err.to_string(),
                            true,
                        )
                        .await;
                    }
                    Err(_) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            "query task interrupted",
                            true,
                        )
                        .await;
                    }
                }
            }
            Err(err) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    &err.to_string(),
                    true,
                )
                .await;
            }
        };
        let mut ns_buf = [0u8; 24];
        let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
        writer
            .write_response_parts(
                "200 OK",
                "application/json; charset=utf-8",
                &[("X-Enola-Query-Ns", ns_str)],
                &body,
                false,
            )
            .await
            .is_ok()
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_latest(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        source_raw: &str,
        stream_raw: &str,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if head.method != "GET" && head.method != "HEAD" {
            return send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                .await;
        }
        if !token.capabilities.contains(Capabilities::READ_JOURNAL) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readJournal capability required",
                true,
            )
            .await;
        }
        let Ok(source) = InstanceName::try_from(source_raw) else {
            return send_json_error(writer, "400 Bad Request", "invalid source name", false).await;
        };
        if !token_allows_source(token, &source) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "token is not allowed to read requested source",
                false,
            )
            .await;
        }
        let Ok(stream) = Stream::try_from(stream_raw) else {
            return send_json_error(writer, "400 Bad Request", "invalid stream name", false).await;
        };
        let (before, limit, raw_b64, parse_json) = match parse_latest_params(head) {
            Ok(p) => p,
            Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, false).await,
        };
        let sid = StreamId { source, stream };

        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            return send_scattered_latest(
                scatter, &sid, before, limit, raw_b64, parse_json, writer,
            )
            .await;
        }

        let mut out = Vec::with_capacity(limit.get().min(256).saturating_mul(256).max(512));
        out.extend_from_slice(br#"{"events":["#);
        let checkpoint = out.len();
        let mut count = 0usize;
        let mut last_cursor: Option<(i64, u64)> = None;
        let started = Instant::now();
        let warm_res =
            self.kernel
                .journal()
                .try_visit_latest_warm(&sid, before, limit, &mut |stored| {
                    if count > 0 {
                        out.push(b',');
                    }
                    write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
                    last_cursor = Some((stored.at.as_millis(), stored.sequence.get()));
                    count += 1;
                    true
                });

        let (body, query_ns) = match warm_res {
            Ok(WarmVisit::Complete) => {
                let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                write_latest_trailer(&mut out, last_cursor);
                (out, query_ns)
            }
            Ok(WarmVisit::NeedsBlocking) => {
                out.truncate(checkpoint);
                let reader = Arc::clone(self.kernel.journal());
                match tokio::task::spawn_blocking(move || {
                    encode_latest_json_blocking(
                        reader.as_ref(),
                        &sid,
                        before,
                        limit,
                        raw_b64,
                        parse_json,
                        out,
                    )
                })
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            &err.to_string(),
                            true,
                        )
                        .await;
                    }
                    Err(_) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            "latest task interrupted",
                            true,
                        )
                        .await;
                    }
                }
            }
            Err(err) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    &err.to_string(),
                    true,
                )
                .await;
            }
        };
        let mut ns_buf = [0u8; 24];
        let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
        writer
            .write_response_parts(
                "200 OK",
                "application/json; charset=utf-8",
                &[("X-Enola-Query-Ns", ns_str)],
                &body,
                false,
            )
            .await
            .is_ok()
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_find(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        source_raw: &str,
        stream_raw: &str,
        key_raw: &str,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if head.method != "GET" && head.method != "HEAD" {
            return send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                .await;
        }
        if !token.capabilities.contains(Capabilities::READ_JOURNAL) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readJournal capability required",
                true,
            )
            .await;
        }
        let Ok(source) = InstanceName::try_from(source_raw) else {
            return send_json_error(writer, "400 Bad Request", "invalid source name", false).await;
        };
        if !token_allows_source(token, &source) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "token is not allowed to read requested source",
                false,
            )
            .await;
        }
        let Ok(stream) = Stream::try_from(stream_raw) else {
            return send_json_error(writer, "400 Bad Request", "invalid stream name", false).await;
        };
        let Ok(key) = Key::try_from(key_raw) else {
            return send_json_error(writer, "400 Bad Request", "invalid key", false).await;
        };
        let raw_b64 = query_bool(head, "raw");
        let parse_json = query_bool(head, "jsonPayload");
        let sid = StreamId { source, stream };

        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            return send_scattered_find(scatter, &sid, &key, raw_b64, parse_json, writer).await;
        }

        let mut out = Vec::with_capacity(4 << 10);
        out.extend_from_slice(br#"{"events":["#);
        let checkpoint = out.len();
        let mut count = 0usize;
        let started = Instant::now();
        let warm_res = self
            .kernel
            .journal()
            .try_visit_find_warm(&sid, &key, &mut |stored| {
                if count > 0 {
                    out.push(b',');
                }
                write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
                count += 1;
                true
            });

        let (body, query_ns) = match warm_res {
            Ok(WarmVisit::Complete) => {
                let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                out.extend_from_slice(b"]}");
                (out, query_ns)
            }
            Ok(WarmVisit::NeedsBlocking) => {
                out.truncate(checkpoint);
                let reader = Arc::clone(self.kernel.journal());
                match tokio::task::spawn_blocking(move || {
                    encode_find_json_blocking(reader.as_ref(), &sid, &key, raw_b64, parse_json, out)
                })
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            &err.to_string(),
                            true,
                        )
                        .await;
                    }
                    Err(_) => {
                        return send_json_error(
                            writer,
                            "500 Internal Server Error",
                            "find task interrupted",
                            true,
                        )
                        .await;
                    }
                }
            }
            Err(err) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    &err.to_string(),
                    true,
                )
                .await;
            }
        };
        let mut ns_buf = [0u8; 24];
        let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
        writer
            .write_response_parts(
                "200 OK",
                "application/json; charset=utf-8",
                &[("X-Enola-Query-Ns", ns_str)],
                &body,
                false,
            )
            .await
            .is_ok()
    }

    #[cfg(feature = "files")]
    #[allow(clippy::too_many_lines)]
    async fn handle_file_upload(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        body: &mut HttpBody<'_>,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if !token.capabilities.contains(Capabilities::WRITE_FILES) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "writeFiles capability required",
                true,
            )
            .await;
        }
        let hint = match head.query_param("hint") {
            None => MediaHint::Auto,
            Some(raw) => match parse_media_hint(raw) {
                Ok(h) => h,
                Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, true).await,
            },
        };
        let expected_hash = match head.header("x-enola-sha256") {
            None => None,
            Some(hex) => match parse_file_hash_hex(hex.trim()) {
                Some(h) => Some(h),
                None => {
                    return send_json_error(
                        writer,
                        "400 Bad Request",
                        "invalid X-Enola-Sha256 header",
                        true,
                    )
                    .await;
                }
            },
        };
        if let Some(declared) = body.declared_len()
            && declared > self.max_file_upload_bytes
        {
            return send_json_error(
                writer,
                "413 Payload Too Large",
                "file exceeds configured upload limit",
                true,
            )
            .await;
        }
        let Ok(Ok(_permit)) = timeout(
            UPLOAD_SEM_TIMEOUT,
            Arc::clone(&self.upload_sem).acquire_owned(),
        )
        .await
        else {
            return send_json_error(
                writer,
                "503 Service Unavailable",
                "upload concurrency limit reached",
                true,
            )
            .await;
        };

        body.set_max_bytes(self.max_file_upload_bytes);
        if head.expect_continue && writer.send_continue().await.is_err() {
            return false;
        }

        let (tx, rx) = mpsc::channel::<UploadMsg>(UPLOAD_PIPE_CHUNKS);
        let files = Arc::clone(self.kernel.files());
        let save_task = tokio::task::spawn_blocking(move || {
            let mut reader = ChannelUploadReader {
                rx,
                current: Vec::new(),
                offset: 0,
                hasher: Sha256::new(),
                expected_hash,
                finished: false,
            };
            files.put_stream(&mut reader, hint)
        });

        let mut stream_err: Option<BodyError> = None;
        loop {
            match body.next_chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(UploadMsg::Chunk(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(UploadMsg::Finish).await;
                    break;
                }
                Err(err) => {
                    stream_err = Some(err);
                    break;
                }
            }
        }
        drop(tx);

        if let Some(err) = stream_err {
            let _ = save_task.await;
            return send_body_error(writer, &err).await;
        }
        match save_task.await {
            Ok(Ok(saved)) => {
                send_json_ok(
                    writer,
                    &FileSavedJson {
                        hash: saved.hash.to_string(),
                        packed_size: saved.packed_size,
                        is_new: saved.is_new,
                    },
                )
                .await
            }
            Ok(Err(err)) => {
                let text = err.to_string();
                let status = if expected_hash.is_some() {
                    "422 Unprocessable Entity"
                } else {
                    "500 Internal Server Error"
                };
                send_json_error(writer, status, &text, true).await
            }
            Err(_) => {
                send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "file upload task interrupted",
                    true,
                )
                .await
            }
        }
    }

    #[cfg(feature = "files")]
    async fn handle_file_head(
        &self,
        token: &ResolvedApiToken,
        hash_hex: &str,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if !token.capabilities.contains(Capabilities::READ_FILES) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readFiles capability required",
                true,
            )
            .await;
        }
        let Some(hash) = parse_file_hash_hex(hash_hex) else {
            return send_json_error(writer, "400 Bad Request", "invalid sha256 hash", false).await;
        };
        let files = Arc::clone(self.kernel.files());
        let meta = match tokio::task::spawn_blocking(move || files.exists(&hash)).await {
            Ok(Ok(Some(meta))) => meta,
            Ok(Ok(None)) => {
                return send_json_error(writer, "404 Not Found", "file not found", false).await;
            }
            Ok(Err(err)) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    &err.to_string(),
                    true,
                )
                .await;
            }
            Err(_) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "file head task interrupted",
                    true,
                )
                .await;
            }
        };
        let headers = file_headers(&meta, None);
        writer
            .write_stream_headers(
                "200 OK",
                "application/octet-stream",
                Some(meta.raw_size),
                &headers,
                false,
            )
            .await
            .is_ok()
    }

    #[cfg(feature = "files")]
    async fn handle_file_get(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        hash_hex: &str,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if !token.capabilities.contains(Capabilities::READ_FILES) {
            return send_json_error(
                writer,
                "403 Forbidden",
                "readFiles capability required",
                true,
            )
            .await;
        }
        let Some(hash) = parse_file_hash_hex(hash_hex) else {
            return send_json_error(writer, "400 Bad Request", "invalid sha256 hash", false).await;
        };
        let files = Arc::clone(self.kernel.files());
        let reader = match tokio::task::spawn_blocking(move || files.open(&hash)).await {
            Ok(Ok(Some(r))) => r,
            Ok(Ok(None)) => {
                return send_json_error(writer, "404 Not Found", "file not found", false).await;
            }
            Ok(Err(err)) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    &err.to_string(),
                    true,
                )
                .await;
            }
            Err(_) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "file open task interrupted",
                    true,
                )
                .await;
            }
        };
        let meta = reader.meta();
        let range = match head.header("range") {
            None => ByteRange::Full,
            Some(raw) => {
                if let Some(r) = parse_byte_range(raw, meta.raw_size) {
                    r
                } else {
                    let resp = json_error_response(
                        "416 Range Not Satisfiable",
                        "requested range not satisfiable",
                    )
                    .with_header("Content-Range", format!("bytes */{}", meta.raw_size));
                    return writer.write_response(&resp, false).await.is_ok();
                }
            }
        };
        stream_file_range(reader, meta, range, writer).await
    }
}

impl HttpHandler for ApiHandler {
    fn handle<'a, 'b>(
        &'a self,
        head: RequestHead<'a>,
        body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> impl Future<Output = bool> + Send + 'a {
        self.dispatch(head, body, writer)
    }
}

/// Directly appends a [`StoredEvent`] as compact camelCase JSON into `out`.
pub fn write_stored_event_json_into(
    out: &mut Vec<u8>,
    stored: &StoredEvent,
    always_base64: bool,
    parse_json: bool,
) {
    write_stored_event_ref_json_into(out, stored.as_ref(), always_base64, parse_json);
}

/// Directly appends a borrowed [`StoredEventRef`] as compact camelCase JSON into `out`.
pub fn write_stored_event_ref_json_into(
    out: &mut Vec<u8>,
    stored: StoredEventRef<'_>,
    always_base64: bool,
    parse_json: bool,
) {
    out.extend_from_slice(br#"{"sequence":"#);
    write_u64_ascii(out, stored.sequence.get());
    out.extend_from_slice(br#","source":"#);
    write_json_str(out, stored.source.as_ref());
    out.extend_from_slice(br#","stream":"#);
    write_json_str(out, stored.stream.as_ref());
    out.extend_from_slice(br#","kind":"#);
    write_json_str(out, stored.kind.as_ref());
    out.extend_from_slice(br#","version":"#);
    write_u64_ascii(out, u64::from(stored.version));
    if let Some(key) = stored.key {
        out.extend_from_slice(br#","key":"#);
        write_json_str(out, key);
    }
    out.extend_from_slice(br#","at":"#);
    write_i64_ascii(out, stored.at.as_millis());
    out.extend_from_slice(br#","ingestedAt":"#);
    write_i64_ascii(out, stored.ingested_at.as_millis());
    if let Some(origin) = stored.origin {
        out.extend_from_slice(br#","origin":{"node":""#);
        write_hex16(out, origin.node.as_bytes());
        out.extend_from_slice(br#"","sequence":"#);
        write_u64_ascii(out, origin.sequence.get());
        out.push(b'}');
    }
    if let Some(parent) = stored.parent {
        out.extend_from_slice(br#","parent":{"node":""#);
        write_hex16(out, parent.node.as_bytes());
        out.extend_from_slice(br#"","sequence":"#);
        write_u64_ascii(out, parent.sequence.get());
        out.push(b'}');
    }
    if let Some(dedup) = stored.dedup_key {
        out.extend_from_slice(br#","dedupKey":""#);
        write_hex16(out, dedup.as_bytes());
        out.push(b'"');
    }
    let raw = stored.payload;
    let utf8 = std::str::from_utf8(raw).ok();
    if let Some(text) = utf8 {
        out.extend_from_slice(br#","payloadText":"#);
        write_json_str(out, text);
    }
    if always_base64 || utf8.is_none() {
        out.extend_from_slice(br#","payloadBase64":""#);
        write_base64_into(out, raw);
        out.push(b'"');
    }
    if parse_json && utf8.is_some() {
        let ckpt = out.len();
        out.extend_from_slice(br#","payloadJson":"#);
        if !compact_json_into(raw, out) {
            out.truncate(ckpt);
        }
    }
    out.push(b'}');
}

/// Serializes a [`StoredEvent`] as compact JSON directly to `writer`.
pub fn write_stored_event_json<W: io::Write>(
    writer: W,
    stored: &StoredEvent,
    always_base64: bool,
    parse_json: bool,
) -> io::Result<()> {
    write_stored_event_ref_json(writer, stored.as_ref(), always_base64, parse_json)
}

/// Serializes a borrowed [`StoredEventRef`] as compact JSON directly to `writer`.
pub fn write_stored_event_ref_json<W: io::Write>(
    mut writer: W,
    stored: StoredEventRef<'_>,
    always_base64: bool,
    parse_json: bool,
) -> io::Result<()> {
    EVENT_JSON_SCRATCH.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            buf.clear();
            write_stored_event_ref_json_into(&mut buf, stored, always_base64, parse_json);
            let res = writer.write_all(&buf);
            if buf.capacity() > EVENT_JSON_SCRATCH_TRIM_CAP {
                *buf = Vec::new();
            }
            return res;
        }
        let mut buf = Vec::with_capacity(256);
        write_stored_event_ref_json_into(&mut buf, stored, always_base64, parse_json);
        writer.write_all(&buf)
    })
}

fn write_json_str(out: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = s.as_bytes();
    out.reserve(bytes.len() + 2);
    out.push(b'"');
    let mut start = 0usize;
    let mut pos = 0usize;

    while pos + 8 <= bytes.len() {
        if let Ok(chunk) = <[u8; 8]>::try_from(&bytes[pos..pos + 8]) {
            let word = u64::from_le_bytes(chunk);
            let mask = swar_has_ctrl(word)
                | swar_has_byte(word, SWAR_QUOTE)
                | swar_has_byte(word, SWAR_BACKSLASH);
            if mask == 0 {
                pos += 8;
                continue;
            }
            let hit = pos + ((mask.trailing_zeros() as usize) >> 3);
            if hit > start {
                out.extend_from_slice(&bytes[start..hit]);
            }
            write_json_escaped_byte(out, bytes[hit], HEX);
            pos = hit + 1;
            start = pos;
        }
    }

    while pos < bytes.len() {
        let b = bytes[pos];
        if b < 0x20 || b == b'"' || b == b'\\' {
            if pos > start {
                out.extend_from_slice(&bytes[start..pos]);
            }
            write_json_escaped_byte(out, b, HEX);
            pos += 1;
            start = pos;
        } else {
            pos += 1;
        }
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
}

#[inline]
fn write_json_escaped_byte(out: &mut Vec<u8>, b: u8, hex: &[u8; 16]) {
    match b {
        b'"' => out.extend_from_slice(br#"\""#),
        b'\\' => out.extend_from_slice(br"\\"),
        0x08 => out.extend_from_slice(br"\b"),
        0x0c => out.extend_from_slice(br"\f"),
        b'\n' => out.extend_from_slice(br"\n"),
        b'\r' => out.extend_from_slice(br"\r"),
        b'\t' => out.extend_from_slice(br"\t"),
        other => {
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                hex[usize::from(other >> 4)],
                hex[usize::from(other & 0x0f)],
            ]);
        }
    }
}

#[inline]
fn format_u64_ascii(mut n: u64, buf: &mut [u8; 24]) -> &[u8] {
    let mut pos = buf.len();
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
        return &buf[pos..];
    }
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..]
}

#[inline]
fn format_u64_ascii_str(n: u64, buf: &mut [u8; 24]) -> &str {
    std::str::from_utf8(format_u64_ascii(n, buf)).unwrap_or("0")
}

#[inline]
pub(crate) fn write_u64_ascii(out: &mut Vec<u8>, n: u64) {
    let mut buf = [0u8; 24];
    out.extend_from_slice(format_u64_ascii(n, &mut buf));
}

#[inline]
fn write_i64_ascii(out: &mut Vec<u8>, n: i64) {
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    let mut mag = n.unsigned_abs();
    if mag == 0 {
        out.push(b'0');
        return;
    }
    while mag > 0 {
        pos -= 1;
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    if n < 0 {
        pos -= 1;
        buf[pos] = b'-';
    }
    out.extend_from_slice(&buf[pos..]);
}

#[inline]
fn write_hex16(out: &mut Vec<u8>, bytes: &[u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 32];
    for (idx, &b) in bytes.iter().enumerate() {
        buf[idx * 2] = HEX[usize::from(b >> 4)];
        buf[idx * 2 + 1] = HEX[usize::from(b & 0x0f)];
    }
    out.extend_from_slice(&buf);
}

fn write_base64_into(out: &mut Vec<u8>, input: &[u8]) {
    if input.is_empty() {
        return;
    }
    out.reserve(input.len().div_ceil(3) * 4);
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
}

fn write_latest_trailer(out: &mut Vec<u8>, last_cursor: Option<(i64, u64)>) {
    match last_cursor {
        Some((at, sequence)) => {
            out.extend_from_slice(br#"],"nextCursor":{"at":"#);
            write_i64_ascii(out, at);
            out.extend_from_slice(br#","sequence":"#);
            write_u64_ascii(out, sequence);
            out.extend_from_slice(b"}}");
        }
        None => {
            out.extend_from_slice(br#"],"nextCursor":null}"#);
        }
    }
}

#[cfg(feature = "mesh")]
pub(super) fn append_scatter_partial_fields(
    out: &mut Vec<u8>,
    partial: bool,
    failed_shards: &[ShardFailure],
) {
    if !partial {
        return;
    }
    out.extend_from_slice(br#","partial":true,"failedShards":["#);
    for (idx, fail) in failed_shards.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"shardId":"#);
        write_u64_ascii(out, u64::from(fail.shard_id));
        out.extend_from_slice(br#","message":"#);
        write_json_str(out, &fail.message);
        out.push(b'}');
    }
    out.push(b']');
}

#[cfg(feature = "mesh")]
pub(super) fn map_scatter_error(err: &ScatterError) -> (&'static str, String) {
    match err {
        ScatterError::Filter(fe) => match fe {
            kernel::FilterError::TimedOut { .. } => ("408 Request Timeout", fe.to_string()),
            kernel::FilterError::BudgetExceeded { .. }
            | kernel::FilterError::FinalKeyLimitExceeded { .. } => {
                ("422 Unprocessable Entity", fe.to_string())
            }
            _ => ("400 Bad Request", fe.to_string()),
        },
        ScatterError::Aggregate(ae) => ("400 Bad Request", ae.to_string()),
        ScatterError::ShardFailed { .. } => ("503 Service Unavailable", err.to_string()),
        _ => ("500 Internal Server Error", err.to_string()),
    }
}

#[cfg(feature = "mesh")]
pub(super) fn encode_scattered_events_body(
    outcome: &ScatterOutcome<Vec<StoredEvent>>,
    format_ndjson: bool,
    raw_b64: bool,
    parse_json: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(outcome.data.len().saturating_mul(256).max(64));
    if format_ndjson {
        for ev in &outcome.data {
            write_stored_event_ref_json_into(&mut out, ev.as_ref(), raw_b64, parse_json);
            out.push(b'\n');
        }
        return out;
    }
    out.extend_from_slice(br#"{"events":["#);
    for (idx, ev) in outcome.data.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        write_stored_event_ref_json_into(&mut out, ev.as_ref(), raw_b64, parse_json);
    }
    out.push(b']');
    append_scatter_partial_fields(&mut out, outcome.partial, &outcome.failed_shards);
    out.push(b'}');
    out
}

#[cfg(feature = "mesh")]
async fn send_scattered_streams(
    scatter: &ScatterClient,
    token: &ResolvedApiToken,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let outcome = match scatter.streams().await {
        Ok(res) => res,
        Err(err) => {
            let (status, msg) = map_scatter_error(&err);
            return send_json_error(writer, status, &msg, false).await;
        }
    };
    let mut out = Vec::with_capacity(64 + outcome.data.len().saturating_mul(48));
    out.extend_from_slice(br#"{"streams":["#);
    let mut first = true;
    for sid in &outcome.data {
        if !token_allows_source(token, &sid.source) {
            continue;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        out.extend_from_slice(br#"{"source":"#);
        write_json_str(&mut out, sid.source.as_ref());
        out.extend_from_slice(br#","stream":"#);
        write_json_str(&mut out, sid.stream.as_ref());
        out.push(b'}');
    }
    out.push(b']');
    append_scatter_partial_fields(&mut out, outcome.partial, &outcome.failed_shards);
    out.push(b'}');
    writer
        .write_response_parts(
            "200 OK",
            "application/json; charset=utf-8",
            &[],
            &out,
            false,
        )
        .await
        .is_ok()
}

#[cfg(feature = "mesh")]
fn format_failed_shards_csv(failed_shards: &[ShardFailure]) -> String {
    let mut out = String::new();
    for (idx, fail) in failed_shards.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{}", fail.shard_id));
    }
    out
}

#[cfg(feature = "mesh")]
pub(super) async fn write_scattered_events_response(
    outcome: &ScatterOutcome<Vec<StoredEvent>>,
    format_ndjson: bool,
    raw_b64: bool,
    parse_json: bool,
    started: Instant,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let body = encode_scattered_events_body(outcome, format_ndjson, raw_b64, parse_json);
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let mut ns_buf = [0u8; 24];
    let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
    let content_type = if format_ndjson {
        "application/x-ndjson; charset=utf-8"
    } else {
        "application/json; charset=utf-8"
    };
    if format_ndjson && outcome.partial {
        let failed_csv = format_failed_shards_csv(&outcome.failed_shards);
        return writer
            .write_response_parts(
                "200 OK",
                content_type,
                &[
                    ("X-Enola-Query-Ns", ns_str),
                    ("X-Enola-Partial", "true"),
                    ("X-Enola-Failed-Shards", failed_csv.as_str()),
                ],
                &body,
                false,
            )
            .await
            .is_ok();
    }
    writer
        .write_response_parts(
            "200 OK",
            content_type,
            &[("X-Enola-Query-Ns", ns_str)],
            &body,
            false,
        )
        .await
        .is_ok()
}

#[cfg(feature = "mesh")]
async fn send_scattered_flat_query(
    scatter: &ScatterClient,
    query: &Query,
    token: &ResolvedApiToken,
    format_ndjson: bool,
    raw_b64: bool,
    parse_json: bool,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let started = Instant::now();
    let fq = kernel::FilterQuery {
        filter: kernel::FilterExpr::from_query(query),
        view: kernel::BiTemporalView::default(),
        limit: query.limit,
        budget: kernel::QueryBudget::default(),
        allowed_sources: token.allowed_sources.clone(),
    };
    let outcome = match scatter.query_ordered(&fq, QuerySortOrder::AtDesc).await {
        Ok(res) => res,
        Err(err) => {
            let (status, msg) = map_scatter_error(&err);
            return send_json_error(writer, status, &msg, false).await;
        }
    };
    write_scattered_events_response(
        &outcome,
        format_ndjson,
        raw_b64,
        parse_json,
        started,
        writer,
    )
    .await
}

#[cfg(feature = "mesh")]
async fn send_scattered_latest(
    scatter: &ScatterClient,
    sid: &StreamId,
    before: Option<Cursor>,
    limit: NonZeroUsize,
    raw_b64: bool,
    parse_json: bool,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let started = Instant::now();
    let outcome = match scatter.latest(sid, before, limit).await {
        Ok(res) => res,
        Err(err) => {
            let (status, msg) = map_scatter_error(&err);
            return send_json_error(writer, status, &msg, false).await;
        }
    };
    let mut out = Vec::with_capacity(outcome.data.len().saturating_mul(256).max(64));
    out.extend_from_slice(br#"{"events":["#);
    let mut last_cursor = None;
    for (idx, ev) in outcome.data.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        write_stored_event_ref_json_into(&mut out, ev.as_ref(), raw_b64, parse_json);
        last_cursor = Some((ev.event.at.as_millis(), ev.sequence.get()));
    }
    match last_cursor {
        Some((at, sequence)) => {
            out.extend_from_slice(br#"],"nextCursor":{"at":"#);
            write_i64_ascii(&mut out, at);
            out.extend_from_slice(br#","sequence":"#);
            write_u64_ascii(&mut out, sequence);
            out.push(b'}');
        }
        None => {
            out.extend_from_slice(br#"],"nextCursor":null"#);
        }
    }
    append_scatter_partial_fields(&mut out, outcome.partial, &outcome.failed_shards);
    out.push(b'}');
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let mut ns_buf = [0u8; 24];
    let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
    writer
        .write_response_parts(
            "200 OK",
            "application/json; charset=utf-8",
            &[("X-Enola-Query-Ns", ns_str)],
            &out,
            false,
        )
        .await
        .is_ok()
}

#[cfg(feature = "mesh")]
async fn send_scattered_find(
    scatter: &ScatterClient,
    sid: &StreamId,
    key: &Key,
    raw_b64: bool,
    parse_json: bool,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let started = Instant::now();
    let outcome = match scatter.find(sid, key).await {
        Ok(res) => res,
        Err(err) => {
            let (status, msg) = map_scatter_error(&err);
            return send_json_error(writer, status, &msg, false).await;
        }
    };
    let body = encode_scattered_events_body(&outcome, false, raw_b64, parse_json);
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let mut ns_buf = [0u8; 24];
    let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
    writer
        .write_response_parts(
            "200 OK",
            "application/json; charset=utf-8",
            &[("X-Enola-Query-Ns", ns_str)],
            &body,
            false,
        )
        .await
        .is_ok()
}

fn deserialize_cow<'de, D>(deserializer: D) -> Result<Cow<'de, str>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct CowVisitor;

    impl<'de> serde::de::Visitor<'de> for CowVisitor {
        type Value = Cow<'de, str>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a string")
        }

        fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Cow::Borrowed(v))
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Cow::Owned(v.to_owned()))
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Cow::Owned(v))
        }
    }

    deserializer.deserialize_str(CowVisitor)
}

fn deserialize_opt_cow<'de, D>(deserializer: D) -> Result<Option<Cow<'de, str>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptCowVisitor;

    impl<'de> serde::de::Visitor<'de> for OptCowVisitor {
        type Value = Option<Cow<'de, str>>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an optional string")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserialize_cow(deserializer).map(Some)
        }
    }

    deserializer.deserialize_option(OptCowVisitor)
}

fn parse_at_raw(raw: Option<&serde_json::value::RawValue>) -> Result<Timestamp, String> {
    let Some(val) = raw else {
        return Ok(Timestamp::now());
    };
    let s = val.get().trim();
    if s.starts_with('"') {
        let BorrowedJsonStr(text) = serde_json::from_str(s).map_err(|e| e.to_string())?;
        return parse_timestamp_str(text.as_ref());
    }
    if s.starts_with('-') || s.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        let ms = s
            .parse::<i64>()
            .map_err(|_| "timestamp number must be a signed 64-bit integer".to_owned())?;
        return Ok(Timestamp::from_millis(ms));
    }
    Err("at must be epoch milliseconds or RFC 3339 string".to_owned())
}

fn parse_payload_raw<'a>(
    payload: Option<&'a serde_json::value::RawValue>,
    payload_base64: Option<Cow<'a, str>>,
) -> Result<PayloadBytes<'a>, String> {
    match (payload, payload_base64) {
        (Some(_), Some(_)) => Err("payload and payloadBase64 are mutually exclusive".to_owned()),
        (Some(raw), None) => {
            let text = raw.get();
            if text.starts_with('"') {
                let BorrowedJsonStr(decoded) =
                    serde_json::from_str(text).map_err(|e| e.to_string())?;
                Ok(match decoded {
                    Cow::Borrowed(s) => PayloadBytes::Borrowed(s.as_bytes()),
                    Cow::Owned(s) => PayloadBytes::Owned(s.into_bytes()),
                })
            } else {
                Ok(PayloadBytes::Borrowed(text.as_bytes()))
            }
        }
        (None, Some(b64)) => decode_base64(b64.as_ref())
            .map(PayloadBytes::Owned)
            .map_err(str::to_owned),
        (None, None) => Ok(PayloadBytes::Borrowed(&[])),
    }
}

pub fn parse_timestamp_str(raw: &str) -> Result<Timestamp, String> {
    let trimmed = raw.trim();
    if let Ok(ms) = trimmed.parse::<i64>() {
        return Ok(Timestamp::from_millis(ms));
    }
    parse_rfc3339_millis(trimmed).map(Timestamp::from_millis)
}

#[cfg(feature = "files")]
pub fn parse_media_hint(raw: &str) -> Result<MediaHint, String> {
    match raw.to_ascii_lowercase().as_str() {
        "auto" => Ok(MediaHint::Auto),
        "photo" => Ok(MediaHint::Photo),
        "video" => Ok(MediaHint::Video),
        "audio" => Ok(MediaHint::Audio),
        "document" => Ok(MediaHint::Document),
        "raw" => Ok(MediaHint::Raw),
        other => Err(format!("unknown media hint {other:?}")),
    }
}

pub fn parse_ingress_lane(raw: &str) -> Result<IngressLane, String> {
    match raw.to_ascii_lowercase().as_str() {
        "live" => Ok(IngressLane::Live),
        "backfill" => Ok(IngressLane::Backfill),
        other => Err(format!("unknown lane {other:?}; expected live or backfill")),
    }
}

pub fn encode_base64(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    write_base64_into(&mut out, input);
    String::from_utf8(out).unwrap_or_default()
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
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
        let a = decode_b64_char(chunk[0]).ok_or("invalid base64 character")?;
        let b = decode_b64_char(chunk[1]).ok_or("invalid base64 character")?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err("invalid base64 padding");
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = decode_b64_char(chunk[2]).ok_or("invalid base64 character")?;
            if chunk[3] == b'=' {
                if !is_last || (c & 0x03) != 0 {
                    return Err("invalid base64 padding");
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d = decode_b64_char(chunk[3]).ok_or("invalid base64 character")?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn match_route(path: &str) -> Route<'_> {
    if path == "/healthz" {
        return Route::Healthz;
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let mut segs = [""; 6];
    let mut count = 0usize;
    for part in trimmed.split('/') {
        if count == segs.len() {
            return Route::NotFound;
        }
        segs[count] = part;
        count += 1;
    }
    match &segs[..count] {
        ["v1", "status"] => Route::Status,
        ["v1", "stream"] => Route::Stream,
        ["v1", "events"] => Route::Events,
        ["v1", "events", "search"] => Route::EventsSearch,
        ["v1", "events", "aggregate"] => Route::EventsAggregate,
        ["v1", "lineage", origin] if !origin.is_empty() => Route::Lineage { origin },
        ["v1", "streams"] => Route::Streams,
        ["v1", "streams", source, stream, "latest"] if !source.is_empty() && !stream.is_empty() => {
            Route::StreamLatest { source, stream }
        }
        ["v1", "streams", source, stream, "keys", key]
            if !source.is_empty() && !stream.is_empty() && !key.is_empty() =>
        {
            Route::StreamKey {
                source,
                stream,
                key,
            }
        }
        ["v1", "files"] => Route::FilesUpload,
        #[cfg(feature = "files")]
        ["v1", "files", hash] if !hash.is_empty() => Route::FileByHash { hash },
        #[cfg(not(feature = "files"))]
        ["v1", "files", hash] if !hash.is_empty() => Route::FileByHash,
        _ => Route::NotFound,
    }
}

pub(crate) fn token_allows_source(token: &ResolvedApiToken, source: &InstanceName) -> bool {
    token
        .allowed_sources
        .as_ref()
        .is_none_or(|allowed| allowed.contains(source))
}

fn parse_ingest_params(
    head: &RequestHead<'_>,
) -> Result<(IngestDefaults, IngressLane, bool, bool), String> {
    let source = head
        .query_param("source")
        .map(|s| InstanceName::try_from(s).map_err(|e| e.to_string()))
        .transpose()?;
    let stream = head
        .query_param("defaultStream")
        .map(|s| Stream::try_from(s).map_err(|e| e.to_string()))
        .transpose()?;
    let kind = head
        .query_param("defaultKind")
        .map(|k| Kind::try_from(k).map_err(|e| e.to_string()))
        .transpose()?;
    let version = match head.query_param("defaultVersion") {
        None => 1,
        Some(raw) => raw
            .parse::<u16>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| "defaultVersion must be an integer >= 1".to_owned())?,
    };
    let lane = match head.query_param("lane") {
        None => IngressLane::Live,
        Some(raw) => parse_ingress_lane(raw)?,
    };
    let atomic = query_bool(head, "atomic");
    let ct = head
        .header("content-type")
        .and_then(|v| v.split(';').next())
        .map_or("application/json", str::trim);
    let is_ndjson = head
        .query_param("format")
        .is_some_and(|f| f.eq_ignore_ascii_case("ndjson") || f.eq_ignore_ascii_case("jsonl"))
        || ct.eq_ignore_ascii_case("application/x-ndjson")
        || ct.eq_ignore_ascii_case("application/jsonl");
    Ok((
        IngestDefaults {
            source,
            stream,
            kind,
            version,
        },
        lane,
        atomic,
        is_ndjson,
    ))
}

fn parse_atomic_records(raw: &[u8], is_ndjson: bool) -> Result<Vec<IngestRecordRef<'_>>, String> {
    if is_ndjson {
        let mut out = Vec::new();
        for (idx, line) in raw.split(|&b| b == b'\n').enumerate() {
            let trimmed = strip_cr(line);
            if is_blank_ascii(trimmed) {
                continue;
            }
            let rec: IngestRecordRef<'_> = serde_json::from_slice(trimmed)
                .map_err(|err| format!("line {}: {err}", idx + 1))?;
            out.push(rec);
        }
        return Ok(out);
    }
    let first = raw
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    if first == Some(b'[') {
        serde_json::from_slice::<Vec<IngestRecordRef<'_>>>(raw).map_err(|e| e.to_string())
    } else {
        let one = serde_json::from_slice::<IngestRecordRef<'_>>(raw).map_err(|e| e.to_string())?;
        Ok(vec![one])
    }
}

fn scan_ndjson_chunk(
    chunk: &[u8],
    pending_line: &mut Vec<u8>,
    line_no: &mut usize,
    batch_last_line: &mut usize,
    defaults: &IngestDefaults,
    token: &ResolvedApiToken,
    builder: &mut IngestBatchBuilder,
) -> ChunkScanAction {
    let mut pos = 0usize;
    while pos < chunk.len() {
        let Some(rel) = chunk[pos..].iter().position(|&b| b == b'\n') else {
            let rem = &chunk[pos..];
            if pending_line.len().saturating_add(rem.len()) > MAX_NDJSON_LINE_BYTES {
                pending_line.clear();
                return ChunkScanAction::Error {
                    consumed: chunk.len(),
                    status: "413 Payload Too Large",
                    message: "ndjson line exceeds maximum size".to_owned(),
                    failed_line: *line_no + 1,
                };
            }
            pending_line.extend_from_slice(rem);
            return ChunkScanAction::Consumed(chunk.len());
        };
        let seg = &chunk[pos..pos + rel];
        pos += rel + 1;
        *line_no += 1;
        let too_long = if pending_line.is_empty() {
            seg.len() > MAX_NDJSON_LINE_BYTES
        } else {
            pending_line.len().saturating_add(seg.len()) > MAX_NDJSON_LINE_BYTES
        };
        if too_long {
            pending_line.clear();
            return ChunkScanAction::Error {
                consumed: pos,
                status: "413 Payload Too Large",
                message: "ndjson line exceeds maximum size".to_owned(),
                failed_line: *line_no,
            };
        }
        let step = if pending_line.is_empty() {
            let line_bytes = strip_cr(seg);
            if is_blank_ascii(line_bytes) {
                Ok(None)
            } else {
                parse_and_push_ndjson_line(
                    line_bytes,
                    *line_no,
                    defaults,
                    token,
                    builder,
                    batch_last_line,
                )
            }
        } else {
            pending_line.extend_from_slice(seg);
            let res = {
                let line_bytes = strip_cr(pending_line);
                if is_blank_ascii(line_bytes) {
                    Ok(None)
                } else {
                    parse_and_push_ndjson_line(
                        line_bytes,
                        *line_no,
                        defaults,
                        token,
                        builder,
                        batch_last_line,
                    )
                }
            };
            pending_line.clear();
            res
        };
        match step {
            Ok(Some(batch)) => {
                return ChunkScanAction::SubmitBatch {
                    consumed: pos,
                    batch,
                };
            }
            Ok(None) => {}
            Err((status, message)) => {
                return ChunkScanAction::Error {
                    consumed: pos,
                    status,
                    message,
                    failed_line: *line_no,
                };
            }
        }
    }
    ChunkScanAction::Consumed(pos)
}

fn parse_and_push_ndjson_line(
    raw_line: &[u8],
    line_no: usize,
    defaults: &IngestDefaults,
    token: &ResolvedApiToken,
    builder: &mut IngestBatchBuilder,
    batch_last_line: &mut usize,
) -> Result<Option<FlushedBatch>, (&'static str, String)> {
    let rec = serde_json::from_slice::<IngestRecordRef<'_>>(raw_line)
        .map_err(|err| ("400 Bad Request", err.to_string()))?;
    let prepared = builder
        .prepare_record(rec, defaults)
        .map_err(|err| ("400 Bad Request", err))?;
    if !token_allows_source(token, &prepared.source) {
        return Err((
            "403 Forbidden",
            format!(
                "token is not allowed to write to source {}",
                prepared.source
            ),
        ));
    }
    let flushed = if builder.should_flush(
        &prepared.source,
        prepared.est_bytes(),
        NDJSON_BATCH_EVENTS,
        NDJSON_BATCH_BYTES,
    ) {
        let last_line = *batch_last_line;
        builder.take_batch().map(|(source, drafts)| FlushedBatch {
            source,
            drafts,
            last_line,
        })
    } else {
        None
    };
    builder.push_prepared(prepared);
    *batch_last_line = line_no;
    Ok(flushed)
}

struct NdjsonPipeline<'a> {
    kernel: &'a KernelClient,
    lane: IngressLane,
    builder: IngestBatchBuilder,
    in_flight: VecDeque<InFlightCommit>,
    accepted: u64,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    batch_last_line: usize,
}

impl<'a> NdjsonPipeline<'a> {
    fn new(kernel: &'a KernelClient, lane: IngressLane) -> Self {
        Self {
            kernel,
            lane,
            builder: IngestBatchBuilder::new(NDJSON_BATCH_EVENTS),
            in_flight: VecDeque::with_capacity(NDJSON_COMMIT_PIPELINE),
            accepted: 0,
            first_seq: None,
            last_seq: None,
            batch_last_line: 0,
        }
    }

    async fn drain_one(&mut self) -> Result<(), (usize, String)> {
        let Some(commit) = self.in_flight.pop_front() else {
            return Ok(());
        };
        match commit.receipt.await {
            Ok(first) => {
                apply_commit_stats(
                    (commit.count, Some(first)),
                    &mut self.accepted,
                    &mut self.first_seq,
                    &mut self.last_seq,
                );
                Ok(())
            }
            Err(_) => Err((commit.last_line, "journal closed during ingest".to_owned())),
        }
    }

    async fn drain_all(&mut self) -> Result<(), (usize, String)> {
        while !self.in_flight.is_empty() {
            self.drain_one().await?;
        }
        Ok(())
    }

    async fn submit(&mut self, batch: FlushedBatch) -> Result<(), (usize, String)> {
        while self.in_flight.len() >= NDJSON_COMMIT_PIPELINE {
            self.drain_one().await?;
        }
        let count = batch.drafts.len() as u64;
        match self
            .kernel
            .ingest_drafts_submit(batch.source, batch.drafts, self.lane)
            .await
        {
            Ok(Some(receipt)) => {
                self.in_flight.push_back(InFlightCommit {
                    last_line: batch.last_line,
                    count,
                    receipt,
                });
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) => {
                self.drain_all().await?;
                Err((batch.last_line, err.to_string()))
            }
        }
    }

    async fn flush_before_error(&mut self) -> Result<(), (usize, String)> {
        if let Some((source, drafts)) = self.builder.take_batch() {
            self.submit(FlushedBatch {
                source,
                drafts,
                last_line: self.batch_last_line,
            })
            .await?;
        }
        self.drain_all().await
    }

    async fn finish(&mut self) -> Result<IngestSummary, (usize, String)> {
        self.flush_before_error().await?;
        Ok(IngestSummary {
            accepted: self.accepted,
            first_sequence: self.first_seq,
            last_sequence: self.last_seq,
        })
    }

    async fn send_partial_error(
        &self,
        writer: &mut HttpWriter<'_>,
        status: &'static str,
        message: String,
        failed_line: usize,
    ) -> bool {
        send_partial_error(
            writer,
            status,
            message,
            failed_line,
            self.accepted,
            self.first_seq,
            self.last_seq,
        )
        .await
    }

    async fn flush_and_send_error(
        &mut self,
        writer: &mut HttpWriter<'_>,
        status: &'static str,
        message: String,
        failed_line: usize,
    ) -> bool {
        if let Err((prior_line, prior_msg)) = self.flush_before_error().await {
            return self
                .send_partial_error(writer, "500 Internal Server Error", prior_msg, prior_line)
                .await;
        }
        self.send_partial_error(writer, status, message, failed_line)
            .await
    }
}

async fn flush_single_run(
    kernel: &KernelClient,
    source: InstanceName,
    drafts: Vec<Draft>,
    lane: IngressLane,
) -> Result<(u64, Option<Sequence>), String> {
    let count = drafts.len() as u64;
    let first = kernel
        .ingest_drafts(source, drafts, lane)
        .await
        .map_err(|err| err.to_string())?;
    Ok((count, first))
}

fn apply_commit_stats(
    (count, first): (u64, Option<Sequence>),
    accepted: &mut u64,
    first_seq: &mut Option<u64>,
    last_seq: &mut Option<u64>,
) {
    if count == 0 {
        return;
    }
    *accepted = accepted.saturating_add(count);
    if let Some(seq) = first {
        if first_seq.is_none() {
            *first_seq = Some(seq.get());
        }
        *last_seq = Some(seq.plus(count.saturating_sub(1)).get());
    }
}

async fn commit_prepared_runs(
    kernel: &KernelClient,
    prepared: Vec<(InstanceName, Draft)>,
    lane: IngressLane,
) -> Result<IngestSummary, String> {
    let mut accepted = 0u64;
    let mut first_seq: Option<u64> = None;
    let mut last_seq: Option<u64> = None;
    let mut cur_source: Option<InstanceName> = None;
    let mut cur_batch: Vec<Draft> = Vec::new();

    for (src, draft) in prepared {
        if cur_source.as_ref().is_some_and(|prev| prev != &src)
            && let Some(prev_src) = cur_source.take()
        {
            let stats =
                flush_single_run(kernel, prev_src, std::mem::take(&mut cur_batch), lane).await?;
            apply_commit_stats(stats, &mut accepted, &mut first_seq, &mut last_seq);
        }
        cur_source = Some(src);
        cur_batch.push(draft);
    }
    if let Some(prev_src) = cur_source
        && !cur_batch.is_empty()
    {
        let stats = flush_single_run(kernel, prev_src, cur_batch, lane).await?;
        apply_commit_stats(stats, &mut accepted, &mut first_seq, &mut last_seq);
    }
    Ok(IngestSummary {
        accepted,
        first_sequence: first_seq,
        last_sequence: last_seq,
    })
}

fn parse_query_params(head: &RequestHead<'_>) -> Result<(Query, bool, bool, bool), String> {
    let source = head
        .query_param("source")
        .map(|s| InstanceName::try_from(s).map_err(|e| e.to_string()))
        .transpose()?;
    let stream = match head.query_param("stream") {
        None => None,
        Some(stream_raw) => {
            let src = source
                .clone()
                .ok_or_else(|| "source query parameter is required with stream".to_owned())?;
            let st = Stream::try_from(stream_raw).map_err(|e| e.to_string())?;
            Some(StreamId {
                source: src,
                stream: st,
            })
        }
    };
    let kind = head
        .query_param("kind")
        .map(|k| Kind::try_from(k).map_err(|e| e.to_string()))
        .transpose()?;
    let sender = head
        .query_param("sender")
        .map(|s| s.parse::<i64>().map_err(|_| "invalid sender id".to_owned()))
        .transpose()?;
    let text = head.query_param("text").map(str::to_owned);
    let since = head
        .query_param("since")
        .map(parse_timestamp_str)
        .transpose()?;
    let until = head
        .query_param("until")
        .map(parse_timestamp_str)
        .transpose()?;
    let ingested_since = head
        .query_param("ingestedSince")
        .map(parse_timestamp_str)
        .transpose()?;
    let ingested_until = head
        .query_param("ingestedUntil")
        .map(parse_timestamp_str)
        .transpose()?;
    let parent = head
        .query_param("parent")
        .map(parse_origin_str)
        .transpose()?;
    let limit = match head.query_param("limit") {
        None => DEFAULT_QUERY_LIMIT,
        Some(raw) => {
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| "invalid limit parameter".to_owned())?;
            if parsed == 0 {
                DEFAULT_QUERY_LIMIT
            } else {
                parsed.min(MAX_HTTP_QUERY_LIMIT)
            }
        }
    };
    let format_ndjson = head
        .query_param("format")
        .is_some_and(|f| f.eq_ignore_ascii_case("ndjson") || f.eq_ignore_ascii_case("jsonl"));
    let raw_b64 = query_bool(head, "raw");
    let parse_json = query_bool(head, "jsonPayload");
    Ok((
        Query {
            source,
            stream,
            kind,
            sender,
            text,
            since,
            until,
            ingested_since,
            ingested_until,
            parent,
            limit,
        },
        format_ndjson,
        raw_b64,
        parse_json,
    ))
}

fn parse_latest_params(
    head: &RequestHead<'_>,
) -> Result<(Option<Cursor>, NonZeroUsize, bool, bool), String> {
    let before = match (head.query_param("beforeAt"), head.query_param("beforeSeq")) {
        (None, None) => None,
        (Some(at_raw), Some(seq_raw)) => {
            let at = parse_timestamp_str(at_raw)?;
            let seq = seq_raw
                .parse::<u64>()
                .ok()
                .and_then(NonZeroU64::new)
                .map(Sequence::new)
                .ok_or_else(|| "beforeSeq must be >= 1".to_owned())?;
            Some(Cursor { at, sequence: seq })
        }
        _ => return Err("beforeAt and beforeSeq must both be specified".to_owned()),
    };
    let limit_raw = match head.query_param("limit") {
        None => DEFAULT_LATEST_LIMIT,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| "invalid limit parameter".to_owned())?
            .clamp(1, MAX_HTTP_QUERY_LIMIT),
    };
    let limit = NonZeroUsize::new(limit_raw).ok_or_else(|| "limit must be >= 1".to_owned())?;
    Ok((
        before,
        limit,
        query_bool(head, "raw"),
        query_bool(head, "jsonPayload"),
    ))
}

#[cfg(feature = "files")]
fn file_headers(
    meta: &kernel::FileMeta,
    content_range: Option<String>,
) -> Vec<(&'static str, String)> {
    let hash_str = meta.hash.to_string();
    let mut headers = vec![
        ("X-Content-Type-Options", "nosniff".to_owned()),
        (
            "Content-Disposition",
            format!("attachment; filename=\"{hash_str}\""),
        ),
        (
            "Cache-Control",
            "public, max-age=31536000, immutable".to_owned(),
        ),
        ("Accept-Ranges", "bytes".to_owned()),
        ("ETag", format!("\"{hash_str}\"")),
        ("X-Enola-Packed-Size", meta.packed_size.to_string()),
        ("X-Enola-Codec-Id", meta.codec.0.to_string()),
        ("X-Enola-Exact", meta.is_exact.to_string()),
    ];
    if let Some(range) = content_range {
        headers.push(("Content-Range", range));
    }
    headers
}

#[cfg(feature = "files")]
fn parse_byte_range(header: &str, total: u64) -> Option<ByteRange> {
    if total == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        let take = suffix.min(total);
        return Some(ByteRange::Partial {
            start: total - take,
            end: total - 1,
        });
    }
    let start = start_s.parse::<u64>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some(ByteRange::Partial { start, end })
}

pub(crate) fn query_bool(head: &RequestHead<'_>, key: &str) -> bool {
    head.query_param(key)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

pub(crate) fn json_error_response(status: &'static str, message: &str) -> HttpResponse {
    let body = serde_json::to_vec(&ErrorJson { error: message })
        .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    HttpResponse::json(status, body)
}

async fn send_json_ok<T: Serialize>(writer: &mut HttpWriter<'_>, value: &T) -> bool {
    let Ok(body) = serde_json::to_vec(value) else {
        return send_json_error(
            writer,
            "500 Internal Server Error",
            "failed to encode json response",
            true,
        )
        .await;
    };
    writer
        .write_response(&HttpResponse::json("200 OK", body), false)
        .await
        .is_ok()
}

pub(crate) async fn send_json_error(
    writer: &mut HttpWriter<'_>,
    status: &'static str,
    message: &str,
    force_close: bool,
) -> bool {
    let resp = json_error_response(status, message);
    writer.write_response(&resp, force_close).await.is_ok() && !force_close
}

async fn send_partial_error(
    writer: &mut HttpWriter<'_>,
    status: &'static str,
    error: String,
    failed_line: usize,
    accepted: u64,
    first_sequence: Option<u64>,
    last_sequence: Option<u64>,
) -> bool {
    let payload = PartialIngestError {
        error,
        failed_line,
        accepted,
        first_sequence,
        last_sequence,
    };
    let body =
        serde_json::to_vec(&payload).unwrap_or_else(|_| b"{\"error\":\"ingest failed\"}".to_vec());
    let _ = writer
        .write_response(&HttpResponse::json(status, body), true)
        .await;
    false
}

async fn send_body_error(writer: &mut HttpWriter<'_>, err: &BodyError) -> bool {
    let status = match err {
        BodyError::TooLarge => "413 Payload Too Large",
        BodyError::Timeout => "408 Request Timeout",
        BodyError::MalformedChunked | BodyError::UnexpectedEof | BodyError::Io(_) => {
            "400 Bad Request"
        }
    };
    send_json_error(writer, status, &err.to_string(), true).await
}

fn apply_source_scope(query: &mut Query, token: &ResolvedApiToken) -> Option<Vec<InstanceName>> {
    if query.source.is_some() || query.stream.is_some() {
        return None;
    }
    let allowed = token.allowed_sources.as_ref()?;
    if allowed.len() == 1 {
        query.source = Some(allowed[0].clone());
        return None;
    }
    Some(allowed.clone())
}

fn encode_query_json_blocking(
    reader: &dyn kernel::JournalReader,
    query: &Query,
    allowed_filter: Option<&[InstanceName]>,
    target_limit: usize,
    raw_b64: bool,
    parse_json: bool,
    mut out: Vec<u8>,
) -> Result<(Vec<u8>, u64), kernel::StorageError> {
    let mut count = 0usize;
    let started = Instant::now();
    reader.visit_query(query, &mut |stored| {
        if let Some(allowed) = allowed_filter
            && !allowed.contains(stored.source)
        {
            return true;
        }
        if count > 0 {
            out.push(b',');
        }
        write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
        count += 1;
        count < target_limit
    })?;
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    out.extend_from_slice(b"]}");
    Ok((out, query_ns))
}

fn encode_latest_json_blocking(
    reader: &dyn kernel::JournalReader,
    sid: &StreamId,
    before: Option<kernel::Cursor>,
    limit: NonZeroUsize,
    raw_b64: bool,
    parse_json: bool,
    mut out: Vec<u8>,
) -> Result<(Vec<u8>, u64), kernel::StorageError> {
    let mut count = 0usize;
    let mut last_cursor: Option<(i64, u64)> = None;
    let started = Instant::now();
    reader.visit_latest(sid, before, limit, &mut |stored| {
        if count > 0 {
            out.push(b',');
        }
        write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
        last_cursor = Some((stored.at.as_millis(), stored.sequence.get()));
        count += 1;
        true
    })?;
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    write_latest_trailer(&mut out, last_cursor);
    Ok((out, query_ns))
}

fn encode_find_json_blocking(
    reader: &dyn kernel::JournalReader,
    sid: &StreamId,
    key: &Key,
    raw_b64: bool,
    parse_json: bool,
    mut out: Vec<u8>,
) -> Result<(Vec<u8>, u64), kernel::StorageError> {
    let mut count = 0usize;
    let started = Instant::now();
    reader.visit_find(sid, key, &mut |stored| {
        if count > 0 {
            out.push(b',');
        }
        write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
        count += 1;
        true
    })?;
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    out.extend_from_slice(b"]}");
    Ok((out, query_ns))
}

fn take_query_buf(free_rx: &mut mpsc::Receiver<Vec<u8>>, allocated: &mut usize) -> Option<Vec<u8>> {
    if let Ok(reused) = free_rx.try_recv() {
        return Some(reused);
    }
    if *allocated <= QUERY_PIPE_BUFFERS {
        *allocated += 1;
        return Some(Vec::with_capacity(STREAM_CHUNK_FLUSH_BYTES + 4_096));
    }
    free_rx.blocking_recv()
}

fn prepare_query_chunk_buf(buf: &mut Vec<u8>) {
    buf.clear();
    buf.resize(CHUNK_PREFIX_RESERVE, 0);
}

fn frame_query_chunk_buf(buf: &mut Vec<u8>) -> Option<usize> {
    let body_len = buf.len().saturating_sub(CHUNK_PREFIX_RESERVE);
    if body_len == 0 {
        return None;
    }
    let mut hdr_arr = [0u8; 20];
    let hdr = format_chunk_header(body_len, &mut hdr_arr);
    let start = CHUNK_PREFIX_RESERVE - hdr.len();
    buf[start..CHUNK_PREFIX_RESERVE].copy_from_slice(hdr);
    buf.extend_from_slice(b"\r\n");
    Some(start)
}

#[allow(clippy::too_many_arguments)]
fn pump_ndjson_query_blocking(
    reader: &dyn kernel::JournalReader,
    query: &Query,
    allowed_filter: Option<&[InstanceName]>,
    target_limit: usize,
    raw_b64: bool,
    parse_json: bool,
    data_tx: &mpsc::Sender<Result<(Vec<u8>, usize), String>>,
    free_rx: &mut mpsc::Receiver<Vec<u8>>,
) {
    let mut allocated = 0usize;
    let Some(mut cur_buf) = take_query_buf(free_rx, &mut allocated) else {
        return;
    };
    prepare_query_chunk_buf(&mut cur_buf);

    let mut sent = 0usize;
    let mut sent_first_chunk = false;
    let mut closed = false;

    let res = reader.visit_query(query, &mut |stored| {
        if let Some(allowed) = allowed_filter
            && !allowed.contains(stored.source)
        {
            return true;
        }
        write_stored_event_ref_json_into(&mut cur_buf, stored, raw_b64, parse_json);
        cur_buf.push(b'\n');
        sent += 1;
        let threshold = if sent_first_chunk {
            STREAM_CHUNK_FLUSH_BYTES
        } else {
            FIRST_CHUNK_FLUSH_BYTES
        };
        if cur_buf.len().saturating_sub(CHUNK_PREFIX_RESERVE) >= threshold
            && let Some(start) = frame_query_chunk_buf(&mut cur_buf)
        {
            let full = std::mem::take(&mut cur_buf);
            if data_tx.blocking_send(Ok((full, start))).is_err() {
                closed = true;
                return false;
            }
            sent_first_chunk = true;
            if sent < target_limit {
                if let Some(next_buf) = take_query_buf(free_rx, &mut allocated) {
                    cur_buf = next_buf;
                    prepare_query_chunk_buf(&mut cur_buf);
                } else {
                    closed = true;
                    return false;
                }
            }
        }
        sent < target_limit
    });

    if let Err(err) = res {
        if !closed {
            let _ = data_tx.blocking_send(Err(err.to_string()));
        }
        return;
    }
    if !closed && let Some(start) = frame_query_chunk_buf(&mut cur_buf) {
        let _ = data_tx.blocking_send(Ok((cur_buf, start)));
    }
}

async fn stream_ndjson_query(
    reader: Arc<dyn kernel::JournalReader>,
    query: Query,
    allowed_filter: Option<Vec<InstanceName>>,
    target_limit: usize,
    raw_b64: bool,
    parse_json: bool,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let (data_tx, mut data_rx) =
        mpsc::channel::<Result<(Vec<u8>, usize), String>>(QUERY_PIPE_BUFFERS);
    let (free_tx, mut free_rx) = mpsc::channel::<Vec<u8>>(QUERY_PIPE_BUFFERS + 1);
    let worker = tokio::task::spawn_blocking(move || {
        pump_ndjson_query_blocking(
            reader.as_ref(),
            &query,
            allowed_filter.as_deref(),
            target_limit,
            raw_b64,
            parse_json,
            &data_tx,
            &mut free_rx,
        );
    });

    let first = data_rx.recv().await;
    if let Some(Err(msg)) = first {
        drop(data_rx);
        drop(free_tx);
        let _ = worker.await;
        return send_json_error(writer, "500 Internal Server Error", &msg, true).await;
    }

    if writer
        .write_stream_headers(
            "200 OK",
            "application/x-ndjson; charset=utf-8",
            None,
            &[],
            false,
        )
        .await
        .is_err()
    {
        drop(data_rx);
        drop(free_tx);
        let _ = worker.await;
        return false;
    }

    let mut ok = true;
    if let Some(Ok((buf, start))) = first {
        if writer.write_raw(&buf[start..]).await.is_err() {
            ok = false;
        } else {
            let _ = free_tx.try_send(buf);
        }
        if ok {
            while let Some(item) = data_rx.recv().await {
                if let Ok((buf, start)) = item {
                    if writer.write_raw(&buf[start..]).await.is_err() {
                        ok = false;
                        break;
                    }
                    let _ = free_tx.try_send(buf);
                } else {
                    ok = false;
                    break;
                }
            }
        }
    }
    drop(data_rx);
    drop(free_tx);
    let _ = worker.await;
    if ok {
        return writer.finish_chunked().await.is_ok();
    }
    false
}

#[cfg(feature = "files")]
fn pump_file_range_blocking(
    mut reader: kernel::FileReader,
    start: u64,
    remaining: u64,
    seek_tx: oneshot::Sender<io::Result<()>>,
    data_tx: &mpsc::Sender<io::Result<(Vec<u8>, usize)>>,
    mut free_rx: mpsc::Receiver<Vec<u8>>,
) {
    if start > 0
        && let Err(err) = reader.seek(SeekFrom::Start(start))
    {
        let _ = seek_tx.send(Err(err));
        return;
    }
    if seek_tx.send(Ok(())).is_err() {
        return;
    }
    let mut left = remaining;
    let mut allocated = 0usize;
    while left > 0 {
        let mut buf = if let Ok(reused) = free_rx.try_recv() {
            reused
        } else if allocated <= DOWNLOAD_PIPE_BUFFERS {
            allocated += 1;
            vec![0u8; STREAM_FILE_CHUNK_BYTES]
        } else if let Some(reused) = free_rx.blocking_recv() {
            reused
        } else {
            return;
        };
        let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => {
                let _ = data_tx.blocking_send(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected eof while streaming file",
                )));
                return;
            }
            Ok(n) => {
                left = left.saturating_sub(n as u64);
                if data_tx.blocking_send(Ok((buf, n))).is_err() {
                    return;
                }
            }
            Err(err) => {
                let _ = data_tx.blocking_send(Err(err));
                return;
            }
        }
    }
}

#[cfg(feature = "files")]
async fn stream_file_range(
    reader: kernel::FileReader,
    meta: kernel::FileMeta,
    range: ByteRange,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let (status, start, remaining, content_range) = match range {
        ByteRange::Full => ("200 OK", 0u64, meta.raw_size, None),
        ByteRange::Partial { start, end } => (
            "206 Partial Content",
            start,
            end.saturating_sub(start).saturating_add(1),
            Some(format!("bytes {start}-{end}/{}", meta.raw_size)),
        ),
    };
    if remaining == 0 && start == 0 {
        let headers = file_headers(&meta, content_range);
        if writer
            .write_stream_headers(status, "application/octet-stream", Some(0), &headers, false)
            .await
            .is_err()
        {
            return false;
        }
        return writer.flush().await.is_ok();
    }

    let (seek_tx, seek_rx) = oneshot::channel::<io::Result<()>>();
    let (data_tx, mut data_rx) =
        mpsc::channel::<io::Result<(Vec<u8>, usize)>>(DOWNLOAD_PIPE_BUFFERS);
    let (free_tx, free_rx) = mpsc::channel::<Vec<u8>>(DOWNLOAD_PIPE_BUFFERS + 1);
    let worker = tokio::task::spawn_blocking(move || {
        pump_file_range_blocking(reader, start, remaining, seek_tx, &data_tx, free_rx);
    });

    if !matches!(seek_rx.await, Ok(Ok(()))) {
        drop(data_rx);
        drop(free_tx);
        let _ = worker.await;
        return send_json_error(
            writer,
            "500 Internal Server Error",
            "failed to seek file",
            true,
        )
        .await;
    }

    let headers = file_headers(&meta, content_range);
    if writer
        .write_stream_headers(
            status,
            "application/octet-stream",
            Some(remaining),
            &headers,
            false,
        )
        .await
        .is_err()
    {
        drop(data_rx);
        drop(free_tx);
        let _ = worker.await;
        return false;
    }

    let mut ok = true;
    let mut sent = 0u64;
    while let Some(item) = data_rx.recv().await {
        if let Ok((buf, n)) = item {
            if writer.write_raw(&buf[..n]).await.is_err() {
                ok = false;
                break;
            }
            sent = sent.saturating_add(n as u64);
            let _ = free_tx.try_send(buf);
        } else {
            ok = false;
            break;
        }
    }
    drop(data_rx);
    drop(free_tx);
    let _ = worker.await;
    if !ok || sent != remaining {
        return false;
    }
    writer.flush().await.is_ok()
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn is_blank_ascii(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

const fn decode_b64_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn parse_rfc3339_millis(s: &str) -> Result<i64, String> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return Err(format!("invalid RFC 3339 timestamp {s:?}"));
    }
    if b[13] != b':' || b[16] != b':' {
        return Err(format!("invalid RFC 3339 timestamp {s:?}"));
    }
    let year = parse_u32_exact(&s[0..4])?;
    let month = parse_u32_exact(&s[5..7])?;
    let day = parse_u32_exact(&s[8..10])?;
    let hour = parse_u32_exact(&s[11..13])?;
    let minute = parse_u32_exact(&s[14..16])?;
    let second = parse_u32_exact(&s[17..19])?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(format!("out-of-range RFC 3339 timestamp {s:?}"));
    }
    let max_day = days_in_month(i64::from(year), month);
    if day == 0 || day > max_day {
        return Err(format!("invalid calendar date in {s:?}"));
    }
    let mut pos = 19usize;
    let mut millis = 0i64;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut scale = 100i64;
        while let Some(&ch) = b.get(pos) {
            if !ch.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                millis += i64::from(ch - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return Err(format!("empty fractional seconds in {s:?}"));
        }
    }
    let tz_offset_secs: i64 = match b.get(pos) {
        Some(b'Z' | b'z') if pos + 1 == b.len() => 0,
        Some(&sign @ (b'+' | b'-')) if pos + 6 == b.len() && b[pos + 3] == b':' => {
            let off_h = parse_u32_exact(&s[pos + 1..pos + 3])?;
            let off_m = parse_u32_exact(&s[pos + 4..pos + 6])?;
            if off_h > 23 || off_m > 59 {
                return Err(format!("invalid timezone offset in {s:?}"));
            }
            let total = i64::from(off_h) * 3_600 + i64::from(off_m) * 60;
            if sign == b'+' { total } else { -total }
        }
        _ => return Err(format!("missing or invalid timezone in {s:?}")),
    };
    let days = days_from_civil(i64::from(year), month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| {
            d.checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
        })
        .and_then(|t| t.checked_sub(tz_offset_secs))
        .ok_or_else(|| "timestamp overflow".to_owned())?;
    secs.checked_mul(1_000)
        .and_then(|ms| ms.checked_add(millis))
        .ok_or_else(|| "timestamp overflow".to_owned())
}

fn parse_u32_exact(s: &str) -> Result<u32, String> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid numeric component {s:?}"));
    }
    s.parse::<u32>()
        .map_err(|_| format!("invalid integer {s:?}"))
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use kernel::{DedupKey, NodeId};

    use super::*;

    #[test]
    fn base64_and_rfc3339_round_trip_and_reject_bad_inputs() {
        for raw in [b"".as_slice(), b"a", b"ab", b"abc", b"hello world\x00\xff"] {
            let encoded = encode_base64(raw);
            assert_eq!(decode_base64(&encoded).unwrap(), raw);
        }
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("====").is_err());

        assert_eq!(
            parse_timestamp_str("1970-01-01T00:00:00Z")
                .unwrap()
                .as_millis(),
            0
        );
        assert_eq!(
            parse_timestamp_str("2026-12-28T18:00:00.125Z")
                .unwrap()
                .as_millis(),
            parse_timestamp_str("2026-12-28T10:00:00.125-08:00")
                .unwrap()
                .as_millis()
        );
        assert_eq!(
            parse_timestamp_str("1700000000000").unwrap().as_millis(),
            1_700_000_000_000
        );
        assert!(parse_timestamp_str("2025-02-29T00:00:00Z").is_err());
        assert!(parse_timestamp_str("2024-02-29T00:00:00Z").is_ok());
    }

    #[test]
    fn ingest_record_ref_borrows_zero_copy_and_slab_shares_small_payloads() {
        let node = NodeId::from_public_key(b"parent-node");
        let dedup = DedupKey::of(b"dedup-zero-copy");
        let line = format!(
            r#"{{"source":"friend","stream":"room","kind":"msg","version":2,"key":"k1","at":1700000000000,"parent":{{"node":"{node}","sequence":7}},"dedupKey":"{dedup}","payload":{{"body":"hello"}}}}"#
        );
        let rec: IngestRecordRef<'_> = serde_json::from_slice(line.as_bytes()).unwrap();
        assert!(matches!(rec.source, Some(Cow::Borrowed("friend"))));
        assert!(matches!(rec.stream, Some(Cow::Borrowed("room"))));
        assert!(matches!(rec.kind, Some(Cow::Borrowed("msg"))));
        assert!(matches!(rec.key, Some(Cow::Borrowed("k1"))));
        assert!(matches!(rec.dedup_key, Some(Cow::Borrowed(_))));
        assert!(matches!(
            rec.parent.as_ref().map(|p| &p.node),
            Some(Cow::Borrowed(_))
        ));

        let defaults = IngestDefaults::default();
        let mut builder = IngestBatchBuilder::new(8);
        let prepared = builder.prepare_record(rec, &defaults).unwrap();
        assert!(matches!(
            prepared.payload,
            PayloadBytes::Borrowed(b"{\"body\":\"hello\"}")
        ));
        builder.push_prepared(prepared);

        let line2 =
            r#"{"source":"friend","stream":"room","kind":"msg","payload":"plain unescaped"}"#;
        let rec2: IngestRecordRef<'_> = serde_json::from_slice(line2.as_bytes()).unwrap();
        let prepared2 = builder.prepare_record(rec2, &defaults).unwrap();
        assert!(matches!(
            prepared2.payload,
            PayloadBytes::Borrowed(b"plain unescaped")
        ));
        assert!(!builder.should_flush(&prepared2.source, prepared2.est_bytes(), 8, 1 << 20));
        builder.push_prepared(prepared2);

        let large_text = "x".repeat(SLAB_PAYLOAD_MAX + 128);
        let line3 = format!(
            r#"{{"source":"friend","stream":"room","kind":"msg","payload":"{large_text}"}}"#
        );
        let rec3: IngestRecordRef<'_> = serde_json::from_slice(line3.as_bytes()).unwrap();
        let prepared3 = builder.prepare_record(rec3, &defaults).unwrap();
        builder.push_prepared(prepared3);

        let other_src = InstanceName::try_from("other").unwrap();
        assert!(builder.should_flush(&other_src, 64, 8, 1 << 20));

        let (src, drafts) = builder.take_batch().unwrap();
        assert_eq!(src.as_ref(), "friend");
        assert_eq!(drafts.len(), 3);
        assert_eq!(drafts[0].payload.as_ref(), br#"{"body":"hello"}"#);
        assert_eq!(drafts[1].payload.as_ref(), b"plain unescaped");
        assert_eq!(drafts[2].payload.as_ref(), large_text.as_bytes());
    }

    #[test]
    fn stored_event_json_ref_matches_exact_schema_across_all_payload_modes() {
        let origin_node = NodeId::from_public_key(b"origin");
        let parent_node = NodeId::from_public_key(b"parent");
        let dedup = DedupKey::of(b"dedup-test");

        let make_stored = |payload: Vec<u8>, with_meta: bool| StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(42).unwrap()),
            event: kernel::Event {
                source: InstanceName::try_from("friend").unwrap(),
                kind: Kind::try_from("msg").unwrap(),
                version: 1,
                stream: Stream::try_from("chat-1").unwrap(),
                key: with_meta.then(|| Key::try_from("k-42").unwrap()),
                at: Timestamp::from_millis(1_700_000_000_000),
                ingested_at: Timestamp::from_millis(1_700_000_001_000),
                origin: with_meta.then_some(Origin {
                    node: origin_node,
                    sequence: Sequence::FIRST,
                }),
                parent: with_meta.then_some(Origin {
                    node: parent_node,
                    sequence: Sequence::new(NonZeroU64::new(9).unwrap()),
                }),
                dedup_key: with_meta.then_some(dedup),
                payload: Payload::from(payload),
            },
        };

        let json_ev = make_stored(br#"{"msg":"hi","n":3}"#.to_vec(), true);
        let mut buf = Vec::new();
        write_stored_event_json(&mut buf, &json_ev, false, true).unwrap();
        let val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(val["sequence"], 42);
        assert_eq!(val["source"], "friend");
        assert_eq!(val["stream"], "chat-1");
        assert_eq!(val["kind"], "msg");
        assert_eq!(val["version"], 1);
        assert_eq!(val["key"], "k-42");
        assert_eq!(val["at"], 1_700_000_000_000i64);
        assert_eq!(val["ingestedAt"], 1_700_000_001_000i64);
        assert_eq!(val["origin"]["node"], origin_node.to_string());
        assert_eq!(val["origin"]["sequence"], 1);
        assert_eq!(val["parent"]["node"], parent_node.to_string());
        assert_eq!(val["parent"]["sequence"], 9);
        assert_eq!(val["dedupKey"], dedup.to_string());
        assert_eq!(val["payloadText"], r#"{"msg":"hi","n":3}"#);
        assert!(val.get("payloadBase64").is_none());
        assert_eq!(val["payloadJson"]["msg"], "hi");
        assert_eq!(val["payloadJson"]["n"], 3);

        let null_ev = make_stored(b"null".to_vec(), false);
        buf.clear();
        write_stored_event_json(&mut buf, &null_ev, true, true).unwrap();
        let null_val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert!(null_val.get("key").is_none());
        assert!(null_val.get("origin").is_none());
        assert!(null_val.get("parent").is_none());
        assert!(null_val.get("dedupKey").is_none());
        assert_eq!(null_val["payloadText"], "null");
        assert_eq!(null_val["payloadBase64"], encode_base64(b"null"));
        assert!(
            null_val
                .get("payloadJson")
                .is_some_and(serde_json::Value::is_null)
        );

        let plain_ev = make_stored(b"plain text".to_vec(), false);
        buf.clear();
        write_stored_event_json(&mut buf, &plain_ev, false, true).unwrap();
        let plain_val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(plain_val["payloadText"], "plain text");
        assert!(plain_val.get("payloadJson").is_none());
        assert!(plain_val.get("payloadBase64").is_none());

        let bin_ev = make_stored(vec![0xff, 0x00, 0xfe, 0x80], false);
        buf.clear();
        write_stored_event_json(&mut buf, &bin_ev, false, true).unwrap();
        let bin_val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert!(bin_val.get("payloadText").is_none());
        assert!(bin_val.get("payloadJson").is_none());
        assert_eq!(
            bin_val["payloadBase64"],
            encode_base64(&[0xff, 0x00, 0xfe, 0x80])
        );

        let mut hdr = [0u8; 20];
        for len in [0usize, 1, 15, 16, 255, 4_096, 65_536, usize::MAX] {
            let formatted = format_chunk_header(len, &mut hdr);
            assert_eq!(formatted, format!("{len:x}\r\n").as_bytes());
        }
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct RefOriginJson {
        node: String,
        sequence: u64,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct RefStoredEventJson<'a> {
        sequence: u64,
        source: &'a str,
        stream: &'a str,
        kind: &'a str,
        version: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<&'a str>,
        at: i64,
        ingested_at: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        origin: Option<RefOriginJson>,
        #[serde(skip_serializing_if = "Option::is_none")]
        parent: Option<RefOriginJson>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        payload_text: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        payload_base64: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        payload_json: Option<serde_json::Value>,
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn write_stored_event_ref_json_into_matches_serde_json_byte_exact() {
        let origin_node = NodeId::from_public_key(b"ref-origin");
        let parent_node = NodeId::from_public_key(b"ref-parent");
        let dedup = DedupKey::of(b"ref-dedup");

        // Build a string containing every single control char 0x00..=0x1f plus quotes, backslashes,
        // slashes, 0x7f DEL, and multi-byte UTF-8 across every SWAR 8-byte alignment offset.
        let mut all_ctrl = String::new();
        for pad in 0..9usize {
            all_ctrl.push_str(&"a".repeat(pad));
            all_ctrl.push('"');
            all_ctrl.push('\\');
            all_ctrl.push('/');
            all_ctrl.push('\x7f');
        }
        for b in 0u8..0x20 {
            all_ctrl.push(char::from(b));
            all_ctrl.push_str("1234567");
        }
        all_ctrl.push_str("héllo привет 世界 🚀🎉 tail");

        let payloads: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("all_ctrl_and_unicode", all_ctrl.into_bytes()),
            ("compact_json", br#"{"a":1,"b":"hi\n\"\\","c":[true,false,null]}"#.to_vec()),
            (
                "multiline_json",
                b"{\n  \"alpha\" : [ 1, 2, 3 ],\r\n  \"beta\" : { \"nested\": \"ok \\\"yes\\\"\" }\n}"
                    .to_vec(),
            ),
            ("json_null", b"null".to_vec()),
            ("json_bool", b"  true  \n".to_vec()),
            ("json_num", b" -42.5e+2 ".to_vec()),
            ("invalid_json", b"{\"unterminated\": [1, 2".to_vec()),
            ("binary_raw", vec![0x00, 0x01, 0x80, 0xff, 0xfe, 0x7f, 0x42]),
            ("binary_1byte", vec![0xff]),
            ("binary_2bytes", vec![0xfe, 0xff]),
        ];

        let timestamps = [
            (i64::MIN, i64::MAX),
            (-1, 0),
            (0, 1_700_000_000_000),
            (i64::MAX, i64::MIN),
        ];

        for (p_idx, (label, payload)) in payloads.iter().enumerate() {
            let (at_ms, ing_ms) = timestamps[p_idx % timestamps.len()];
            for with_meta in [false, true] {
                let stored = StoredEvent {
                    sequence: Sequence::new(NonZeroU64::new((p_idx as u64) + 1).unwrap()),
                    event: kernel::Event {
                        source: InstanceName::try_from("app_1").unwrap(),
                        kind: Kind::try_from("msg.v1").unwrap(),
                        version: u16::try_from((p_idx % 5) + 1).unwrap(),
                        stream: Stream::try_from("room-1").unwrap(),
                        key: with_meta.then(|| Key::try_from("k\"\\1\x01").unwrap()),
                        at: Timestamp::from_millis(at_ms),
                        ingested_at: Timestamp::from_millis(ing_ms),
                        origin: with_meta.then_some(Origin {
                            node: origin_node,
                            sequence: Sequence::new(NonZeroU64::new(77).unwrap()),
                        }),
                        parent: with_meta.then_some(Origin {
                            node: parent_node,
                            sequence: Sequence::new(NonZeroU64::new(12).unwrap()),
                        }),
                        dedup_key: with_meta.then_some(dedup),
                        payload: Payload::from(payload.as_slice()),
                    },
                };

                for always_base64 in [false, true] {
                    for parse_json in [false, true] {
                        let mut got = Vec::new();
                        write_stored_event_ref_json_into(
                            &mut got,
                            stored.as_ref(),
                            always_base64,
                            parse_json,
                        );
                        assert!(
                            !got.contains(&b'\n') && !got.contains(&b'\r'),
                            "direct emitter emitted raw newline for {label}"
                        );

                        let utf8 = std::str::from_utf8(payload).ok();
                        let ref_val = RefStoredEventJson {
                            sequence: stored.sequence.get(),
                            source: stored.event.source.as_ref(),
                            stream: stored.event.stream.as_ref(),
                            kind: stored.event.kind.as_ref(),
                            version: stored.event.version,
                            key: stored.event.key.as_ref().map(AsRef::as_ref),
                            at: stored.event.at.as_millis(),
                            ingested_at: stored.event.ingested_at.as_millis(),
                            origin: stored.event.origin.map(|o| RefOriginJson {
                                node: o.node.to_string(),
                                sequence: o.sequence.get(),
                            }),
                            parent: stored.event.parent.map(|p| RefOriginJson {
                                node: p.node.to_string(),
                                sequence: p.sequence.get(),
                            }),
                            dedup_key: stored.event.dedup_key.map(|d| d.to_string()),
                            payload_text: utf8,
                            payload_base64: (always_base64 || utf8.is_none())
                                .then(|| encode_base64(payload)),
                            payload_json: if parse_json && utf8.is_some() {
                                serde_json::from_slice::<serde_json::Value>(payload).ok()
                            } else {
                                None
                            },
                        };
                        let want = serde_json::to_vec(&ref_val).unwrap();
                        if *label == "json_num" && parse_json {
                            // `compact_json_into` preserves verbatim RFC 8259 numeric spelling `-42.5e+2`
                            // whereas `serde_json::Value` normalizes floats to `-4250.0`.
                            let got_v: serde_json::Value = serde_json::from_slice(&got).unwrap();
                            let want_v: serde_json::Value = serde_json::from_slice(&want).unwrap();
                            assert_eq!(got_v, want_v, "semantic mismatch for {label}");
                        } else {
                            assert_eq!(
                                String::from_utf8_lossy(&got),
                                String::from_utf8_lossy(&want),
                                "byte-exact mismatch for label={label} with_meta={with_meta} always_b64={always_base64} parse_json={parse_json}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn sparse_slab_batch_does_not_retain_256kib_backing_capacity() {
        let mut builder = IngestBatchBuilder::new(NDJSON_BATCH_EVENTS);
        assert!(builder.slab.capacity() >= 256 << 10);

        let src = InstanceName::try_from("app_1").unwrap();
        let stream = Stream::try_from("room-1").unwrap();
        let kind = Kind::try_from("msg.v1").unwrap();
        builder.push_plain_text(src.clone(), stream.clone(), kind.clone(), 1, b"x");

        let (_, drafts) = builder.take_batch().unwrap();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].payload.as_slice(), b"x");
        assert_eq!(
            drafts[0].payload.backing_capacity(),
            1,
            "sparse 1-byte batch must not pin a 256 KiB slab"
        );

        builder
            .slab
            .reserve_exact(NDJSON_BATCH_BYTES.saturating_mul(2) + 4096);
        assert!(builder.slab.capacity() > NDJSON_BATCH_BYTES * 2);
        builder.push_plain_text(src.clone(), stream.clone(), kind.clone(), 1, b"ab");
        let (_, drafts2) = builder.take_batch().unwrap();
        assert_eq!(drafts2[0].payload.as_slice(), b"ab");
        assert_eq!(drafts2[0].payload.backing_capacity(), 2);
        assert!(builder.slab.capacity() <= NDJSON_BATCH_BYTES);

        // Dense batch (>= 50% slab utilization) moves zero-copy.
        let mut dense = IngestBatchBuilder::new(8);
        let target_len = dense.slab.capacity().div_ceil(2);
        let chunk = vec![b'z'; SLAB_PAYLOAD_MAX.min(target_len).max(1)];
        let orig_ptr = dense.slab.as_ptr();
        while dense.slab.len() < target_len {
            dense.push_plain_text(src.clone(), stream.clone(), kind.clone(), 1, &chunk);
        }
        let (_, dense_drafts) = dense.take_batch().unwrap();
        assert_eq!(dense_drafts[0].payload.as_slice().as_ptr(), orig_ptr);
    }
}
