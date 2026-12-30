use std::collections::BTreeMap;
use std::fmt::Write as _;
#[cfg(feature = "files")]
use std::fs::File;
#[cfg(feature = "files")]
use std::io::Read as _;
use std::io::{self, BufRead};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use kernel::{
    AggregateQuery, AggregateResult, ContextQuery, ContextWindow, Cursor, Event, FilterQuery,
    InstanceName, Key, Kind, LineageDirection, LineageGraph, LineageQuery, Origin, Payload, Query,
    Sequence, StoredEvent, Stream, StreamId, Timestamp,
};
#[cfg(feature = "files")]
use kernel::{FileHash, SavedFile};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
#[cfg(feature = "files")]
use store::hash_file_path_streaming;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
#[cfg(feature = "files")]
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::api::{decode_base64, encode_base64, parse_node_id_hex};
use crate::shapes::parse_dedup_hex;
#[cfg(feature = "files")]
use crate::shapes::parse_file_hash_hex;

const MAX_HEADER_LINE_BYTES: usize = 8 << 10;
const MAX_RESPONSE_HEADERS: usize = 128;
const MAX_CONTINUE_RESPONSES: usize = 4;
const MAX_TRAILER_BYTES: usize = 8 << 10;
const MAX_BUFFERED_BODY_BYTES: usize = 128 << 20;
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 << 10;
const MAX_INGEST_BATCH_BYTES: usize = 8 << 20;
const STREAM_CHUNK_BYTES: usize = 64 << 10;
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

static DEFAULT_TLS_CLIENT_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

/// Response returned by [`post_json`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PostJsonResponse {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// Connection settings for the Enola HTTP/1.1 API client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpClientConfig {
    pub base_url: String,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub timeout: Duration,
}

/// Parameters controlling HTTP NDJSON ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpIngestParams {
    pub source: String,
    pub default_stream: Option<String>,
    pub default_kind: Option<String>,
    pub default_version: u16,
    pub lane: String,
    pub batch_size: usize,
    pub plain_text: bool,
}

/// Aggregate response returned after posting one or more NDJSON batches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpIngestSummary {
    pub accepted: u64,
    pub first_sequence: Option<u64>,
    pub last_sequence: Option<u64>,
}

/// Module status reported by `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpModuleStatus {
    pub activity: String,
    pub restarts: u64,
    pub dead_letters: u64,
    pub position: Option<u64>,
    pub last_error: Option<String>,
}

/// Node status summary returned by `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpStatus {
    pub node_id: String,
    pub stored: u64,
    pub failed_writes: u64,
    pub last: Option<u64>,
    pub last_ingest_lag_ms: Option<i64>,
    pub last_error: Option<String>,
    pub sealed_segments: usize,
    pub waiting_logs: usize,
    pub unsealed_events: usize,
    pub modules: BTreeMap<String, HttpModuleStatus>,
}

/// File download metadata returned by `GET /v1/files/{sha256}`.
#[cfg(feature = "files")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpFileMeta {
    pub hash: FileHash,
    pub raw_size: u64,
    pub packed_size: u64,
    pub is_exact: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

/// Lean HTTP/1.1 + rustls client for the Enola `/v1` API.
pub struct HttpClient {
    url: ParsedUrl,
    token: Option<String>,
    tls: Option<Arc<ClientConfig>>,
    timeout: Duration,
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

struct ResponseHead {
    status: u16,
    #[cfg(feature = "files")]
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
    is_chunked: bool,
}

struct BufferedResponse {
    status: u16,
    #[cfg(feature = "files")]
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IngestSummaryDto {
    accepted: u64,
    first_sequence: Option<u64>,
    last_sequence: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrorDto {
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OriginDto {
    node: String,
    sequence: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredEventDto {
    sequence: u64,
    source: String,
    stream: String,
    kind: String,
    version: u16,
    key: Option<String>,
    at: i64,
    ingested_at: i64,
    origin: Option<OriginDto>,
    parent: Option<OriginDto>,
    dedup_key: Option<String>,
    payload_text: Option<String>,
    payload_base64: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsEnvelopeDto {
    events: Vec<StoredEventDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextWindowDto {
    stream: StreamDto,
    events: Vec<StoredEventDto>,
    hit_indices: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WindowsEnvelopeDto {
    windows: Vec<ContextWindowDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchRequestDto<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    filter: Option<&'a kernel::FilterExpr>,
    view: kernel::BiTemporalView,
    limit: usize,
    budget: kernel::QueryBudget,
    before: usize,
    after: usize,
    max_total_rows: usize,
    raw: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamDto {
    source: String,
    stream: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamsEnvelopeDto {
    streams: Vec<StreamDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WriterStatusDto {
    stored: u64,
    failed_writes: u64,
    last: Option<u64>,
    last_ingest_lag_ms: Option<i64>,
    last_error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoreHealthDto {
    sealed_segments: usize,
    waiting_logs: usize,
    unsealed_events: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusEnvelopeDto {
    node_id: String,
    writer: WriterStatusDto,
    store: StoreHealthDto,
    modules: BTreeMap<String, HttpModuleStatus>,
}

#[cfg(feature = "files")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileSavedDto {
    hash: String,
    packed_size: u64,
    is_new: bool,
}

#[derive(Serialize)]
struct PlainTextPayload<'a> {
    payload: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlainBase64Payload {
    payload_base64: String,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

impl HttpClient {
    /// Creates an [`HttpClient`] targeting `config.base_url`.
    pub fn new(config: HttpClientConfig) -> Result<Self> {
        let url = parse_url(&config.base_url)?;
        if let Some(tok) = &config.token
            && has_crlf(tok)
        {
            return Err(anyhow!("api token cannot contain CR or LF"));
        }
        let tls = if url.use_tls {
            Some(build_tls_client_config(config.ca_cert.as_deref())?)
        } else {
            None
        };
        Ok(Self {
            url,
            token: config.token,
            tls,
            timeout: config.timeout.max(Duration::from_secs(1)),
        })
    }

    /// Streams NDJSON or plain-text lines to `POST /v1/events` in bounded batches under 8 MiB.
    ///
    /// Reads from `reader` run inline between HTTP requests; pass a buffered reader or run on a
    /// dedicated task when feeding slow blocking sources.
    pub async fn ingest_ndjson_chunked<R: BufRead>(
        &self,
        reader: &mut R,
        params: &HttpIngestParams,
    ) -> Result<HttpIngestSummary> {
        let mut target = self.endpoint_path("/v1/events");
        let mut first_param = true;
        append_query_param(&mut target, &mut first_param, "source", &params.source);
        if let Some(st) = &params.default_stream {
            append_query_param(&mut target, &mut first_param, "defaultStream", st);
        }
        if let Some(kd) = &params.default_kind {
            append_query_param(&mut target, &mut first_param, "defaultKind", kd);
        }
        let ver_str = params.default_version.max(1).to_string();
        append_query_param(&mut target, &mut first_param, "defaultVersion", &ver_str);
        append_query_param(&mut target, &mut first_param, "lane", &params.lane);
        append_query_param(&mut target, &mut first_param, "format", "ndjson");

        let max_lines = params.batch_size.clamp(1, 4_096);
        let mut summary = HttpIngestSummary::default();
        let mut line_buf = Vec::<u8>::with_capacity(4 << 10);
        let mut encoded_line = Vec::<u8>::with_capacity(4 << 10);
        let mut batch = Vec::<u8>::with_capacity(64 << 10);
        let mut batch_lines = 0usize;

        loop {
            line_buf.clear();
            let n = reader
                .read_until(b'\n', &mut line_buf)
                .context("failed reading ingest input")?;
            if n == 0 {
                break;
            }
            let trimmed = strip_line_end(&line_buf);
            if is_blank_ascii(trimmed) {
                continue;
            }
            encoded_line.clear();
            if params.plain_text {
                if let Ok(text) = std::str::from_utf8(trimmed) {
                    serde_json::to_writer(&mut encoded_line, &PlainTextPayload { payload: text })
                        .context("failed to encode plain-text payload")?;
                } else {
                    serde_json::to_writer(
                        &mut encoded_line,
                        &PlainBase64Payload {
                            payload_base64: encode_base64(trimmed),
                        },
                    )
                    .context("failed to encode binary plain-text payload")?;
                }
            } else {
                encoded_line.extend_from_slice(trimmed);
            }
            encoded_line.push(b'\n');

            if !batch.is_empty()
                && (batch_lines >= max_lines
                    || batch.len().saturating_add(encoded_line.len()) > MAX_INGEST_BATCH_BYTES)
            {
                let part = self.post_ndjson_batch(&target, &batch).await?;
                merge_ingest_summary(&mut summary, &part);
                batch.clear();
                batch_lines = 0;
            }
            batch.extend_from_slice(&encoded_line);
            batch_lines += 1;
        }

        if !batch.is_empty() {
            let part = self.post_ndjson_batch(&target, &batch).await?;
            merge_ingest_summary(&mut summary, &part);
        }
        Ok(summary)
    }

    async fn post_ndjson_batch(&self, target: &str, body: &[u8]) -> Result<IngestSummaryDto> {
        let resp = self
            .request_buffered(
                "POST",
                target,
                &[("Content-Type", "application/x-ndjson")],
                body,
            )
            .await?;
        check_status(&resp)?;
        serde_json::from_slice(&resp.body).context("failed to parse ingest response")
    }

    /// Queries events via `GET /v1/events?format=ndjson&raw=true`.
    pub async fn query_events(&self, query: &Query) -> Result<Vec<StoredEvent>> {
        let mut target = self.endpoint_path("/v1/events");
        let mut first = true;
        append_query_param(&mut target, &mut first, "format", "ndjson");
        append_query_param(&mut target, &mut first, "raw", "true");
        let source = query
            .source
            .as_ref()
            .or_else(|| query.stream.as_ref().map(|s| &s.source));
        if let Some(src) = source {
            append_query_param(&mut target, &mut first, "source", src.as_ref());
        }
        if let Some(sid) = &query.stream {
            append_query_param(&mut target, &mut first, "stream", sid.stream.as_ref());
        }
        if let Some(kind) = &query.kind {
            append_query_param(&mut target, &mut first, "kind", kind.as_ref());
        }
        if let Some(sender) = query.sender {
            let s = sender.to_string();
            append_query_param(&mut target, &mut first, "sender", &s);
        }
        if let Some(text) = &query.text {
            append_query_param(&mut target, &mut first, "text", text);
        }
        if let Some(since) = query.since {
            let s = since.as_millis().to_string();
            append_query_param(&mut target, &mut first, "since", &s);
        }
        if let Some(until) = query.until {
            let s = until.as_millis().to_string();
            append_query_param(&mut target, &mut first, "until", &s);
        }
        if let Some(ing_since) = query.ingested_since {
            let s = ing_since.as_millis().to_string();
            append_query_param(&mut target, &mut first, "ingestedSince", &s);
        }
        if let Some(ing_until) = query.ingested_until {
            let s = ing_until.as_millis().to_string();
            append_query_param(&mut target, &mut first, "ingestedUntil", &s);
        }
        if let Some(parent) = query.parent {
            let s = format!("{}:{}", parent.node, parent.sequence);
            append_query_param(&mut target, &mut first, "parent", &s);
        }
        if query.limit > 0 {
            let s = query.limit.to_string();
            append_query_param(&mut target, &mut first, "limit", &s);
        }

        let resp = self.request_buffered("GET", &target, &[], &[]).await?;
        check_status(&resp)?;
        let mut out = Vec::new();
        for raw_line in resp.body.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if is_blank_ascii(line) {
                continue;
            }
            let dto: StoredEventDto =
                serde_json::from_slice(line).context("failed to decode query event row")?;
            out.push(dto.into_stored_event()?);
        }
        Ok(out)
    }

    /// Lists streams visible to the caller via `GET /v1/streams`.
    pub async fn list_streams(&self) -> Result<Vec<StreamId>> {
        let target = self.endpoint_path("/v1/streams");
        let resp = self.request_buffered("GET", &target, &[], &[]).await?;
        check_status(&resp)?;
        let env: StreamsEnvelopeDto =
            serde_json::from_slice(&resp.body).context("failed to parse streams response")?;
        env.streams
            .into_iter()
            .map(|item| {
                Ok(StreamId {
                    source: InstanceName::try_from(item.source.as_str())
                        .map_err(|e| anyhow!("invalid source in response: {e}"))?,
                    stream: Stream::try_from(item.stream.as_str())
                        .map_err(|e| anyhow!("invalid stream in response: {e}"))?,
                })
            })
            .collect()
    }

    /// Fetches newest events in `stream` via `GET /v1/streams/{source}/{stream}/latest`.
    pub async fn latest_events(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: u32,
    ) -> Result<Vec<StoredEvent>> {
        let path = format!(
            "/v1/streams/{}/{}/latest",
            percent_encode(stream.source.as_ref()),
            percent_encode(stream.stream.as_ref())
        );
        let mut target = self.endpoint_path(&path);
        let mut first = true;
        let lim = limit.max(1).to_string();
        append_query_param(&mut target, &mut first, "limit", &lim);
        append_query_param(&mut target, &mut first, "raw", "true");
        if let Some(cursor) = before {
            let at = cursor.at.as_millis().to_string();
            let seq = cursor.sequence.get().to_string();
            append_query_param(&mut target, &mut first, "beforeAt", &at);
            append_query_param(&mut target, &mut first, "beforeSeq", &seq);
        }
        let resp = self.request_buffered("GET", &target, &[], &[]).await?;
        check_status(&resp)?;
        let env: EventsEnvelopeDto =
            serde_json::from_slice(&resp.body).context("failed to parse latest response")?;
        env.events
            .into_iter()
            .map(StoredEventDto::into_stored_event)
            .collect()
    }

    /// Looks up events by key via `GET /v1/streams/{source}/{stream}/keys/{key}`.
    pub async fn find_by_key(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>> {
        let path = format!(
            "/v1/streams/{}/{}/keys/{}",
            percent_encode(stream.source.as_ref()),
            percent_encode(stream.stream.as_ref()),
            percent_encode(key.as_ref())
        );
        let mut target = self.endpoint_path(&path);
        let mut first = true;
        append_query_param(&mut target, &mut first, "raw", "true");
        let resp = self.request_buffered("GET", &target, &[], &[]).await?;
        check_status(&resp)?;
        let env: EventsEnvelopeDto =
            serde_json::from_slice(&resp.body).context("failed to parse find response")?;
        env.events
            .into_iter()
            .map(StoredEventDto::into_stored_event)
            .collect()
    }

    /// Executes a structured [`FilterQuery`] via `POST /v1/events/search`.
    pub async fn search_events(&self, query: &FilterQuery) -> Result<Vec<StoredEvent>> {
        let target = self.endpoint_path("/v1/events/search");
        let req = SearchRequestDto {
            filter: query.filter.as_ref(),
            view: query.view,
            limit: query.limit,
            budget: query.budget,
            before: 0,
            after: 0,
            max_total_rows: 0,
            raw: true,
        };
        let body = serde_json::to_vec(&req).context("failed to encode search request")?;
        let resp = self
            .request_buffered(
                "POST",
                &target,
                &[("Content-Type", "application/json")],
                &body,
            )
            .await?;
        check_status(&resp)?;
        let env: EventsEnvelopeDto =
            serde_json::from_slice(&resp.body).context("failed to parse search response")?;
        env.events
            .into_iter()
            .map(StoredEventDto::into_stored_event)
            .collect()
    }

    /// Executes a context-window [`ContextQuery`] via `POST /v1/events/search`.
    pub async fn search_context(&self, query: &ContextQuery) -> Result<Vec<ContextWindow>> {
        let target = self.endpoint_path("/v1/events/search");
        let req = SearchRequestDto {
            filter: query.query.filter.as_ref(),
            view: query.query.view,
            limit: query.query.limit,
            budget: query.query.budget,
            before: query.before,
            after: query.after,
            max_total_rows: query.max_total_rows,
            raw: true,
        };
        let body = serde_json::to_vec(&req).context("failed to encode context search request")?;
        let resp = self
            .request_buffered(
                "POST",
                &target,
                &[("Content-Type", "application/json")],
                &body,
            )
            .await?;
        check_status(&resp)?;
        let env: WindowsEnvelopeDto = serde_json::from_slice(&resp.body)
            .context("failed to parse context windows response")?;
        env.windows
            .into_iter()
            .map(|win| {
                let stream = StreamId {
                    source: InstanceName::try_from(win.stream.source.as_str())
                        .map_err(|e| anyhow!("invalid stream source: {e}"))?,
                    stream: Stream::try_from(win.stream.stream.as_str())
                        .map_err(|e| anyhow!("invalid stream name: {e}"))?,
                };
                let events = win
                    .events
                    .into_iter()
                    .map(StoredEventDto::into_stored_event)
                    .collect::<Result<Vec<_>>>()?;
                Ok(ContextWindow {
                    stream,
                    events,
                    hit_indices: win.hit_indices,
                })
            })
            .collect()
    }

    /// Executes an analytical [`AggregateQuery`] via `POST /v1/events/aggregate`.
    pub async fn aggregate_events(&self, query: &AggregateQuery) -> Result<AggregateResult> {
        let target = self.endpoint_path("/v1/events/aggregate");
        let body = serde_json::to_vec(query).context("failed to encode aggregate request")?;
        let resp = self
            .request_buffered(
                "POST",
                &target,
                &[("Content-Type", "application/json")],
                &body,
            )
            .await?;
        check_status(&resp)?;
        serde_json::from_slice(&resp.body).context("failed to parse aggregate response")
    }

    /// Fetches a bounded provenance [`LineageGraph`] via `GET /v1/lineage/{origin}`.
    pub async fn lineage(&self, query: &LineageQuery) -> Result<LineageGraph> {
        let origin_seg = format!("{}:{}", query.root.node, query.root.sequence);
        let path = format!("/v1/lineage/{}", percent_encode(&origin_seg));
        let mut target = self.endpoint_path(&path);
        let mut first = true;
        let dir = match query.direction {
            LineageDirection::Descendants => "descendants",
            LineageDirection::Ancestors => "ancestors",
            LineageDirection::Both => "both",
        };
        append_query_param(&mut target, &mut first, "direction", dir);
        let depth_s = query.max_depth.to_string();
        append_query_param(&mut target, &mut first, "maxDepth", &depth_s);
        let nodes_s = query.max_nodes.to_string();
        append_query_param(&mut target, &mut first, "maxNodes", &nodes_s);
        let timeout_s = query.timeout_ms.to_string();
        append_query_param(&mut target, &mut first, "timeoutMs", &timeout_s);
        if query.include_payload {
            append_query_param(&mut target, &mut first, "includePayload", "true");
        }
        let resp = self.request_buffered("GET", &target, &[], &[]).await?;
        check_status(&resp)?;
        serde_json::from_slice(&resp.body).context("failed to parse lineage response")
    }

    /// Fetches node status via `GET /v1/status`.
    pub async fn status(&self) -> Result<HttpStatus> {
        let target = self.endpoint_path("/v1/status");
        let resp = self.request_buffered("GET", &target, &[], &[]).await?;
        check_status(&resp)?;
        let env: StatusEnvelopeDto =
            serde_json::from_slice(&resp.body).context("failed to parse status response")?;
        Ok(HttpStatus {
            node_id: env.node_id,
            stored: env.writer.stored,
            failed_writes: env.writer.failed_writes,
            last: env.writer.last,
            last_ingest_lag_ms: env.writer.last_ingest_lag_ms,
            last_error: env.writer.last_error,
            sealed_segments: env.store.sealed_segments,
            waiting_logs: env.store.waiting_logs,
            unsealed_events: env.store.unsealed_events,
            modules: env.modules,
        })
    }

    /// Deduplicates via `HEAD /v1/files/{sha256}` and streams upload via `POST /v1/files` when absent.
    #[cfg(feature = "files")]
    pub async fn put_file(&self, path: &Path, hint: &str) -> Result<SavedFile> {
        let path_owned = path.to_path_buf();
        let (total_size, sha) = tokio::task::spawn_blocking(move || {
            hash_file_path_streaming(&path_owned)
                .with_context(|| format!("failed to hash {}", path_owned.display()))
        })
        .await
        .context("hash task interrupted")??;
        let hash = FileHash::from(sha);
        let hash_hex = hash.to_string();

        let head_target = self.endpoint_path(&format!("/v1/files/{hash_hex}"));
        let head_resp = self
            .request_buffered("HEAD", &head_target, &[], &[])
            .await?;
        if head_resp.status == 200 {
            let packed_size = find_header(&head_resp.headers, "x-enola-packed-size")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(total_size);
            return Ok(SavedFile {
                hash,
                packed_size,
                is_new: false,
            });
        }
        if head_resp.status != 404 {
            check_status(&head_resp)?;
        }

        let mut post_target = self.endpoint_path("/v1/files");
        let mut first = true;
        append_query_param(&mut post_target, &mut first, "hint", hint);

        let extra = [
            ("Content-Type", "application/octet-stream"),
            ("X-Enola-Sha256", hash_hex.as_str()),
        ];
        let header_bytes = self.build_request_head("POST", &post_target, &extra, total_size);
        let mut stream = self.connect().await?;
        timeout(self.timeout, stream.write_all(&header_bytes))
            .await
            .map_err(|_| anyhow!("http request write timed out"))?
            .context("failed to write http upload headers")?;
        stream_file_to_writer(path, total_size, &mut stream, self.timeout).await?;

        let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, stream);
        let head = read_response_head(&mut reader, self.timeout).await?;
        let mut body = Vec::new();
        read_body_to_writer(
            &mut reader,
            &head,
            false,
            MAX_BUFFERED_BODY_BYTES,
            &mut body,
            Instant::now() + self.timeout,
        )
        .await?;
        let resp = BufferedResponse {
            status: head.status,
            headers: head.headers,
            body,
        };
        check_status(&resp)?;
        let saved: FileSavedDto =
            serde_json::from_slice(&resp.body).context("failed to parse upload response")?;
        let saved_hash = parse_file_hash_hex(&saved.hash)
            .ok_or_else(|| anyhow!("invalid hash in upload response"))?;
        Ok(SavedFile {
            hash: saved_hash,
            packed_size: saved.packed_size,
            is_new: saved.is_new,
        })
    }

    /// Streams a stored file from `GET /v1/files/{sha256}` into `writer`.
    ///
    /// Writes to `writer` run inline as chunks arrive from the socket.
    #[cfg(feature = "files")]
    pub async fn get_file<W: io::Write>(
        &self,
        hash: FileHash,
        writer: &mut W,
    ) -> Result<Option<HttpFileMeta>> {
        let target = self.endpoint_path(&format!("/v1/files/{hash}"));
        let req = self.build_request_head("GET", &target, &[], 0);
        let mut stream = self.connect().await?;
        timeout(self.timeout, stream.write_all(&req))
            .await
            .map_err(|_| anyhow!("http request write timed out"))?
            .context("failed sending file download request")?;
        timeout(self.timeout, stream.flush())
            .await
            .map_err(|_| anyhow!("http request flush timed out"))?
            .context("failed flushing file download request")?;

        let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, stream);
        let head = read_response_head(&mut reader, self.timeout).await?;
        if head.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&head.status) {
            let mut err_body = Vec::new();
            let _ = read_body_to_writer(
                &mut reader,
                &head,
                false,
                64 << 10,
                &mut err_body,
                Instant::now() + self.timeout,
            )
            .await;
            return Err(format_http_error(head.status, &err_body));
        }

        let written = read_body_to_writer(
            &mut reader,
            &head,
            false,
            usize::MAX,
            writer,
            Instant::now() + self.timeout,
        )
        .await?;
        writer.flush().context("failed flushing downloaded file")?;
        let raw_size = head.content_length.unwrap_or(written);
        let packed_size = find_header(&head.headers, "x-enola-packed-size")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(raw_size);
        let is_exact = find_header(&head.headers, "x-enola-exact")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));
        Ok(Some(HttpFileMeta {
            hash,
            raw_size,
            packed_size,
            is_exact,
        }))
    }

    fn endpoint_path(&self, suffix: &str) -> String {
        if self.url.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.url.base_path)
        }
    }

    fn build_request_head(
        &self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        content_len: u64,
    ) -> Vec<u8> {
        let mut head = String::with_capacity(256);
        let _ = write!(
            head,
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.url.host_header
        );
        if let Some(tok) = &self.token {
            let _ = write!(head, "Authorization: Bearer {tok}\r\n");
        }
        for (k, v) in extra_headers {
            let _ = write!(head, "{k}: {v}\r\n");
        }
        if content_len > 0 || method == "POST" {
            let _ = write!(head, "Content-Length: {content_len}\r\n");
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    async fn connect(&self) -> Result<ClientStream> {
        let tcp = timeout(
            self.timeout,
            TcpStream::connect((self.url.host.as_str(), self.url.port)),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "timed out connecting to {}:{}",
                self.url.host,
                self.url.port
            )
        })?
        .with_context(|| format!("failed to connect to {}:{}", self.url.host, self.url.port))?;
        let _ = tcp.set_nodelay(true);
        if let Some(tls_cfg) = &self.tls {
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let server_name = ServerName::try_from(self.url.host.clone())
                .map_err(|err| anyhow!("invalid tls server name {:?}: {err}", self.url.host))?;
            let tls = timeout(self.timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| anyhow!("tls handshake timed out"))?
                .context("tls handshake failed")?;
            Ok(ClientStream::Tls(Box::new(tls)))
        } else {
            Ok(ClientStream::Plain(tcp))
        }
    }

    async fn request_buffered(
        &self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<BufferedResponse> {
        let req_head = self.build_request_head(method, target, extra_headers, body.len() as u64);
        let mut stream = self.connect().await?;
        timeout(self.timeout, stream.write_all(&req_head))
            .await
            .map_err(|_| anyhow!("http request write timed out"))?
            .context("failed to write http request headers")?;
        if !body.is_empty() {
            timeout(self.timeout, stream.write_all(body))
                .await
                .map_err(|_| anyhow!("http request body write timed out"))?
                .context("failed to write http request body")?;
        }
        timeout(self.timeout, stream.flush())
            .await
            .map_err(|_| anyhow!("http request flush timed out"))?
            .context("failed to flush http request")?;

        let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, stream);
        let head = read_response_head(&mut reader, self.timeout).await?;
        let mut resp_body = Vec::new();
        read_body_to_writer(
            &mut reader,
            &head,
            method == "HEAD",
            MAX_BUFFERED_BODY_BYTES,
            &mut resp_body,
            Instant::now() + self.timeout,
        )
        .await?;
        Ok(BufferedResponse {
            status: head.status,
            #[cfg(feature = "files")]
            headers: head.headers,
            body: resp_body,
        })
    }
}

impl StoredEventDto {
    fn into_stored_event(self) -> Result<StoredEvent> {
        let sequence = NonZeroU64::new(self.sequence)
            .map(Sequence::new)
            .ok_or_else(|| anyhow!("event sequence must be >= 1"))?;
        let source = InstanceName::try_from(self.source.as_str())
            .map_err(|e| anyhow!("invalid source in event response: {e}"))?;
        let stream = Stream::try_from(self.stream.as_str())
            .map_err(|e| anyhow!("invalid stream in event response: {e}"))?;
        let kind = Kind::try_from(self.kind.as_str())
            .map_err(|e| anyhow!("invalid kind in event response: {e}"))?;
        let key = self
            .key
            .as_deref()
            .map(|k| Key::try_from(k).map_err(|e| anyhow!("invalid key in event response: {e}")))
            .transpose()?;
        let origin = self.origin.as_ref().map(parse_origin_dto).transpose()?;
        let parent = self.parent.as_ref().map(parse_origin_dto).transpose()?;
        let dedup_key = self
            .dedup_key
            .as_deref()
            .map(|raw| {
                parse_dedup_hex(raw).ok_or_else(|| anyhow!("invalid dedupKey in event response"))
            })
            .transpose()?;
        let payload = if let Some(b64) = self.payload_base64 {
            let bytes = decode_base64(&b64)
                .map_err(|e| anyhow!("invalid payloadBase64 in event response: {e}"))?;
            Payload::from(bytes)
        } else if let Some(text) = self.payload_text {
            Payload::from(text.into_bytes())
        } else {
            Payload::default()
        };
        Ok(StoredEvent {
            sequence,
            event: Event {
                source,
                kind,
                version: self.version,
                stream,
                key,
                at: Timestamp::from_millis(self.at),
                ingested_at: Timestamp::from_millis(self.ingested_at),
                origin,
                parent,
                dedup_key,
                payload,
            },
        })
    }
}

fn parse_origin_dto(dto: &OriginDto) -> Result<Origin> {
    let node = parse_node_id_hex(&dto.node)
        .map_err(|e| anyhow!("invalid origin node in response: {e}"))?;
    let sequence = NonZeroU64::new(dto.sequence)
        .map(Sequence::new)
        .ok_or_else(|| anyhow!("invalid origin sequence in response"))?;
    Ok(Origin { node, sequence })
}

#[allow(deprecated)]
fn build_tls_client_config(ca_cert: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_path) = ca_cert {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("failed to open ca cert {}", ca_path.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse ca cert {}", ca_path.display()))?;
        if certs.is_empty() {
            return Err(anyhow!(
                "ca certificate file {} contains no certificates",
                ca_path.display()
            ));
        }
        for cert in certs {
            roots
                .add(cert)
                .with_context(|| format!("invalid ca cert in {}", ca_path.display()))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure tls client versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn default_tls_client_config() -> Result<Arc<ClientConfig>> {
    if let Some(cfg) = DEFAULT_TLS_CLIENT_CONFIG.get() {
        return Ok(Arc::clone(cfg));
    }
    let cfg = build_tls_client_config(None)?;
    let _ = DEFAULT_TLS_CLIENT_CONFIG.set(Arc::clone(&cfg));
    Ok(cfg)
}

fn remaining_budget(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| anyhow!("http request timed out"))
}

/// Validates an outbound webhook URL (supports `http://` / `https://` with optional path and query).
pub(crate) fn validate_webhook_url(raw: &str) -> Result<()> {
    let parsed = parse_webhook_url(raw)?;
    if parsed.use_tls {
        let _ = ServerName::try_from(parsed.host.clone())
            .map_err(|err| anyhow!("invalid tls server name {:?}: {err}", parsed.host))?;
    }
    Ok(())
}

/// Returns `true` when `ip` belongs to loopback, private, link-local, metadata, or other
/// non-public address ranges that outbound webhooks must block by default (SSRF guard).
pub(crate) fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_ipv4(v4),
        IpAddr::V6(v6) => is_private_or_special_ipv6(v6),
    }
}

const fn is_private_or_special_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240
}

const fn is_private_or_special_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_or_special_ipv4(v4);
    }
    let s = ip.segments();
    // IPv4-compatible (::w.x.y.z) and NAT64 well-known prefix (64:ff9b::/96).
    let is_v4_compat = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_nat64 =
        s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    if is_v4_compat || is_nat64 {
        let embedded = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        if is_private_or_special_ipv4(embedded) {
            return true;
        }
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
}

/// Sends a lean JSON HTTP/1.1 `POST` request with SSRF IP validation and pinned-IP connection.
pub(crate) async fn post_json(
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    req_timeout: Duration,
    allow_private_ips: bool,
) -> Result<PostJsonResponse> {
    let parsed = parse_webhook_url(url)?;
    for (name, val) in extra_headers {
        if name.is_empty() || name.contains(':') || has_crlf(name) || has_crlf(val) {
            return Err(anyhow!("invalid outbound http header {name:?}"));
        }
    }

    let deadline = Instant::now() + req_timeout.max(Duration::from_millis(100));
    let addrs =
        resolve_validated_addrs(&parsed.host, parsed.port, deadline, allow_private_ips).await?;
    let mut stream = connect_validated_addrs(&parsed, &addrs, deadline).await?;

    let mut head = String::with_capacity(256 + extra_headers.len() * 64);
    let _ = write!(
        head,
        "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n",
        parsed.base_path,
        parsed.host_header,
        body.len(),
    );
    for (name, val) in extra_headers {
        let _ = write!(head, "{name}: {val}\r\n");
    }
    head.push_str("\r\n");

    timeout(
        remaining_budget(deadline)?,
        stream.write_all(head.as_bytes()),
    )
    .await
    .map_err(|_| anyhow!("webhook request write timed out"))?
    .context("failed to write webhook request headers")?;
    if !body.is_empty() {
        timeout(remaining_budget(deadline)?, stream.write_all(body))
            .await
            .map_err(|_| anyhow!("webhook body write timed out"))?
            .context("failed to write webhook request body")?;
    }
    timeout(remaining_budget(deadline)?, stream.flush())
        .await
        .map_err(|_| anyhow!("webhook flush timed out"))?
        .context("failed to flush webhook request")?;

    let mut reader = BufReader::with_capacity(16 << 10, stream);
    let resp_head = read_response_head(&mut reader, remaining_budget(deadline)?).await?;
    let mut resp_body = Vec::new();
    read_body_to_writer(
        &mut reader,
        &resp_head,
        false,
        MAX_WEBHOOK_RESPONSE_BYTES,
        &mut resp_body,
        deadline,
    )
    .await?;
    Ok(PostJsonResponse {
        status: resp_head.status,
        body: resp_body,
    })
}

async fn resolve_validated_addrs(
    host: &str,
    port: u16,
    deadline: Instant,
    allow_private_ips: bool,
) -> Result<Vec<SocketAddr>> {
    let resolved: Vec<SocketAddr> = timeout(
        remaining_budget(deadline)?,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| anyhow!("webhook dns resolution timed out for {host}:{port}"))?
    .with_context(|| format!("webhook dns resolution failed for {host}:{port}"))?
    .collect();
    if resolved.is_empty() {
        return Err(anyhow!("webhook host {host} resolved to no addresses"));
    }
    if !allow_private_ips {
        for addr in &resolved {
            if is_private_or_special_ip(addr.ip()) {
                return Err(anyhow!(
                    "webhook target {host} resolved to blocked private or special ip {}",
                    addr.ip()
                ));
            }
        }
    }
    Ok(resolved)
}

async fn connect_validated_addrs(
    parsed: &ParsedUrl,
    addrs: &[SocketAddr],
    deadline: Instant,
) -> Result<ClientStream> {
    let mut last_err = None;
    let mut tcp = None;
    for &addr in addrs {
        match timeout(remaining_budget(deadline)?, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(err)) => last_err = Some(err.into()),
            Err(_) => last_err = Some(anyhow!("timed out connecting to {addr}")),
        }
    }
    let Some(tcp) = tcp else {
        return Err(last_err
            .unwrap_or_else(|| anyhow!("failed to connect to {}:{}", parsed.host, parsed.port)));
    };
    let _ = tcp.set_nodelay(true);
    if !parsed.use_tls {
        return Ok(ClientStream::Plain(tcp));
    }
    let tls_cfg = default_tls_client_config()?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|err| anyhow!("invalid tls server name {:?}: {err}", parsed.host))?;
    let tls = timeout(
        remaining_budget(deadline)?,
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| anyhow!("webhook tls handshake timed out"))?
    .context("webhook tls handshake failed")?;
    Ok(ClientStream::Tls(Box::new(tls)))
}

fn parse_url(raw: &str) -> Result<ParsedUrl> {
    let mut parsed = parse_url_inner(raw, false)?;
    parsed.base_path = parsed.base_path.trim_end_matches('/').to_owned();
    Ok(parsed)
}

fn parse_webhook_url(raw: &str) -> Result<ParsedUrl> {
    let mut parsed = parse_url_inner(raw, true)?;
    if parsed.base_path.is_empty() {
        "/".clone_into(&mut parsed.base_path);
    } else if parsed.base_path.starts_with('?') {
        parsed.base_path.insert(0, '/');
    }
    Ok(parsed)
}

fn parse_url_inner(raw: &str, allow_query: bool) -> Result<ParsedUrl> {
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(anyhow!(
            "url cannot contain whitespace or control characters"
        ));
    }
    if raw.contains('#') {
        return Err(anyhow!("url cannot contain fragment"));
    }
    if !allow_query && raw.contains('?') {
        return Err(anyhow!("base url cannot contain query or fragment"));
    }
    let (use_tls, default_port, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(anyhow!(
            "unsupported url {raw:?}; expected http:// or https://"
        ));
    };
    let split_idx = rest.find(|c| c == '/' || (allow_query && c == '?'));
    let (authority, path_raw) = match split_idx {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(anyhow!("invalid url authority in {raw:?}"));
    }
    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("unclosed ipv6 bracket in url {raw:?}"))?;
        let ipv6 = &after_open[..close];
        if ipv6.is_empty() {
            return Err(anyhow!("empty ipv6 host in url {raw:?}"));
        }
        let trailing = &after_open[close + 1..];
        let port = if trailing.is_empty() {
            default_port
        } else if let Some(port_str) = trailing.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port in url {raw:?}"))?
        } else {
            return Err(anyhow!("invalid ipv6 authority in url {raw:?}"));
        };
        let hdr = if port == default_port {
            format!("[{ipv6}]")
        } else {
            format!("[{ipv6}]:{port}")
        };
        (ipv6.to_owned(), port, hdr)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(anyhow!("invalid host in url {raw:?}"));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid port in url {raw:?}"))?;
        let hdr = if port == default_port {
            h.to_owned()
        } else {
            format!("{h}:{port}")
        };
        (h.to_owned(), port, hdr)
    } else {
        (authority.to_owned(), default_port, authority.to_owned())
    };

    Ok(ParsedUrl {
        use_tls,
        host,
        port,
        host_header,
        base_path: path_raw.to_owned(),
    })
}

async fn read_response_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    wait: Duration,
) -> Result<ResponseHead> {
    timeout(wait, read_response_head_inner(reader))
        .await
        .map_err(|_| anyhow!("http header read timed out"))?
}

async fn read_response_head_inner<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<ResponseHead> {
    let mut continue_count = 0usize;
    loop {
        let status_line = read_line_bounded_raw(reader, MAX_HEADER_LINE_BYTES).await?;
        let mut parts = status_line.split_whitespace();
        let version = parts
            .next()
            .ok_or_else(|| anyhow!("missing http response version"))?;
        if !version.starts_with("HTTP/1.") {
            return Err(anyhow!("unsupported http response version {version:?}"));
        }
        let status = parts
            .next()
            .ok_or_else(|| anyhow!("missing http status code"))?
            .parse::<u16>()
            .context("invalid http status code")?;

        #[cfg(feature = "files")]
        let mut headers = Vec::new();
        let mut header_count = 0usize;
        let mut content_length = None;
        let mut is_chunked = false;
        loop {
            let line = read_line_bounded_raw(reader, MAX_HEADER_LINE_BYTES).await?;
            if line.is_empty() {
                break;
            }
            if header_count >= MAX_RESPONSE_HEADERS {
                return Err(anyhow!("response exceeded maximum header count"));
            }
            header_count += 1;
            let (name_raw, val_raw) = line
                .split_once(':')
                .ok_or_else(|| anyhow!("malformed http response header"))?;
            let name = name_raw.trim().to_ascii_lowercase();
            let val = val_raw.trim().to_owned();
            if name == "content-length" {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(anyhow!("invalid response content-length"));
                }
                content_length = Some(
                    val.parse::<u64>()
                        .context("invalid response content-length")?,
                );
            } else if name == "transfer-encoding"
                && val
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
            #[cfg(feature = "files")]
            headers.push((name, val));
        }

        if status == 100 {
            continue_count += 1;
            if continue_count > MAX_CONTINUE_RESPONSES {
                return Err(anyhow!(
                    "too many 100 continue responses (max {MAX_CONTINUE_RESPONSES})"
                ));
            }
            continue;
        }
        return Ok(ResponseHead {
            status,
            #[cfg(feature = "files")]
            headers,
            content_length,
            is_chunked,
        });
    }
}

async fn read_body_to_writer<R: AsyncBufRead + Unpin, W: io::Write>(
    reader: &mut R,
    head: &ResponseHead,
    is_head_req: bool,
    max_bytes: usize,
    writer: &mut W,
    deadline: Instant,
) -> Result<u64> {
    if is_head_req || head.status == 204 || head.status == 304 {
        return Ok(0);
    }
    if head.is_chunked {
        return read_chunked_body(reader, max_bytes, writer, deadline).await;
    }
    if let Some(content_length) = head.content_length {
        return read_fixed_length_body(reader, content_length, max_bytes, writer, deadline).await;
    }
    read_eof_body(reader, max_bytes, writer, deadline).await
}

async fn read_chunked_body<R: AsyncBufRead + Unpin, W: io::Write>(
    reader: &mut R,
    max_bytes: usize,
    writer: &mut W,
    deadline: Instant,
) -> Result<u64> {
    let mut total = 0u64;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let size_line = read_line_bounded(reader, MAX_HEADER_LINE_BYTES, deadline).await?;
        let size_hex = size_line.split(';').next().map_or("", str::trim);
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("malformed chunked response size"));
        }
        let mut remaining =
            u64::from_str_radix(size_hex, 16).context("invalid chunk size in http response")?;
        if remaining == 0 {
            drain_trailers(reader, deadline).await?;
            return Ok(total);
        }
        if total
            .checked_add(remaining)
            .is_none_or(|t| t > max_bytes as u64)
        {
            return Err(anyhow!("http response body exceeded size limit"));
        }
        while remaining > 0 {
            let chunk_len = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = timeout(
                remaining_budget(deadline)?,
                reader.read(&mut buf[..chunk_len]),
            )
            .await
            .map_err(|_| anyhow!("http chunk read timed out"))?
            .context("http chunk read failed")?;
            if n == 0 {
                return Err(anyhow!("unexpected eof in chunked response body"));
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes as u64 {
                return Err(anyhow!("http response body exceeded size limit"));
            }
            writer
                .write_all(&buf[..n])
                .context("failed writing response body")?;
            remaining = remaining.saturating_sub(n as u64);
        }
        let mut crlf = [0u8; 2];
        timeout(remaining_budget(deadline)?, reader.read_exact(&mut crlf))
            .await
            .map_err(|_| anyhow!("http chunk terminator timed out"))?
            .context("truncated chunked response terminator")?;
        if crlf != *b"\r\n" {
            return Err(anyhow!("malformed chunked response terminator"));
        }
    }
}

async fn read_fixed_length_body<R: AsyncBufRead + Unpin, W: io::Write>(
    reader: &mut R,
    mut remaining: u64,
    max_bytes: usize,
    writer: &mut W,
    deadline: Instant,
) -> Result<u64> {
    if remaining > max_bytes as u64 {
        return Err(anyhow!("http response body exceeded size limit"));
    }
    let mut total = 0u64;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    while remaining > 0 {
        let chunk_len = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = timeout(
            remaining_budget(deadline)?,
            reader.read(&mut buf[..chunk_len]),
        )
        .await
        .map_err(|_| anyhow!("http body read timed out"))?
        .context("http body read failed")?;
        if n == 0 {
            return Err(anyhow!("unexpected eof in fixed-length response body"));
        }
        writer
            .write_all(&buf[..n])
            .context("failed writing response body")?;
        total = total.saturating_add(n as u64);
        remaining = remaining.saturating_sub(n as u64);
    }
    Ok(total)
}

async fn read_eof_body<R: AsyncBufRead + Unpin, W: io::Write>(
    reader: &mut R,
    max_bytes: usize,
    writer: &mut W,
    deadline: Instant,
) -> Result<u64> {
    let mut total = 0u64;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = timeout(remaining_budget(deadline)?, reader.read(&mut buf))
            .await
            .map_err(|_| anyhow!("http body read timed out"))?
            .context("http body read failed")?;
        if n == 0 {
            return Ok(total);
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes as u64 {
            return Err(anyhow!("http response body exceeded size limit"));
        }
        writer
            .write_all(&buf[..n])
            .context("failed writing response body")?;
    }
}

async fn read_line_bounded_raw<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<String> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let avail = reader.fill_buf().await.context("http read failed")?;
        if avail.is_empty() {
            return Err(anyhow!("unexpected eof reading http header"));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                return Err(anyhow!("http header line exceeded limit"));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len().saturating_add(len) > max_len {
            return Err(anyhow!("http header line exceeded limit"));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).context("non-utf8 http header line")
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
    deadline: Instant,
) -> Result<String> {
    timeout(
        remaining_budget(deadline)?,
        read_line_bounded_raw(reader, max_len),
    )
    .await
    .map_err(|_| anyhow!("http header read timed out"))?
}

async fn drain_trailers<R: AsyncBufRead + Unpin>(reader: &mut R, deadline: Instant) -> Result<()> {
    let mut seen = 0usize;
    loop {
        let line = read_line_bounded(reader, MAX_HEADER_LINE_BYTES, deadline).await?;
        if line.is_empty() {
            return Ok(());
        }
        seen = seen.saturating_add(line.len());
        if seen > MAX_TRAILER_BYTES {
            return Err(anyhow!("chunked response trailers exceeded limit"));
        }
    }
}

fn check_status(resp: &BufferedResponse) -> Result<()> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    Err(format_http_error(resp.status, &resp.body))
}

fn format_http_error(status: u16, body: &[u8]) -> anyhow::Error {
    if let Ok(dto) = serde_json::from_slice::<ErrorDto>(body) {
        return anyhow!("http {status}: {}", dto.error);
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        anyhow!("http {status}")
    } else {
        anyhow!("http {status}: {trimmed}")
    }
}

#[cfg(feature = "files")]
async fn stream_file_to_writer<W: AsyncWrite + Unpin>(
    path: &Path,
    expected_size: u64,
    stream: &mut W,
    wait: Duration,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<io::Result<Vec<u8>>>(4);
    let read_path = path.to_path_buf();
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut file = match File::open(&read_path) {
            Ok(f) => f,
            Err(err) => {
                let _ = tx.blocking_send(Err(err));
                return;
            }
        };
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });

    let mut sent = 0u64;
    while let Some(item) = rx.recv().await {
        let chunk = item.context("failed reading local file during upload")?;
        let Some(next_sent) = sent
            .checked_add(chunk.len() as u64)
            .filter(|&total| total <= expected_size)
        else {
            drop(rx);
            let _ = reader_task.await;
            return Err(anyhow!(
                "file size exceeded content-length during upload (expected {expected_size} bytes)"
            ));
        };
        timeout(wait, stream.write_all(&chunk))
            .await
            .map_err(|_| anyhow!("http upload write timed out"))?
            .context("failed writing file chunk")?;
        sent = next_sent;
    }
    let _ = reader_task.await;
    if sent != expected_size {
        return Err(anyhow!(
            "file size changed during upload (expected {expected_size}, sent {sent})"
        ));
    }
    timeout(wait, stream.flush())
        .await
        .map_err(|_| anyhow!("http upload flush timed out"))?
        .context("failed flushing upload stream")
}

#[cfg(feature = "files")]
fn find_header<'a>(headers: &'a [(String, String)], name_lower: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name_lower)
        .map(|(_, v)| v.as_str())
}

fn merge_ingest_summary(total: &mut HttpIngestSummary, part: &IngestSummaryDto) {
    total.accepted = total.accepted.saturating_add(part.accepted);
    if total.first_sequence.is_none() {
        total.first_sequence = part.first_sequence;
    }
    if part.last_sequence.is_some() {
        total.last_sequence = part.last_sequence;
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[usize::from(b >> 4)] as char);
            out.push(HEX_UPPER[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

fn append_query_param(target: &mut String, first: &mut bool, key: &str, value: &str) {
    target.push(if *first { '?' } else { '&' });
    *first = false;
    target.push_str(key);
    target.push('=');
    target.push_str(&percent_encode(value));
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

fn strip_line_end(bytes: &[u8]) -> &[u8] {
    let no_lf = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    no_lf.strip_suffix(b"\r").unwrap_or(no_lf)
}

fn is_blank_ascii(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_and_ssrf_ip_validation() {
        assert!(validate_webhook_url("https://hooks.example.com/enola?token=abc").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook").is_ok());
        assert!(validate_webhook_url("https://hooks.example.com?k=1").is_ok());
        assert!(validate_webhook_url("https://hooks.example.com/hook#frag").is_err());
        assert!(validate_webhook_url("ftp://hooks.example.com/hook").is_err());
        assert!(validate_webhook_url("https://user@hooks.example.com/hook").is_err());

        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_private_or_special_ip(ip), "expected blocked: {blocked}");
        }
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(!is_private_or_special_ip(ip), "expected public: {public}");
        }
    }

    #[test]
    fn parse_url_supports_ipv4_ipv6_https_and_base_paths() {
        let v4 = parse_url("http://127.0.0.1:8080").unwrap();
        assert!(!v4.use_tls);
        assert_eq!(v4.host, "127.0.0.1");
        assert_eq!(v4.port, 8080);
        assert_eq!(v4.host_header, "127.0.0.1:8080");
        assert_eq!(v4.base_path, "");

        let v6 = parse_url("http://[::1]:8080/prefix/").unwrap();
        assert!(!v6.use_tls);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.host_header, "[::1]:8080");
        assert_eq!(v6.base_path, "/prefix");

        let tls = parse_url("https://enola.example.com").unwrap();
        assert!(tls.use_tls);
        assert_eq!(tls.host, "enola.example.com");
        assert_eq!(tls.port, 443);
        assert_eq!(tls.host_header, "enola.example.com");

        assert!(parse_url("ftp://127.0.0.1:8080").is_err());
        assert!(parse_url("http://[::1:8080").is_err());
        assert!(parse_url("http://127.0.0.1:8080\r\nEvil: 1").is_err());
        assert!(parse_url("http://example.com?foo=bar").is_err());
        assert!(parse_url("http://example.com#frag").is_err());
        assert!(parse_url("http://example.com/prefix?foo=bar").is_err());
        assert!(parse_url("http://127.0.0.1:8080/a b").is_err());
        assert!(parse_url("http://127.0.0.1:8080\t").is_err());
        assert!(parse_url(" http://127.0.0.1:8080").is_err());
        assert!(parse_url("http://127.0.0.1:8080\0").is_err());
    }

    #[test]
    fn config_and_ingest_params_support_equality() {
        let cfg_a = HttpClientConfig {
            base_url: "http://127.0.0.1:8080".to_owned(),
            token: Some("secret".to_owned()),
            ca_cert: None,
            timeout: Duration::from_secs(10),
        };
        assert_eq!(cfg_a, cfg_a.clone());

        let params_a = HttpIngestParams {
            source: "app".to_owned(),
            default_stream: Some("chat-1".to_owned()),
            default_kind: Some("message".to_owned()),
            default_version: 1,
            lane: "live".to_owned(),
            batch_size: 256,
            plain_text: false,
        };
        assert_eq!(params_a, params_a.clone());
    }

    #[test]
    fn percent_encode_escapes_reserved_and_utf8_bytes() {
        assert_eq!(percent_encode("chat-1_ok.a~b"), "chat-1_ok.a~b");
        assert_eq!(percent_encode("a b/c?d#e%f"), "a%20b%2Fc%3Fd%23e%25f");
    }

    #[tokio::test]
    async fn chunked_response_decoder_handles_extensions_and_rejects_invalid_sizes() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trail: 1\r\n\r\n";
        let mut reader = BufReader::new(&raw[..]);
        let head = read_response_head(&mut reader, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(head.is_chunked);
        let mut out = Vec::new();
        read_body_to_writer(
            &mut reader,
            &head,
            false,
            1024,
            &mut out,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(out, b"hello world");

        let truncated = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        let mut bad_reader = BufReader::new(&truncated[..]);
        let bad_head = read_response_head(&mut bad_reader, Duration::from_secs(5))
            .await
            .unwrap();
        let mut bad_out = Vec::new();
        assert!(
            read_body_to_writer(
                &mut bad_reader,
                &bad_head,
                false,
                1024,
                &mut bad_out,
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .is_err()
        );

        let plus_size = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+10\r\n0123456789abcdef\r\n0\r\n\r\n";
        let mut plus_reader = BufReader::new(&plus_size[..]);
        let plus_head = read_response_head(&mut plus_reader, Duration::from_secs(5))
            .await
            .unwrap();
        let mut plus_out = Vec::new();
        let plus_err = read_body_to_writer(
            &mut plus_reader,
            &plus_head,
            false,
            1024,
            &mut plus_out,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            plus_err.contains("malformed chunked response size"),
            "{plus_err}"
        );

        let oversized = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffff\r\n";
        let mut over_reader = BufReader::new(&oversized[..]);
        let over_head = read_response_head(&mut over_reader, Duration::from_secs(5))
            .await
            .unwrap();
        let mut over_out = Vec::new();
        let over_err = read_body_to_writer(
            &mut over_reader,
            &over_head,
            false,
            1024,
            &mut over_out,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(over_err.contains("exceeded size limit"), "{over_err}");
        assert!(over_out.is_empty());
    }

    #[tokio::test]
    async fn read_response_head_caps_continue_responses_at_four() {
        let mut ok_raw = Vec::new();
        for _ in 0..4 {
            ok_raw.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        ok_raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut ok_reader = BufReader::new(ok_raw.as_slice());
        let ok_head = read_response_head(&mut ok_reader, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(ok_head.status, 200);

        let mut too_many = Vec::new();
        for _ in 0..5 {
            too_many.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        too_many.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut bad_reader = BufReader::new(too_many.as_slice());
        let err = read_response_head(&mut bad_reader, Duration::from_secs(5))
            .await
            .err()
            .expect("more than four 100 Continue responses must fail")
            .to_string();
        assert!(err.contains("too many 100 continue"), "{err}");
    }

    #[cfg(feature = "files")]
    #[tokio::test]
    async fn stream_file_to_writer_rejects_growing_file_before_writing_excess() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("growing.bin");
        std::fs::write(&file_path, b"0123456789abcdef").unwrap();

        let mut out = Vec::new();
        let err = stream_file_to_writer(&file_path, 8, &mut out, Duration::from_secs(5))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("exceeded content-length"), "{err}");
        assert!(
            out.len() <= 8,
            "wrote {} bytes past expected_size=8",
            out.len()
        );
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let w = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&w[..chunk.len()]);
            }
        }
    }

    fn fuzz_seed() -> u64 {
        std::env::var("ENOLA_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x4779_c11e_2026_0007)
    }

    fn fuzz_cases(default: usize) -> usize {
        std::env::var("ENOLA_FUZZ_CASES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default)
    }

    fn mutate_response(rng: &mut SplitMix64, buf: &mut Vec<u8>) {
        match rng.gen_range(6) {
            0 if !buf.is_empty() => {
                let flips = 1 + rng.gen_range(4);
                for _ in 0..flips {
                    let idx = rng.gen_range(buf.len());
                    buf[idx] ^= 1u8 << rng.gen_range(8);
                }
            }
            1 if !buf.is_empty() => {
                let cut = rng.gen_range(buf.len());
                buf.truncate(cut);
            }
            2 if !buf.is_empty() => {
                const TOKENS: [&[u8]; 7] = [
                    b"HTTP/1.1 100 Continue\r\n\r\n",
                    b"Transfer-Encoding: chunked\r\n",
                    b"Content-Length: 9999999\r\n",
                    b"ffffffffffffffff\r\n",
                    b"\r\n",
                    b"\0",
                    b"X-Trailer: ",
                ];
                let pos = rng.gen_range(buf.len());
                let ins = TOKENS[rng.gen_range(TOKENS.len())];
                buf.splice(pos..pos, ins.iter().copied());
            }
            3 => {
                let extra = 1 + rng.gen_range(64);
                let old = buf.len();
                buf.resize(old + extra, 0);
                rng.fill_bytes(&mut buf[old..]);
            }
            4 if buf.len() >= 2 => {
                let a = rng.gen_range(buf.len());
                let b = rng.gen_range(buf.len());
                buf.swap(a, b);
            }
            _ => {
                let len = rng.gen_range(512);
                buf.resize(len, 0);
                rng.fill_bytes(buf);
            }
        }
    }

    #[tokio::test]
    async fn fuzz_response_head_and_body_reader_never_panic_or_exceed_cap() {
        const MAX_BODY: usize = 64 << 10;
        let seed = fuzz_seed();
        let cases = fuzz_cases(400);
        let mut rng = SplitMix64::new(seed);
        let wait = Duration::from_secs(2);

        // 1. Deterministic adversarial edge cases: 100 Continue loops, trailer floods, +CL, EOF flood.
        let mut continue_loop = Vec::new();
        for _ in 0..8 {
            continue_loop.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        continue_loop.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let mut r = BufReader::new(continue_loop.as_slice());
        assert!(read_response_head(&mut r, wait).await.is_err());

        let plus_cl = b"HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\ntest";
        let mut r = BufReader::new(&plus_cl[..]);
        assert!(read_response_head(&mut r, wait).await.is_err());

        let mut bad_trailers =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n".to_vec();
        for i in 0..20 {
            bad_trailers.extend_from_slice(format!("X-T-{i}: {}\r\n", "z".repeat(600)).as_bytes());
        }
        bad_trailers.extend_from_slice(b"\r\n");
        let mut r = BufReader::new(bad_trailers.as_slice());
        let head = read_response_head(&mut r, wait).await.unwrap();
        let mut out = Vec::new();
        assert!(
            read_body_to_writer(
                &mut r,
                &head,
                false,
                MAX_BODY,
                &mut out,
                Instant::now() + wait
            )
            .await
            .is_err()
        );

        let mut eof_flood = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        eof_flood.resize(eof_flood.len() + MAX_BODY + 16, b'x');
        let mut r = BufReader::new(eof_flood.as_slice());
        let head = read_response_head(&mut r, wait).await.unwrap();
        let mut out = Vec::new();
        assert!(
            read_body_to_writer(
                &mut r,
                &head,
                false,
                MAX_BODY,
                &mut out,
                Instant::now() + wait
            )
            .await
            .is_err()
        );

        // 2. Randomized mutations of valid responses & arbitrary random byte streams.
        let seeds: [&[u8]; 5] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-End: 1\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nunframed eof body",
        ];

        for case in 0..cases {
            let mut raw = if case % 3 == 0 {
                let len = rng.gen_range(512);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                v
            } else {
                let mut v = seeds[case % seeds.len()].to_vec();
                mutate_response(&mut rng, &mut v);
                v
            };
            if raw.len() > (128 << 10) {
                raw.truncate(128 << 10);
            }
            let mut reader = BufReader::new(raw.as_slice());
            if let Ok(head) = read_response_head(&mut reader, wait).await {
                let mut out = Vec::new();
                let is_head_req = case % 7 == 0;
                if let Ok(written) = read_body_to_writer(
                    &mut reader,
                    &head,
                    is_head_req,
                    MAX_BODY,
                    &mut out,
                    Instant::now() + wait,
                )
                .await
                {
                    assert!(
                        written <= MAX_BODY as u64 && out.len() <= MAX_BODY,
                        "response body exceeded cap: written={written}, len={}",
                        out.len()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn post_json_enforces_total_deadline_against_slow_drip_webhook() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for mode in 0..2u8 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let _ = socket.read(&mut req_buf).await;
                    if mode == 0 {
                        let _ = socket
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n")
                            .await;
                        let _ = socket.flush().await;
                        for _ in 0..40 {
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            if socket.write_all(b"x").await.is_err() {
                                break;
                            }
                            let _ = socket.flush().await;
                        }
                    } else {
                        let _ = socket
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        let _ = socket.flush().await;
                        for _ in 0..40 {
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            if socket.write_all(b"1\r\nx\r\n").await.is_err() {
                                break;
                            }
                            let _ = socket.flush().await;
                        }
                    }
                });
            }
        });

        let url = format!("http://{addr}/hook");
        for label in ["content-length", "chunked"] {
            let started = Instant::now();
            let err = post_json(&url, &[], b"{}", Duration::from_millis(300), true)
                .await
                .expect_err("slow-drip webhook must time out");
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(900),
                "{label} slow-drip took {elapsed:?} (err: {err})"
            );
        }
        server.abort();
    }
}
