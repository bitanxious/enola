use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use kernel::{
    Capabilities, Cursor, DedupKey, Draft, FileHash, IngressLane, InstanceName, KernelClient, Key,
    Kind, MAX_PAYLOAD_BYTES, MediaHint, NodeId, Origin, Payload, Query, Sequence, StoredEvent,
    Stream, StreamId, Timestamp,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;

use crate::config::{ApiSection, ResolvedApiToken};
use crate::http::{
    BodyError, BoxFuture, HttpBody, HttpHandler, HttpResponse, HttpServerConfig, HttpServerHandle,
    HttpTlsConfig, HttpWriter, RequestHead, ct_eq_32, sha256_bytes,
};
use crate::shapes::{parse_dedup_hex, parse_file_hash_hex};

const DEFAULT_QUERY_LIMIT: usize = 100;
const DEFAULT_LATEST_LIMIT: usize = 50;
const MAX_HTTP_QUERY_LIMIT: usize = 10_000;
const MAX_ATOMIC_EVENTS_BYTES: u64 = 16 << 20;
const MAX_NDJSON_LINE_BYTES: usize = MAX_PAYLOAD_BYTES * 2;
const NDJSON_BATCH_EVENTS: usize = 512;
const NDJSON_BATCH_BYTES: usize = 2 << 20;
const STREAM_FILE_CHUNK_BYTES: usize = 64 << 10;
const UPLOAD_PIPE_CHUNKS: usize = 8;
const UPLOAD_SEM_TIMEOUT: Duration = Duration::from_secs(5);
const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug, Clone)]
pub struct ApiServerConfig {
    pub bind: SocketAddr,
    pub tls: Option<HttpTlsConfig>,
    pub max_connections: usize,
    pub max_concurrent_uploads: usize,
    pub max_events_body_bytes: u64,
    pub max_file_upload_bytes: u64,
    pub tokens: Vec<ResolvedApiToken>,
}

pub struct ApiServerHandle {
    inner: HttpServerHandle,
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
pub struct OriginInput {
    pub node: String,
    pub sequence: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestRecord {
    pub source: Option<String>,
    pub stream: Option<String>,
    pub kind: Option<String>,
    pub version: Option<u16>,
    pub key: Option<String>,
    pub at: Option<serde_json::Value>,
    pub parent: Option<OriginInput>,
    pub dedup_key: Option<String>,
    pub payload: Option<serde_json::Value>,
    pub payload_base64: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginJson {
    pub node: String,
    pub sequence: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredEventJson {
    pub sequence: u64,
    pub source: String,
    pub stream: String,
    pub kind: String,
    pub version: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub at: i64,
    pub ingested_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<OriginJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<OriginJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamJson {
    source: String,
    stream: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CursorJson {
    at: i64,
    sequence: u64,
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
    tokens: Vec<ResolvedApiToken>,
    upload_sem: Arc<Semaphore>,
    max_events_body_bytes: u64,
    max_file_upload_bytes: u64,
}

enum UploadMsg {
    Chunk(Vec<u8>),
    Finish,
}

struct ChannelUploadReader {
    rx: mpsc::Receiver<UploadMsg>,
    current: Vec<u8>,
    offset: usize,
    hasher: Sha256,
    expected_hash: Option<FileHash>,
    finished: bool,
}

#[derive(Clone, Copy)]
enum ByteRange {
    Full,
    Partial { start: u64, end: u64 },
}

enum Route {
    Healthz,
    Status,
    Events,
    Streams,
    StreamLatest {
        source: String,
        stream: String,
    },
    StreamKey {
        source: String,
        stream: String,
        key: String,
    },
    FilesUpload,
    FileByHash {
        hash: String,
    },
    NotFound,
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
            max_connections: section.max_connections,
            max_concurrent_uploads: section.max_concurrent_uploads,
            max_events_body_bytes: section.max_events_body_mib.saturating_mul(1 << 20),
            max_file_upload_bytes: section.max_file_upload_mib.saturating_mul(1 << 20),
            tokens,
        }
    }
}

impl ApiServerHandle {
    pub async fn start(config: ApiServerConfig, kernel: KernelClient) -> Result<Self> {
        let mut http_cfg = HttpServerConfig::new(config.bind);
        http_cfg.max_connections = config.max_connections;
        http_cfg.tls = config.tls;
        let handler = Arc::new(ApiHandler {
            kernel,
            tokens: config.tokens,
            upload_sem: Arc::new(Semaphore::new(config.max_concurrent_uploads.max(1))),
            max_events_body_bytes: config.max_events_body_bytes,
            max_file_upload_bytes: config.max_file_upload_bytes,
        });
        let inner = HttpServerHandle::start(http_cfg, handler).await?;
        Ok(Self { inner })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    pub async fn stop(self) {
        self.inner.stop().await;
    }
}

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
    fn authenticate(&self, head: &RequestHead) -> Option<&ResolvedApiToken> {
        let raw = head.bearer_token()?;
        let digest = sha256_bytes(raw.as_bytes());
        let mut matched: Option<&ResolvedApiToken> = None;
        for token in &self.tokens {
            if ct_eq_32(&digest, &token.sha256) {
                matched = Some(token);
            }
        }
        matched
    }

    async fn dispatch<'a, 'b>(
        &'a self,
        head: RequestHead,
        body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> bool {
        let route = match_route(&head.path);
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
            let resp = HttpResponse::json("200 OK", br#"{"status":"ok"}"#.to_vec());
            return writer.write_response(&resp, false).await.is_ok();
        }

        let Some(token) = self.authenticate(&head) else {
            let resp = json_error_response("401 Unauthorized", "missing or invalid bearer token")
                .with_header("WWW-Authenticate", "Bearer");
            let _ = writer.write_response(&resp, true).await;
            return false;
        };

        match route {
            Route::Healthz => unreachable!(),
            Route::Status => self.handle_status(&head, token, writer).await,
            Route::Streams => self.handle_streams(&head, token, writer).await,
            Route::Events => match head.method.as_str() {
                "POST" => self.handle_ingest(&head, token, body, writer).await,
                "GET" | "HEAD" => self.handle_query(&head, token, writer).await,
                _ => {
                    send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                        .await
                }
            },
            Route::StreamLatest { source, stream } => {
                self.handle_latest(&head, token, &source, &stream, writer)
                    .await
            }
            Route::StreamKey {
                source,
                stream,
                key,
            } => {
                self.handle_find(&head, token, &source, &stream, &key, writer)
                    .await
            }
            Route::FilesUpload => {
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
            Route::FileByHash { hash } => match head.method.as_str() {
                "HEAD" => self.handle_file_head(token, &hash, writer).await,
                "GET" => self.handle_file_get(&head, token, &hash, writer).await,
                _ => {
                    send_json_error(writer, "405 Method Not Allowed", "method not allowed", true)
                        .await
                }
            },
            Route::NotFound => send_json_error(writer, "404 Not Found", "not found", true).await,
        }
    }

    async fn handle_status(
        &self,
        head: &RequestHead,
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
        head: &RequestHead,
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
        let reader = Arc::clone(self.kernel.journal());
        let streams = match tokio::task::spawn_blocking(move || reader.streams()).await {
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
        };
        let filtered: Vec<StreamJson> = streams
            .into_iter()
            .filter(|sid| token_allows_source(token, &sid.source))
            .map(|sid| StreamJson {
                source: sid.source.to_string(),
                stream: sid.stream.to_string(),
            })
            .collect();
        send_json_ok(writer, &serde_json::json!({ "streams": filtered })).await
    }

    async fn handle_ingest(
        &self,
        head: &RequestHead,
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
        let mut prepared = Vec::with_capacity(records.len());
        for (idx, rec) in records.into_iter().enumerate() {
            match ingest_record_to_draft(rec, &defaults) {
                Ok((src, draft)) => {
                    if !token_allows_source(token, &src) {
                        return send_json_error(
                            writer,
                            "403 Forbidden",
                            &format!(
                                "record {}: token is not allowed to write to source {src}",
                                idx + 1
                            ),
                            false,
                        )
                        .await;
                    }
                    prepared.push((src, draft));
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

    #[allow(clippy::too_many_lines)]
    async fn ingest_ndjson_streaming(
        &self,
        defaults: &IngestDefaults,
        lane: IngressLane,
        token: &ResolvedApiToken,
        body: &mut HttpBody<'_>,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        let mut pending_line = Vec::<u8>::with_capacity(4 << 10);
        let mut batch_source: Option<InstanceName> = None;
        let mut batch_drafts: Vec<Draft> = Vec::with_capacity(NDJSON_BATCH_EVENTS);
        let mut batch_bytes = 0usize;
        let mut accepted = 0u64;
        let mut first_seq: Option<u64> = None;
        let mut last_seq: Option<u64> = None;
        let mut line_no = 0usize;

        loop {
            let chunk_opt = match body.next_chunk().await {
                Ok(c) => c,
                Err(err) => {
                    if !batch_drafts.is_empty()
                        && let Some(src) = batch_source.take()
                        && let Ok(Some(first)) = self
                            .kernel
                            .ingest_drafts(src, std::mem::take(&mut batch_drafts), lane)
                            .await
                    {
                        let n = accepted;
                        let _ = (first, n);
                    }
                    return send_body_error(writer, &err).await;
                }
            };

            let eof = chunk_opt.is_none();
            if let Some(chunk) = chunk_opt {
                for &b in &chunk {
                    if b == b'\n' {
                        line_no += 1;
                        let line_bytes = strip_cr(&pending_line);
                        if !is_blank_ascii(line_bytes) {
                            let parsed = parse_ndjson_line(line_bytes, defaults, token);
                            let (src, draft) = match parsed {
                                Ok(pair) => pair,
                                Err((status, msg)) => {
                                    if !batch_drafts.is_empty()
                                        && let Some(prev_src) = batch_source.take()
                                        && let Ok(count_and_seq) = flush_single_run(
                                            &self.kernel,
                                            prev_src,
                                            std::mem::take(&mut batch_drafts),
                                            lane,
                                        )
                                        .await
                                    {
                                        apply_commit_stats(
                                            count_and_seq,
                                            &mut accepted,
                                            &mut first_seq,
                                            &mut last_seq,
                                        );
                                    }
                                    return send_partial_error(
                                        writer, status, msg, line_no, accepted, first_seq, last_seq,
                                    )
                                    .await;
                                }
                            };
                            let draft_bytes = draft.payload.len() + 64;
                            let source_changed =
                                batch_source.as_ref().is_some_and(|prev| prev != &src);
                            if !batch_drafts.is_empty()
                                && (source_changed
                                    || batch_drafts.len() >= NDJSON_BATCH_EVENTS
                                    || batch_bytes.saturating_add(draft_bytes) > NDJSON_BATCH_BYTES)
                            {
                                let prev_src = batch_source.take().unwrap_or_else(|| src.clone());
                                match flush_single_run(
                                    &self.kernel,
                                    prev_src,
                                    std::mem::take(&mut batch_drafts),
                                    lane,
                                )
                                .await
                                {
                                    Ok(stats) => apply_commit_stats(
                                        stats,
                                        &mut accepted,
                                        &mut first_seq,
                                        &mut last_seq,
                                    ),
                                    Err(msg) => {
                                        return send_partial_error(
                                            writer,
                                            "500 Internal Server Error",
                                            msg,
                                            line_no,
                                            accepted,
                                            first_seq,
                                            last_seq,
                                        )
                                        .await;
                                    }
                                }
                                batch_bytes = 0;
                            }
                            batch_source = Some(src);
                            batch_bytes = batch_bytes.saturating_add(draft_bytes);
                            batch_drafts.push(draft);
                        }
                        pending_line.clear();
                    } else {
                        if pending_line.len() >= MAX_NDJSON_LINE_BYTES {
                            return send_partial_error(
                                writer,
                                "413 Payload Too Large",
                                "ndjson line exceeds maximum size".to_owned(),
                                line_no + 1,
                                accepted,
                                first_seq,
                                last_seq,
                            )
                            .await;
                        }
                        pending_line.push(b);
                    }
                }
            }

            if eof {
                let tail = strip_cr(&pending_line);
                if !is_blank_ascii(tail) {
                    line_no += 1;
                    let (src, draft) = match parse_ndjson_line(tail, defaults, token) {
                        Ok(pair) => pair,
                        Err((status, msg)) => {
                            if !batch_drafts.is_empty()
                                && let Some(prev_src) = batch_source.take()
                                && let Ok(stats) = flush_single_run(
                                    &self.kernel,
                                    prev_src,
                                    std::mem::take(&mut batch_drafts),
                                    lane,
                                )
                                .await
                            {
                                apply_commit_stats(
                                    stats,
                                    &mut accepted,
                                    &mut first_seq,
                                    &mut last_seq,
                                );
                            }
                            return send_partial_error(
                                writer, status, msg, line_no, accepted, first_seq, last_seq,
                            )
                            .await;
                        }
                    };
                    if batch_source.as_ref().is_some_and(|prev| prev != &src)
                        && let Some(prev_src) = batch_source.take()
                    {
                        match flush_single_run(
                            &self.kernel,
                            prev_src,
                            std::mem::take(&mut batch_drafts),
                            lane,
                        )
                        .await
                        {
                            Ok(stats) => apply_commit_stats(
                                stats,
                                &mut accepted,
                                &mut first_seq,
                                &mut last_seq,
                            ),
                            Err(msg) => {
                                return send_partial_error(
                                    writer,
                                    "500 Internal Server Error",
                                    msg,
                                    line_no,
                                    accepted,
                                    first_seq,
                                    last_seq,
                                )
                                .await;
                            }
                        }
                    }
                    batch_source = Some(src);
                    batch_drafts.push(draft);
                }
                if !batch_drafts.is_empty()
                    && let Some(prev_src) = batch_source.take()
                {
                    match flush_single_run(&self.kernel, prev_src, batch_drafts, lane).await {
                        Ok(stats) => {
                            apply_commit_stats(stats, &mut accepted, &mut first_seq, &mut last_seq);
                        }
                        Err(msg) => {
                            return send_partial_error(
                                writer,
                                "500 Internal Server Error",
                                msg,
                                line_no,
                                accepted,
                                first_seq,
                                last_seq,
                            )
                            .await;
                        }
                    }
                }
                break;
            }
        }

        let summary = IngestSummary {
            accepted,
            first_sequence: first_seq,
            last_sequence: last_seq,
        };
        send_json_ok(writer, &summary).await
    }

    async fn handle_query(
        &self,
        head: &RequestHead,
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
        let allowed_filter = apply_source_scope(&mut query, token);
        let target_limit = query.limit;
        if allowed_filter.is_some() {
            query.limit = 0;
        }
        let reader = Arc::clone(self.kernel.journal());
        if format_ndjson {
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
        let rows = match tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            reader.visit_query(&query, &mut |stored| {
                if let Some(ref allowed) = allowed_filter
                    && !allowed.contains(&stored.event.source)
                {
                    return true;
                }
                out.push(stored_event_to_json(stored, raw_b64, parse_json));
                out.len() < target_limit
            })?;
            Ok::<Vec<StoredEventJson>, kernel::StorageError>(out)
        })
        .await
        {
            Ok(Ok(rows)) => rows,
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
        };
        send_json_ok(writer, &serde_json::json!({ "events": rows })).await
    }

    async fn handle_latest(
        &self,
        head: &RequestHead,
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
        let reader = Arc::clone(self.kernel.journal());
        let rows =
            match tokio::task::spawn_blocking(move || reader.latest(&sid, before, limit)).await {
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
                        "latest task interrupted",
                        true,
                    )
                    .await;
                }
            };
        let next_cursor = rows.last().map(|stored| CursorJson {
            at: stored.event.at.as_millis(),
            sequence: stored.sequence.get(),
        });
        let events: Vec<StoredEventJson> = rows
            .iter()
            .map(|s| stored_event_to_json(s, raw_b64, parse_json))
            .collect();
        send_json_ok(
            writer,
            &serde_json::json!({ "events": events, "nextCursor": next_cursor }),
        )
        .await
    }

    async fn handle_find(
        &self,
        head: &RequestHead,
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
        let reader = Arc::clone(self.kernel.journal());
        let rows = match tokio::task::spawn_blocking(move || reader.find(&sid, &key)).await {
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
                    "find task interrupted",
                    true,
                )
                .await;
            }
        };
        let events: Vec<StoredEventJson> = rows
            .iter()
            .map(|s| stored_event_to_json(s, raw_b64, parse_json))
            .collect();
        send_json_ok(writer, &serde_json::json!({ "events": events })).await
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_file_upload(
        &self,
        head: &RequestHead,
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

    async fn handle_file_get(
        &self,
        head: &RequestHead,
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
        head: RequestHead,
        body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> BoxFuture<'a, bool> {
        Box::pin(self.dispatch(head, body, writer))
    }
}

pub fn ingest_record_to_draft(
    record: IngestRecord,
    defaults: &IngestDefaults,
) -> Result<(InstanceName, Draft), String> {
    let source = match record.source {
        Some(raw) => InstanceName::try_from(raw.as_str()).map_err(|e| e.to_string())?,
        None => defaults
            .source
            .clone()
            .ok_or_else(|| "missing event source".to_owned())?,
    };
    let stream = match record.stream {
        Some(raw) => Stream::try_from(raw.as_str()).map_err(|e| e.to_string())?,
        None => defaults
            .stream
            .clone()
            .ok_or_else(|| "missing event stream".to_owned())?,
    };
    let kind = match record.kind {
        Some(raw) => Kind::try_from(raw.as_str()).map_err(|e| e.to_string())?,
        None => defaults
            .kind
            .clone()
            .ok_or_else(|| "missing event kind".to_owned())?,
    };
    let version = record.version.unwrap_or_else(|| defaults.version.max(1));
    let key = record
        .key
        .map(|raw| Key::try_from(raw.as_str()).map_err(|e| e.to_string()))
        .transpose()?;
    let at = match record.at {
        None => Timestamp::now(),
        Some(serde_json::Value::Number(num)) => {
            let ms = num
                .as_i64()
                .ok_or_else(|| "timestamp number must be a signed 64-bit integer".to_owned())?;
            Timestamp::from_millis(ms)
        }
        Some(serde_json::Value::String(text)) => parse_timestamp_str(&text)?,
        Some(_) => return Err("at must be epoch milliseconds or RFC 3339 string".to_owned()),
    };
    let parent = record
        .parent
        .map(|p| {
            let node = parse_node_id_hex(&p.node)?;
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
        .map(|raw| {
            parse_dedup_hex(&raw)
                .ok_or_else(|| "dedupKey must be 32 lowercase hex characters".to_owned())
        })
        .transpose()?;
    let payload_bytes = match (record.payload, record.payload_base64) {
        (Some(_), Some(_)) => {
            return Err("payload and payloadBase64 are mutually exclusive".to_owned());
        }
        (Some(serde_json::Value::String(text)), None) => text.into_bytes(),
        (Some(other), None) => serde_json::to_vec(&other).map_err(|e| e.to_string())?,
        (None, Some(b64)) => decode_base64(&b64).map_err(str::to_owned)?,
        (None, None) => Vec::new(),
    };
    if payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(format!(
            "payload of {} bytes exceeds limit of {MAX_PAYLOAD_BYTES}",
            payload_bytes.len()
        ));
    }
    Ok((
        source,
        Draft {
            kind,
            version,
            stream,
            key,
            at,
            ingested_at: None,
            origin: None,
            parent,
            dedup_key,
            payload: Payload::from(payload_bytes),
        },
    ))
}

pub fn stored_event_to_json(
    stored: &StoredEvent,
    always_base64: bool,
    parse_json: bool,
) -> StoredEventJson {
    let ev = &stored.event;
    let raw = ev.payload.as_ref();
    let utf8 = std::str::from_utf8(raw).ok();
    let payload_text = utf8.map(str::to_owned);
    let payload_base64 = if always_base64 || utf8.is_none() {
        Some(encode_base64(raw))
    } else {
        None
    };
    let payload_json = if parse_json {
        serde_json::from_slice::<serde_json::Value>(raw).ok()
    } else {
        None
    };
    StoredEventJson {
        sequence: stored.sequence.get(),
        source: ev.source.to_string(),
        stream: ev.stream.to_string(),
        kind: ev.kind.to_string(),
        version: ev.version,
        key: ev.key.as_ref().map(ToString::to_string),
        at: ev.at.as_millis(),
        ingested_at: ev.ingested_at.as_millis(),
        origin: ev.origin.map(|o| OriginJson {
            node: o.node.to_string(),
            sequence: o.sequence.get(),
        }),
        parent: ev.parent.map(|p| OriginJson {
            node: p.node.to_string(),
            sequence: p.sequence.get(),
        }),
        dedup_key: ev.dedup_key.map(format_dedup_key),
        payload_text,
        payload_base64,
        payload_json,
    }
}

pub fn parse_timestamp_str(raw: &str) -> Result<Timestamp, String> {
    let trimmed = raw.trim();
    if let Ok(ms) = trimmed.parse::<i64>() {
        return Ok(Timestamp::from_millis(ms));
    }
    parse_rfc3339_millis(trimmed).map(Timestamp::from_millis)
}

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
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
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

fn match_route(path: &str) -> Route {
    if path == "/healthz" {
        return Route::Healthz;
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let segs: Vec<&str> = trimmed.split('/').collect();
    match segs.as_slice() {
        ["v1", "status"] => Route::Status,
        ["v1", "events"] => Route::Events,
        ["v1", "streams"] => Route::Streams,
        ["v1", "streams", source, stream, "latest"] if !source.is_empty() && !stream.is_empty() => {
            Route::StreamLatest {
                source: (*source).to_owned(),
                stream: (*stream).to_owned(),
            }
        }
        ["v1", "streams", source, stream, "keys", key]
            if !source.is_empty() && !stream.is_empty() && !key.is_empty() =>
        {
            Route::StreamKey {
                source: (*source).to_owned(),
                stream: (*stream).to_owned(),
                key: (*key).to_owned(),
            }
        }
        ["v1", "files"] => Route::FilesUpload,
        ["v1", "files", hash] if !hash.is_empty() => Route::FileByHash {
            hash: (*hash).to_owned(),
        },
        _ => Route::NotFound,
    }
}

fn token_allows_source(token: &ResolvedApiToken, source: &InstanceName) -> bool {
    token
        .allowed_sources
        .as_ref()
        .is_none_or(|allowed| allowed.contains(source))
}

fn parse_ingest_params(
    head: &RequestHead,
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

fn parse_atomic_records(raw: &[u8], is_ndjson: bool) -> Result<Vec<IngestRecord>, String> {
    if is_ndjson {
        let mut out = Vec::new();
        for (idx, line) in raw.split(|&b| b == b'\n').enumerate() {
            let trimmed = strip_cr(line);
            if is_blank_ascii(trimmed) {
                continue;
            }
            let rec: IngestRecord = serde_json::from_slice(trimmed)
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
        serde_json::from_slice::<Vec<IngestRecord>>(raw).map_err(|e| e.to_string())
    } else {
        let one = serde_json::from_slice::<IngestRecord>(raw).map_err(|e| e.to_string())?;
        Ok(vec![one])
    }
}

fn parse_ndjson_line(
    line: &[u8],
    defaults: &IngestDefaults,
    token: &ResolvedApiToken,
) -> Result<(InstanceName, Draft), (&'static str, String)> {
    let record: IngestRecord =
        serde_json::from_slice(line).map_err(|err| ("400 Bad Request", err.to_string()))?;
    let (src, draft) =
        ingest_record_to_draft(record, defaults).map_err(|err| ("400 Bad Request", err))?;
    if !token_allows_source(token, &src) {
        return Err((
            "403 Forbidden",
            format!("token is not allowed to write to source {src}"),
        ));
    }
    Ok((src, draft))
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

fn parse_query_params(head: &RequestHead) -> Result<(Query, bool, bool, bool), String> {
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
    head: &RequestHead,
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

fn query_bool(head: &RequestHead, key: &str) -> bool {
    head.query_param(key)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn json_error_response(status: &'static str, message: &str) -> HttpResponse {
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

async fn send_json_error(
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

async fn stream_ndjson_query(
    reader: Arc<dyn kernel::JournalReader>,
    query: Query,
    allowed_filter: Option<Vec<InstanceName>>,
    target_limit: usize,
    raw_b64: bool,
    parse_json: bool,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let (tx, mut rx) = mpsc::channel::<Result<Vec<u8>, String>>(16);
    let worker = tokio::task::spawn_blocking(move || {
        let mut sent = 0usize;
        let res = reader.visit_query(&query, &mut |stored| {
            if let Some(ref allowed) = allowed_filter
                && !allowed.contains(&stored.event.source)
            {
                return true;
            }
            let row = stored_event_to_json(stored, raw_b64, parse_json);
            let Ok(mut line) = serde_json::to_vec(&row) else {
                return false;
            };
            line.push(b'\n');
            if tx.blocking_send(Ok(line)).is_err() {
                return false;
            }
            sent += 1;
            sent < target_limit
        });
        if let Err(err) = res {
            let _ = tx.blocking_send(Err(err.to_string()));
        }
    });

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
        drop(rx);
        let _ = worker.await;
        return false;
    }
    let mut ok = true;
    while let Some(item) = rx.recv().await {
        if let Ok(line) = item {
            if writer.write_chunk(&line).await.is_err() {
                ok = false;
                break;
            }
        } else {
            ok = false;
            break;
        }
    }
    drop(rx);
    let _ = worker.await;
    if ok {
        return writer.finish_chunked().await.is_ok();
    }
    false
}

async fn stream_file_range(
    mut reader: kernel::FileReader,
    meta: kernel::FileMeta,
    range: ByteRange,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let (status, start, mut remaining, content_range) = match range {
        ByteRange::Full => ("200 OK", 0u64, meta.raw_size, None),
        ByteRange::Partial { start, end } => (
            "206 Partial Content",
            start,
            end.saturating_sub(start).saturating_add(1),
            Some(format!("bytes {start}-{end}/{}", meta.raw_size)),
        ),
    };
    if start > 0 {
        let seek_res = tokio::task::spawn_blocking(move || {
            let res = reader.seek(SeekFrom::Start(start));
            (reader, res)
        })
        .await;
        let Ok((returned, Ok(_))) = seek_res else {
            return send_json_error(
                writer,
                "500 Internal Server Error",
                "failed to seek file",
                true,
            )
            .await;
        };
        reader = returned;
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
        return false;
    }
    while remaining > 0 {
        let want = usize::try_from(remaining.min(STREAM_FILE_CHUNK_BYTES as u64))
            .unwrap_or(STREAM_FILE_CHUNK_BYTES);
        let step = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; want];
            let res = reader.read(&mut buf);
            (reader, buf, res)
        })
        .await;
        let Ok((returned, buf, Ok(n))) = step else {
            return false;
        };
        reader = returned;
        if n == 0 || writer.write_raw(&buf[..n]).await.is_err() {
            return false;
        }
        remaining = remaining.saturating_sub(n as u64);
    }
    writer.flush().await.is_ok()
}

fn parse_node_id_hex(hex: &str) -> Result<NodeId, String> {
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

fn format_dedup_key(key: DedupKey) -> String {
    let mut out = String::with_capacity(32);
    for b in key.as_bytes() {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
    }
    out
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn is_blank_ascii(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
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
}
