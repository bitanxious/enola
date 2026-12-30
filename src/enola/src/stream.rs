//! Live HTTP event streaming (`GET /v1/stream`) in Server-Sent Events (SSE) and NDJSON formats.

use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use kernel::{
    Capabilities, FilterExpr, InstanceName, KernelClient, Kind, Query, ReplayOrder, Sequence,
    StorageError, Stream, StreamId,
};
use store::{CompiledFilter, FilterEvalScratch};
use tokio::sync::Semaphore;
use tokio::time::{Instant as TokioInstant, MissedTickBehavior, interval, sleep_until};

use crate::api::{
    AuthGrant, json_error_response, parse_origin_str, parse_timestamp_str, query_bool,
    send_json_error, token_allows_source, write_stored_event_ref_json_into, write_u64_ascii,
};
use crate::config::ResolvedApiToken;
use crate::http::{HttpWriter, RequestHead, ct_eq_32};

const STREAM_BATCH_LIMIT: usize = 256;
const STREAM_CHUNK_FLUSH_BYTES: usize = 32 << 10;
const RETRY_AFTER_SECONDS: &str = "5";

pub(crate) struct StreamContext<'a> {
    pub(crate) kernel: &'a KernelClient,
    pub(crate) tokens: &'a Arc<ArcSwap<Vec<ResolvedApiToken>>>,
    pub(crate) stream_sem: &'a Arc<Semaphore>,
    pub(crate) max_replay_lag: u64,
    pub(crate) max_ttl: Duration,
    pub(crate) auth_recheck: Duration,
    pub(crate) heartbeat: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFormat {
    Sse,
    Ndjson,
}

struct StreamParams {
    cursor: Option<Sequence>,
    format: StreamFormat,
    compiled_filter: Option<CompiledFilter>,
    raw_b64: bool,
    parse_json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainOutcome {
    Continue,
    Close,
}

struct StreamLoopState {
    cursor: Option<Sequence>,
    auth_period: Duration,
    next_auth_recheck: TokioInstant,
    ttl_deadline: TokioInstant,
    scratch: FilterEvalScratch,
    chunk_buf: Vec<u8>,
}

impl StreamFormat {
    const fn content_type(self) -> &'static str {
        match self {
            Self::Sse => "text/event-stream; charset=utf-8",
            Self::Ndjson => "application/x-ndjson; charset=utf-8",
        }
    }
}

/// Handles `GET /v1/stream` with SSE or NDJSON framing, isolated stream permits, and live tailing.
pub(crate) async fn handle_stream(
    ctx: StreamContext<'_>,
    head: &RequestHead<'_>,
    grant: &AuthGrant,
    writer: &mut HttpWriter<'_>,
) -> bool {
    if head.method != "GET" {
        return send_json_error(writer, "405 Method Not Allowed", "method not allowed", true).await;
    }
    if !grant
        .token
        .capabilities
        .contains(Capabilities::READ_JOURNAL)
    {
        return send_json_error(
            writer,
            "403 Forbidden",
            "readJournal capability required",
            true,
        )
        .await;
    }

    let mut head_rx = ctx.kernel.newest();
    let default_cursor = *head_rx.borrow_and_update();
    let params = match parse_stream_params(head, &grant.token, default_cursor) {
        Ok(params) => params,
        Err((status, msg)) => return send_json_error(writer, status, &msg, false).await,
    };

    let Ok(stream_permit) = Arc::clone(ctx.stream_sem).try_acquire_owned() else {
        let resp = json_error_response(
            "503 Service Unavailable",
            "maximum concurrent streams reached",
        )
        .with_header("Retry-After", RETRY_AFTER_SECONDS);
        let _ = writer.write_response(&resp, true).await;
        return false;
    };

    let _stream_guard = writer.upgrade_to_stream(stream_permit);
    let headers = [
        ("Cache-Control", "no-cache".to_owned()),
        ("X-Accel-Buffering", "no".to_owned()),
    ];
    if writer
        .write_stream_headers("200 OK", params.format.content_type(), None, &headers, true)
        .await
        .is_err()
    {
        return false;
    }

    run_stream_loop(&ctx, grant, &params, &mut head_rx, writer).await;
    false
}

async fn run_stream_loop(
    ctx: &StreamContext<'_>,
    grant: &AuthGrant,
    params: &StreamParams,
    head_rx: &mut tokio::sync::watch::Receiver<Option<Sequence>>,
    writer: &mut HttpWriter<'_>,
) {
    let mut heartbeat = interval(ctx.heartbeat.max(Duration::from_millis(50)));
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.tick().await;

    let now = TokioInstant::now();
    let auth_period = ctx.auth_recheck.max(Duration::from_millis(10));
    let mut state = StreamLoopState {
        cursor: params.cursor,
        auth_period,
        next_auth_recheck: now + auth_period,
        ttl_deadline: now + ctx.max_ttl.max(Duration::from_millis(10)),
        scratch: FilterEvalScratch::new(),
        chunk_buf: Vec::with_capacity(8 << 10),
    };
    let cancel = writer.cancel_token().clone();

    loop {
        if cancel.is_cancelled() {
            return;
        }
        let head = *head_rx.borrow_and_update();
        if let Some(head_seq) = head {
            match drain_to_head(ctx, grant, params, &mut state, head_seq, writer).await {
                DrainOutcome::Continue => {}
                DrainOutcome::Close => return,
            }
        }

        tokio::select! {
            changed = head_rx.changed() => {
                if changed.is_err() {
                    let _ = writer.finish_chunked().await;
                    return;
                }
            }
            _ = heartbeat.tick() => {
                if params.format == StreamFormat::Sse
                    && (writer.write_chunk(b": keep-alive\n\n").await.is_err()
                        || writer.flush().await.is_err())
                {
                    return;
                }
            }
            () = sleep_until(state.next_auth_recheck) => {
                state.next_auth_recheck = TokioInstant::now() + state.auth_period;
                if !is_grant_still_valid(ctx.tokens, grant) {
                    return;
                }
            }
            () = sleep_until(state.ttl_deadline) => {
                let _ = write_reconnect_and_finish(writer, params.format).await;
                return;
            }
            () = cancel.cancelled() => {
                return;
            }
        }
    }
}

async fn drain_to_head(
    ctx: &StreamContext<'_>,
    grant: &AuthGrant,
    params: &StreamParams,
    state: &mut StreamLoopState,
    head_seq: Sequence,
    writer: &mut HttpWriter<'_>,
) -> DrainOutcome {
    let shapes = ctx.kernel.shapes();
    let cancel = writer.cancel_token().clone();
    loop {
        if cancel.is_cancelled() {
            return DrainOutcome::Close;
        }
        let now = TokioInstant::now();
        if now >= state.ttl_deadline {
            let _ = write_reconnect_and_finish(writer, params.format).await;
            return DrainOutcome::Close;
        }
        if now >= state.next_auth_recheck {
            state.next_auth_recheck = now + state.auth_period;
            if !is_grant_still_valid(ctx.tokens, grant) {
                return DrainOutcome::Close;
            }
        }

        let cur_raw = state.cursor.map_or(0, Sequence::get);
        if cur_raw >= head_seq.get() {
            return DrainOutcome::Continue;
        }
        if head_seq.get().saturating_sub(cur_raw) > ctx.max_replay_lag {
            let _ = write_error_and_finish(writer, params.format, "replay lag exceeded").await;
            return DrainOutcome::Close;
        }

        let batch = match fetch_next_batch(ctx.kernel, state.cursor).await {
            Ok(events) => events,
            Err(StorageError::Truncated { floor, .. }) => {
                let _ = write_truncated_and_finish(writer, params.format, floor).await;
                return DrainOutcome::Close;
            }
            Err(_) => {
                let _ = write_error_and_finish(writer, params.format, "journal read failed").await;
                return DrainOutcome::Close;
            }
        };
        if batch.is_empty() {
            return DrainOutcome::Continue;
        }

        if write_stream_batch(&batch, params, shapes, state, writer).await == DrainOutcome::Close {
            return DrainOutcome::Close;
        }
    }
}

async fn write_stream_batch(
    batch: &[kernel::StoredEvent],
    params: &StreamParams,
    shapes: &[Arc<dyn kernel::Shape>],
    state: &mut StreamLoopState,
    writer: &mut HttpWriter<'_>,
) -> DrainOutcome {
    state.chunk_buf.clear();
    let mut wrote_any = false;
    for stored in batch {
        state.cursor = Some(stored.sequence);
        let matched = params
            .compiled_filter
            .as_ref()
            .is_none_or(|f| f.matches_event(stored.as_ref(), shapes, &mut state.scratch));
        if !matched {
            continue;
        }
        format_event_frame(
            &mut state.chunk_buf,
            params.format,
            stored,
            params.raw_b64,
            params.parse_json,
        );
        if state.chunk_buf.len() >= STREAM_CHUNK_FLUSH_BYTES {
            if writer.write_chunk(&state.chunk_buf).await.is_err() {
                return DrainOutcome::Close;
            }
            state.chunk_buf.clear();
            wrote_any = true;
        }
    }
    if !state.chunk_buf.is_empty() {
        if writer.write_chunk(&state.chunk_buf).await.is_err() {
            return DrainOutcome::Close;
        }
        wrote_any = true;
    }
    if wrote_any && writer.flush().await.is_err() {
        return DrainOutcome::Close;
    }
    DrainOutcome::Continue
}

async fn fetch_next_batch(
    kernel: &KernelClient,
    cursor: Option<Sequence>,
) -> Result<Vec<kernel::StoredEvent>, StorageError> {
    if let Some(cached) = kernel.read_live_ring(cursor, STREAM_BATCH_LIMIT) {
        return Ok(cached);
    }
    kernel
        .read_after_bounded(cursor, STREAM_BATCH_LIMIT, ReplayOrder::StrictSequence)
        .await
}

fn format_event_frame(
    out: &mut Vec<u8>,
    format: StreamFormat,
    stored: &kernel::StoredEvent,
    raw_b64: bool,
    parse_json: bool,
) {
    match format {
        StreamFormat::Sse => {
            out.extend_from_slice(b"id: ");
            write_u64_ascii(out, stored.sequence.get());
            out.extend_from_slice(b"\nevent: event\ndata: ");
            write_stored_event_ref_json_into(out, stored.as_ref(), raw_b64, parse_json);
            out.extend_from_slice(b"\n\n");
        }
        StreamFormat::Ndjson => {
            write_stored_event_ref_json_into(out, stored.as_ref(), raw_b64, parse_json);
            out.push(b'\n');
        }
    }
}

async fn write_error_and_finish(
    writer: &mut HttpWriter<'_>,
    format: StreamFormat,
    message: &str,
) -> std::io::Result<()> {
    let frame = match format {
        StreamFormat::Sse => format!("event: error\ndata: {{\"error\":\"{message}\"}}\n\n"),
        StreamFormat::Ndjson => format!("{{\"error\":\"{message}\"}}\n"),
    };
    writer.write_chunk(frame.as_bytes()).await?;
    writer.finish_chunked().await
}

async fn write_truncated_and_finish(
    writer: &mut HttpWriter<'_>,
    format: StreamFormat,
    floor: Sequence,
) -> std::io::Result<()> {
    let floor_u64 = floor.get();
    let frame = match format {
        StreamFormat::Sse => format!("event: truncated\ndata: {{\"floor\":{floor_u64}}}\n\n"),
        StreamFormat::Ndjson => format!("{{\"truncated\":{{\"floor\":{floor_u64}}}}}\n"),
    };
    writer.write_chunk(frame.as_bytes()).await?;
    writer.finish_chunked().await
}

async fn write_reconnect_and_finish(
    writer: &mut HttpWriter<'_>,
    format: StreamFormat,
) -> std::io::Result<()> {
    let frame: &[u8] = match format {
        StreamFormat::Sse => b"event: reconnect\ndata: {\"reason\":\"max_ttl\"}\n\n",
        StreamFormat::Ndjson => b"{\"reconnect\":{\"reason\":\"max_ttl\"}}\n",
    };
    writer.write_chunk(frame).await?;
    writer.finish_chunked().await
}

fn is_grant_still_valid(tokens: &Arc<ArcSwap<Vec<ResolvedApiToken>>>, grant: &AuthGrant) -> bool {
    let current = tokens.load();
    let Some(digest) = grant.digest else {
        return current.is_empty();
    };
    let mut found: Option<&ResolvedApiToken> = None;
    for tok in current.iter() {
        if ct_eq_32(&digest, &tok.sha256) {
            found = Some(tok);
        }
    }
    found.is_some_and(|tok| {
        tok.capabilities.contains(Capabilities::READ_JOURNAL)
            && tok.allowed_sources == grant.token.allowed_sources
    })
}

fn parse_stream_params(
    head: &RequestHead<'_>,
    token: &ResolvedApiToken,
    default_cursor: Option<Sequence>,
) -> Result<StreamParams, (&'static str, String)> {
    let cursor = parse_stream_cursor(head, default_cursor).map_err(|m| ("400 Bad Request", m))?;
    let format = parse_stream_format(head).map_err(|m| ("400 Bad Request", m))?;
    let user_filter = parse_stream_filter(head, token)?;
    let compiled_filter = CompiledFilter::compile_with_guards(
        user_filter.as_ref(),
        token.allowed_sources.as_deref(),
        None,
    )
    .map_err(|err| ("400 Bad Request", err.to_string()))?;
    Ok(StreamParams {
        cursor,
        format,
        compiled_filter,
        raw_b64: query_bool(head, "raw"),
        parse_json: query_bool(head, "jsonPayload"),
    })
}

fn parse_stream_cursor(
    head: &RequestHead<'_>,
    default_cursor: Option<Sequence>,
) -> Result<Option<Sequence>, String> {
    if let Some(raw_id) = head.header("last-event-id").map(str::trim)
        && !raw_id.is_empty()
    {
        return parse_nonzero_seq(raw_id, "Last-Event-ID").map(Some);
    }
    if let Some(raw_after) = head
        .query_param("after_seq")
        .or_else(|| head.query_param("afterSeq"))
    {
        let val = raw_after
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid after_seq: expected non-negative integer".to_owned())?;
        return Ok(NonZeroU64::new(val).map(Sequence::new));
    }
    Ok(default_cursor)
}

fn parse_nonzero_seq(raw: &str, name: &str) -> Result<Sequence, String> {
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid {name}: expected positive integer"))?;
    NonZeroU64::new(val)
        .map(Sequence::new)
        .ok_or_else(|| format!("{name} must be >= 1"))
}

fn parse_stream_format(head: &RequestHead<'_>) -> Result<StreamFormat, String> {
    if let Some(fmt) = head.query_param("format") {
        return match fmt.to_ascii_lowercase().as_str() {
            "sse" => Ok(StreamFormat::Sse),
            "ndjson" | "jsonl" => Ok(StreamFormat::Ndjson),
            other => Err(format!("unsupported stream format {other:?}")),
        };
    }
    if let Some(accept) = head.header("accept") {
        for part in accept.split(',') {
            let media = part.split(';').next().map_or("", str::trim);
            if media.eq_ignore_ascii_case("application/x-ndjson")
                || media.eq_ignore_ascii_case("application/jsonl")
            {
                return Ok(StreamFormat::Ndjson);
            }
            if media.eq_ignore_ascii_case("text/event-stream") {
                return Ok(StreamFormat::Sse);
            }
        }
    }
    Ok(StreamFormat::Sse)
}

fn parse_stream_filter(
    head: &RequestHead<'_>,
    token: &ResolvedApiToken,
) -> Result<Option<FilterExpr>, (&'static str, String)> {
    let source = head
        .query_param("source")
        .map(|s| InstanceName::try_from(s).map_err(|e| ("400 Bad Request", e.to_string())))
        .transpose()?;
    if let Some(ref src) = source
        && !token_allows_source(token, src)
    {
        return Err((
            "403 Forbidden",
            "token is not allowed to read requested source".to_owned(),
        ));
    }
    let base = parse_stream_base_query(head, source.clone())?;
    let mut items = Vec::new();
    if let Some(expr) = FilterExpr::from_query(&base) {
        items.push(expr);
    }
    parse_stream_extra_filters(head, source, &mut items)?;
    Ok(FilterExpr::and_all(items))
}

fn parse_stream_base_query(
    head: &RequestHead<'_>,
    source: Option<InstanceName>,
) -> Result<Query, (&'static str, String)> {
    let stream = match head.query_param("stream") {
        None => None,
        Some(raw) => {
            let src = source.clone().ok_or_else(|| {
                (
                    "400 Bad Request",
                    "source query parameter is required with stream".to_owned(),
                )
            })?;
            let st = Stream::try_from(raw).map_err(|e| ("400 Bad Request", e.to_string()))?;
            Some(StreamId {
                source: src,
                stream: st,
            })
        }
    };
    let kind = head
        .query_param("kind")
        .map(|k| Kind::try_from(k).map_err(|e| ("400 Bad Request", e.to_string())))
        .transpose()?;
    let sender = head
        .query_param("sender")
        .map(|s| {
            s.parse::<i64>()
                .map_err(|_| ("400 Bad Request", "invalid sender id".to_owned()))
        })
        .transpose()?;
    Ok(Query {
        source,
        stream,
        kind,
        sender,
        text: head.query_param("text").map(str::to_owned),
        since: head
            .query_param("since")
            .map(parse_timestamp_str)
            .transpose()
            .map_err(|m| ("400 Bad Request", m))?,
        until: head
            .query_param("until")
            .map(parse_timestamp_str)
            .transpose()
            .map_err(|m| ("400 Bad Request", m))?,
        ingested_since: head
            .query_param("ingestedSince")
            .map(parse_timestamp_str)
            .transpose()
            .map_err(|m| ("400 Bad Request", m))?,
        ingested_until: head
            .query_param("ingestedUntil")
            .map(parse_timestamp_str)
            .transpose()
            .map_err(|m| ("400 Bad Request", m))?,
        parent: head
            .query_param("parent")
            .map(parse_origin_str)
            .transpose()
            .map_err(|m| ("400 Bad Request", m))?,
        limit: 0,
    })
}

fn parse_stream_extra_filters(
    head: &RequestHead<'_>,
    source: Option<InstanceName>,
    items: &mut Vec<FilterExpr>,
) -> Result<(), (&'static str, String)> {
    if let Some(prefix) = head.query_param("streamPrefix") {
        let src = source.ok_or_else(|| {
            (
                "400 Bad Request",
                "source query parameter is required with streamPrefix".to_owned(),
            )
        })?;
        items.push(FilterExpr::StreamPrefix {
            source: src,
            prefix: prefix.to_owned(),
        });
    }
    if let Some(pattern) = head.query_param("regex") {
        items.push(FilterExpr::TextRegex {
            pattern: pattern.to_owned(),
            case_insensitive: query_bool(head, "regexCaseInsensitive"),
        });
    }
    if let Some(raw_json) = head.query_param("filter") {
        let expr: FilterExpr = serde_json::from_str(raw_json)
            .map_err(|err| ("400 Bad Request", format!("invalid filter json: {err}")))?;
        items.push(expr);
    }
    Ok(())
}
