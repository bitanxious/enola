//! HTTP analytics endpoints: extended `/v1/events` filter parameters,
//! `POST /v1/events/search`, `GET`/`POST /v1/events/aggregate`, and `GET /v1/lineage/{origin}`.

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "mesh")]
use bus::QuerySortOrder;
use kernel::{
    AggregateError, AggregateQuery, AggregateSpec, BiTemporalView, Capabilities, ContextQuery,
    ContextWindow, DEFAULT_LINEAGE_TIMEOUT_MS, DEFAULT_MAX_SCAN_ROWS, DEFAULT_QUERY_TIMEOUT_MS,
    DistinctField, FilterError, FilterExpr, FilterQuery, GroupField, InstanceName, Kind,
    LineageDirection, LineageError, LineageQuery, Query, QueryBudget, StorageError, Stream,
    StreamId,
};
use serde::Deserialize;

use crate::config::ResolvedApiToken;
use crate::http::{HttpBody, HttpWriter, RequestHead};

use super::{
    ApiHandler, DEFAULT_QUERY_LIMIT, MAX_HTTP_QUERY_LIMIT, format_u64_ascii_str, parse_origin_str,
    parse_timestamp_str, query_bool, send_body_error, send_json_error, send_json_ok,
    write_json_str, write_stored_event_ref_json_into,
};
#[cfg(feature = "mesh")]
use super::{
    append_scatter_partial_fields, encode_scattered_events_body, map_scatter_error,
    write_scattered_events_response,
};

const MAX_ANALYTICS_BODY_BYTES: u64 = 64 << 10;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SearchRequestBody {
    #[serde(default)]
    filter: Option<FilterExpr>,
    #[serde(default)]
    view: BiTemporalView,
    #[serde(default)]
    limit: usize,
    #[serde(default)]
    budget: QueryBudget,
    #[serde(default)]
    before: usize,
    #[serde(default)]
    after: usize,
    #[serde(default)]
    context: usize,
    #[serde(default)]
    max_total_rows: usize,
    #[serde(default)]
    raw: bool,
    #[serde(default)]
    json_payload: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AggregateRequestBody {
    spec: AggregateSpec,
    #[serde(default)]
    filter: Option<FilterExpr>,
    #[serde(default)]
    view: BiTemporalView,
    #[serde(default)]
    budget: QueryBudget,
}

/// Returns `true` when `GET /v1/events` includes any extended filter or bi-temporal parameter.
pub(super) fn has_extended_query_params(head: &RequestHead<'_>) -> bool {
    head.query_param("regex").is_some()
        || head.query_param("regexCaseInsensitive").is_some()
        || head.query_param("streamPrefix").is_some()
        || head.query_param("asOfIngested").is_some()
        || head.query_param("final").is_some()
}

/// Parses flat `GET /v1/events` query parameters (including extended filter flags) into a [`FilterQuery`].
pub(super) fn parse_extended_filter_query(
    head: &RequestHead<'_>,
    base_query: &Query,
) -> Result<FilterQuery, String> {
    let mut items = Vec::new();
    if let Some(expr) = FilterExpr::from_query(base_query) {
        items.push(expr);
    }
    if let Some(prefix) = head.query_param("streamPrefix") {
        let src = base_query
            .source
            .clone()
            .or_else(|| base_query.stream.as_ref().map(|s| s.source.clone()))
            .ok_or_else(|| "source query parameter is required with streamPrefix".to_owned())?;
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
    let as_of_ingested = head
        .query_param("asOfIngested")
        .map(parse_timestamp_str)
        .transpose()?;
    let final_view = query_bool(head, "final");
    let fq = FilterQuery {
        filter: FilterExpr::and_all(items),
        view: BiTemporalView {
            as_of_ingested,
            final_view,
        },
        limit: base_query.limit,
        budget: QueryBudget::default(),
        allowed_sources: None,
    };
    fq.validate().map_err(|err| err.to_string())?;
    Ok(fq)
}

/// Clamps incoming HTTP [`QueryBudget`] fields to safe upper bounds (`0` maps to default).
pub(super) const fn clamp_http_budget(budget: QueryBudget) -> QueryBudget {
    let max_scan_rows = if budget.max_scan_rows == 0 || budget.max_scan_rows > DEFAULT_MAX_SCAN_ROWS
    {
        DEFAULT_MAX_SCAN_ROWS
    } else {
        budget.max_scan_rows
    };
    let timeout_ms = if budget.timeout_ms == 0 || budget.timeout_ms > DEFAULT_QUERY_TIMEOUT_MS {
        DEFAULT_QUERY_TIMEOUT_MS
    } else {
        budget.timeout_ms
    };
    QueryBudget {
        max_scan_rows,
        timeout_ms,
    }
}

/// Clamps incoming HTTP lineage `timeoutMs` to `1..=DEFAULT_LINEAGE_TIMEOUT_MS` (`0` maps to default).
pub(super) const fn clamp_http_lineage_timeout(timeout_ms: u64) -> u64 {
    if timeout_ms == 0 || timeout_ms > DEFAULT_LINEAGE_TIMEOUT_MS {
        DEFAULT_LINEAGE_TIMEOUT_MS
    } else {
        timeout_ms
    }
}

fn map_storage_error(err: &StorageError) -> (&'static str, String) {
    match err {
        StorageError::Filter(fe) => map_filter_error(fe),
        StorageError::Aggregate(ae) => match ae {
            AggregateError::Filter(fe) => map_filter_error(fe),
            other => ("400 Bad Request", other.to_string()),
        },
        StorageError::Lineage(le) => match le {
            LineageError::TimedOut { .. } => ("408 Request Timeout", le.to_string()),
            LineageError::ForbiddenRoot => (
                "403 Forbidden",
                "token is not allowed to read lineage root source".to_owned(),
            ),
            other => ("400 Bad Request", other.to_string()),
        },
        other => ("500 Internal Server Error", other.to_string()),
    }
}

fn map_filter_error(err: &FilterError) -> (&'static str, String) {
    match err {
        FilterError::TimedOut { .. } => ("408 Request Timeout", err.to_string()),
        FilterError::BudgetExceeded { .. } | FilterError::FinalKeyLimitExceeded { .. } => {
            ("422 Unprocessable Entity", err.to_string())
        }
        other => ("400 Bad Request", other.to_string()),
    }
}

impl ApiHandler {
    /// Handles `GET /v1/events` when extended filter or bi-temporal query parameters are present.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_extended_events_query(
        &self,
        head: &RequestHead<'_>,
        base_query: &Query,
        token: &ResolvedApiToken,
        format_ndjson: bool,
        raw_b64: bool,
        parse_json: bool,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        let mut fq = match parse_extended_filter_query(head, base_query) {
            Ok(fq) => fq,
            Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, false).await,
        };
        fq.allowed_sources = token.allowed_sources.clone();
        let started = Instant::now();
        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            return send_scattered_extended_events(
                scatter,
                &fq,
                format_ndjson,
                raw_b64,
                parse_json,
                started,
                writer,
            )
            .await;
        }
        let reader = Arc::clone(self.kernel.journal());
        let encoded = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(fq.limit.min(256).saturating_mul(256).max(512));
            let mut count = 0usize;
            if !format_ndjson {
                out.extend_from_slice(br#"{"events":["#);
            }
            reader.visit_filter(&fq, &mut |stored| {
                if format_ndjson {
                    write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
                    out.push(b'\n');
                } else {
                    if count > 0 {
                        out.push(b',');
                    }
                    write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
                }
                count += 1;
                true
            })?;
            if !format_ndjson {
                out.extend_from_slice(b"]}");
            }
            Ok::<Vec<u8>, StorageError>(out)
        })
        .await;

        let body = match encoded {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                let (status, msg) = map_storage_error(&err);
                return send_json_error(writer, status, &msg, false).await;
            }
            Err(_) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "filter query task interrupted",
                    true,
                )
                .await;
            }
        };
        let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut ns_buf = [0u8; 24];
        let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
        let content_type = if format_ndjson {
            "application/x-ndjson; charset=utf-8"
        } else {
            "application/json; charset=utf-8"
        };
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

    /// Handles `POST /v1/events/search` (`<= 64 KiB` body, filter or context windows).
    pub(super) async fn handle_search(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        body: &mut HttpBody<'_>,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if head.method != "POST" {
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
        let raw_bytes = match read_bounded_json_body(head, body, writer).await {
            Ok(bytes) => bytes,
            Err(keep_open) => return keep_open,
        };
        let req: SearchRequestBody = match serde_json::from_slice(&raw_bytes) {
            Ok(req) => req,
            Err(err) => {
                return send_json_error(writer, "400 Bad Request", &err.to_string(), false).await;
            }
        };
        if let Some(ref expr) = req.filter
            && let Err(err) = expr.validate()
        {
            return send_json_error(writer, "400 Bad Request", &err.to_string(), false).await;
        }
        let limit = if req.limit == 0 {
            DEFAULT_QUERY_LIMIT
        } else {
            req.limit.min(MAX_HTTP_QUERY_LIMIT)
        };
        let before = req.before.max(req.context);
        let after = req.after.max(req.context);
        let raw_b64 = req.raw || query_bool(head, "raw");
        let parse_json = req.json_payload || query_bool(head, "jsonPayload");
        let fq = FilterQuery {
            filter: req.filter,
            view: req.view,
            limit,
            budget: clamp_http_budget(req.budget),
            allowed_sources: token.allowed_sources.clone(),
        };
        if before > 0 || after > 0 {
            let cq = ContextQuery {
                query: fq,
                before,
                after,
                max_total_rows: req.max_total_rows,
            };
            self.execute_context_search(cq, raw_b64, parse_json, writer)
                .await
        } else {
            self.execute_filter_search(fq, raw_b64, parse_json, writer)
                .await
        }
    }

    async fn execute_context_search(
        &self,
        cq: ContextQuery,
        raw_b64: bool,
        parse_json: bool,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        if let Err(err) = cq.validate() {
            return send_json_error(writer, "400 Bad Request", &err.to_string(), false).await;
        }
        let started = Instant::now();
        let reader = Arc::clone(self.kernel.journal());
        let res = tokio::task::spawn_blocking(move || reader.search_context(&cq)).await;
        let windows = match res {
            Ok(Ok(w)) => w,
            Ok(Err(err)) => {
                let (status, msg) = map_storage_error(&err);
                return send_json_error(writer, status, &msg, false).await;
            }
            Err(_) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "context search task interrupted",
                    true,
                )
                .await;
            }
        };
        let out = encode_context_windows_json(&windows, raw_b64, parse_json);
        send_timed_json(writer, started, &out).await
    }

    async fn execute_filter_search(
        &self,
        fq: FilterQuery,
        raw_b64: bool,
        parse_json: bool,
        writer: &mut HttpWriter<'_>,
    ) -> bool {
        let started = Instant::now();
        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            let outcome = match scatter.query_ordered(&fq, QuerySortOrder::AtDesc).await {
                Ok(res) => res,
                Err(err) => {
                    let (status, msg) = map_scatter_error(&err);
                    return send_json_error(writer, status, &msg, false).await;
                }
            };
            let out = encode_scattered_events_body(&outcome, false, raw_b64, parse_json);
            return send_timed_json(writer, started, &out).await;
        }
        let reader = Arc::clone(self.kernel.journal());
        let limit = fq.limit;
        let res = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(limit.min(256).saturating_mul(256).max(512));
            out.extend_from_slice(br#"{"events":["#);
            let mut count = 0usize;
            reader.visit_filter(&fq, &mut |stored| {
                if count > 0 {
                    out.push(b',');
                }
                write_stored_event_ref_json_into(&mut out, stored, raw_b64, parse_json);
                count += 1;
                true
            })?;
            out.extend_from_slice(b"]}");
            Ok::<Vec<u8>, StorageError>(out)
        })
        .await;
        let out = match res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                let (status, msg) = map_storage_error(&err);
                return send_json_error(writer, status, &msg, false).await;
            }
            Err(_) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "search task interrupted",
                    true,
                )
                .await;
            }
        };
        send_timed_json(writer, started, &out).await
    }

    /// Handles `GET /v1/events/aggregate` and `POST /v1/events/aggregate`.
    pub(super) async fn handle_aggregate(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        body: &mut HttpBody<'_>,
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
        let mut agg_query = match head.method {
            "GET" | "HEAD" => match parse_get_aggregate_query(head) {
                Ok(q) => q,
                Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, false).await,
            },
            "POST" => {
                let raw_bytes = match read_bounded_json_body(head, body, writer).await {
                    Ok(bytes) => bytes,
                    Err(keep_open) => return keep_open,
                };
                match serde_json::from_slice::<AggregateRequestBody>(&raw_bytes) {
                    Ok(req) => AggregateQuery {
                        spec: req.spec,
                        filter: req.filter,
                        view: req.view,
                        budget: clamp_http_budget(req.budget),
                        allowed_sources: None,
                    },
                    Err(err) => {
                        return send_json_error(writer, "400 Bad Request", &err.to_string(), false)
                            .await;
                    }
                }
            }
            _ => {
                return send_json_error(
                    writer,
                    "405 Method Not Allowed",
                    "method not allowed",
                    true,
                )
                .await;
            }
        };

        if let Err(err) = agg_query.validate() {
            return send_json_error(writer, "400 Bad Request", &err.to_string(), false).await;
        }
        agg_query.allowed_sources = token.allowed_sources.clone();

        #[cfg(feature = "mesh")]
        if let Some(scatter) = &self.scatter {
            return send_scattered_aggregate(scatter, &agg_query, writer).await;
        }

        let reader = Arc::clone(self.kernel.journal());
        let res = tokio::task::spawn_blocking(move || reader.aggregate(&agg_query)).await;
        match res {
            Ok(Ok(result)) => send_json_ok(writer, &result).await,
            Ok(Err(err)) => {
                let (status, msg) = map_storage_error(&err);
                send_json_error(writer, status, &msg, false).await
            }
            Err(_) => {
                send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "aggregate task interrupted",
                    true,
                )
                .await
            }
        }
    }

    /// Handles `GET /v1/lineage/{origin}` with strict root/node/edge `allowed_sources` isolation.
    pub(super) async fn handle_lineage(
        &self,
        head: &RequestHead<'_>,
        token: &ResolvedApiToken,
        origin_raw: &str,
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
        let mut query = match parse_lineage_params(head, origin_raw) {
            Ok(q) => q,
            Err(msg) => return send_json_error(writer, "400 Bad Request", &msg, false).await,
        };
        if let Err(err) = query.validate() {
            return send_json_error(writer, "400 Bad Request", &err.to_string(), false).await;
        }
        query.allowed_sources = token.allowed_sources.clone();
        let reader = Arc::clone(self.kernel.journal());
        let res = tokio::task::spawn_blocking(move || reader.lineage(&query)).await;
        let graph = match res {
            Ok(Ok(g)) => g,
            Ok(Err(err)) => {
                let (status, msg) = map_storage_error(&err);
                return send_json_error(writer, status, &msg, false).await;
            }
            Err(_) => {
                return send_json_error(
                    writer,
                    "500 Internal Server Error",
                    "lineage task interrupted",
                    true,
                )
                .await;
            }
        };
        send_json_ok(writer, &graph).await
    }
}

#[cfg(feature = "mesh")]
async fn send_scattered_extended_events(
    scatter: &bus::ScatterClient,
    fq: &FilterQuery,
    format_ndjson: bool,
    raw_b64: bool,
    parse_json: bool,
    started: Instant,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let outcome = match scatter.query_ordered(fq, QuerySortOrder::AtDesc).await {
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
async fn send_scattered_aggregate(
    scatter: &bus::ScatterClient,
    agg_query: &AggregateQuery,
    writer: &mut HttpWriter<'_>,
) -> bool {
    let outcome = match scatter.aggregate(agg_query).await {
        Ok(res) => res,
        Err(err) => {
            let (status, msg) = map_scatter_error(&err);
            return send_json_error(writer, status, &msg, false).await;
        }
    };
    let mut body = match serde_json::to_vec(&outcome.data) {
        Ok(bytes) => bytes,
        Err(err) => {
            return send_json_error(writer, "500 Internal Server Error", &err.to_string(), true)
                .await;
        }
    };
    if outcome.partial && body.last() == Some(&b'}') {
        body.pop();
        append_scatter_partial_fields(&mut body, outcome.partial, &outcome.failed_shards);
        body.push(b'}');
    }
    writer
        .write_response_parts(
            "200 OK",
            "application/json; charset=utf-8",
            &[],
            &body,
            false,
        )
        .await
        .is_ok()
}

async fn read_bounded_json_body(
    head: &RequestHead<'_>,
    body: &mut HttpBody<'_>,
    writer: &mut HttpWriter<'_>,
) -> Result<Vec<u8>, bool> {
    if let Some(declared) = body.declared_len()
        && declared > MAX_ANALYTICS_BODY_BYTES
    {
        return Err(send_json_error(
            writer,
            "413 Payload Too Large",
            "analytics request body exceeds 64 KiB limit",
            true,
        )
        .await);
    }
    body.set_max_bytes(MAX_ANALYTICS_BODY_BYTES);
    if head.expect_continue && writer.send_continue().await.is_err() {
        return Err(false);
    }
    match body.read_all().await {
        Ok(bytes) => Ok(bytes),
        Err(err) => Err(send_body_error(writer, &err).await),
    }
}

fn encode_context_windows_json(
    windows: &[ContextWindow],
    raw_b64: bool,
    parse_json: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(windows.len().saturating_mul(512).max(64));
    out.extend_from_slice(br#"{"windows":["#);
    for (w_idx, win) in windows.iter().enumerate() {
        if w_idx > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"stream":{"source":"#);
        write_json_str(&mut out, win.stream.source.as_ref());
        out.extend_from_slice(br#","stream":"#);
        write_json_str(&mut out, win.stream.stream.as_ref());
        out.extend_from_slice(br#"},"events":["#);
        for (e_idx, ev) in win.events.iter().enumerate() {
            if e_idx > 0 {
                out.push(b',');
            }
            write_stored_event_ref_json_into(&mut out, ev.as_ref(), raw_b64, parse_json);
        }
        out.extend_from_slice(br#"],"hitIndices":["#);
        for (h_idx, &pos) in win.hit_indices.iter().enumerate() {
            if h_idx > 0 {
                out.push(b',');
            }
            let mut buf = [0u8; 24];
            let s = format_u64_ascii_str(pos as u64, &mut buf);
            out.extend_from_slice(s.as_bytes());
        }
        out.extend_from_slice(b"]}");
    }
    out.extend_from_slice(b"]}");
    out
}

async fn send_timed_json(writer: &mut HttpWriter<'_>, started: Instant, body: &[u8]) -> bool {
    let query_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let mut ns_buf = [0u8; 24];
    let ns_str = format_u64_ascii_str(query_ns, &mut ns_buf);
    writer
        .write_response_parts(
            "200 OK",
            "application/json; charset=utf-8",
            &[("X-Enola-Query-Ns", ns_str)],
            body,
            false,
        )
        .await
        .is_ok()
}

fn parse_get_aggregate_spec(head: &RequestHead<'_>) -> Result<AggregateSpec, String> {
    let op = head.query_param("op").unwrap_or("count");
    match op.to_ascii_lowercase().as_str() {
        "count" => Ok(AggregateSpec::Count),
        "groupby" | "group_by" | "group-by" => {
            let field = parse_group_field(
                head.query_param("field")
                    .ok_or_else(|| "field parameter is required for groupBy".to_owned())?,
            )?;
            Ok(AggregateSpec::GroupBy { field })
        }
        "timehistogram" | "time_histogram" | "time-histogram" => {
            let bucket_ms = head
                .query_param("bucketMs")
                .ok_or_else(|| "bucketMs parameter is required for timeHistogram".to_owned())?
                .parse::<i64>()
                .map_err(|_| "invalid bucketMs parameter".to_owned())?;
            Ok(AggregateSpec::TimeHistogram { bucket_ms })
        }
        "topk" | "top_k" | "top-k" => {
            let field = parse_group_field(
                head.query_param("field")
                    .ok_or_else(|| "field parameter is required for topK".to_owned())?,
            )?;
            let k = head
                .query_param("k")
                .ok_or_else(|| "k parameter is required for topK".to_owned())?
                .parse::<usize>()
                .map_err(|_| "invalid k parameter".to_owned())?;
            Ok(AggregateSpec::TopK { field, k })
        }
        "countdistinct" | "count_distinct" | "count-distinct" => {
            let field = parse_distinct_field(
                head.query_param("field")
                    .ok_or_else(|| "field parameter is required for countDistinct".to_owned())?,
            )?;
            Ok(AggregateSpec::CountDistinct { field })
        }
        other => Err(format!("unknown aggregate op {other:?}")),
    }
}

fn parse_get_aggregate_query(head: &RequestHead<'_>) -> Result<AggregateQuery, String> {
    let spec = parse_get_aggregate_spec(head)?;
    let source = head
        .query_param("source")
        .map(|s| InstanceName::try_from(s).map_err(|e| e.to_string()))
        .transpose()?;
    let stream = match head.query_param("stream") {
        None => None,
        Some(raw) => {
            let src = source
                .clone()
                .ok_or_else(|| "source parameter is required with stream".to_owned())?;
            let st = Stream::try_from(raw).map_err(|e| e.to_string())?;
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
    let base = Query {
        source,
        stream,
        kind,
        sender,
        text: head.query_param("text").map(str::to_owned),
        since: head
            .query_param("since")
            .map(parse_timestamp_str)
            .transpose()?,
        until: head
            .query_param("until")
            .map(parse_timestamp_str)
            .transpose()?,
        ingested_since: head
            .query_param("ingestedSince")
            .map(parse_timestamp_str)
            .transpose()?,
        ingested_until: head
            .query_param("ingestedUntil")
            .map(parse_timestamp_str)
            .transpose()?,
        parent: head
            .query_param("parent")
            .map(parse_origin_str)
            .transpose()?,
        limit: 0,
    };
    let fq = parse_extended_filter_query(head, &base)?;
    Ok(AggregateQuery {
        spec,
        filter: fq.filter,
        view: fq.view,
        budget: fq.budget,
        allowed_sources: None,
    })
}

fn parse_group_field(raw: &str) -> Result<GroupField, String> {
    match raw.to_ascii_lowercase().as_str() {
        "stream" => Ok(GroupField::Stream),
        "source" => Ok(GroupField::Source),
        "kind" => Ok(GroupField::Kind),
        "sender" => Ok(GroupField::Sender),
        other => Err(format!("unknown group field {other:?}")),
    }
}

fn parse_distinct_field(raw: &str) -> Result<DistinctField, String> {
    match raw.to_ascii_lowercase().as_str() {
        "stream" => Ok(DistinctField::Stream),
        "source" => Ok(DistinctField::Source),
        "kind" => Ok(DistinctField::Kind),
        "sender" => Ok(DistinctField::Sender),
        other => Err(format!("unknown distinct field {other:?}")),
    }
}

fn parse_lineage_params(head: &RequestHead<'_>, origin_raw: &str) -> Result<LineageQuery, String> {
    let root = parse_origin_str(origin_raw)?;
    let direction = match head.query_param("direction") {
        None => LineageDirection::Descendants,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "descendants" => LineageDirection::Descendants,
            "ancestors" => LineageDirection::Ancestors,
            "both" => LineageDirection::Both,
            other => {
                return Err(format!(
                    "unknown lineage direction {other:?}; expected descendants, ancestors, or both"
                ));
            }
        },
    };
    let mut query = LineageQuery::new(root, direction);
    if let Some(raw) = head.query_param("maxDepth") {
        query.max_depth = raw
            .parse::<usize>()
            .map_err(|_| "invalid maxDepth parameter".to_owned())?;
    }
    if let Some(raw) = head.query_param("maxNodes") {
        query.max_nodes = raw
            .parse::<usize>()
            .map_err(|_| "invalid maxNodes parameter".to_owned())?;
    }
    if let Some(raw) = head.query_param("timeoutMs") {
        let parsed = raw
            .parse::<u64>()
            .map_err(|_| "invalid timeoutMs parameter".to_owned())?;
        query.timeout_ms = clamp_http_lineage_timeout(parsed);
    }
    query.include_payload = query_bool(head, "includePayload");
    Ok(query)
}
