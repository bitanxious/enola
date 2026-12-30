#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "mesh")]
use bus::{
    BusServer, NodeSecret, PeerPolicy, PeerRole, RelayEndpoint, RelayReceiverConfig, RelaySender,
    RelaySenderConfig, SpoolTracker, TrustedPeers,
};
use enola::api::{ApiServerConfig, ApiServerHandle};
use enola::config::ResolvedApiToken;
use enola::http::sha256_bytes;
use enola::http_client::{HttpClient, HttpClientConfig};
use enola::ops::build_codecs;
use enola::shapes::JsonShape;
use kernel::{
    AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, Capabilities, Config,
    ContextQuery, DEFAULT_LINEAGE_TIMEOUT_MS, DEFAULT_MAX_SCAN_ROWS, DEFAULT_QUERY_TIMEOUT_MS,
    DistinctField, Event, Files, FilterExpr, FilterQuery, GroupField, GroupKey, InstanceName,
    JournalReader, JournalWriter, Kernel, Key, Kind, LineageDirection, LineageQuery,
    MAX_FILTER_NODES, MemoryFiles, MemoryJournal, NodeId, Origin, PartialAggregate, Payload,
    QueryBudget, Registry, Sequence, State, Stream, Timestamp,
};
#[cfg(feature = "mesh")]
use kernel::{
    Draft, KindVersion, Manifest, ORIGIN_SEQ_STRIDE_AREA, StartPosition, decode_stride_span,
    origin_stride_key,
};
#[cfg(feature = "mesh")]
use parking_lot::RwLock;
use store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(feature = "mesh")]
use tokio::time::timeout;
#[cfg(feature = "mesh")]
use tokio_util::sync::CancellationToken;

struct HttpReply {
    status: u16,
    #[cfg_attr(not(feature = "mesh"), allow(dead_code))]
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    #[cfg(feature = "mesh")]
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn send_raw_http(addr: SocketAddr, request: &[u8]) -> HttpReply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.write_all(request).await;
    let _ = stream.flush().await;
    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(err) => panic!("failed to read http response: {err}"),
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing http header terminator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut is_chunked = false;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if kl == "transfer-encoding" && val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            }
            headers.push((kl, val));
        }
    }
    let body_raw = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    HttpReply {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = bytes.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size =
            usize::from_str_radix(std::str::from_utf8(&bytes[..pos]).unwrap().trim(), 16).unwrap();
        bytes = &bytes[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&bytes[..size]);
        bytes = &bytes[size + 2..];
    }
    out
}

fn make_token(
    name: &str,
    secret: &str,
    capabilities: Capabilities,
    allowed_sources: Option<Vec<&str>>,
) -> ResolvedApiToken {
    ResolvedApiToken {
        name: name.to_owned(),
        sha256: sha256_bytes(secret.as_bytes()),
        capabilities,
        allowed_sources: allowed_sources.map(|list| {
            list.into_iter()
                .map(|s| InstanceName::try_from(s).unwrap())
                .collect()
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_json_event(
    source: &str,
    stream: &str,
    kind: &str,
    key: Option<&str>,
    at_ms: i64,
    ingested_ms: i64,
    origin: Origin,
    parent: Option<Origin>,
    body: &str,
    sender_id: i64,
) -> Event {
    let payload = if kind.ends_with("deleted") {
        Vec::new()
    } else {
        format!(r#"{{"body":"{body}","sender_id":{sender_id}}}"#).into_bytes()
    };
    Event {
        source: InstanceName::try_from(source).unwrap(),
        stream: Stream::try_from(stream).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(ingested_ms),
        origin: Some(origin),
        parent,
        dedup_key: None,
        payload: Payload::from(payload),
    }
}

fn http_get(path: &str, token: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )
}

fn http_post_json(path: &str, token: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn analytics_http_api_client_rbac_and_error_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let shape = JsonShape::new(
        &Kind::try_from("message").unwrap(),
        1,
        vec!["body".to_owned()],
        Some("sender_id".to_owned()),
        Vec::new(),
        None,
    );
    let mut registry = Registry::default();
    registry.register_shape(shape);

    let store = Arc::new(
        Store::open(
            StoreConfig::new(dir.path()),
            Arc::clone(&codecs),
            registry.shapes().to_vec(),
        )
        .unwrap(),
    );

    let hub_id = NodeId::from_public_key(b"analytics-api-hub");
    let o = |seq: u64| Origin {
        node: hub_id,
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
    };

    // Seg 1: alpha + beta events with provenance chain (1 -> 2[beta] -> 3[alpha]) and edits.
    store
        .append(&[
            make_json_event(
                "alpha",
                "ops-1",
                "message",
                Some("k1"),
                1_000,
                10_000,
                o(1),
                None,
                "ERR-404 initial draft",
                10,
            ),
            make_json_event(
                "beta",
                "ops-1",
                "message",
                Some("b1"),
                1_100,
                10_100,
                o(2),
                Some(o(1)),
                "secret beta reply",
                20,
            ),
            make_json_event(
                "alpha",
                "ops-1",
                "message",
                Some("k2"),
                1_200,
                10_200,
                o(3),
                Some(o(2)),
                "context neighbor alpha",
                10,
            ),
            make_json_event(
                "alpha",
                "ops-2",
                "message",
                Some("k3"),
                1_300,
                10_300,
                o(4),
                Some(o(1)),
                "RoCkEt alert alpha",
                30,
            ),
        ])
        .unwrap();
    store.seal_wal().unwrap();

    // Hot WAL: edit k1 (supersedes ERR-404!), delete k3, add beta row.
    store
        .append(&[
            make_json_event(
                "alpha",
                "ops-1",
                "message",
                Some("k1"),
                1_000,
                20_000,
                o(5),
                None,
                "resolved clean text",
                10,
            ),
            make_json_event(
                "alpha",
                "ops-2",
                "message.deleted",
                Some("k3"),
                1_300,
                20_100,
                o(6),
                None,
                "",
                30,
            ),
            make_json_event(
                "beta",
                "chat-1",
                "message",
                Some("b2"),
                1_400,
                20_200,
                o(7),
                None,
                "ERR-500 beta hot",
                20,
            ),
        ])
        .unwrap();

    let handle = Kernel::new(
        hub_id,
        registry,
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let admin_secret = "admin-analytics-secret";
    let alpha_secret = "alpha-analytics-secret";
    let write_only_secret = "write-only-secret";
    let api_cfg = ApiServerConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: None,
        allow_insecure_non_loopback: false,
        max_connections: 32,
        max_concurrent_uploads: 8,
        max_events_body_bytes: 16 << 20,
        max_file_upload_bytes: 32 << 20,
        tokens: vec![
            make_token(
                "admin",
                admin_secret,
                Capabilities::EMIT.union(Capabilities::READ_JOURNAL),
                None,
            ),
            make_token(
                "alpha_only",
                alpha_secret,
                Capabilities::READ_JOURNAL,
                Some(vec!["alpha"]),
            ),
            make_token("write_only", write_only_secret, Capabilities::EMIT, None),
        ],
        ..ApiServerConfig::default()
    };
    let api = ApiServerHandle::start(api_cfg, handle.client())
        .await
        .unwrap();
    let addr = api.local_addr();
    let base_url = format!("http://{addr}");

    let admin_client = HttpClient::new(HttpClientConfig {
        base_url: base_url.clone(),
        token: Some(admin_secret.to_owned()),
        timeout: Duration::from_secs(5),
        ca_cert: None,
    })
    .unwrap();
    let alpha_client = HttpClient::new(HttpClientConfig {
        base_url: base_url.clone(),
        token: Some(alpha_secret.to_owned()),
        timeout: Duration::from_secs(5),
        ca_cert: None,
    })
    .unwrap();

    // 1. Write-only token MUST get 403 on all analytics endpoints.
    assert_eq!(
        send_raw_http(
            addr,
            http_post_json("/v1/events/search", write_only_secret, "{}").as_bytes()
        )
        .await
        .status,
        403
    );
    assert_eq!(
        send_raw_http(
            addr,
            http_get("/v1/events/aggregate?op=count", write_only_secret).as_bytes()
        )
        .await
        .status,
        403
    );
    assert_eq!(
        send_raw_http(
            addr,
            http_get(&format!("/v1/lineage/{hub_id}:1"), write_only_secret).as_bytes()
        )
        .await
        .status,
        403
    );

    // 2. Additive GET /v1/events params: regex, regexCaseInsensitive, streamPrefix, asOfIngested, final.
    let raw_re = send_raw_http(
        addr,
        http_get("/v1/events?regex=ERR-%5B0-9%5D%7B3%7D", admin_secret).as_bytes(),
    )
    .await;
    assert_eq!(raw_re.status, 200);
    let raw_re_json: serde_json::Value = serde_json::from_slice(&raw_re.body).unwrap();
    assert_eq!(raw_re_json["events"].as_array().unwrap().len(), 2);

    // Same regex with final=true drops superseded k1 ("ERR-404") leaving only beta's "ERR-500"!
    let final_re = send_raw_http(
        addr,
        http_get(
            "/v1/events?regex=ERR-%5B0-9%5D%7B3%7D&final=true",
            admin_secret,
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(final_re.status, 200);
    let final_re_json: serde_json::Value = serde_json::from_slice(&final_re.body).unwrap();
    assert_eq!(final_re_json["events"].as_array().unwrap().len(), 1);
    assert_eq!(final_re_json["events"][0]["source"], "beta");

    // Case-insensitive regex + streamPrefix + asOfIngested=15000 finds RoCkEt before deletion!
    let hist_re = send_raw_http(
        addr,
        http_get(
            "/v1/events?source=alpha&streamPrefix=ops-&regex=rocket&regexCaseInsensitive=true&asOfIngested=15000&final=true",
            admin_secret,
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(hist_re.status, 200);
    let hist_re_json: serde_json::Value = serde_json::from_slice(&hist_re.body).unwrap();
    assert_eq!(hist_re_json["events"].as_array().unwrap().len(), 1);

    // Plain backward-compatible GET /v1/events still works identically.
    let plain_get = send_raw_http(
        addr,
        http_get("/v1/events?source=beta", admin_secret).as_bytes(),
    )
    .await;
    assert_eq!(plain_get.status, 200);
    let plain_json: serde_json::Value = serde_json::from_slice(&plain_get.body).unwrap();
    assert_eq!(plain_json["events"].as_array().unwrap().len(), 2);

    // 3. HttpClient search_events + search_context + strict allowed_sources RBAC isolation.
    let sneaky_filter = FilterQuery {
        filter: Some(FilterExpr::Or {
            items: vec![
                FilterExpr::Source {
                    source: InstanceName::try_from("alpha").unwrap(),
                },
                FilterExpr::Source {
                    source: InstanceName::try_from("beta").unwrap(),
                },
            ],
        }),
        view: BiTemporalView::default(),
        limit: 0,
        budget: QueryBudget::default(),
        allowed_sources: None,
    };
    let admin_all = admin_client.search_events(&sneaky_filter).await.unwrap();
    assert_eq!(admin_all.len(), 7);
    let alpha_only_res = alpha_client.search_events(&sneaky_filter).await.unwrap();
    assert_eq!(alpha_only_res.len(), 5);
    assert!(
        alpha_only_res
            .iter()
            .all(|e| e.event.source.as_ref() == "alpha")
    );

    // Even Not(Source("alpha")) with alpha_only token returns 0 rows (never leaks beta!).
    let not_alpha = FilterQuery {
        filter: Some(FilterExpr::Not {
            expr: Box::new(FilterExpr::Source {
                source: InstanceName::try_from("alpha").unwrap(),
            }),
        }),
        ..FilterQuery::default()
    };
    assert!(
        alpha_client
            .search_events(&not_alpha)
            .await
            .unwrap()
            .is_empty()
    );

    // Context windows via HttpClient::search_context.
    let ctx_query = ContextQuery {
        query: FilterQuery {
            filter: Some(FilterExpr::TextContains {
                text: "context neighbor".to_owned(),
            }),
            view: BiTemporalView {
                as_of_ingested: None,
                final_view: true,
            },
            limit: 0,
            budget: QueryBudget::default(),
            allowed_sources: None,
        },
        before: 1,
        after: 1,
        max_total_rows: 100,
    };
    let windows = admin_client.search_context(&ctx_query).await.unwrap();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].events.len(), 2); // k1(resolved) + k2(hit) in alpha/ops-1 under FINAL!
    assert_eq!(windows[0].hit_indices, vec![1]);

    // 4. GET & POST /v1/events/aggregate + RBAC isolation.
    let get_count = send_raw_http(
        addr,
        http_get("/v1/events/aggregate?op=count", alpha_secret).as_bytes(),
    )
    .await;
    assert_eq!(get_count.status, 200);
    let get_count_res: AggregateResult = serde_json::from_slice(&get_count.body).unwrap();
    assert_eq!(get_count_res, AggregateResult::Count { count: 5 });

    let admin_by_src = admin_client
        .aggregate_events(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::GroupBy {
                field: GroupField::Source,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap();
    let AggregateResult::GroupBy { groups, .. } = admin_by_src else {
        panic!("expected GroupBy");
    };
    assert_eq!(groups.len(), 2);

    let alpha_by_src = alpha_client
        .aggregate_events(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::GroupBy {
                field: GroupField::Source,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap();
    let AggregateResult::GroupBy { groups, .. } = alpha_by_src else {
        panic!("expected GroupBy");
    };
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].key,
        GroupKey::Source(InstanceName::try_from("alpha").unwrap())
    );
    assert_eq!(groups[0].count, 5);

    let distinct_senders = admin_client
        .aggregate_events(&AggregateQuery {
            filter: None,
            view: BiTemporalView {
                as_of_ingested: None,
                final_view: true,
            },
            spec: AggregateSpec::CountDistinct {
                field: DistinctField::Sender,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap();
    assert_eq!(
        distinct_senders,
        AggregateResult::CountDistinct {
            count: 2, // sender 30 (k3) was deleted; senders 10 and 20 remain live!
            approximate: false
        }
    );

    // 5. GET /v1/lineage/{origin} + strict allowed_sources isolation (403 on beta root, filtered beta nodes/edges).
    let admin_lin = admin_client
        .lineage(&LineageQuery {
            root: o(1),
            direction: LineageDirection::Descendants,
            max_depth: 8,
            max_nodes: 50,
            include_payload: true,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .await
        .unwrap();
    let admin_origins: HashSet<Origin> = admin_lin.nodes.iter().map(|n| n.origin).collect();
    assert_eq!(admin_origins, HashSet::from([o(1), o(2), o(3), o(4)]));

    // alpha_only requesting beta root o(2) MUST receive 403 Forbidden!
    let forbidden_root = send_raw_http(
        addr,
        http_get(&format!("/v1/lineage/{hub_id}:2"), alpha_secret).as_bytes(),
    )
    .await;
    assert_eq!(forbidden_root.status, 403);

    // alpha_only requesting alpha root o(1) gets 200 with ONLY [o(1), o(4)] (beta o(2) AND
    // alpha o(3) reachable only through forbidden beta o(2) are BOTH excluded!).
    let alpha_lin = alpha_client
        .lineage(&LineageQuery {
            root: o(1),
            direction: LineageDirection::Descendants,
            max_depth: 8,
            max_nodes: 50,
            include_payload: false,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .await
        .unwrap();
    let alpha_origins: HashSet<Origin> = alpha_lin.nodes.iter().map(|n| n.origin).collect();
    assert_eq!(alpha_origins, HashSet::from([o(1), o(4)]));
    assert!(
        alpha_lin
            .edges
            .iter()
            .all(|e| alpha_origins.contains(&e.parent) && alpha_origins.contains(&e.child))
    );

    // 6. Error status mapping: 400 (invalid filter / invalid agg / invalid origin), 413 (> 64 KiB), 422 (row budget).
    let bad_filter = r#"{"filter":{"op":"timeRange","since":200,"until":100}}"#;
    assert_eq!(
        send_raw_http(
            addr,
            http_post_json("/v1/events/search", admin_secret, bad_filter).as_bytes()
        )
        .await
        .status,
        400
    );
    let bad_agg = r#"{"spec":{"op":"timeHistogram","bucketMs":0}}"#;
    assert_eq!(
        send_raw_http(
            addr,
            http_post_json("/v1/events/aggregate", admin_secret, bad_agg).as_bytes()
        )
        .await
        .status,
        400
    );
    assert_eq!(
        send_raw_http(
            addr,
            http_get("/v1/lineage/not-valid-origin", admin_secret).as_bytes()
        )
        .await
        .status,
        400
    );
    let oversized_body = format!(r#"{{"pad":"{}"}}"#, "x".repeat(66 * 1024));
    assert_eq!(
        send_raw_http(
            addr,
            http_post_json("/v1/events/search", admin_secret, &oversized_body).as_bytes()
        )
        .await
        .status,
        413
    );
    assert_eq!(
        send_raw_http(
            addr,
            http_post_json("/v1/events/aggregate", admin_secret, &oversized_body).as_bytes()
        )
        .await
        .status,
        413
    );
    let low_budget = r#"{"filter":{"op":"not","expr":{"op":"sender","sender":9999}},"budget":{"maxScanRows":1,"timeoutMs":10000}}"#;
    assert_eq!(
        send_raw_http(
            addr,
            http_post_json("/v1/events/search", admin_secret, low_budget).as_bytes()
        )
        .await
        .status,
        422
    );

    // 7. PartialAggregate JSON serde round-trip including upgraded Hll14 (for distributed scatter-gather).
    let mut sketch = PartialAggregate::identity(AggregateSpec::CountDistinct {
        field: DistinctField::Sender,
    })
    .unwrap();
    for i in 0..70_000i64 {
        sketch.add_group(GroupKey::Sender(i), 1);
    }
    let wire = serde_json::to_vec(&sketch).unwrap();
    let decoded: PartialAggregate = serde_json::from_slice(&wire).unwrap();
    assert_eq!(decoded, sketch);
    let AggregateResult::CountDistinct { count, approximate } = decoded.finalize() else {
        panic!("expected CountDistinct");
    };
    assert!(approximate);
    let rel_err = (count as f64 - 70_000.0).abs() / 70_000.0;
    assert!(rel_err < 0.03, "HLL14 round-trip error too large: {count}");

    api.stop().await;
    handle.stop().await.unwrap();
}

#[cfg(feature = "mesh")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn hub_relay_persists_origin_seq_stride_and_resolves_lineage_end_to_end() {
    const POST_KINDS: &[KindVersion] = &[KindVersion::static_new("post", 1)];

    let hub_dir = tempfile::tempdir().unwrap();
    let edge_dir = tempfile::tempdir().unwrap();
    let hub_codecs = Arc::new(build_codecs(Some(hub_dir.path())).unwrap());
    let edge_codecs = Arc::new(build_codecs(Some(edge_dir.path())).unwrap());

    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();
    let hub_node_id = hub_pub.node_id();
    let edge_node_id = edge_pub.node_id();

    let hub_store =
        Arc::new(Store::open(StoreConfig::new(hub_dir.path()), hub_codecs, Vec::new()).unwrap());
    // Pre-populate 15 local Hub events so hub_seq != edge_origin_seq (16.. vs 1..)!
    let prefill: Vec<Event> = (1..=15u64)
        .map(|i| Event {
            source: InstanceName::try_from("hub_local").unwrap(),
            stream: Stream::try_from("prefill").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            key: None,
            at: Timestamp::from_millis(1_000 + i as i64),
            ingested_at: Timestamp::from_millis(1_000 + i as i64),
            origin: Some(Origin {
                node: hub_node_id,
                sequence: Sequence::new(NonZeroU64::new(i).unwrap()),
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"prefill".as_slice()),
        })
        .collect();
    hub_store.append(&prefill).unwrap();
    hub_store.seal_wal().unwrap();

    let hub_kernel = Kernel::new(
        hub_node_id,
        Registry::default(),
        Config::default(),
        Arc::clone(&hub_store) as Arc<dyn JournalWriter>,
        Arc::clone(&hub_store) as Arc<dyn JournalReader>,
        hub_store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let trusted: TrustedPeers = Arc::new(RwLock::new(std::collections::HashMap::from([(
        edge_pub,
        PeerPolicy {
            public_key: edge_pub,
            role: PeerRole::RelayEdge,
            capabilities: PeerRole::RelayEdge.default_capabilities(),
        },
    )])));
    let (bus_handle, addr) =
        BusServer::new(hub_kernel.client(), trusted, RelayReceiverConfig::default())
            .start(
                None,
                Some((
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    &hub_secret,
                )),
            )
            .await
            .unwrap();
    let addr = addr.unwrap();

    // Start Edge node with RelaySender pushing to Hub.
    let edge_store =
        Arc::new(Store::open(StoreConfig::new(edge_dir.path()), edge_codecs, Vec::new()).unwrap());
    let spool = Arc::new(SpoolTracker::new(vec!["relay_hub".to_owned()]));
    let spool_c = Arc::clone(&spool);
    let edge_secret_c = Arc::clone(&edge_secret);
    let mut edge_registry = Registry::default();
    edge_registry
        .subscriber(
            Manifest::static_new("relay_hub", "1.0.0", Capabilities::READ_FILES, &[], &[]),
            move |_| {
                Ok(Box::new(RelaySender::new(RelaySenderConfig {
                    name: "relay_hub".to_owned(),
                    endpoints: vec![RelayEndpoint::Mtls {
                        addr,
                        server_key: hub_pub,
                    }],
                    secret: Arc::clone(&edge_secret_c),
                    shapes: Vec::new(),
                    max_bandwidth_bps: None,
                    spool: Some(Arc::clone(&spool_c)),
                    start_position: StartPosition::Earliest,
                })))
            },
        )
        .unwrap();

    let edge_cfg: Config = toml::from_str("[modules.relay_hub]\n").unwrap();
    let edge_kernel = Kernel::new(
        edge_node_id,
        edge_registry,
        edge_cfg,
        Arc::clone(&edge_store) as Arc<dyn JournalWriter>,
        Arc::clone(&edge_store) as Arc<dyn JournalReader>,
        edge_store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let edge_source = edge_kernel
        .client()
        .register_dynamic(
            InstanceName::try_from("edge_app").unwrap(),
            &Manifest::static_new("edge_app", "1.0.0", Capabilities::EMIT, POST_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    // Emit 2-hop chain on Edge: edge_root (seq 1) -> edge_child (seq 2).
    let root_seq = edge_source
        .context()
        .emit_stored(Draft {
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("edge-stream").unwrap(),
            key: None,
            at: Timestamp::from_millis(50_000),
            ingested_at: None,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"edge-root-data".as_slice()),
        })
        .await
        .unwrap();
    let edge_root = Origin {
        node: edge_node_id,
        sequence: root_seq,
    };

    let child_seq = edge_source
        .context()
        .emit_stored(Draft {
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("edge-stream").unwrap(),
            key: None,
            at: Timestamp::from_millis(51_000),
            ingested_at: None,
            origin: None,
            parent: Some(edge_root),
            dedup_key: None,
            payload: Payload::from(b"edge-child-data".as_slice()),
        })
        .await
        .unwrap();
    let edge_child = Origin {
        node: edge_node_id,
        sequence: child_seq,
    };

    // Wait for Hub to persist BOTH relayed events AND `ORIGIN_SEQ_STRIDE_AREA` atomically!
    let stride_key = origin_stride_key(edge_node_id, root_seq);
    let span = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Some(raw)) = hub_store
                .state()
                .unwrap()
                .get(ORIGIN_SEQ_STRIDE_AREA, &stride_key)
                && let Some(span) = decode_stride_span(&raw)
                && span.1.get() >= 17
            {
                return span;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("timed out waiting for hub relay origin_seq_stride persistence");
    assert_eq!(span.0.get(), 16);
    assert_eq!(span.1.get(), 17);

    // Seal Hub's WAL so relayed events live strictly in ENOBLK v2 segments!
    hub_store.seal_wal().unwrap();

    // Emit a Hub-local derived event whose parent is `edge_child` and seal again!
    let hub_derived_seq = hub_store
        .append(&[Event {
            source: InstanceName::try_from("hub_local").unwrap(),
            stream: Stream::try_from("derived").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            key: None,
            at: Timestamp::from_millis(52_000),
            ingested_at: Timestamp::from_millis(52_000),
            origin: Some(Origin {
                node: hub_node_id,
                sequence: Sequence::new(NonZeroU64::new(18).unwrap()),
            }),
            parent: Some(edge_child),
            dedup_key: None,
            payload: Payload::from(b"hub-derived-data".as_slice()),
        }])
        .unwrap();
    let hub_derived = Origin {
        node: hub_node_id,
        sequence: hub_derived_seq,
    };
    hub_store.seal_wal().unwrap();

    // Reverse ancestor lineage from Hub-local derived event resolves across relayed Edge origins via stride!
    let graph = hub_store
        .lineage(&LineageQuery {
            root: hub_derived,
            direction: LineageDirection::Ancestors,
            max_depth: 8,
            max_nodes: 50,
            include_payload: true,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert!(!graph.truncated);
    let chain: Vec<Origin> = graph.nodes.iter().map(|n| n.origin).collect();
    assert_eq!(chain, vec![hub_derived, edge_child, edge_root]);
    assert!(graph.nodes.iter().all(|n| !n.missing));
    assert_eq!(
        graph.nodes[2].payload.as_deref(),
        Some(b"edge-root-data".as_slice())
    );

    edge_kernel.stop().await.unwrap();
    bus_handle.stop().await;
    hub_kernel.stop().await.unwrap();
}

#[cfg(feature = "mesh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn http_api_scatter_best_effort_reports_partial_and_failed_shards() {
    use bus::{NodeEndpoint, ScatterClient, ScatterConfig, ScatterPolicy, ShardMap, ShardRoute};

    let dir = tempfile::tempdir().unwrap();
    let local_node_id = NodeId::from_public_key(b"http-scatter-local-0");
    let dead_node_id = NodeId::from_public_key(b"http-scatter-dead-1");

    let store = Arc::new(Store::open_default(dir.path().join("shard0")).unwrap());
    let state = store.state().unwrap();
    let mut bucket0_stream = None;
    for i in 0..1_000u32 {
        let name = format!("s-{i}");
        let sid = kernel::StreamId {
            source: InstanceName::try_from("alpha").unwrap(),
            stream: Stream::try_from(name.as_str()).unwrap(),
        };
        if kernel::stream_bucket(&sid) <= 127 {
            bucket0_stream = Some(sid);
            break;
        }
    }
    let sid = bucket0_stream.unwrap();
    store
        .append(&[Event {
            source: sid.source.clone(),
            kind: Kind::try_from("msg").unwrap(),
            version: 1,
            stream: sid.stream.clone(),
            key: None,
            at: Timestamp::from_millis(1_700_000_000_000),
            ingested_at: Timestamp::from_millis(1_700_000_000_000),
            origin: Some(Origin {
                node: local_node_id,
                sequence: Sequence::FIRST,
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"hello-shard0".as_slice()),
        }])
        .unwrap();

    let handle = Kernel::new(
        local_node_id,
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        state as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let shard_map = ShardMap::new(vec![
        ShardRoute {
            shard_id: 0,
            bucket_start: 0,
            bucket_end: 127,
            primary: NodeEndpoint::unix(local_node_id, dir.path().join("local.sock")),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 1,
            bucket_start: 128,
            bucket_end: 255,
            primary: NodeEndpoint::unix(dead_node_id, dir.path().join("missing-shard1.sock")),
            read_replicas: vec![],
        },
    ])
    .unwrap();
    let scatter = Arc::new(ScatterClient::new(
        shard_map,
        ScatterConfig {
            policy: ScatterPolicy::BestEffort,
            timeout: Duration::from_secs(2),
            local_node: Some((local_node_id, Arc::clone(handle.client().journal()))),
            ..ScatterConfig::default()
        },
    ));

    let secret = "scatter-api-secret-token";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tokens: vec![make_token("admin", secret, Capabilities::ALL, None)],
            scatter: Some(scatter),
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    // GET /v1/events returns shard 0 event with partial: true and failedShards: [shard 1].
    let ev_resp = send_raw_http(addr, http_get("/v1/events?limit=10", secret).as_bytes()).await;
    assert_eq!(ev_resp.status, 200);
    let ev_json: serde_json::Value = serde_json::from_slice(&ev_resp.body).unwrap();
    assert_eq!(ev_json["events"].as_array().unwrap().len(), 1);
    assert_eq!(ev_json["partial"], serde_json::json!(true));
    assert_eq!(ev_json["failedShards"][0]["shardId"], serde_json::json!(1));

    // NDJSON scatter responses (both flat & extended) emit X-Enola-Partial + X-Enola-Failed-Shards!
    for ndjson_path in [
        "/v1/events?limit=10&format=ndjson",
        "/v1/events?limit=10&format=ndjson&regex=.*",
    ] {
        let nd_resp = send_raw_http(addr, http_get(ndjson_path, secret).as_bytes()).await;
        assert_eq!(nd_resp.status, 200, "path={ndjson_path}");
        assert_eq!(
            nd_resp.header("x-enola-partial"),
            Some("true"),
            "missing X-Enola-Partial on {ndjson_path}"
        );
        assert_eq!(
            nd_resp.header("x-enola-failed-shards"),
            Some("1"),
            "missing X-Enola-Failed-Shards on {ndjson_path}"
        );
        let body_str = std::str::from_utf8(&nd_resp.body).unwrap();
        assert_eq!(body_str.lines().count(), 1);
    }

    // GET /v1/events/aggregate returns shard 0 count with partial: true and failedShards: [shard 1].
    let agg_resp = send_raw_http(
        addr,
        http_get("/v1/events/aggregate?op=count", secret).as_bytes(),
    )
    .await;
    assert_eq!(agg_resp.status, 200);
    let agg_json: serde_json::Value = serde_json::from_slice(&agg_resp.body).unwrap();
    assert_eq!(agg_json["count"], serde_json::json!(1));
    assert_eq!(agg_json["partial"], serde_json::json!(true));
    assert_eq!(agg_json["failedShards"][0]["shardId"], serde_json::json!(1));

    // O(1) single-stream /v1/streams/{source}/{stream}/latest hits shard 0 only => NOT partial!
    let latest_path = format!("/v1/streams/{}/{}/latest?limit=5", sid.source, sid.stream);
    let latest_resp = send_raw_http(addr, http_get(&latest_path, secret).as_bytes()).await;
    assert_eq!(latest_resp.status, 200);
    let latest_json: serde_json::Value = serde_json::from_slice(&latest_resp.body).unwrap();
    assert_eq!(latest_json["events"].as_array().unwrap().len(), 1);
    assert!(latest_json.get("partial").is_none());

    api.stop().await;
    handle.stop().await.unwrap();
}

struct BudgetCapturingReader {
    inner: Arc<MemoryJournal>,
    filter_budgets: std::sync::Mutex<Vec<QueryBudget>>,
    agg_budgets: std::sync::Mutex<Vec<QueryBudget>>,
    lineage_timeouts: std::sync::Mutex<Vec<u64>>,
}

impl BudgetCapturingReader {
    fn new(inner: Arc<MemoryJournal>) -> Self {
        Self {
            inner,
            filter_budgets: std::sync::Mutex::new(Vec::new()),
            agg_budgets: std::sync::Mutex::new(Vec::new()),
            lineage_timeouts: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl JournalReader for BudgetCapturingReader {
    fn last(&self) -> Result<Option<Sequence>, kernel::StorageError> {
        JournalReader::last(self.inner.as_ref())
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: std::num::NonZeroUsize,
        order: kernel::ReplayOrder,
    ) -> Result<Vec<kernel::StoredEvent>, kernel::StorageError> {
        self.inner.read_after(position, limit, order)
    }

    fn latest(
        &self,
        stream: &kernel::StreamId,
        before: Option<kernel::Cursor>,
        limit: std::num::NonZeroUsize,
    ) -> Result<Vec<kernel::StoredEvent>, kernel::StorageError> {
        self.inner.latest(stream, before, limit)
    }

    fn find(
        &self,
        stream: &kernel::StreamId,
        key: &Key,
    ) -> Result<Vec<kernel::StoredEvent>, kernel::StorageError> {
        self.inner.find(stream, key)
    }

    fn newest_of(
        &self,
        stream: &kernel::StreamId,
        keys: &HashSet<Key>,
    ) -> Result<std::collections::HashMap<Key, kernel::StoredEvent>, kernel::StorageError> {
        self.inner.newest_of(stream, keys)
    }

    fn query(
        &self,
        query: &kernel::Query,
    ) -> Result<Vec<kernel::StoredEvent>, kernel::StorageError> {
        self.inner.query(query)
    }

    fn streams(&self) -> Result<Vec<kernel::StreamId>, kernel::StorageError> {
        self.inner.streams()
    }

    fn health(&self) -> kernel::StoreHealth {
        self.inner.health()
    }

    fn query_filter(
        &self,
        query: &FilterQuery,
    ) -> Result<Vec<kernel::StoredEvent>, kernel::StorageError> {
        self.filter_budgets.lock().unwrap().push(query.budget);
        self.inner.query_filter(query)
    }

    fn visit_filter(
        &self,
        query: &FilterQuery,
        visit: &mut dyn FnMut(kernel::StoredEventRef<'_>) -> bool,
    ) -> Result<(), kernel::StorageError> {
        self.filter_budgets.lock().unwrap().push(query.budget);
        self.inner.visit_filter(query, visit)
    }

    fn search_context(
        &self,
        query: &ContextQuery,
    ) -> Result<Vec<kernel::ContextWindow>, kernel::StorageError> {
        self.filter_budgets.lock().unwrap().push(query.query.budget);
        self.inner.search_context(query)
    }

    fn aggregate_partial(
        &self,
        query: &AggregateQuery,
    ) -> Result<PartialAggregate, kernel::StorageError> {
        self.agg_budgets.lock().unwrap().push(query.budget);
        self.inner.aggregate_partial(query)
    }

    fn lineage(&self, query: &LineageQuery) -> Result<kernel::LineageGraph, kernel::StorageError> {
        self.lineage_timeouts.lock().unwrap().push(query.timeout_ms);
        self.inner.lineage(query)
    }
}

#[tokio::test]
async fn http_budget_clamping_strict_nested_dtos_70_sources_and_lineage_isolation() {
    let mem = Arc::new(MemoryJournal::default());
    let hub_id = NodeId::from_public_key(b"analytics-http-hub");
    let o = |seq: u64| Origin {
        node: hub_id,
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
    };

    // Chain: A(src-0) -> B(forbidden) -> C(src-0).
    mem.append(&[
        make_json_event(
            "src-0",
            "s1",
            "message",
            None,
            1_000,
            1_000,
            o(1),
            None,
            "A",
            1,
        ),
        make_json_event(
            "forbidden",
            "s1",
            "message",
            None,
            1_100,
            1_100,
            o(2),
            Some(o(1)),
            "B",
            2,
        ),
        make_json_event(
            "src-0",
            "s1",
            "message",
            None,
            1_200,
            1_200,
            o(3),
            Some(o(2)),
            "C",
            3,
        ),
    ])
    .unwrap();

    let capturing = Arc::new(BudgetCapturingReader::new(Arc::clone(&mem)));
    let handle = Kernel::new(
        hub_id,
        Registry::default(),
        Config::default(),
        Arc::clone(&mem) as Arc<dyn JournalWriter>,
        Arc::clone(&capturing) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()) as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let admin_secret = "analytics-admin-secret";
    let many_sources_secret = "analytics-70-sources-secret";
    let sources_70_owned: Vec<String> = (0..70).map(|i| format!("src-{i}")).collect();
    let sources_70: Vec<&str> = sources_70_owned.iter().map(String::as_str).collect();

    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tokens: vec![
                make_token("admin", admin_secret, Capabilities::ALL, None),
                make_token(
                    "many",
                    many_sources_secret,
                    Capabilities::READ_JOURNAL,
                    Some(sources_70),
                ),
            ],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    // 1. Budget clamping on POST /v1/events/search (0 -> default, u64::MAX -> default, small -> preserved).
    let zero_budget = r#"{"budget":{"maxScanRows":0,"timeoutMs":0}}"#;
    let max_budget = format!(
        r#"{{"budget":{{"maxScanRows":{},"timeoutMs":{}}}}}"#,
        u64::MAX,
        u64::MAX
    );
    let custom_budget = r#"{"budget":{"maxScanRows":1234,"timeoutMs":250}}"#;
    for body in [zero_budget, max_budget.as_str(), custom_budget] {
        let resp = send_raw_http(
            addr,
            http_post_json("/v1/events/search", admin_secret, body).as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 200);
    }
    assert_eq!(
        *capturing.filter_budgets.lock().unwrap(),
        vec![
            QueryBudget {
                max_scan_rows: DEFAULT_MAX_SCAN_ROWS,
                timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
            },
            QueryBudget {
                max_scan_rows: DEFAULT_MAX_SCAN_ROWS,
                timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
            },
            QueryBudget {
                max_scan_rows: 1234,
                timeout_ms: 250,
            },
        ]
    );

    // 2. Budget clamping on POST /v1/events/aggregate.
    let agg_zero = r#"{"spec":{"op":"count"},"budget":{"maxScanRows":0,"timeoutMs":0}}"#;
    let agg_max = format!(
        r#"{{"spec":{{"op":"count"}},"budget":{{"maxScanRows":{},"timeoutMs":{}}}}}"#,
        u64::MAX,
        u64::MAX
    );
    for body in [agg_zero, agg_max.as_str()] {
        let resp = send_raw_http(
            addr,
            http_post_json("/v1/events/aggregate", admin_secret, body).as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 200);
    }
    assert_eq!(
        *capturing.agg_budgets.lock().unwrap(),
        vec![
            QueryBudget {
                max_scan_rows: DEFAULT_MAX_SCAN_ROWS,
                timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
            },
            QueryBudget {
                max_scan_rows: DEFAULT_MAX_SCAN_ROWS,
                timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
            },
        ]
    );

    // 3. Lineage timeoutMs clamping on GET /v1/lineage/{origin}.
    for qs in [
        "timeoutMs=0".to_owned(),
        format!("timeoutMs={}", u64::MAX),
        "timeoutMs=321".to_owned(),
    ] {
        let resp = send_raw_http(
            addr,
            http_get(&format!("/v1/lineage/{hub_id}:1?{qs}"), admin_secret).as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 200);
    }
    assert_eq!(
        *capturing.lineage_timeouts.lock().unwrap(),
        vec![DEFAULT_LINEAGE_TIMEOUT_MS, DEFAULT_LINEAGE_TIMEOUT_MS, 321,]
    );

    // 4. Strict unknown-field rejection on nested HTTP analytics DTOs (400 Bad Request).
    for bad_search in [
        r#"{"view":{"final":true}}"#,
        r#"{"budget":{"maxRows":100}}"#,
        r#"{"filter":{"op":"timeRange","from":1000}}"#,
        r#"{"filter":{"op":"stream","stream":{"source":"src-0","strem":"s1"}}}"#,
    ] {
        let resp = send_raw_http(
            addr,
            http_post_json("/v1/events/search", admin_secret, bad_search).as_bytes(),
        )
        .await;
        assert_eq!(
            resp.status, 400,
            "expected 400 for bad search body: {bad_search}"
        );
    }
    for bad_agg in [
        r#"{"spec":{"op":"count","extra":1}}"#,
        r#"{"spec":{"op":"count"},"view":{"final":true}}"#,
        r#"{"spec":{"op":"count"},"budget":{"maxRows":100}}"#,
    ] {
        let resp = send_raw_http(
            addr,
            http_post_json("/v1/events/aggregate", admin_secret, bad_agg).as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 400, "expected 400 for bad agg body: {bad_agg}");
    }

    // 5. Token with 70 allowed_sources succeeds on /v1/events/search (even with 64-node filter!) & /v1/events/aggregate.
    let leaves: Vec<FilterExpr> = (0..(MAX_FILTER_NODES - 1))
        .map(|i| FilterExpr::Source {
            source: InstanceName::try_from(format!("src-{i}").as_str()).unwrap(),
        })
        .collect();
    let max_nodes_body = serde_json::json!({
        "filter": FilterExpr::Or { items: leaves },
        "view": { "asOfIngested": 5_000, "finalView": false },
    })
    .to_string();
    let search_70 = send_raw_http(
        addr,
        http_post_json("/v1/events/search", many_sources_secret, &max_nodes_body).as_bytes(),
    )
    .await;
    assert_eq!(search_70.status, 200);
    let search_70_json: serde_json::Value = serde_json::from_slice(&search_70.body).unwrap();
    assert_eq!(search_70_json["events"].as_array().unwrap().len(), 2);

    let agg_70 = send_raw_http(
        addr,
        http_post_json(
            "/v1/events/aggregate",
            many_sources_secret,
            r#"{"spec":{"op":"count"}}"#,
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(agg_70.status, 200);
    let agg_70_res: AggregateResult = serde_json::from_slice(&agg_70.body).unwrap();
    assert_eq!(agg_70_res, AggregateResult::Count { count: 2 });

    // 6. Lineage isolation over HTTP: A(src-0) -> B(forbidden) -> C(src-0) returns ONLY [A] and B -> 403.
    let lin_a = send_raw_http(
        addr,
        http_get(
            &format!("/v1/lineage/{hub_id}:1?direction=descendants"),
            many_sources_secret,
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(lin_a.status, 200);
    let graph_a: kernel::LineageGraph = serde_json::from_slice(&lin_a.body).unwrap();
    assert_eq!(graph_a.nodes.len(), 1);
    assert_eq!(graph_a.nodes[0].origin, o(1));
    assert!(graph_a.edges.is_empty());

    let lin_b = send_raw_http(
        addr,
        http_get(
            &format!("/v1/lineage/{hub_id}:2?direction=both"),
            many_sources_secret,
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(lin_b.status, 403);

    api.stop().await;
    handle.stop().await.unwrap();
}
