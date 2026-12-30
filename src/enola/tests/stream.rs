#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use enola::api::{ApiServerConfig, ApiServerHandle};
use enola::config::ResolvedApiToken;
use enola::http::sha256_bytes;
use enola::ops::build_codecs;
use kernel::{
    Capabilities, Config, Event, Files, InstanceName, JournalReader, JournalWriter, Kernel, Kind,
    MemoryFiles, NodeId, Payload, Registry, State, Stream, Timestamp,
};
use store::{Store, StoreConfig};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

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

fn make_event(source: &str, stream: &str, kind: &str, at_ms: i64, body: &str) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: None,
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: Payload::from(body.as_bytes()),
    }
}

struct LiveStreamClient {
    status: u16,
    headers: Vec<(String, String)>,
    reader: BufReader<TcpStream>,
}

impl LiveStreamClient {
    async fn connect(addr: SocketAddr, request: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        timeout(Duration::from_secs(5), reader.read_line(&mut status_line))
            .await
            .expect("timed out reading status line")
            .unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .expect("timed out reading header")
                .unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        Self {
            status,
            headers,
            reader,
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Reads the next HTTP/1.1 chunk payload, returning `Ok(None)` on final `0\r\n\r\n` or EOF.
    async fn next_chunk(&mut self, wait: Duration) -> Option<String> {
        let mut size_line = String::new();
        let n = timeout(wait, self.reader.read_line(&mut size_line))
            .await
            .expect("timed out reading chunk size")
            .unwrap();
        if n == 0 {
            return None;
        }
        let hex = size_line.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(hex, 16).unwrap();
        if size == 0 {
            let mut crlf = String::new();
            let _ = timeout(wait, self.reader.read_line(&mut crlf)).await;
            return None;
        }
        let mut buf = vec![0u8; size];
        timeout(wait, self.reader.read_exact(&mut buf))
            .await
            .expect("timed out reading chunk bytes")
            .unwrap();
        let mut crlf = [0u8; 2];
        timeout(wait, self.reader.read_exact(&mut crlf))
            .await
            .expect("timed out reading chunk terminator")
            .unwrap();
        assert_eq!(&crlf, b"\r\n");
        Some(String::from_utf8(buf).unwrap())
    }

    async fn read_to_close(&mut self, wait: Duration) -> String {
        let mut out = String::new();
        while let Some(chunk) = self.next_chunk(wait).await {
            out.push_str(&chunk);
        }
        out
    }
}

async fn send_simple_get(addr: SocketAddr, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("timed out reading GET response")
        .unwrap();
    let text = String::from_utf8(raw).unwrap();
    let status: u16 = text
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, text)
}

async fn post_event_http(addr: SocketAddr, token: &str, source: &str, stream: &str, body: &str) {
    let payload = format!(r#"{{"stream":"{stream}","kind":"msg","payload":"{body}"}}"#);
    let req = format!(
        "POST /v1/events?source={source} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), tcp.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let resp = String::from_utf8(raw).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected: {resp}");
}

#[tokio::test]
async fn sse_stream_permit_isolation_and_503_retry_after() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());
    store
        .append(&[make_event("app", "room1", "msg", 1_000, "seed")])
        .unwrap();

    let kernel = Kernel::new(
        NodeId::from([1u8; 16]),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let secret = "stream-permit-test-secret";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_connections: 2,
            max_stream_connections: 3,
            tokens: vec![make_token("admin", secret, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        kernel.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    // Saturate all 3 stream permits (exceeding max_connections = 2!).
    let req = format!(
        "GET /v1/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\n\r\n"
    );
    let mut s1 = LiveStreamClient::connect(addr, &req).await;
    let mut s2 = LiveStreamClient::connect(addr, &req).await;
    let mut s3 = LiveStreamClient::connect(addr, &req).await;
    assert_eq!(s1.status, 200);
    assert_eq!(s2.status, 200);
    assert_eq!(s3.status, 200);
    assert_eq!(s1.header("cache-control"), Some("no-cache"));
    assert_eq!(s1.header("x-accel-buffering"), Some("no"));

    // 4th SSE stream must get 503 + Retry-After: 5.
    let (status_4, resp_4) = send_simple_get(addr, "/v1/stream", Some(secret)).await;
    assert_eq!(status_4, 503, "{resp_4}");
    assert!(
        resp_4.to_ascii_lowercase().contains("retry-after: 5"),
        "expected Retry-After: 5, got: {resp_4}"
    );

    // Regular `/v1/events` requests MUST stay completely unblocked at full `max_connections = 2`!
    let (r1, r2) = tokio::join!(
        send_simple_get(addr, "/v1/events", Some(secret)),
        send_simple_get(addr, "/v1/events", Some(secret)),
    );
    assert_eq!(r1.0, 200);
    assert_eq!(r2.0, 200);

    // Live event fans out to all 3 streams while keeping regular endpoints healthy.
    post_event_http(addr, secret, "app", "room1", "live-broadcast").await;
    let c1 = s1.next_chunk(Duration::from_secs(3)).await.unwrap();
    let c2 = s2.next_chunk(Duration::from_secs(3)).await.unwrap();
    let c3 = s3.next_chunk(Duration::from_secs(3)).await.unwrap();
    assert!(c1.contains("live-broadcast"), "{c1}");
    assert!(c2.contains("live-broadcast"), "{c2}");
    assert!(c3.contains("live-broadcast"), "{c3}");

    // Dropping 1 stream frees a stream permit cleanly.
    drop(s3);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Immediate clean server shutdown while s1 and s2 remain idle.
    let stop_start = Instant::now();
    api.stop().await;
    assert!(
        stop_start.elapsed() < Duration::from_secs(2),
        "api.stop() hung on active SSE streams: {:?}",
        stop_start.elapsed()
    );
    let _ = (s1, s2);
    kernel.stop().await.unwrap();
}

#[tokio::test]
async fn sse_last_event_id_resume_across_wal_seal_and_live_tail() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());
    // Events 1..=5 sealed on disk.
    for i in 1..=5 {
        store
            .append(&[make_event(
                "app",
                "s1",
                "msg",
                1_000 + i,
                &format!("ev-{i}"),
            )])
            .unwrap();
    }
    store.seal_wal().unwrap();
    // Events 6..=8 in hot WAL.
    for i in 6..=8 {
        store
            .append(&[make_event(
                "app",
                "s1",
                "msg",
                1_000 + i,
                &format!("ev-{i}"),
            )])
            .unwrap();
    }

    let kernel = Kernel::new(
        NodeId::from([2u8; 16]),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let secret = "resume-secret-token";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tokens: vec![make_token("admin", secret, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        kernel.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    // Last-Event-ID takes precedence over after_seq.
    let req = format!(
        "GET /v1/stream?after_seq=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nLast-Event-ID: 3\r\n\r\n"
    );
    let mut client = LiveStreamClient::connect(addr, &req).await;
    assert_eq!(client.status, 200);

    let mut received = String::new();
    while !received.contains("ev-8") {
        let chunk = client
            .next_chunk(Duration::from_secs(3))
            .await
            .expect("stream closed before ev-8");
        received.push_str(&chunk);
    }
    assert!(!received.contains("ev-3"), "must resume strictly after 3");
    for i in 4..=8 {
        assert!(received.contains(&format!("id: {i}\n")), "missing id {i}");
        assert!(received.contains(&format!("ev-{i}")), "missing ev-{i}");
    }

    // Push live event 9 after resume catch-up.
    post_event_http(addr, secret, "app", "s1", "ev-9-live").await;
    let live_chunk = client.next_chunk(Duration::from_secs(3)).await.unwrap();
    assert!(live_chunk.contains("id: 9\n"), "{live_chunk}");
    assert!(live_chunk.contains("ev-9-live"), "{live_chunk}");

    api.stop().await;
    kernel.stop().await.unwrap();
}

#[tokio::test]
async fn sse_lag_cutoff_truncated_framing_revocation_heartbeat_and_ndjson_filter() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());
    for i in 1..=12 {
        let src = if i % 2 == 0 { "alpha" } else { "beta" };
        store
            .append(&[make_event(
                src,
                "room",
                "msg",
                1_000 + i,
                &format!("row-{i}"),
            )])
            .unwrap();
    }
    store.seal_wal().unwrap();

    let kernel = Kernel::new(
        NodeId::from([3u8; 16]),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let admin_secret = "admin-stream-secret";
    let alpha_secret = "alpha-stream-secret";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            stream_max_replay_lag: 5,
            stream_auth_recheck: Duration::from_millis(80),
            stream_heartbeat: Duration::from_millis(120),
            stream_max_ttl: Duration::from_secs(30),
            tokens: vec![
                make_token("admin", admin_secret, Capabilities::ALL, None),
                make_token(
                    "alpha",
                    alpha_secret,
                    Capabilities::READ_JOURNAL,
                    Some(vec!["alpha"]),
                ),
            ],
            ..ApiServerConfig::default()
        },
        kernel.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    // 1. Replay lag exceeded cutoff (head = 12, after_seq = 1 => lag = 11 > 5).
    let lag_req = format!(
        "GET /v1/stream?after_seq=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_secret}\r\n\r\n"
    );
    let mut lag_client = LiveStreamClient::connect(addr, &lag_req).await;
    assert_eq!(lag_client.status, 200);
    let lag_body = lag_client.read_to_close(Duration::from_secs(3)).await;
    assert!(lag_body.contains("event: error\n"), "{lag_body}");
    assert!(lag_body.contains("replay lag exceeded"), "{lag_body}");

    // 2. NDJSON format + allowed_sources intersection (alpha token sees only even rows 8, 10, 12).
    let ndjson_req = format!(
        "GET /v1/stream?after_seq=7&format=ndjson HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {alpha_secret}\r\n\r\n"
    );
    let mut nd_client = LiveStreamClient::connect(addr, &ndjson_req).await;
    assert_eq!(nd_client.status, 200);
    assert!(
        nd_client
            .header("content-type")
            .unwrap()
            .starts_with("application/x-ndjson")
    );
    let nd_chunk = nd_client.next_chunk(Duration::from_secs(3)).await.unwrap();
    let lines: Vec<&str> = nd_chunk.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected 3 alpha rows (8,10,12): {nd_chunk}"
    );
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["source"].as_str(), Some("alpha"));
    }

    // 3. StorageError::Truncated framing when cursor is behind retention floor.
    store.set_retention_floor_seq(10).unwrap();
    let trunc_req = format!(
        "GET /v1/stream?after_seq=7 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_secret}\r\n\r\n"
    );
    let mut trunc_client = LiveStreamClient::connect(addr, &trunc_req).await;
    assert_eq!(trunc_client.status, 200);
    let trunc_body = trunc_client.read_to_close(Duration::from_secs(3)).await;
    assert!(trunc_body.contains("event: truncated\n"), "{trunc_body}");
    assert!(trunc_body.contains(r#""floor":10"#), "{trunc_body}");

    // 4. Heartbeat + ArcSwap token revocation drops active stream cleanly.
    let rev_req = format!(
        "GET /v1/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {alpha_secret}\r\n\r\n"
    );
    let mut rev_client = LiveStreamClient::connect(addr, &rev_req).await;
    assert_eq!(rev_client.status, 200);
    let hb = rev_client.next_chunk(Duration::from_secs(2)).await.unwrap();
    assert_eq!(hb, ": keep-alive\n\n");

    // Revoke alpha token live via ArcSwap.
    api.reload_tokens(vec![make_token(
        "admin",
        admin_secret,
        Capabilities::ALL,
        None,
    )]);
    // Active stream must close on the next recheck tick.
    let closed_body = rev_client.read_to_close(Duration::from_secs(2)).await;
    assert!(closed_body.is_empty() || closed_body.contains(": keep-alive"));
    // New request with revoked token must return 401.
    let (rev_status, _) = send_simple_get(addr, "/v1/stream", Some(alpha_secret)).await;
    assert_eq!(rev_status, 401);

    drop(nd_client);
    api.stop().await;
    kernel.stop().await.unwrap();
}

#[tokio::test]
async fn sse_max_ttl_emits_reconnect_and_closes() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());
    let kernel = Kernel::new(
        NodeId::from([4u8; 16]),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            stream_max_ttl: Duration::from_millis(200),
            stream_heartbeat: Duration::from_secs(10),
            ..ApiServerConfig::default()
        },
        kernel.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let mut client =
        LiveStreamClient::connect(addr, "GET /v1/stream HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(client.status, 200);
    let body = client.read_to_close(Duration::from_secs(2)).await;
    assert!(body.contains("event: reconnect\n"), "{body}");
    assert!(body.contains(r#""reason":"max_ttl""#), "{body}");

    api.stop().await;
    kernel.stop().await.unwrap();
}

#[tokio::test]
async fn sse_after_seq_zero_replays_from_sequence_one() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());
    for i in 1..=3 {
        store
            .append(&[make_event(
                "app",
                "s1",
                "msg",
                1_000 + i,
                &format!("seq-{i}"),
            )])
            .unwrap();
    }
    store.seal_wal().unwrap();

    let kernel = Kernel::new(
        NodeId::from([5u8; 16]),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let secret = "after-seq-zero-secret";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tokens: vec![make_token("admin", secret, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        kernel.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let req = format!(
        "GET /v1/stream?after_seq=0 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\n\r\n"
    );
    let mut client = LiveStreamClient::connect(addr, &req).await;
    assert_eq!(client.status, 200);

    let mut received = String::new();
    while !received.contains("seq-3") {
        let chunk = client
            .next_chunk(Duration::from_secs(3))
            .await
            .expect("stream closed before seq-3");
        received.push_str(&chunk);
    }
    for i in 1..=3 {
        assert!(
            received.contains(&format!("id: {i}\n")),
            "expected replay from sequence 1, missing id {i}: {received}"
        );
        assert!(received.contains(&format!("seq-{i}")), "{received}");
    }

    api.stop().await;
    kernel.stop().await.unwrap();
}
