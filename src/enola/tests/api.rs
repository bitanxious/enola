#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(feature = "mesh")]
use bus::{BusServer, RelayReceiverConfig};
use enola::api::{ApiServerConfig, ApiServerHandle, encode_base64};
use enola::config::{NodeConfig, ResolvedApiToken};
use enola::http::sha256_bytes;
use enola::http_client::{HttpClient, HttpClientConfig, HttpIngestParams};
use enola::ops::build_codecs;
use enola::shapes::JsonShape;
#[cfg(feature = "files")]
use kernel::FileHash;
use kernel::{
    Capabilities, Config, Cursor, Event, Files, InstanceName, JournalReader, JournalWriter, Kernel,
    Key, Kind, MAX_PAYLOAD_BYTES, MemoryFiles, NodeId, Origin, Payload, Query, Registry,
    ReplayOrder, Sequence, State, StorageError, StoreHealth, StoredEvent, StoredEventRef, Stream,
    StreamId, Timestamp, WarmVisit,
};
#[cfg(feature = "files")]
use store::{FileStore, FileStoreConfig};
use store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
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
    parse_http_reply(&raw)
}

fn parse_http_reply(raw: &[u8]) -> HttpReply {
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
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    let body_raw = &raw[split + 4..];
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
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

fn header_val<'a>(reply: &'a HttpReply, name: &str) -> Option<&'a str> {
    reply
        .headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_auth_rbac_source_isolation_and_declarative_shapes_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let shape = JsonShape::new(
        &Kind::try_from("message").unwrap(),
        1,
        vec!["body".to_owned(), "author.name".to_owned()],
        Some("sender_id".to_owned()),
        vec!["attachments".to_owned()],
        Some("external_id".to_owned()),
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
    let hub_id = NodeId::from_public_key(b"api-test-hub");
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

    let friend_secret = "friend-secret-token-123456";
    let other_secret = "other-secret-token-654321";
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
                "friend",
                friend_secret,
                Capabilities::EMIT
                    .union(Capabilities::READ_JOURNAL)
                    .union(Capabilities::WRITE_FILES)
                    .union(Capabilities::READ_FILES),
                Some(vec!["friend"]),
            ),
            make_token(
                "other",
                other_secret,
                Capabilities::EMIT.union(Capabilities::READ_JOURNAL),
                Some(vec!["other"]),
            ),
        ],
        ..ApiServerConfig::default()
    };
    let api = ApiServerHandle::start(api_cfg, handle.client())
        .await
        .unwrap();
    let addr = api.local_addr();

    let health = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(health.status, 200);

    let unauth = send_raw_http(
        addr,
        b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(unauth.status, 401);
    assert_eq!(header_val(&unauth, "www-authenticate"), Some("Bearer"));

    let bad_source_body =
        r#"{"source":"other","stream":"room","kind":"message","payload":{"body":"sneaky"}}"#;
    let bad_source_req = format!(
        "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_source_body}",
        bad_source_body.len()
    );
    assert_eq!(
        send_raw_http(addr, bad_source_req.as_bytes()).await.status,
        403
    );

    let friend_events = r#"[
      {"stream":"chat-1","kind":"message","key":"m-1","at":"2026-12-28T10:00:00Z","payload":{"body":"hello from shaped json","author":{"name":"Alice"},"sender_id":42}},
      {"stream":"chat-1","kind":"message","key":"m-2","at":1798452060000,"payload":{"body":"second message","author":{"name":"Bob"},"sender_id":7}}
    ]"#;
    let post_friend = format!(
        "POST /v1/events?source=friend HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{friend_events}",
        friend_events.len()
    );
    let reply = send_raw_http(addr, post_friend.as_bytes()).await;
    assert_eq!(reply.status, 200);
    let summary: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(summary["accepted"], 2);

    let other_event = r#"{"stream":"secret","kind":"message","key":"o-1","payload":{"body":"hello secret other","sender_id":42}}"#;
    let post_other = format!(
        "POST /v1/events?source=other HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {other_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{other_event}",
        other_event.len()
    );
    assert_eq!(send_raw_http(addr, post_other.as_bytes()).await.status, 200);

    store.seal_wal().unwrap();
    store.compact_all().unwrap();

    let streams_req = format!(
        "GET /v1/streams HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n"
    );
    let streams_response = send_raw_http(addr, streams_req.as_bytes()).await;
    assert_eq!(streams_response.status, 200);
    let streams_json: serde_json::Value = serde_json::from_slice(&streams_response.body).unwrap();
    let list = streams_json["streams"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["source"], "friend");

    let cross_read = format!(
        "GET /v1/events?source=other HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(send_raw_http(addr, cross_read.as_bytes()).await.status, 403);

    let cross_latest = format!(
        "GET /v1/streams/other/secret/latest HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(
        send_raw_http(addr, cross_latest.as_bytes()).await.status,
        403
    );

    let shape_query = format!(
        "GET /v1/events?sender=42&text=Alice&format=ndjson&jsonPayload=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n"
    );
    let q_rep = send_raw_http(addr, shape_query.as_bytes()).await;
    assert_eq!(q_rep.status, 200);
    let lines: Vec<&str> = std::str::from_utf8(&q_rep.body)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 1);
    let row: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(row["source"], "friend");
    assert_eq!(row["key"], "m-1");
    assert_eq!(row["origin"]["node"], hub_id.to_string());
    assert_eq!(row["payloadJson"]["author"]["name"], "Alice");

    let latest_req = format!(
        "GET /v1/streams/friend/chat-1/latest?limit=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n"
    );
    let latest_response = send_raw_http(addr, latest_req.as_bytes()).await;
    assert_eq!(latest_response.status, 200);
    let latest_json: serde_json::Value = serde_json::from_slice(&latest_response.body).unwrap();
    assert_eq!(latest_json["events"][0]["key"], "m-2");
    assert!(latest_json["nextCursor"]["sequence"].as_u64().is_some());

    let find_req = format!(
        "GET /v1/streams/friend/chat-1/keys/m-1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n"
    );
    let find_response = send_raw_http(addr, find_req.as_bytes()).await;
    assert_eq!(find_response.status, 200);
    let find_json: serde_json::Value = serde_json::from_slice(&find_response.body).unwrap();
    assert_eq!(find_json["events"].as_array().unwrap().len(), 1);

    #[cfg(not(feature = "files"))]
    {
        let upload_req = format!(
            "POST /v1/files HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        let upload_reply = send_raw_http(addr, upload_req.as_bytes()).await;
        assert_eq!(upload_reply.status, 501);
        let err_json: serde_json::Value = serde_json::from_slice(&upload_reply.body).unwrap();
        assert!(
            err_json["error"]
                .as_str()
                .is_some_and(|s| s.contains("--features files"))
        );

        let get_req = format!(
            "GET /v1/files/{} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {friend_secret}\r\nConnection: close\r\n\r\n",
            "0".repeat(64)
        );
        let get_reply = send_raw_http(addr, get_req.as_bytes()).await;
        assert_eq!(get_reply.status, 501);
    }

    api.stop().await;
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn api_ndjson_streaming_partial_error_and_atomic_mode() {
    let journal = Arc::new(kernel::MemoryJournal::default());
    let handle = Kernel::new(
        NodeId::from_public_key(b"api-ndjson-hub"),
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let token = "ndjson-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let chunk1 = b"{\"stream\":\"s1\",\"kind\":\"note\",\"payload\":\"ok1\"}\n";
    let chunk2 = b"{\"stream\":\"s1\",\"kind\":\"note\",\"payload\":\"ok2\"}\n{bad-json}\n";
    let req = format!(
        "POST /v1/events?source=friend HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk1.len(),
        std::str::from_utf8(chunk1).unwrap(),
        chunk2.len(),
        std::str::from_utf8(chunk2).unwrap(),
    );
    let rep = send_raw_http(addr, req.as_bytes()).await;
    assert_eq!(rep.status, 400);
    let err_json: serde_json::Value = serde_json::from_slice(&rep.body).unwrap();
    assert_eq!(err_json["failedLine"], 3);
    assert_eq!(err_json["accepted"], 2);

    let atomic_body = "{\"stream\":\"s1\",\"kind\":\"note\",\"payload\":\"a1\"}\n{broken}\n";
    let atomic_req = format!(
        "POST /v1/events?source=friend&atomic=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{atomic_body}",
        atomic_body.len()
    );
    let atomic_response = send_raw_http(addr, atomic_req.as_bytes()).await;
    assert_eq!(atomic_response.status, 400);
    assert_eq!(journal.query(&kernel::Query::default()).unwrap().len(), 2);

    api.stop().await;
    handle.stop().await.unwrap();
}

#[cfg(feature = "files")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_file_upload_expect_100_continue_checksum_range_and_xss_headers() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = build_codecs(Some(dir.path())).unwrap();
    let files = FileStore::open(FileStoreConfig::new(dir.path()), Arc::new(codecs)).unwrap();
    let handle = Kernel::new(
        NodeId::from_public_key(b"api-files-hub"),
        Registry::default(),
        Config::default(),
        Arc::new(kernel::MemoryJournal::default()),
        Arc::new(kernel::MemoryJournal::default()),
        Arc::new(kernel::MemoryState::default()),
        Arc::new(files),
    )
    .unwrap()
    .start();

    let token = "files-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 32 << 20,
            tokens: vec![make_token("files", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let mut payload = vec![0u8; 128 << 10];
    for (idx, b) in payload.iter_mut().enumerate() {
        *b = u8::try_from((idx.wrapping_mul(17) ^ 0x5a) & 0xff).unwrap();
    }
    let expected_hash = FileHash::of(&payload);

    let unauth_100 = format!(
        "POST /v1/files HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let rep_unauth = send_raw_http(addr, unauth_100.as_bytes()).await;
    assert_eq!(rep_unauth.status, 401);

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let hdr = format!(
        "POST /v1/files?hint=raw HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nExpect: 100-continue\r\nX-Enola-Sha256: {expected_hash}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(hdr.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut cont_buf = vec![0u8; 64];
    let n = stream.read(&mut cont_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&cont_buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 100 Continue\r\n\r\n")
    );
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    let saved_rep = parse_http_reply(&rest);
    assert_eq!(saved_rep.status, 200);
    let saved_json: serde_json::Value = serde_json::from_slice(&saved_rep.body).unwrap();
    assert_eq!(saved_json["hash"], expected_hash.to_string());

    let bad_hash = FileHash::of(b"wrong");
    let mismatch_req = format!(
        "POST /v1/files HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nX-Enola-Sha256: {bad_hash}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
    );
    assert_eq!(
        send_raw_http(addr, mismatch_req.as_bytes()).await.status,
        422
    );

    let head_req = format!(
        "HEAD /v1/files/{expected_hash} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let head_response = send_raw_http(addr, head_req.as_bytes()).await;
    assert_eq!(head_response.status, 200);
    assert_eq!(
        header_val(&head_response, "content-length"),
        Some(payload.len().to_string().as_str())
    );
    assert_eq!(
        header_val(&head_response, "x-content-type-options"),
        Some("nosniff")
    );

    let range_req = format!(
        "GET /v1/files/{expected_hash} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nRange: bytes=100-199\r\nConnection: close\r\n\r\n"
    );
    let range_response = send_raw_http(addr, range_req.as_bytes()).await;
    assert_eq!(range_response.status, 206);
    assert_eq!(
        header_val(&range_response, "content-range"),
        Some(format!("bytes 100-199/{}", payload.len()).as_str())
    );
    assert_eq!(
        header_val(&range_response, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header_val(&range_response, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(range_response.body, payload[100..200]);

    let oob_range_req = format!(
        "GET /v1/files/{expected_hash} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nRange: bytes=999999-\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(
        send_raw_http(addr, oob_range_req.as_bytes()).await.status,
        416
    );

    api.stop().await;
    handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http_security_rejects_smuggling_oversized_headers_and_validates_config_guards() {
    let handle = Kernel::new(
        NodeId::from_public_key(b"api-sec-hub"),
        Registry::default(),
        Config::default(),
        Arc::new(kernel::MemoryJournal::default()),
        Arc::new(kernel::MemoryJournal::default()),
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 1 << 20,
            max_file_upload_bytes: 1 << 20,
            tokens: vec![make_token(
                "admin",
                "security-token-123456",
                Capabilities::ALL,
                None,
            )],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let smuggle = b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    assert_eq!(send_raw_http(addr, smuggle).await.status, 400);

    let dup_cl = b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\n";
    assert_eq!(send_raw_http(addr, dup_cl).await.status, 400);

    let bad_te = b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n";
    assert_eq!(send_raw_http(addr, bad_te).await.status, 501);

    let huge_hdr = format!(
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Huge: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(9_000)
    );
    assert_eq!(send_raw_http(addr, huge_hdr.as_bytes()).await.status, 431);

    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nGET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    conn.flush().await.unwrap();
    let mut ka_raw = Vec::new();
    conn.read_to_end(&mut ka_raw).await.unwrap();
    let ka_text = std::str::from_utf8(&ka_raw).unwrap();
    assert_eq!(ka_text.matches("HTTP/1.1 200 OK").count(), 2);

    api.stop().await;

    assert!(
        ApiServerHandle::start(
            ApiServerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                tls: None,
                allow_insecure_non_loopback: true,
                max_connections: 16,
                max_concurrent_uploads: 4,
                max_events_body_bytes: 1 << 20,
                max_file_upload_bytes: 1 << 20,
                tokens: Vec::new(),
                ..ApiServerConfig::default()
            },
            handle.client(),
        )
        .await
        .is_err()
    );
    assert!(
        ApiServerHandle::start(
            ApiServerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                tls: None,
                allow_insecure_non_loopback: false,
                max_connections: 16,
                max_concurrent_uploads: 4,
                max_events_body_bytes: 1 << 20,
                max_file_upload_bytes: 1 << 20,
                tokens: vec![make_token(
                    "admin",
                    "security-token-123456",
                    Capabilities::ALL,
                    None,
                )],
                ..ApiServerConfig::default()
            },
            handle.client(),
        )
        .await
        .is_err()
    );

    handle.stop().await.unwrap();

    assert!(
        r#"
[api]
listen = "0.0.0.0:8080"
[[api.tokens]]
name = "friend"
tokenEnv = "ENOLA_API_TOKEN"
capabilities = ["emit"]
"#
        .parse::<NodeConfig>()
        .is_err()
    );
    assert!(
        r#"
[api]
listen = "127.0.0.1:8080"
"#
        .parse::<NodeConfig>()
        .is_ok()
    );
    assert!(
        r#"
[api]
listen = "0.0.0.0:8080"
allowInsecureNonLoopback = true
"#
        .parse::<NodeConfig>()
        .is_err()
    );
    assert!(
        r#"
[api]
listen = "0.0.0.0:8080"
tlsCert = "/tmp/cert.pem"
tlsKey = "/tmp/key.pem"
"#
        .parse::<NodeConfig>()
        .is_err()
    );
    assert!(
        r#"
[[shapes]]
kind = "msg"
version = 1
textFields = ["body"]
[[shapes]]
kind = "msg"
version = 1
textFields = ["title"]
"#
        .parse::<NodeConfig>()
        .is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("loose.token");
        fs::write(&tok_path, "secret-token-value-123456\n").unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();
        let cfg: NodeConfig = format!(
            "[api]\nlisten = \"127.0.0.1:8080\"\n[[api.tokens]]\nname = \"f\"\ntokenFile = \"{}\"\ncapabilities = [\"emit\"]\n",
            tok_path.display()
        )
        .parse()
        .unwrap();
        assert!(cfg.build_api_tokens().is_err());

        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(cfg.build_api_tokens().unwrap().len(), 1);
    }

    let example_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/enola.toml");
    let example_cfg = NodeConfig::load(&example_path).unwrap();
    assert!(example_cfg.api.is_some());
    assert_eq!(example_cfg.shapes.len(), 1);
    assert_eq!(example_cfg.storage.text_codec, "zstd");

    let root_example_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../enola.toml.example");
    let root_example_cfg = NodeConfig::load(&root_example_path).unwrap();
    assert!(root_example_cfg.api.is_some());
    assert_eq!(root_example_cfg.shapes.len(), 1);
    assert_eq!(root_example_cfg.node.max_threads, None);
    assert_eq!(root_example_cfg.storage.text_codec, "zstd");

    #[cfg(feature = "full")]
    {
        let cluster_example_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/enola-cluster.toml");
        let cluster_cfg = NodeConfig::load(&cluster_example_path).unwrap();
        assert!(cluster_cfg.api.is_some());
        assert_eq!(cluster_cfg.storage.text_codec, "chat-1");
        assert!(!cluster_cfg.cluster.use_r2);
    }
}

#[cfg(feature = "files")]
#[tokio::test]
async fn api_chunked_file_piped_full_and_partial_range_download_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());

    let mut file_cfg = FileStoreConfig::new(dir.path());
    file_cfg.large_blob_threshold = 128 << 10;
    file_cfg.chunk_size = 128 << 10;
    file_cfg.sync_per_blob = true;

    let payload: Vec<u8> = (0..780_000usize)
        .map(|i| (i.wrapping_mul(251) ^ (i >> 7)).to_le_bytes()[0])
        .collect();
    let expected_hash = FileHash::of(&payload).to_string();

    {
        let files = FileStore::open(file_cfg.clone(), Arc::clone(&codecs)).unwrap();
        let handle = Kernel::new(
            NodeId::from_public_key(b"api-chunked-1"),
            Registry::default(),
            Config::default(),
            Arc::new(kernel::MemoryJournal::default()),
            Arc::new(kernel::MemoryJournal::default()),
            Arc::new(kernel::MemoryState::default()),
            Arc::new(files),
        )
        .unwrap()
        .start();
        let token = "chunked-download-secret-token";
        let api = ApiServerHandle::start(
            ApiServerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                max_connections: 16,
                max_concurrent_uploads: 4,
                max_events_body_bytes: 16 << 20,
                max_file_upload_bytes: 32 << 20,
                tokens: vec![make_token("files", token, Capabilities::ALL, None)],
                ..ApiServerConfig::default()
            },
            handle.client(),
        )
        .await
        .unwrap();
        let addr = api.local_addr();

        let mut upload_req = format!(
            "POST /v1/files?hint=raw HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nX-Enola-Sha256: {expected_hash}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        upload_req.extend_from_slice(&payload);
        let upload_reply = send_raw_http(addr, &upload_req).await;
        assert_eq!(upload_reply.status, 200);

        let full_req = format!(
            "GET /v1/files/{expected_hash} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        let full_reply = send_raw_http(addr, full_req.as_bytes()).await;
        assert_eq!(full_reply.status, 200);
        assert_eq!(full_reply.body, payload);

        let range_req = format!(
            "GET /v1/files/{expected_hash} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nRange: bytes=130000-525000\r\nConnection: close\r\n\r\n"
        );
        let range_reply = send_raw_http(addr, range_req.as_bytes()).await;
        assert_eq!(range_reply.status, 206);
        assert_eq!(range_reply.body, payload[130_000..=525_000]);

        api.stop().await;
        handle.stop().await.unwrap();
    }

    let reopened = FileStore::open(file_cfg, codecs).unwrap();
    let handle2 = Kernel::new(
        NodeId::from_public_key(b"api-chunked-2"),
        Registry::default(),
        Config::default(),
        Arc::new(kernel::MemoryJournal::default()),
        Arc::new(kernel::MemoryJournal::default()),
        Arc::new(kernel::MemoryState::default()),
        Arc::new(reopened),
    )
    .unwrap()
    .start();
    let token = "chunked-download-secret-token";
    let api2 = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 32 << 20,
            tokens: vec![make_token("files", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle2.client(),
    )
    .await
    .unwrap();
    let addr2 = api2.local_addr();
    let reopen_full = format!(
        "GET /v1/files/{expected_hash} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let reopen_reply = send_raw_http(addr2, reopen_full.as_bytes()).await;
    assert_eq!(reopen_reply.status, 200);
    assert_eq!(reopen_reply.body, payload);

    api2.stop().await;
    handle2.stop().await.unwrap();
}

fn decode_chunked_with_count(mut bytes: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut chunks = 0usize;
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
        chunks += 1;
        out.extend_from_slice(&bytes[..size]);
        bytes = &bytes[size + 2..];
    }
    (out, chunks)
}

fn build_chunked_body(raw: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 256);
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < raw.len() {
        let step = chunk_sizes[idx % chunk_sizes.len()].min(raw.len() - pos);
        idx += 1;
        out.extend_from_slice(format!("{step:x}\r\n").as_bytes());
        out.extend_from_slice(&raw[pos..pos + step]);
        out.extend_from_slice(b"\r\n");
        pos += step;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ndjson_zero_dom_streaming_utf8_splits_crlf_multibatch_partial_error_and_oversized() {
    let journal = Arc::new(kernel::MemoryJournal::default());
    let handle = Kernel::new(
        NodeId::from_public_key(b"api-ndjson-hub"),
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let token = "ndjson-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 32 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let b64_val = encode_base64(&[0x00, 0xff, 0x10, 0xab]);
    let mut ndjson = Vec::with_capacity(512 << 10);
    for i in 0..4_200usize {
        let line = match i % 5 {
            0 => format!(
                "{{\"source\":\"friend\",\"stream\":\"s1\",\"kind\":\"msg\",\"at\":{},\"payload\":{{\"idx\":{i},\"txt\":\"🚀 привет 世界\"}}}}\r\n",
                1_700_000_000_000i64 + i64::try_from(i).unwrap()
            ),
            1 => format!(
                "{{\"source\":\"friend\",\"stream\":\"s1\",\"kind\":\"msg\",\"at\":\"2026-12-28T10:00:00Z\",\"payload\":\"escaped \\\"quote\\\" line {i}\"}}\n"
            ),
            2 => format!(
                "{{\"source\":\"other\",\"stream\":\"s2\",\"kind\":\"bin\",\"payloadBase64\":\"{b64_val}\"}}\r\n\r\n"
            ),
            3 => format!("{{\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":[1,2,{i}]}}\n   \n"),
            _ => format!("{{\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":\"plain-{i}\"}}\n"),
        };
        ndjson.extend_from_slice(line.as_bytes());
    }
    let chunked = build_chunked_body(&ndjson, &[37, 13, 101, 4_099, 29]);
    let mut req = format!(
        "POST /v1/events?source=friend HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    req.extend_from_slice(&chunked);
    let rep = send_raw_http(addr, &req).await;
    assert_eq!(rep.status, 200);
    let summary: serde_json::Value = serde_json::from_slice(&rep.body).unwrap();
    assert_eq!(summary["accepted"], 4_200);
    assert_eq!(summary["firstSequence"], 1);
    assert_eq!(summary["lastSequence"], 4_200);

    let stored = journal
        .query(&kernel::Query {
            limit: 10,
            ..kernel::Query::default()
        })
        .unwrap();
    assert_eq!(
        stored[0].event.payload.as_ref(),
        "{\"idx\":0,\"txt\":\"🚀 привет 世界\"}".as_bytes()
    );
    assert_eq!(
        stored[1].event.payload.as_ref(),
        b"escaped \"quote\" line 1"
    );
    assert_eq!(stored[2].event.source.as_ref(), "other");
    assert_eq!(stored[2].event.payload.as_ref(), &[0x00, 0xff, 0x10, 0xab]);
    assert_eq!(stored[3].event.payload.as_ref(), b"[1,2,3]");

    let mut partial_body = Vec::with_capacity(512 << 10);
    for i in 0..4_099usize {
        partial_body.extend_from_slice(
            format!("{{\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":\"ok-{i}\"}}\n").as_bytes(),
        );
    }
    partial_body.extend_from_slice(b"{broken-json-line}\n");
    let mut partial_req = format!(
        "POST /v1/events?source=friend HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        partial_body.len()
    )
    .into_bytes();
    partial_req.extend_from_slice(&partial_body);
    let partial_reply = send_raw_http(addr, &partial_req).await;
    assert_eq!(partial_reply.status, 400);
    let partial_json: serde_json::Value = serde_json::from_slice(&partial_reply.body).unwrap();
    assert_eq!(partial_json["failedLine"], 4_100);
    assert_eq!(partial_json["accepted"], 4_099);
    assert_eq!(partial_json["firstSequence"], 4_201);
    assert_eq!(partial_json["lastSequence"], 8_299);

    let mut oversized = Vec::with_capacity(MAX_PAYLOAD_BYTES * 2 + 256);
    oversized.extend_from_slice(b"{\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":\"pre-1\"}\n");
    oversized.extend_from_slice(b"{\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":\"pre-2\"}\n");
    oversized.extend_from_slice(b"{\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":\"");
    oversized.resize(oversized.len() + MAX_PAYLOAD_BYTES * 2 + 16, b'a');
    oversized.extend_from_slice(b"\"}\n");
    let mut over_req = format!(
        "POST /v1/events?source=friend HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        oversized.len()
    )
    .into_bytes();
    over_req.extend_from_slice(&oversized);
    let over_reply = send_raw_http(addr, &over_req).await;
    assert_eq!(over_reply.status, 413);
    let over_json: serde_json::Value = serde_json::from_slice(&over_reply.body).unwrap();
    assert_eq!(over_json["failedLine"], 3);
    assert_eq!(over_json["accepted"], 2);

    api.stop().await;
    handle.stop().await.unwrap();
}

#[cfg(feature = "mesh")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cli_ingest_binary_streams_ndjson_and_plain_text_over_emit_stream() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("cli-ingest.sock");
    let journal = Arc::new(kernel::MemoryJournal::default());
    let handle = Kernel::new(
        NodeId::from_public_key(b"cli-ingest-hub"),
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let (bus_handle, _) = BusServer::new(
        handle.client(),
        Arc::default(),
        RelayReceiverConfig::default(),
    )
    .start(Some(&sock), None)
    .await
    .unwrap();

    let ndjson_path = dir.path().join("events.ndjson");
    let mut ndjson_data = String::new();
    for i in 0..600usize {
        if i % 2 == 0 {
            let _ = write!(
                ndjson_data,
                "{{\"stream\":\"chat\",\"kind\":\"msg\",\"payload\":{{\"n\":{i}}}}}\r\n\r\n"
            );
        } else {
            let _ = writeln!(
                ndjson_data,
                "{{\"stream\":\"chat\",\"kind\":\"msg\",\"payload\":\"text-{i}\"}}"
            );
        }
    }
    fs::write(&ndjson_path, ndjson_data).unwrap();

    let sock_c = sock.clone();
    let ndjson_c = ndjson_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .args([
                "ingest",
                "--socket",
                sock_c.to_str().unwrap(),
                "--source",
                "cli_src",
                "--batch-size",
                "64",
                "--file",
                ndjson_c.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "cli ndjson ingest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("accepted=600 first_sequence=1 last_sequence=600"));

    let plain_path = dir.path().join("plain.txt");
    let mut plain_data = String::new();
    for i in 0..50usize {
        let _ = write!(plain_data, "plain line {i}\r\n");
    }
    fs::write(&plain_path, plain_data).unwrap();

    let sock_c2 = sock.clone();
    let out2 = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .args([
                "ingest",
                "--socket",
                sock_c2.to_str().unwrap(),
                "--source",
                "cli_src",
                "--stream",
                "logs",
                "--kind",
                "line",
                "--plain-text",
                "--batch-size",
                "16",
                "--file",
                plain_path.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out2.status.success(),
        "cli plain-text ingest failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8(out2.stdout).unwrap();
    assert!(stdout2.contains("accepted=50 first_sequence=601 last_sequence=650"));

    let all = journal
        .query(&kernel::Query {
            limit: 1_000,
            ..kernel::Query::default()
        })
        .unwrap();
    assert_eq!(all.len(), 650);
    assert_eq!(all[0].event.payload.as_ref(), br#"{"n":0}"#);
    assert_eq!(all[1].event.payload.as_ref(), b"text-1");
    assert_eq!(all[600].event.payload.as_ref(), b"plain line 0");
    assert_eq!(all[649].event.payload.as_ref(), b"plain line 49");

    bus_handle.stop().await;
    handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn borrowed_query_streaming_10k_coalesced_chunks_empty_latest_and_early_disconnect() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());

    let node = NodeId::from_public_key(b"borrowed-query-hub");
    let src = InstanceName::try_from("src").unwrap();
    let stream = Stream::try_from("chat").unwrap();
    let kind = Kind::try_from("msg").unwrap();
    let total_rows = 10_000usize;
    let events: Vec<Event> = (0..total_rows)
        .map(|i| {
            let ts = 1_700_000_000_000i64 + i64::try_from(i).unwrap();
            let seq = Sequence::new(std::num::NonZeroU64::new(i as u64 + 1).unwrap());
            Event {
                source: src.clone(),
                kind: kind.clone(),
                version: 1,
                stream: stream.clone(),
                key: Some(Key::try_from(format!("k-{i}").as_str()).unwrap()),
                at: Timestamp::from_millis(ts),
                ingested_at: Timestamp::from_millis(ts + 5),
                origin: Some(Origin {
                    node,
                    sequence: seq,
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(
                    format!("{{\"idx\":{i},\"body\":\"coalesced query row payload {i}\"}}")
                        .into_bytes(),
                ),
            }
        })
        .collect();
    store.append(&events).unwrap();
    store.seal_wal().unwrap();

    let handle = Kernel::new(
        node,
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(kernel::MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let token = "borrowed-query-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 32,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("reader", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let ndjson_req = format!(
        "GET /v1/events?format=ndjson&limit={total_rows}&jsonPayload=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(ndjson_req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    tcp.read_to_end(&mut raw_resp).await.unwrap();
    let split = raw_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head_str = std::str::from_utf8(&raw_resp[..split]).unwrap();
    assert!(head_str.starts_with("HTTP/1.1 200 OK"));
    let (decoded, chunk_count) = decode_chunked_with_count(&raw_resp[split + 4..]);
    assert!(
        chunk_count < 250,
        "expected 64 KiB coalescing, got {chunk_count} chunks"
    );
    let lines: Vec<&str> = std::str::from_utf8(&decoded)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), total_rows);
    let first_row: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let last_row: serde_json::Value = serde_json::from_str(lines[total_rows - 1]).unwrap();
    assert_eq!(first_row["payloadJson"]["idx"], 0);
    assert_eq!(last_row["payloadJson"]["idx"], total_rows - 1);

    let json_req = format!(
        "GET /v1/events?limit=250&jsonPayload=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let json_reply = send_raw_http(addr, json_req.as_bytes()).await;
    assert_eq!(json_reply.status, 200);
    let json_val: serde_json::Value = serde_json::from_slice(&json_reply.body).unwrap();
    assert_eq!(json_val["events"].as_array().unwrap().len(), 250);

    let empty_latest_req = format!(
        "GET /v1/streams/src/nonexistent/latest HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let empty_latest = send_raw_http(addr, empty_latest_req.as_bytes()).await;
    assert_eq!(empty_latest.status, 200);
    let empty_latest_val: serde_json::Value = serde_json::from_slice(&empty_latest.body).unwrap();
    assert_eq!(empty_latest_val["events"].as_array().unwrap().len(), 0);
    assert!(
        empty_latest_val
            .get("nextCursor")
            .is_some_and(serde_json::Value::is_null)
    );

    let page1_req = format!(
        "GET /v1/streams/src/chat/latest?limit=5 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let page1 = send_raw_http(addr, page1_req.as_bytes()).await;
    assert_eq!(page1.status, 200);
    let p1_val: serde_json::Value = serde_json::from_slice(&page1.body).unwrap();
    assert_eq!(p1_val["events"][0]["key"], "k-9999");
    let before_at = p1_val["nextCursor"]["at"].as_i64().unwrap();
    let before_seq = p1_val["nextCursor"]["sequence"].as_u64().unwrap();
    let page2_req = format!(
        "GET /v1/streams/src/chat/latest?limit=5&beforeAt={before_at}&beforeSeq={before_seq} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let page2 = send_raw_http(addr, page2_req.as_bytes()).await;
    assert_eq!(page2.status, 200);
    let p2_val: serde_json::Value = serde_json::from_slice(&page2.body).unwrap();
    assert_eq!(p2_val["events"][0]["key"], "k-9994");

    let find_hit = send_raw_http(
        addr,
        format!(
            "GET /v1/streams/src/chat/keys/k-500 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(find_hit.status, 200);
    let hit_val: serde_json::Value = serde_json::from_slice(&find_hit.body).unwrap();
    assert_eq!(hit_val["events"].as_array().unwrap().len(), 1);
    assert_eq!(hit_val["events"][0]["key"], "k-500");

    let find_miss = send_raw_http(
        addr,
        format!(
            "GET /v1/streams/src/chat/keys/k-missing HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(find_miss.status, 200);
    let miss_val: serde_json::Value = serde_json::from_slice(&find_miss.body).unwrap();
    assert!(miss_val["events"].as_array().unwrap().is_empty());

    assert_eq!(
        send_raw_http(
            addr,
            format!(
                "GET /v1/events?limit=notanumber HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .status,
        400
    );
    assert_eq!(
        send_raw_http(
            addr,
            format!(
                "GET /v1/does-not-exist HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .status,
        404
    );
    assert_eq!(
        send_raw_http(
            addr,
            format!(
                "DELETE /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .status,
        405
    );

    let mut early_conn = TcpStream::connect(addr).await.unwrap();
    early_conn.write_all(ndjson_req.as_bytes()).await.unwrap();
    early_conn.flush().await.unwrap();
    let mut partial = [0u8; 512];
    let n = early_conn.read(&mut partial).await.unwrap();
    assert!(n > 0);
    drop(early_conn);

    let health = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(health.status, 200);

    timeout(Duration::from_secs(5), api.stop()).await.unwrap();
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn multiline_pretty_json_payload_stays_single_ndjson_line() {
    let journal = Arc::new(kernel::MemoryJournal::default());
    let handle = Kernel::new(
        NodeId::from_public_key(b"api-multiline-json"),
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let token = "multiline-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    let pretty_body = "{\n  \"stream\": \"pretty\",\n  \"kind\": \"msg\",\n  \"payload\": {\n    \"title\": \"hello\",\r\n    \"nested\": {\n      \"count\": 7\n    }\n  }\n}";
    let post_req = format!(
        "POST /v1/events?source=friend HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pretty_body}",
        pretty_body.len()
    );
    let post_reply = send_raw_http(addr, post_req.as_bytes()).await;
    assert_eq!(post_reply.status, 200);

    let ndjson_req = format!(
        "GET /v1/events?format=ndjson&jsonPayload=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let ndjson_reply = send_raw_http(addr, ndjson_req.as_bytes()).await;
    assert_eq!(ndjson_reply.status, 200);
    let text = std::str::from_utf8(&ndjson_reply.body).unwrap();
    let lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1);
    assert!(!lines[0].contains('\r'));
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["payloadJson"]["title"], "hello");
    assert_eq!(parsed["payloadJson"]["nested"]["count"], 7);

    api.stop().await;
    handle.stop().await.unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_local_data_mode_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("store");
    let ndjson_path = dir.path().join("events.ndjson");
    fs::write(
        &ndjson_path,
        concat!(
            r#"{"stream":"chat-1","kind":"message","key":"k-1","at":1700000000000,"payload":{"body":"hello local data"}}"#,
            "\n",
            r#"{"stream":"chat-1","kind":"message","key":"k-2","at":1700000001000,"payload":{"body":"second local entry"}}"#,
            "\n",
        ),
    )
    .unwrap();

    let ingest_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "ingest",
            "--data",
            data_dir.to_str().unwrap(),
            "--source",
            "app",
            "--file",
            ndjson_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ingest_out.status.success(),
        "local ingest failed: {}",
        String::from_utf8_lossy(&ingest_out.stderr)
    );
    let ingest_stdout = String::from_utf8(ingest_out.stdout).unwrap();
    assert!(ingest_stdout.contains("accepted=2 first_sequence=1 last_sequence=2"));

    let plain_path = dir.path().join("plain.txt");
    fs::write(&plain_path, "plain local log line\n").unwrap();
    let plain_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "ingest",
            "--data",
            data_dir.to_str().unwrap(),
            "--source",
            "app",
            "--stream",
            "logs",
            "--kind",
            "line",
            "--plain-text",
            "--file",
            plain_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        plain_out.status.success(),
        "local plain-text ingest failed: {}",
        String::from_utf8_lossy(&plain_out.stderr)
    );

    let query_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "query",
            "--data",
            data_dir.to_str().unwrap(),
            "--source",
            "app",
            "--text",
            "hello local",
        ])
        .output()
        .unwrap();
    assert!(
        query_out.status.success(),
        "local query failed: {}",
        String::from_utf8_lossy(&query_out.stderr)
    );
    let query_lines: Vec<&str> = std::str::from_utf8(&query_out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(query_lines.len(), 1);
    let row: serde_json::Value = serde_json::from_str(query_lines[0]).unwrap();
    assert_eq!(row["key"], "k-1");

    let streams_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args(["streams", "--data", data_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(streams_out.status.success());
    let streams_text = String::from_utf8(streams_out.stdout).unwrap();
    assert!(streams_text.contains("app/chat-1"));
    assert!(streams_text.contains("app/logs"));

    let latest_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "latest",
            "--data",
            data_dir.to_str().unwrap(),
            "--source",
            "app",
            "--stream",
            "chat-1",
            "--limit",
            "1",
        ])
        .output()
        .unwrap();
    assert!(latest_out.status.success());
    let latest_row: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&latest_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(latest_row["key"], "k-2");

    let find_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "find",
            "--data",
            data_dir.to_str().unwrap(),
            "--source",
            "app",
            "--stream",
            "chat-1",
            "--key",
            "k-1",
        ])
        .output()
        .unwrap();
    assert!(find_out.status.success());
    let find_row: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&find_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(find_row["key"], "k-1");

    let status_out = Command::new(env!("CARGO_BIN_EXE_enola"))
        .args(["status", "--data", data_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_text = String::from_utf8(status_out.stdout).unwrap();
    assert!(status_text.contains("last     3"));
    assert!(status_text.contains("unsealed 0"));

    #[cfg(feature = "files")]
    {
        let blob_src = dir.path().join("asset.bin");
        let blob_dst = dir.path().join("restored.bin");
        let payload = b"local file round-trip payload bytes ".repeat(32);
        fs::write(&blob_src, &payload).unwrap();
        let expected_hash = FileHash::of(&payload).to_string();

        let put_out = Command::new(env!("CARGO_BIN_EXE_enola"))
            .args([
                "put-file",
                "--data",
                data_dir.to_str().unwrap(),
                blob_src.to_str().unwrap(),
                "--hint",
                "document",
            ])
            .output()
            .unwrap();
        assert!(
            put_out.status.success(),
            "local put-file failed: {}",
            String::from_utf8_lossy(&put_out.stderr)
        );
        assert!(
            String::from_utf8(put_out.stdout)
                .unwrap()
                .contains(&format!("hash={expected_hash}"))
        );

        let get_out = Command::new(env!("CARGO_BIN_EXE_enola"))
            .args([
                "get-file",
                "--data",
                data_dir.to_str().unwrap(),
                &expected_hash,
                "--output",
                blob_dst.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            get_out.status.success(),
            "local get-file failed: {}",
            String::from_utf8_lossy(&get_out.stderr)
        );
        assert_eq!(fs::read(&blob_dst).unwrap(), payload);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http_client_and_cli_url_mode_against_loopback_dev_server() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(
        Store::open(
            StoreConfig::new(dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap(),
    );
    #[cfg(feature = "files")]
    let files: Arc<dyn Files> = Arc::new(
        FileStore::open_with_manifest(
            FileStoreConfig::new(dir.path()),
            Arc::clone(&codecs),
            store.manifest_arc().unwrap(),
        )
        .unwrap(),
    );
    #[cfg(not(feature = "files"))]
    let files: Arc<dyn Files> = Arc::new(MemoryFiles::default());

    let handle = Kernel::new(
        NodeId::from_public_key(b"loopback-dev-hub"),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        files,
    )
    .unwrap()
    .start();

    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 32,
            max_concurrent_uploads: 8,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 32 << 20,
            tokens: Vec::new(),
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let base_url = format!("http://{}", api.local_addr());

    let client = HttpClient::new(HttpClientConfig {
        base_url: base_url.clone(),
        token: None,
        ca_cert: None,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    let bin_payload = [0x00u8, 0xff, 0x42, 0x10];
    let b64 = encode_base64(&bin_payload);
    let mut ndjson = String::new();
    let _ = writeln!(
        ndjson,
        r#"{{"stream":"chat-1","kind":"message","key":"m-1","at":1700000000000,"payload":{{"body":"hello http client"}}}}"#
    );
    let _ = writeln!(
        ndjson,
        r#"{{"stream":"chat-1","kind":"binary","key":"m-bin","at":1700000001000,"payloadBase64":"{b64}"}}"#
    );
    let _ = writeln!(
        ndjson,
        r#"{{"stream":"chat-1","kind":"message","key":"m-3","at":1700000002000,"payload":{{"body":"third message"}}}}"#
    );

    let mut cur = std::io::Cursor::new(ndjson.as_bytes());
    let summary = client
        .ingest_ndjson_chunked(
            &mut cur,
            &HttpIngestParams {
                source: "app".to_owned(),
                default_stream: None,
                default_kind: None,
                default_version: 1,
                lane: "live".to_owned(),
                batch_size: 2,
                plain_text: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(summary.accepted, 3);
    assert_eq!(summary.first_sequence, Some(1));
    assert_eq!(summary.last_sequence, Some(3));

    let mut plain_cur =
        std::io::Cursor::new(b"plain line \"with quotes\"\nsecond plain\n".as_slice());
    let plain_summary = client
        .ingest_ndjson_chunked(
            &mut plain_cur,
            &HttpIngestParams {
                source: "app".to_owned(),
                default_stream: Some("logs".to_owned()),
                default_kind: Some("line".to_owned()),
                default_version: 1,
                lane: "live".to_owned(),
                batch_size: 64,
                plain_text: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(plain_summary.accepted, 2);

    let hits = client
        .query_events(&Query {
            source: Some(InstanceName::try_from("app").unwrap()),
            text: Some("hello http".to_owned()),
            limit: 10,
            ..Query::default()
        })
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].event.key.as_ref().unwrap().as_ref(), "m-1");

    let sid = StreamId {
        source: InstanceName::try_from("app").unwrap(),
        stream: Stream::try_from("chat-1").unwrap(),
    };
    let bin_hits = client
        .find_by_key(&sid, &Key::try_from("m-bin").unwrap())
        .await
        .unwrap();
    assert_eq!(bin_hits.len(), 1);
    assert_eq!(bin_hits[0].event.payload.as_ref(), &bin_payload);

    let page1 = client.latest_events(&sid, None, 1).await.unwrap();
    assert_eq!(page1.len(), 1);
    assert_eq!(page1[0].event.key.as_ref().unwrap().as_ref(), "m-3");
    let page2 = client
        .latest_events(&sid, Some(Cursor::of(&page1[0])), 1)
        .await
        .unwrap();
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].event.key.as_ref().unwrap().as_ref(), "m-bin");

    let streams = client.list_streams().await.unwrap();
    assert!(streams.contains(&sid));

    let status = client.status().await.unwrap();
    assert_eq!(status.stored, 5);
    assert_eq!(status.last, Some(5));

    #[cfg(feature = "files")]
    {
        let file_path = dir.path().join("upload.bin");
        let file_bytes = b"http client streaming upload payload ".repeat(64);
        fs::write(&file_path, &file_bytes).unwrap();
        let saved = client.put_file(&file_path, "document").await.unwrap();
        assert!(saved.is_new);
        assert_eq!(saved.hash, FileHash::of(&file_bytes));

        let dedup = client.put_file(&file_path, "document").await.unwrap();
        assert!(!dedup.is_new);
        assert_eq!(dedup.hash, saved.hash);

        let mut downloaded = Vec::new();
        let meta = client
            .get_file(saved.hash, &mut downloaded)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.raw_size, file_bytes.len() as u64);
        assert_eq!(downloaded, file_bytes);
    }

    let cli_file = dir.path().join("cli_http.ndjson");
    fs::write(
        &cli_file,
        r#"{"stream":"cli-room","kind":"message","key":"cli-1","payload":{"body":"via cli url"}}"#,
    )
    .unwrap();

    let url_c = base_url.clone();
    let cli_file_c = cli_file.clone();
    let cli_ingest = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args([
                "ingest",
                "--url",
                &url_c,
                "--source",
                "cli_app",
                "--file",
                cli_file_c.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        cli_ingest.status.success(),
        "cli --url ingest failed: {}",
        String::from_utf8_lossy(&cli_ingest.stderr)
    );
    assert!(
        String::from_utf8(cli_ingest.stdout)
            .unwrap()
            .contains("accepted=1")
    );

    let url_c2 = base_url.clone();
    let cli_query = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args(["query", "--url", &url_c2, "--text", "via cli url"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        cli_query.status.success(),
        "cli --url query failed: {}",
        String::from_utf8_lossy(&cli_query.stderr)
    );
    assert!(
        String::from_utf8(cli_query.stdout)
            .unwrap()
            .contains("cli-1")
    );

    let url_c3 = base_url.clone();
    let cli_status = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args(["status", "--url", &url_c3])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(cli_status.status.success());
    assert!(
        String::from_utf8(cli_status.stdout)
            .unwrap()
            .contains("stored   6")
    );

    let url_c4 = base_url.clone();
    let cli_streams = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args(["streams", "--url", &url_c4])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(cli_streams.status.success());
    assert!(
        String::from_utf8(cli_streams.stdout)
            .unwrap()
            .contains("cli_app/cli-room")
    );

    let url_c5 = base_url.clone();
    let cli_latest = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args([
                "latest", "--url", &url_c5, "--source", "cli_app", "--stream", "cli-room",
                "--limit", "1",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(cli_latest.status.success());
    assert!(
        String::from_utf8(cli_latest.stdout)
            .unwrap()
            .contains("cli-1")
    );

    let url_c6 = base_url.clone();
    let cli_find = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args([
                "find", "--url", &url_c6, "--source", "cli_app", "--stream", "cli-room", "--key",
                "cli-1",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(cli_find.status.success());
    assert!(
        String::from_utf8(cli_find.stdout)
            .unwrap()
            .contains("cli-1")
    );

    #[cfg(feature = "files")]
    {
        let cli_blob = dir.path().join("cli_http.bin");
        let cli_out = dir.path().join("cli_http_out.bin");
        let bytes = b"cli http file roundtrip ".repeat(16);
        fs::write(&cli_blob, &bytes).unwrap();
        let expected_hash = FileHash::of(&bytes).to_string();

        let url_put = base_url.clone();
        let put_path = cli_blob.clone();
        let put_res = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_enola"))
                .env_remove("ENOLA_API_TOKEN")
                .args([
                    "put-file",
                    "--url",
                    &url_put,
                    put_path.to_str().unwrap(),
                    "--hint",
                    "raw",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            put_res.status.success(),
            "cli --url put-file failed: {}",
            String::from_utf8_lossy(&put_res.stderr)
        );

        let url_get = base_url.clone();
        let hash_c = expected_hash.clone();
        let out_c = cli_out.clone();
        let get_res = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_enola"))
                .env_remove("ENOLA_API_TOKEN")
                .args([
                    "get-file",
                    "--url",
                    &url_get,
                    &hash_c,
                    "--output",
                    out_c.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            get_res.status.success(),
            "cli --url get-file failed: {}",
            String::from_utf8_lossy(&get_res.stderr)
        );
        assert_eq!(fs::read(&cli_out).unwrap(), bytes);
    }

    api.stop().await;
    handle.stop().await.unwrap();
}

#[cfg(feature = "files")]
#[test]
#[allow(clippy::too_many_lines)]
fn stalled_uploads_do_not_starve_ingest_or_queries_under_single_worker_blocking_cap() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(64)
        .enable_all()
        .build()
        .unwrap();

    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
        let store = Arc::new(
            Store::open(
                StoreConfig::new(dir.path()),
                Arc::clone(&codecs),
                Vec::new(),
            )
            .unwrap(),
        );
        let files = FileStore::open_with_manifest(
            FileStoreConfig::new(dir.path()),
            Arc::clone(&codecs),
            store.manifest_arc().unwrap(),
        )
        .unwrap();

        let handle = Kernel::new(
            NodeId::from_public_key(b"api-starvation-hub"),
            Registry::default(),
            Config::default(),
            Arc::clone(&store) as Arc<dyn JournalWriter>,
            Arc::clone(&store) as Arc<dyn JournalReader>,
            store.state().unwrap() as Arc<dyn State>,
            Arc::new(files) as Arc<dyn Files>,
        )
        .unwrap()
        .start();

        let token = "starvation-secret-token-123456";
        let mut api_cfg = ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 64,
            max_concurrent_uploads: 256,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 32 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        };
        assert_eq!(api_cfg.clamp_uploads_for_blocking_cap(64, true), Some(256));
        assert_eq!(api_cfg.max_concurrent_uploads, 16);

        let api = ApiServerHandle::start(api_cfg, handle.client())
            .await
            .unwrap();
        let addr = api.local_addr();

        // Saturate all 16 clamped upload slots (plus 4 queued connections) with slow TCP senders
        // that hold blocking upload threads inside `ChannelUploadReader::read`.
        let mut stalled = Vec::with_capacity(20);
        let slow_upload = format!(
            "POST /v1/files?hint=raw HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\npartial-payload!"
        );
        for _ in 0..20 {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(slow_upload.as_bytes()).await.unwrap();
            tcp.flush().await.unwrap();
            stalled.push(tcp);
        }
        tokio::time::sleep(Duration::from_millis(75)).await;

        let body =
            r#"{"stream":"ops","kind":"ping","key":"k-alive","payload":{"msg":"responsive"}}"#;
        let ingest_req = format!(
            "POST /v1/events?source=probe HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let ingest_response = timeout(
            Duration::from_secs(3),
            send_raw_http(addr, ingest_req.as_bytes()),
        )
        .await
        .expect("POST /v1/events starved behind stalled uploads");
        assert_eq!(ingest_response.status, 200);

        let query_req = format!(
            "GET /v1/events?source=probe HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        let query_response = timeout(
            Duration::from_secs(3),
            send_raw_http(addr, query_req.as_bytes()),
        )
        .await
        .expect("GET /v1/events starved behind stalled uploads");
        assert_eq!(query_response.status, 200);
        let rows: serde_json::Value = serde_json::from_slice(&query_response.body).unwrap();
        assert_eq!(rows["events"].as_array().unwrap().len(), 1);
        assert_eq!(rows["events"][0]["key"], "k-alive");

        drop(stalled);
        api.stop().await;
        handle.stop().await.unwrap();
    });
}

const MODE_INLINE_COMPLETE: u8 = 0;
const MODE_PARTIAL_BAIL: u8 = 1;
const MODE_ALWAYS_BLOCKING: u8 = 2;

struct ControlledWarmReader {
    inner: Arc<Store>,
    mode: Arc<AtomicU8>,
    warm_calls: Arc<AtomicUsize>,
    blocking_calls: Arc<AtomicUsize>,
}

impl JournalReader for ControlledWarmReader {
    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        self.inner.last()
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.read_after(position, limit, order)
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.latest(stream, before, limit)
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.find(stream, key)
    }

    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        self.inner.newest_of(stream, keys)
    }

    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.query(query)
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        self.blocking_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.streams()
    }

    fn health(&self) -> StoreHealth {
        self.inner.health()
    }

    fn visit_query(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.blocking_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.visit_query(query, visit)
    }

    fn visit_latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.blocking_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.visit_latest(stream, before, limit, visit)
    }

    fn visit_find(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        self.blocking_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.visit_find(stream, key, visit)
    }

    fn try_visit_query_warm(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        self.warm_calls.fetch_add(1, Ordering::Relaxed);
        match self.mode.load(Ordering::Acquire) {
            MODE_INLINE_COMPLETE => self.inner.try_visit_query_warm(query, visit),
            MODE_PARTIAL_BAIL => {
                // Emit 2 real rows into the HTTP JSON buffer, then bail so the handler MUST
                // truncate `out` back to `checkpoint` before running the blocking fallback.
                let mut emitted = 0usize;
                let _ = self.inner.try_visit_query_warm(query, &mut |ev| {
                    emitted += 1;
                    let _ = visit(ev);
                    emitted < 2
                })?;
                assert!(emitted >= 1, "expected partial warm emission before bail");
                Ok(WarmVisit::NeedsBlocking)
            }
            _ => Ok(WarmVisit::NeedsBlocking),
        }
    }

    fn try_visit_latest_warm(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        self.warm_calls.fetch_add(1, Ordering::Relaxed);
        match self.mode.load(Ordering::Acquire) {
            MODE_INLINE_COMPLETE => self
                .inner
                .try_visit_latest_warm(stream, before, limit, visit),
            MODE_PARTIAL_BAIL => {
                let mut emitted = 0usize;
                let _ = self
                    .inner
                    .try_visit_latest_warm(stream, before, limit, &mut |ev| {
                        emitted += 1;
                        let _ = visit(ev);
                        emitted < 2
                    })?;
                assert!(emitted >= 1, "expected partial warm emission before bail");
                Ok(WarmVisit::NeedsBlocking)
            }
            _ => Ok(WarmVisit::NeedsBlocking),
        }
    }

    fn try_visit_find_warm(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        self.warm_calls.fetch_add(1, Ordering::Relaxed);
        match self.mode.load(Ordering::Acquire) {
            MODE_INLINE_COMPLETE => self.inner.try_visit_find_warm(stream, key, visit),
            MODE_PARTIAL_BAIL => {
                let mut emitted = 0usize;
                let _ = self.inner.try_visit_find_warm(stream, key, &mut |ev| {
                    emitted += 1;
                    let _ = visit(ev);
                    emitted < 2
                })?;
                assert!(emitted >= 1, "expected partial warm emission before bail");
                Ok(WarmVisit::NeedsBlocking)
            }
            _ => Ok(WarmVisit::NeedsBlocking),
        }
    }

    fn try_streams_warm(&self) -> Result<Option<Vec<StreamId>>, StorageError> {
        self.warm_calls.fetch_add(1, Ordering::Relaxed);
        match self.mode.load(Ordering::Acquire) {
            MODE_INLINE_COMPLETE => self.inner.try_streams_warm(),
            _ => Ok(None),
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http_inline_warm_fast_path_matches_blocking_and_rolls_back_partial_bail() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(
        Store::open(
            StoreConfig::new(dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap(),
    );

    let mut events = Vec::new();
    for idx in 0..8i64 {
        let payload = if idx % 2 == 0 {
            format!("{{\n  \"idx\": {idx},\n  \"text\": \"hello\\t\\\"world\\\" #{idx}\"\n}}")
        } else {
            format!("plain-payload-{idx}")
        };
        events.push(Event {
            source: InstanceName::try_from("app").unwrap(),
            kind: Kind::try_from("msg").unwrap(),
            version: 1,
            stream: Stream::try_from("room-1").unwrap(),
            key: Some(Key::try_from(if idx % 2 == 0 { "shared-k" } else { "other-k" }).unwrap()),
            at: Timestamp::from_millis(1_700_000_000_000 + idx * 1_000),
            ingested_at: Timestamp::from_millis(1_700_000_000_500 + idx * 1_000),
            origin: Some(Origin {
                node: NodeId::from_public_key(b"inline-warm-origin"),
                sequence: Sequence::FIRST.plus(idx.cast_unsigned()),
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(payload.as_bytes()),
        });
    }
    store.append(&events).unwrap();
    let _ = store.seal_wal().unwrap();

    // Warm caches via blocking store calls so inline warm hits succeed on every endpoint.
    let sid = StreamId {
        source: InstanceName::try_from("app").unwrap(),
        stream: Stream::try_from("room-1").unwrap(),
    };
    let shared_key = Key::try_from("shared-k").unwrap();
    let q_all = Query {
        source: Some(InstanceName::try_from("app").unwrap()),
        limit: 10,
        ..Query::default()
    };
    let _ = store.streams().unwrap();
    let _ = store.query(&q_all).unwrap();
    let _ = store.query(&q_all).unwrap();
    let _ = store
        .latest(&sid, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    let _ = store
        .latest(&sid, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    let _ = store.find(&sid, &shared_key).unwrap();
    let _ = store.find(&sid, &shared_key).unwrap();

    let mode = Arc::new(AtomicU8::new(MODE_ALWAYS_BLOCKING));
    let warm_calls = Arc::new(AtomicUsize::new(0));
    let blocking_calls = Arc::new(AtomicUsize::new(0));
    let reader = Arc::new(ControlledWarmReader {
        inner: Arc::clone(&store),
        mode: Arc::clone(&mode),
        warm_calls: Arc::clone(&warm_calls),
        blocking_calls: Arc::clone(&blocking_calls),
    });

    let handle = Kernel::new(
        NodeId::from_public_key(b"inline-warm-http-node"),
        Registry::default(),
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        reader as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let api_cfg = ApiServerConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: None,
        allow_insecure_non_loopback: false,
        max_connections: 32,
        max_concurrent_uploads: 4,
        max_events_body_bytes: 16 << 20,
        max_file_upload_bytes: 16 << 20,
        tokens: Vec::new(),
        ..ApiServerConfig::default()
    };
    let api = ApiServerHandle::start(api_cfg, handle.client())
        .await
        .unwrap();
    let addr = api.local_addr();

    let endpoints = [
        "/v1/streams",
        "/v1/events?source=app&limit=10&jsonPayload=1",
        "/v1/streams/app/room-1/latest?limit=5&jsonPayload=1",
        "/v1/streams/app/room-1/keys/shared-k?jsonPayload=1&raw=1",
    ];

    let fetch_all = |addr: SocketAddr| async move {
        let mut bodies = Vec::with_capacity(endpoints.len());
        for path in endpoints {
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let reply = send_raw_http(addr, req.as_bytes()).await;
            assert_eq!(reply.status, 200, "unexpected status for {path}");
            assert!(
                serde_json::from_slice::<serde_json::Value>(&reply.body).is_ok(),
                "invalid json body for {path}: {}",
                String::from_utf8_lossy(&reply.body)
            );
            bodies.push(reply.body);
        }
        bodies
    };

    // 1. Baseline blocking mode.
    mode.store(MODE_ALWAYS_BLOCKING, Ordering::Release);
    warm_calls.store(0, Ordering::Relaxed);
    blocking_calls.store(0, Ordering::Relaxed);
    let blocking_bodies = fetch_all(addr).await;
    assert_eq!(warm_calls.load(Ordering::Relaxed), 4);
    assert_eq!(blocking_calls.load(Ordering::Relaxed), 4);

    // 2. Inline warm fast path: zero blocking calls, byte-identical JSON bodies!
    mode.store(MODE_INLINE_COMPLETE, Ordering::Release);
    warm_calls.store(0, Ordering::Relaxed);
    blocking_calls.store(0, Ordering::Relaxed);
    let inline_bodies = fetch_all(addr).await;
    assert_eq!(warm_calls.load(Ordering::Relaxed), 4);
    assert_eq!(
        blocking_calls.load(Ordering::Relaxed),
        0,
        "warm queries unexpectedly fell back to spawn_blocking"
    );
    assert_eq!(inline_bodies, blocking_bodies);

    // 3. Partial-hit NeedsBlocking rollback: warm emits partial rows then bails; handler must
    //    truncate `out` at `checkpoint` and produce byte-identical JSON via blocking fallback!
    mode.store(MODE_PARTIAL_BAIL, Ordering::Release);
    warm_calls.store(0, Ordering::Relaxed);
    blocking_calls.store(0, Ordering::Relaxed);
    let rollback_bodies = fetch_all(addr).await;
    assert_eq!(warm_calls.load(Ordering::Relaxed), 4);
    assert_eq!(blocking_calls.load(Ordering::Relaxed), 4);
    assert_eq!(rollback_bodies, blocking_bodies);

    api.stop().await;
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn depth4_pipelined_ndjson_partial_error_and_chunked_accounting() {
    let journal = Arc::new(kernel::MemoryJournal::default());
    let handle = Kernel::new(
        NodeId::from_public_key(b"api-pipelined-ndjson-hub"),
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let token = "pipelined-ndjson-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            allow_insecure_non_loopback: false,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 32 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
            ..ApiServerConfig::default()
        },
        handle.client(),
    )
    .await
    .unwrap();
    let addr = api.local_addr();

    // 7 distinct source runs force 7 pipelined commits (> NDJSON_COMMIT_PIPELINE = 4),
    // followed by a malformed line on line 85 to verify strict FIFO partial-error accounting.
    let mut raw_ndjson = Vec::new();
    for batch_idx in 0..7usize {
        for item_idx in 0..12usize {
            raw_ndjson.extend_from_slice(
                format!(
                    "{{\"source\":\"src_{batch_idx}\",\"stream\":\"s1\",\"kind\":\"msg\",\"payload\":\"b{batch_idx}-i{item_idx}-🚀\"}}\n"
                )
                .as_bytes(),
            );
        }
    }
    raw_ndjson.extend_from_slice(b"{not-valid-json}\n");

    // Send over chunked transfer encoding with tiny 19-byte chunks so lines split across
    // `fill_buf_chunk` / `consume_chunk` boundaries AND across multi-byte UTF-8 sequences.
    let mut chunked_req = format!(
        "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    for piece in raw_ndjson.chunks(19) {
        chunked_req.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked_req.extend_from_slice(piece);
        chunked_req.extend_from_slice(b"\r\n");
    }
    chunked_req.extend_from_slice(b"0\r\n\r\n");

    let reply = send_raw_http(addr, &chunked_req).await;
    assert_eq!(reply.status, 400);
    let json: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(json["failedLine"], 85);
    assert_eq!(json["accepted"], 84);
    assert_eq!(json["firstSequence"], 1);
    assert_eq!(json["lastSequence"], 84);

    // Also verify a clean multi-batch (> 4 batches) streaming ingest succeeds with exact counts.
    let mut clean_ndjson = Vec::new();
    for batch_idx in 0..6usize {
        for item_idx in 0..5usize {
            clean_ndjson.extend_from_slice(
                format!(
                    "{{\"source\":\"ok_{batch_idx}\",\"stream\":\"s2\",\"kind\":\"msg\",\"payload\":{{\"b\":{batch_idx},\"i\":{item_idx}}}}}\n"
                )
                .as_bytes(),
            );
        }
    }
    let mut clean_req = format!(
        "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        clean_ndjson.len()
    )
    .into_bytes();
    clean_req.extend_from_slice(&clean_ndjson);
    let clean_reply = send_raw_http(addr, &clean_req).await;
    assert_eq!(clean_reply.status, 200);
    let clean_json: serde_json::Value = serde_json::from_slice(&clean_reply.body).unwrap();
    assert_eq!(clean_json["accepted"], 30);
    assert_eq!(clean_json["firstSequence"], 85);
    assert_eq!(clean_json["lastSequence"], 114);

    api.stop().await;
    handle.stop().await.unwrap();
}
