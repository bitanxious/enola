#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use bus::{BusServer, RelayReceiverConfig};
use enola::api::{ApiServerConfig, ApiServerHandle, encode_base64};
use enola::config::{NodeConfig, ResolvedApiToken};
use enola::http::sha256_bytes;
use enola::ops::build_codecs;
use enola::shapes::JsonShape;
use kernel::{
    Capabilities, Config, Event, FileHash, Files, InstanceName, JournalReader, JournalWriter,
    Kernel, Key, Kind, MAX_PAYLOAD_BYTES, NodeId, Origin, Payload, Registry, Sequence, State,
    Stream, Timestamp,
};
use store::{FileStore, FileStoreConfig, Store, StoreConfig};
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
    stream.write_all(request).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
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
    let (codecs, _) = build_codecs(Some(dir.path()), 55, None).unwrap();
    let codecs = Arc::new(codecs);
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
    let files = FileStore::open_with_manifest(
        FileStoreConfig::new(dir.path()),
        codecs,
        store.manifest_arc(),
    )
    .unwrap();
    let hub_id = NodeId::from_public_key(b"api-test-hub");
    let handle = Kernel::new(
        hub_id,
        registry,
        Config::default(),
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state() as Arc<dyn State>,
        Arc::new(files) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let friend_secret = "friend-secret-token-123456";
    let other_secret = "other-secret-token-654321";
    let api_cfg = ApiServerConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: None,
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
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_file_upload_expect_100_continue_checksum_range_and_xss_headers() {
    let dir = tempfile::tempdir().unwrap();
    let (codecs, _) = build_codecs(Some(dir.path()), 55, None).unwrap();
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
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 32 << 20,
            tokens: vec![make_token("files", token, Capabilities::ALL, None)],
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

    let root_example_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../enola.toml.example");
    let root_example_cfg = NodeConfig::load(&root_example_path).unwrap();
    assert!(root_example_cfg.api.is_some());
    assert_eq!(root_example_cfg.shapes.len(), 1);
    assert_eq!(root_example_cfg.node.max_threads, None);
}

#[tokio::test]
async fn api_chunked_file_piped_full_and_partial_range_download_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (codecs, _) = build_codecs(Some(dir.path()), 55, None).unwrap();
    let codecs = Arc::new(codecs);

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
                tls: None,
                max_connections: 16,
                max_concurrent_uploads: 4,
                max_events_body_bytes: 16 << 20,
                max_file_upload_bytes: 32 << 20,
                tokens: vec![make_token("files", token, Capabilities::ALL, None)],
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
            tls: None,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 32 << 20,
            tokens: vec![make_token("files", token, Capabilities::ALL, None)],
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
        NodeId::from_public_key(b"api-c3-hub"),
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(kernel::MemoryState::default()),
        Arc::new(kernel::MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let token = "c3-ndjson-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 32 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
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
    let (codecs, _) = build_codecs(Some(dir.path()), 55, None).unwrap();
    let codecs = Arc::new(codecs);
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());

    let node = NodeId::from_public_key(b"c8-query-hub");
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
        store.state() as Arc<dyn State>,
        Arc::new(kernel::MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let token = "c8-query-secret-token-123456";
    let api = ApiServerHandle::start(
        ApiServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: None,
            max_connections: 32,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("reader", token, Capabilities::ALL, None)],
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
            max_connections: 16,
            max_concurrent_uploads: 4,
            max_events_body_bytes: 16 << 20,
            max_file_upload_bytes: 16 << 20,
            tokens: vec![make_token("admin", token, Capabilities::ALL, None)],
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
