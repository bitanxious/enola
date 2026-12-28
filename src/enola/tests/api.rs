#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use enola::api::{ApiServerConfig, ApiServerHandle};
use enola::config::{NodeConfig, ResolvedApiToken};
use enola::http::sha256_bytes;
use enola::ops::build_codecs;
use enola::shapes::JsonShape;
use kernel::{
    Capabilities, Config, FileHash, Files, InstanceName, JournalReader, JournalWriter, Kernel,
    Kind, NodeId, Registry, State,
};
use store::{FileStore, FileStoreConfig, Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
}
