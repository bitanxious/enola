#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use enola::config::{
    NodeConfig, RuleConfig, RuleEmitConfig, RuleInterestConfig, RuleStartPosition,
    RuleWebhookConfig,
};
use enola::ops::{
    branch_data_dir, build_codecs, create_snapshot_bundle, verify_snapshot_bundle_ops,
    verify_snapshot_chain_ops,
};
use enola::rules::{
    MAX_PROVENANCE_DEPTH, RuleSubscriber, WebhookDeadLetter, register_rules, rule_emit_dedup_key,
    verify_webhook_hmac,
};
use kernel::{
    Capabilities, Config, Draft, Event, Files, FilterExpr, InstanceName, JournalReader,
    JournalWriter, Kernel, Kind, KindVersion, Manifest, MemoryFiles, ModuleConfig, NodeId, Origin,
    Payload, Query, Registry, Sequence, Settings, State, Stream, Timestamp,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use store::{BranchOptions, Store, StoreConfig};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const HOP0_KINDS: &[KindVersion] = &[KindVersion::static_new("hop_0", 1)];
const LIVE_KINDS: &[KindVersion] = &[
    KindVersion::static_new("notify", 1),
    KindVersion::static_new("fail_ev", 1),
];

#[derive(Debug, Clone)]
struct RecordedWebhook {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockWebhookState {
    status: AtomicU16,
    hits: AtomicUsize,
    requests: Mutex<Vec<RecordedWebhook>>,
}

impl MockWebhookState {
    fn new(status: u16) -> Arc<Self> {
        Arc::new(Self {
            status: AtomicU16::new(status),
            hits: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        })
    }
}

async fn spawn_mock_webhook(state: Arc<MockWebhookState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_owned();
                        if kl == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.push((kl, val));
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                st.hits.fetch_add(1, Ordering::Relaxed);
                st.requests
                    .lock()
                    .await
                    .push(RecordedWebhook { headers, body });

                let status = st.status.load(Ordering::Relaxed);
                let reason = if (200..300).contains(&status) {
                    "OK"
                } else {
                    "Internal Server Error"
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let mut sock = reader.into_inner();
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    addr
}

fn make_event(
    source: &str,
    stream: &str,
    kind: &str,
    at_ms: i64,
    origin: Option<Origin>,
    parent: Option<Origin>,
    body: &str,
) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: None,
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms),
        origin,
        parent,
        dedup_key: None,
        payload: Payload::from(body.as_bytes()),
    }
}

#[test]
fn rules_config_static_cycle_self_loop_and_grace_validation() {
    // 1. Self-loop rejected.
    let self_loop = r#"
[[rules]]
name = "self_loop"
[rules.interest]
kinds = ["alert"]
[rules.emit]
kind = "alert"
"#;
    let err = self_loop.parse::<NodeConfig>().unwrap_err().to_string();
    assert!(err.contains("cycle"), "expected cycle error, got: {err}");

    // 2. 2-hop cycle rejected.
    let two_cycle = r#"
[[rules]]
name = "rule_a"
[rules.interest]
kinds = ["kind_a"]
[rules.emit]
kind = "kind_b"

[[rules]]
name = "rule_b"
[rules.interest]
kinds = ["kind_b"]
[rules.emit]
kind = "kind_a"
"#;
    assert!(
        two_cycle
            .parse::<NodeConfig>()
            .unwrap_err()
            .to_string()
            .contains("cycle")
    );

    // 3. 3-hop cycle rejected.
    let three_cycle = r#"
[[rules]]
name = "r1"
[rules.interest]
kinds = ["k1"]
[rules.emit]
kind = "k2"

[[rules]]
name = "r2"
[rules.interest]
kinds = ["k2"]
[rules.emit]
kind = "k3"

[[rules]]
name = "r3"
[rules.interest]
kinds = ["k3"]
[rules.emit]
kind = "k1"
"#;
    assert!(
        three_cycle
            .parse::<NodeConfig>()
            .unwrap_err()
            .to_string()
            .contains("cycle")
    );

    // 4. Acyclic chain + source-scoped non-cycle accepted.
    let valid_dag = r#"
[[rules]]
name = "parse_raw"
[rules.interest]
source = "ingest"
kinds = ["raw"]
[rules.matchExpr]
op = "textContains"
text = "ERROR"
[rules.emit]
kind = "parsed"

[[rules]]
name = "emit_alert"
[rules.interest]
kinds = ["parsed"]
[rules.emit]
kind = "alert"
"#;
    let parsed: NodeConfig = valid_dag.parse().unwrap();
    assert_eq!(parsed.rules.len(), 2);

    // 5. Under `mesh`, remote_delete_grace_secs < 2 * max_reader_poll_secs must fail validation.
    #[cfg(feature = "mesh")]
    {
        let bad_grace = "\n[maintenance]\nmaxReaderPollSecs = 30\nremoteDeleteGraceSecs = 59\n";
        assert!(bad_grace.parse::<NodeConfig>().is_err());

        let ok_grace = "\n[maintenance]\nmaxReaderPollSecs = 30\nremoteDeleteGraceSecs = 60\n";
        assert!(ok_grace.parse::<NodeConfig>().is_ok());
    }
}

#[tokio::test]
async fn rules_runtime_provenance_depth_halts_at_max_depth_including_cache_miss() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let mut store_cfg = StoreConfig::new(dir.path());
    store_cfg.l0_compaction_trigger = 2;
    let store = Arc::new(Store::open(store_cfg, codecs, Vec::new()).unwrap());

    // Build 10 acyclic chained rules: hop_0 -> hop_1 -> ... -> hop_10.
    let mut rules = Vec::new();
    for k in 0..10u8 {
        rules.push(RuleConfig {
            name: InstanceName::try_from(format!("hop_rule_{k}")).unwrap(),
            enabled: true,
            start_position: RuleStartPosition::Earliest,
            interest: RuleInterestConfig {
                source: None,
                stream: None,
                kinds: vec![Kind::try_from(format!("hop_{k}")).unwrap()],
            },
            match_expr: None,
            emit: Some(RuleEmitConfig {
                kind: Kind::try_from(format!("hop_{}", k + 1)).unwrap(),
                version: 1,
                stream: None,
                payload_template: Some(format!("step-{}", k + 1)),
            }),
            webhook: None,
        });
    }

    let mut registry = Registry::default();
    let mut kernel_cfg = Config::default();
    register_rules(&rules, &[], &mut registry, &mut kernel_cfg).unwrap();

    let node_id = NodeId::from([7u8; 16]);
    let kernel = Kernel::new(
        node_id,
        registry,
        kernel_cfg,
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let emitter = kernel
        .client()
        .register_dynamic(
            InstanceName::try_from("trigger_src").unwrap(),
            &Manifest::static_new("trigger_src", "1.0.0", Capabilities::EMIT, HOP0_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    emitter
        .context()
        .emit_stored(Draft {
            kind: Kind::try_from("hop_0").unwrap(),
            version: 1,
            stream: Stream::try_from("chain").unwrap(),
            key: None,
            at: Timestamp::from_millis(10_000),
            ingested_at: None,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"root".as_slice()),
        })
        .await
        .unwrap();

    // Wait for hop_8 (depth == MAX_PROVENANCE_DEPTH == 8) to appear.
    timeout(Duration::from_secs(5), async {
        loop {
            let rows = store.query(&Query::default()).unwrap();
            if rows.iter().any(|r| r.event.kind.as_ref() == "hop_8") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for hop_8");

    // Allow time for hop_rule_8 to process hop_8 and verify it halts without emitting hop_9.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let rows = store.query(&Query::default()).unwrap();
    let kinds: Vec<&str> = rows.iter().map(|r| r.event.kind.as_ref()).collect();
    for k in 0..=MAX_PROVENANCE_DEPTH {
        let expected = format!("hop_{k}");
        assert!(
            kinds.contains(&expected.as_str()),
            "missing {expected} in {kinds:?}"
        );
    }
    assert!(
        !kinds.contains(&"hop_9"),
        "hop_9 must be halted at MAX_PROVENANCE_DEPTH={MAX_PROVENANCE_DEPTH}, got {kinds:?}"
    );
    assert!(!kinds.contains(&"hop_10"));

    kernel.stop().await.unwrap();

    // Cache-miss ancestor fallback test: fresh Kernel + fresh RuleSubscriber (empty DepthRingMap)
    // observing pre-seeded hop_8 (already depth 8 in Store) MUST query lineage and halt emit!
    let mut reg2 = Registry::default();
    let mut cfg2 = Config::default();
    let miss_rule = RuleConfig {
        name: InstanceName::try_from("fresh_depth_guard").unwrap(),
        enabled: true,
        start_position: RuleStartPosition::Earliest,
        interest: RuleInterestConfig {
            source: None,
            stream: None,
            kinds: vec![Kind::try_from("hop_8").unwrap()],
        },
        match_expr: None,
        emit: Some(RuleEmitConfig {
            kind: Kind::try_from("hop_blocked").unwrap(),
            version: 1,
            stream: None,
            payload_template: None,
        }),
        webhook: None,
    };
    register_rules(&[miss_rule], &[], &mut reg2, &mut cfg2).unwrap();

    let kernel2 = Kernel::new(
        node_id,
        reg2,
        cfg2,
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let fresh_name = InstanceName::try_from("fresh_depth_guard").unwrap();
    let expected_last = JournalWriter::last(store.as_ref()).unwrap().unwrap().get();
    timeout(Duration::from_secs(5), async {
        loop {
            let status = kernel2.client().status();
            if let Some(m) = status.modules.get(&fresh_name)
                && m.position.map(Sequence::get) >= Some(expected_last)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fresh_depth_guard did not advance cursor");

    let after_rows = store.query(&Query::default()).unwrap();
    assert!(
        after_rows
            .iter()
            .all(|r| r.event.kind.as_ref() != "hop_blocked"),
        "cache-miss lineage fallback must halt emit on depth >= 8 event"
    );
    kernel2.stop().await.unwrap();
}

#[tokio::test]
async fn rules_backfill_emits_idempotently_with_zero_webhooks() {
    let wh_state = MockWebhookState::new(200);
    let wh_addr = spawn_mock_webhook(Arc::clone(&wh_state)).await;

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let mut store_cfg = StoreConfig::new(dir.path());
    store_cfg.l0_compaction_trigger = 2;
    let store = Arc::new(Store::open(store_cfg, codecs, Vec::new()).unwrap());
    let node_id = NodeId::from([8u8; 16]);

    // Pre-populate 5 historical events BEFORE booting Kernel (delivered in DeliveryMode::Replay).
    let mut trigger_origins = Vec::new();
    for i in 1..=5u64 {
        let origin = Origin {
            node: node_id,
            sequence: Sequence::new(std::num::NonZeroU64::new(i).unwrap()),
        };
        trigger_origins.push(origin);
        store
            .append(&[make_event(
                "orders",
                "checkout",
                "order",
                1_000 + i64::try_from(i).unwrap(),
                Some(origin),
                None,
                &format!("item-{i}"),
            )])
            .unwrap();
    }
    store.seal_wal().unwrap();

    let rule = RuleConfig {
        name: InstanceName::try_from("order_audit").unwrap(),
        enabled: true,
        start_position: RuleStartPosition::Earliest,
        interest: RuleInterestConfig {
            source: Some(InstanceName::try_from("orders").unwrap()),
            stream: None,
            kinds: vec![Kind::try_from("order").unwrap()],
        },
        match_expr: Some(FilterExpr::TextContains {
            text: "item-".to_owned(),
        }),
        emit: Some(RuleEmitConfig {
            kind: Kind::try_from("audit").unwrap(),
            version: 1,
            stream: Some(Stream::try_from("audit-log").unwrap()),
            payload_template: Some(
                r#"{"rule":"{{rule}}","seq":{{sequence}},"body":"{{payload}}"}"#.to_owned(),
            ),
        }),
        webhook: Some(RuleWebhookConfig {
            url: format!("http://{wh_addr}/backfill-should-not-fire"),
            secret_env: None,
            timeout_secs: 5,
            max_requests_per_sec: 100,
            circuit_breaker_failures: 5,
            circuit_breaker_cooldown_secs: 30,
            dlq_max_entries: 16,
            allow_private_ips: true,
        }),
    };

    let mut registry = Registry::default();
    let mut kernel_cfg = Config::default();
    register_rules(&[rule], &[], &mut registry, &mut kernel_cfg).unwrap();

    let kernel = Kernel::new(
        node_id,
        registry,
        kernel_cfg,
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let audit_kind = Kind::try_from("audit").unwrap();
    let derived = timeout(Duration::from_secs(5), async {
        loop {
            let rows = store
                .query(&Query {
                    kind: Some(audit_kind.clone()),
                    ..Query::default()
                })
                .unwrap();
            if rows.len() == 5 {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for 5 backfilled derived events");

    for (idx, row) in derived.iter().enumerate() {
        let expected_parent = trigger_origins[idx];
        assert_eq!(row.event.parent, Some(expected_parent));
        assert_eq!(
            row.event.dedup_key,
            Some(rule_emit_dedup_key("order_audit", expected_parent))
        );
        assert_eq!(row.event.stream.as_ref(), "audit-log");
        let parsed: serde_json::Value =
            serde_json::from_slice(row.event.payload.as_slice()).unwrap();
        assert_eq!(parsed["rule"].as_str(), Some("order_audit"));
        assert_eq!(
            parsed["body"].as_str(),
            Some(format!("item-{}", idx + 1)).as_deref()
        );
    }

    // Strictly ZERO webhooks fired during historical Replay!
    assert_eq!(
        wh_state.hits.load(Ordering::Relaxed),
        0,
        "webhooks must NEVER fire during historical backfill/replay"
    );

    // Re-emitting exact duplicate with same dedup_key folds cleanly on compaction!
    store.seal_wal().unwrap();
    store.append(&[derived[0].event.clone()]).unwrap();
    store.seal_wal().unwrap();
    store.compact_all().unwrap();
    let deduped = store
        .query(&Query {
            kind: Some(audit_kind),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(
        deduped.len(),
        5,
        "deterministic dedup_key must collapse duplicates on compaction"
    );

    kernel.stop().await.unwrap();
}

#[tokio::test]
async fn rules_live_webhook_hmac_ssrf_circuit_breaker_and_bounded_dlq() {
    let ok_state = MockWebhookState::new(200);
    let ok_addr = spawn_mock_webhook(Arc::clone(&ok_state)).await;

    let err_state = MockWebhookState::new(500);
    let err_addr = spawn_mock_webhook(Arc::clone(&err_state)).await;

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let mut store_cfg = StoreConfig::new(dir.path());
    store_cfg.l0_compaction_trigger = 2;
    let store = Arc::new(Store::open(store_cfg, codecs, Vec::new()).unwrap());
    let node_id = NodeId::from([9u8; 16]);
    let hmac_secret = b"live-webhook-hmac-secret";

    // Rule 1: Live webhook with HMAC-SHA256 signature and allow_private_ips = true.
    let live_rule = RuleConfig {
        name: InstanceName::try_from("live_hmac").unwrap(),
        enabled: true,
        start_position: RuleStartPosition::Latest,
        interest: RuleInterestConfig {
            source: None,
            stream: None,
            kinds: vec![Kind::try_from("notify").unwrap()],
        },
        match_expr: None,
        emit: None,
        webhook: Some(RuleWebhookConfig {
            url: format!("http://{ok_addr}/hook?env=test"),
            secret_env: None,
            timeout_secs: 5,
            max_requests_per_sec: 50,
            circuit_breaker_failures: 5,
            circuit_breaker_cooldown_secs: 30,
            dlq_max_entries: 8,
            allow_private_ips: true,
        }),
    };

    // Rule 2: SSRF guard blocking loopback when allow_private_ips = false.
    let ssrf_rule = RuleConfig {
        name: InstanceName::try_from("ssrf_guard").unwrap(),
        enabled: true,
        start_position: RuleStartPosition::Latest,
        interest: RuleInterestConfig {
            source: None,
            stream: None,
            kinds: vec![Kind::try_from("notify").unwrap()],
        },
        match_expr: None,
        emit: None,
        webhook: Some(RuleWebhookConfig {
            url: format!("http://{ok_addr}/ssrf-blocked"),
            secret_env: None,
            timeout_secs: 5,
            max_requests_per_sec: 50,
            circuit_breaker_failures: 5,
            circuit_breaker_cooldown_secs: 30,
            dlq_max_entries: 8,
            allow_private_ips: false,
        }),
    };

    // Rule 3: Circuit breaker (trips after 2 failures) + bounded DLQ ring (cap 3).
    let cb_rule = RuleConfig {
        name: InstanceName::try_from("cb_rule").unwrap(),
        enabled: true,
        start_position: RuleStartPosition::Latest,
        interest: RuleInterestConfig {
            source: None,
            stream: None,
            kinds: vec![Kind::try_from("fail_ev").unwrap()],
        },
        match_expr: None,
        emit: None,
        webhook: Some(RuleWebhookConfig {
            url: format!("http://{err_addr}/always-500"),
            secret_env: None,
            timeout_secs: 5,
            max_requests_per_sec: 100,
            circuit_breaker_failures: 2,
            circuit_breaker_cooldown_secs: 60,
            dlq_max_entries: 3,
            allow_private_ips: true,
        }),
    };

    let mut registry = Registry::default();
    let mut kernel_cfg = Config::default();

    // Register Rule 1 directly with in-memory HMAC secret (no global env mutation needed).
    let live_rule_c = live_rule.clone();
    registry
        .subscriber(
            Manifest {
                name: Cow::Borrowed("live_hmac"),
                version: Cow::Borrowed("1.0.0"),
                capabilities: Capabilities::READ_JOURNAL.union(Capabilities::STATE),
                emits: Cow::Borrowed(&[]),
                commands: Cow::Borrowed(&[]),
            },
            move |_| {
                Ok(Box::new(RuleSubscriber::from_config(
                    &live_rule_c,
                    Vec::new(),
                    Some(hmac_secret.to_vec()),
                )?))
            },
        )
        .unwrap();
    kernel_cfg.modules.insert(
        live_rule.name.clone(),
        ModuleConfig {
            module: Some("live_hmac".to_owned()),
            enabled: true,
            settings: Settings::default(),
        },
    );

    register_rules(&[ssrf_rule, cb_rule], &[], &mut registry, &mut kernel_cfg).unwrap();

    let kernel = Kernel::new(
        node_id,
        registry,
        kernel_cfg,
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    // Wait briefly for Latest subscribers to register live tails.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let emitter = kernel
        .client()
        .register_dynamic(
            InstanceName::try_from("live_src").unwrap(),
            &Manifest::static_new("live_src", "1.0.0", Capabilities::EMIT, LIVE_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    // Emit 1 live `notify` event: triggers `live_hmac` (succeeds with HMAC) and `ssrf_guard` (blocked).
    let notify_seq = emitter
        .context()
        .emit_stored(Draft {
            kind: Kind::try_from("notify").unwrap(),
            version: 1,
            stream: Stream::try_from("alerts").unwrap(),
            key: None,
            at: Timestamp::from_millis(20_000),
            ingested_at: None,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(br#"{"level":"critical"}"#.as_slice()),
        })
        .await
        .unwrap();

    let live_hmac_name = InstanceName::try_from("live_hmac").unwrap();
    let ssrf_guard_name = InstanceName::try_from("ssrf_guard").unwrap();
    let cb_rule_name = InstanceName::try_from("cb_rule").unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            let status = kernel.client().status();
            let h1 = status
                .modules
                .get(&live_hmac_name)
                .and_then(|m| m.position)
                .map(Sequence::get);
            let h2 = status
                .modules
                .get(&ssrf_guard_name)
                .and_then(|m| m.position)
                .map(Sequence::get);
            if h1 >= Some(notify_seq.get()) && h2 >= Some(notify_seq.get()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live_hmac/ssrf_guard did not advance");

    // Verify ONLY `live_hmac` hit ok_addr (ssrf_guard was blocked before connecting!).
    assert_eq!(ok_state.hits.load(Ordering::Relaxed), 1);
    let recorded = ok_state.requests.lock().await.clone();
    assert_eq!(recorded.len(), 1);
    let req = &recorded[0];
    let sig_hdr = req
        .headers
        .iter()
        .find(|(k, _)| k == "x-enola-signature")
        .map(|(_, v)| v.as_str())
        .expect("missing X-Enola-Signature header");
    assert!(
        verify_webhook_hmac(hmac_secret, &req.body, sig_hdr),
        "HMAC-SHA256 verification failed"
    );
    assert!(!verify_webhook_hmac(b"wrong-secret", &req.body, sig_hdr));
    let parsed_body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(parsed_body["rule"].as_str(), Some("live_hmac"));
    assert_eq!(
        parsed_body["event"]["sequence"].as_u64(),
        Some(notify_seq.get())
    );

    // Verify ssrf_guard recorded its block in DLQ without stalling its cursor.
    let ssrf_dlq_raw = store
        .state()
        .unwrap()
        .get("module/ssrf_guard", "wh_dlq/000000")
        .unwrap()
        .expect("expected SSRF DLQ entry");
    let ssrf_dlq: WebhookDeadLetter = serde_json::from_slice(&ssrf_dlq_raw).unwrap();
    assert!(
        ssrf_dlq.reason.contains("blocked private"),
        "unexpected SSRF DLQ reason: {}",
        ssrf_dlq.reason
    );

    // Emit 6 live `fail_ev` events sequentially to trip circuit breaker (after 2) & wrap DLQ ring (cap 3).
    let mut last_fail_seq = notify_seq;
    for i in 0..6u64 {
        last_fail_seq = emitter
            .context()
            .emit_stored(Draft {
                kind: Kind::try_from("fail_ev").unwrap(),
                version: 1,
                stream: Stream::try_from("alerts").unwrap(),
                key: None,
                at: Timestamp::from_millis(21_000 + i64::try_from(i).unwrap()),
                ingested_at: None,
                origin: None,
                parent: None,
                dedup_key: None,
                payload: Payload::from(format!("fail-{i}").as_bytes()),
            })
            .await
            .unwrap();
    }

    timeout(Duration::from_secs(5), async {
        loop {
            let status = kernel.client().status();
            let pos = status
                .modules
                .get(&cb_rule_name)
                .and_then(|m| m.position)
                .map(Sequence::get);
            if pos >= Some(last_fail_seq.get()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cb_rule durable cursor stalled!");

    // Circuit breaker must have tripped after 2 consecutive 500s — remaining 4 short-circuited!
    assert_eq!(
        err_state.hits.load(Ordering::Relaxed),
        2,
        "expected exactly 2 HTTP attempts before circuit breaker opened"
    );

    // Bounded DLQ ring must wrap to 3 slots (000000, 000001, 000002) plus cursor == 6.
    let dlq_entries = store
        .state()
        .unwrap()
        .list("module/cb_rule", "wh_dlq/")
        .unwrap();
    let slot_entries: Vec<WebhookDeadLetter> = dlq_entries
        .iter()
        .filter(|(k, _)| k != "wh_dlq/cursor")
        .map(|(_, v)| serde_json::from_slice(v).unwrap())
        .collect();
    assert_eq!(
        slot_entries.len(),
        3,
        "DLQ ring must stay bounded at dlq_max_entries=3"
    );
    assert!(
        slot_entries
            .iter()
            .any(|e| e.reason == "circuit breaker open"),
        "expected circuit breaker open entries in DLQ: {slot_entries:?}"
    );
    let cursor_bytes = store
        .state()
        .unwrap()
        .get("module/cb_rule", "wh_dlq/cursor")
        .unwrap()
        .unwrap();
    let cursor_val = u64::from_be_bytes(cursor_bytes.try_into().unwrap());
    assert_eq!(cursor_val, 6);

    kernel.stop().await.unwrap();
}

#[test]
fn ops_offline_ring_ed25519_snapshot_bundle_chain_and_branch() {
    let data_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let branch_dir = tempfile::tempdir().unwrap();
    let key_dir = tempfile::tempdir().unwrap();

    // Write a 32-byte Ed25519 hex seed (same format as `node.key`; works without `mesh`).
    let seed = [0x5au8; 32];
    let seed_hex = "5a".repeat(32);
    let key_path = key_dir.path().join("snapshot.key");
    fs::write(&key_path, format!("{seed_hex}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Overly permissive mode must be rejected before tightening to 0600.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            create_snapshot_bundle(data_dir.path(), out_dir.path(), Some(&key_path), None).is_err()
        );
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();

    let codecs = Arc::new(build_codecs(Some(data_dir.path())).unwrap());
    {
        let store = Store::open(
            StoreConfig::new(data_dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        store
            .append(&[make_event("ops", "s1", "msg", 1_000, None, None, "gen1")])
            .unwrap();
        store.seal_wal().unwrap();
    }
    let r1 =
        create_snapshot_bundle(data_dir.path(), out_dir.path(), Some(&key_path), None).unwrap();
    assert!(r1.signed);
    verify_snapshot_bundle_ops(r1.snapshot_path.parent().unwrap(), Some(&pk)).unwrap();

    {
        let store = Store::open(
            StoreConfig::new(data_dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        store
            .append(&[make_event("ops", "s1", "msg", 2_000, None, None, "gen2")])
            .unwrap();
        store.seal_wal().unwrap();
    }
    let r2 = create_snapshot_bundle(
        data_dir.path(),
        out_dir.path(),
        Some(&key_path),
        Some(r1.snapshot_sha256),
    )
    .unwrap();
    assert!(r2.signed);
    let chain = verify_snapshot_chain_ops(out_dir.path(), Some(&pk)).unwrap();
    assert_eq!(chain.len(), 2);

    // Branch via ops wrapper.
    let br = branch_data_dir(data_dir.path(), branch_dir.path(), BranchOptions::default()).unwrap();
    assert_eq!(br.segments_linked, 2);
}

#[tokio::test]
async fn rule_oversized_emit_does_not_halt_and_missing_ancestor_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(dir.path())).unwrap());
    let store = Arc::new(Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap());
    let node_id = NodeId::from([0x77u8; 16]);

    // 1. Trigger event with payload near MAX_PAYLOAD_BYTES so derived JSON wrapper exceeds MAX_PAYLOAD_BYTES.
    let mut big_ev = make_event("app", "s1", "trigger", 1_000, None, None, "");
    big_ev.payload = Payload::from(vec![b'a'; kernel::MAX_PAYLOAD_BYTES - 16]);

    // 2. Trigger event whose parent points to a missing/expired origin (must fail closed at MAX_PROVENANCE_DEPTH!).
    let missing_origin = Origin {
        node: NodeId::from([0xeeu8; 16]),
        sequence: Sequence::new(std::num::NonZeroU64::new(999_999).unwrap()),
    };
    let orphan_ev = make_event(
        "app",
        "s1",
        "trigger",
        2_000,
        None,
        Some(missing_origin),
        "orphan-parent",
    );

    // 3. Normal small trigger event AFTER both poison-pill and missing-ancestor events.
    let ok_ev = make_event("app", "s1", "trigger", 3_000, None, None, "small-survivor");
    store.append(&[big_ev, orphan_ev, ok_ev]).unwrap();

    let rule = RuleConfig {
        name: InstanceName::try_from("rule_guard").unwrap(),
        enabled: true,
        start_position: RuleStartPosition::Earliest,
        interest: RuleInterestConfig {
            source: Some(InstanceName::try_from("app").unwrap()),
            stream: None,
            kinds: vec![Kind::try_from("trigger").unwrap()],
        },
        match_expr: None,
        emit: Some(RuleEmitConfig {
            kind: Kind::try_from("derived").unwrap(),
            version: 1,
            stream: None,
            payload_template: None,
        }),
        webhook: None,
    };

    let mut registry = Registry::default();
    let mut kernel_cfg = Config::default();
    register_rules(&[rule], &[], &mut registry, &mut kernel_cfg).unwrap();

    let kernel = Kernel::new(
        node_id,
        registry,
        kernel_cfg,
        Arc::clone(&store) as Arc<dyn JournalWriter>,
        Arc::clone(&store) as Arc<dyn JournalReader>,
        store.state().unwrap() as Arc<dyn State>,
        Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    // Poll until the third event's derived emit appears.
    timeout(Duration::from_secs(5), async {
        loop {
            let derived = store
                .query(&Query {
                    kind: Some(Kind::try_from("derived").unwrap()),
                    ..Query::default()
                })
                .unwrap();
            if !derived.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("rule subscriber stalled after oversized emit or missing ancestor");

    // Give a brief window to confirm neither oversized nor missing-ancestor emitted.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let derived = store
        .query(&Query {
            kind: Some(Kind::try_from("derived").unwrap()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(
        derived.len(),
        1,
        "expected exactly 1 derived event (only small-survivor)"
    );
    let body = String::from_utf8_lossy(derived[0].event.payload.as_slice());
    assert!(
        body.contains("small-survivor"),
        "unexpected derived: {body}"
    );

    kernel.stop().await.unwrap();
}
