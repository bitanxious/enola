#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(feature = "mesh")]
use bus::ObjectHandler;
#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
use bus::{NodeSecret, PeerRole};
use enola::config::NodeConfig;
use enola::maintenance::MaintenanceStats;
use enola::metrics::{MetricsServerHandle, MetricsSource};
use enola::ops::{
    DataDirLock, branch_data_dir, build_codecs, create_snapshot_bundle, export_snapshot,
    restore_from_dir, verify_data_dir,
};
#[cfg(feature = "chat-codecs")]
use enola::ops::{build_codecs_with_dicts, register_active_dict, train_dict_hardened};
#[cfg(feature = "mesh")]
use enola::ops::{restore_from_snapshot, scoped_local_object_handler};
#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
use kernel::Capabilities;
use kernel::{
    Config, Event, InstanceName, JournalReader, JournalWriter, Kernel, Kind, MemoryFiles,
    MemoryJournal, MemoryState, NodeId, Origin, Payload, Query, Registry, Sequence, Stream,
    Timestamp,
};
#[cfg(feature = "files")]
use kernel::{Files, MediaHint};
#[cfg(feature = "mesh")]
use store::LocalFsBackend;
use store::{
    BranchOptions, DictMeta, ManifestDb, ManifestSnapshot, PartitionSpec, REPLICA_BIT_LOCAL, Store,
    StoreConfig,
};
#[cfg(feature = "files")]
use store::{FileStore, FileStoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn node_config_parses_core_enola_toml_and_validates() {
    let toml = r#"
[node]
dataDir = "/tmp/enola-node"
logFormat = "json"

[kernel]
flushMs = 100
shutdownMs = 2000

[storage]
walRotateBytes = 4194304
textCodec = "zstd"

[maintenance]
enabled = true
sealIntervalSecs = 15
compactIntervalSecs = 30
"#;
    let cfg: NodeConfig = toml.parse().unwrap();
    assert_eq!(cfg.storage.text_codec, "zstd");
    assert_eq!(cfg.maintenance.seal_interval_secs, 15);

    assert!(
        "[storage]\ntextCodec = \"unknown\"\n"
            .parse::<NodeConfig>()
            .is_err()
    );
}

#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
#[test]
fn node_config_parses_full_enola_toml_and_validates() {
    let secret = NodeSecret::generate().unwrap();
    let pub_key = secret.public_key().unwrap();
    let toml = format!(
        r#"
[node]
dataDir = "/tmp/enola-node"
logFormat = "json"

[kernel]
flushMs = 100
shutdownMs = 2000

[storage]
walRotateBytes = 4194304
textCodec = "chat-2"

[cluster]
vpsReplicas = 2
useR2 = true
durability = "syncRemote"
minSyncReplicas = 1

[[cluster.trustedPeers]]
publicKey = "{pub_key}"
role = "relayEdge"
capabilities = ["relay_emit", "write_files"]

[maintenance]
enabled = true
sealIntervalSecs = 15
compactIntervalSecs = 30

[tiering]
enabled = false
"#
    );
    let cfg: NodeConfig = toml.parse().unwrap();
    assert_eq!(cfg.storage.text_codec, "chat-2");
    let trusted = cfg.build_trusted_peers().unwrap();
    let guard = trusted.read();
    let policy = guard.get(&pub_key).unwrap();
    assert_eq!(policy.role, PeerRole::RelayEdge);
    assert!(policy.capabilities.contains(Capabilities::RELAY_EMIT));
    assert!(policy.capabilities.contains(Capabilities::WRITE_FILES));

    assert!(
        "[cluster]\ndurability = \"syncRemote\"\nminSyncReplicas = 0\n"
            .parse::<NodeConfig>()
            .is_err()
    );
}

#[cfg(feature = "full")]
#[test]
fn cluster_example_config_parses_and_validates() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/enola-cluster.toml");
    let cfg = NodeConfig::load(&path).unwrap();
    assert!(cfg.api.is_some());
    assert_eq!(cfg.storage.text_codec, "chat-1");
    assert!(!cfg.cluster.use_r2);
    assert_eq!(cfg.shapes.len(), 1);
}

#[test]
fn data_dir_lock_rejects_concurrent_process_and_releases_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let lock1 = DataDirLock::acquire(dir.path()).unwrap();
    let err = DataDirLock::acquire(dir.path())
        .err()
        .expect("lock contention must fail")
        .to_string();
    assert!(err.contains("locked by a running enola server"), "{err}");
    assert!(err.contains("--url http://127.0.0.1:8080"), "{err}");
    drop(lock1);
    let _lock2 = DataDirLock::acquire(dir.path()).unwrap();
}

#[tokio::test]
async fn serve_zero_config_starts_loopback_http_without_node_key_and_rejects_non_loopback_no_auth()
{
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let bind = format!("127.0.0.1:{port}");
    let url = format!("http://{bind}");

    let rejected = std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "serve",
            "--data",
            dir.path().to_str().unwrap(),
            "--http",
            "0.0.0.0:8080",
            "--allow-insecure-non-loopback",
        ])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("unauthenticated"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );

    let child = std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
        .args([
            "serve",
            "--data",
            dir.path().to_str().unwrap(),
            "--http",
            &bind,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let mut ready = false;
    for _ in 0..60 {
        if let Ok(mut tcp) = TcpStream::connect(&bind).await {
            let req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            if tcp.write_all(req).await.is_ok() {
                let mut resp = Vec::new();
                if tcp.read_to_end(&mut resp).await.is_ok() && resp.starts_with(b"HTTP/1.1 200 OK")
                {
                    ready = true;
                    break;
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "enola serve did not become ready on {bind}");
    assert!(dir.path().join("node.id").exists());
    assert!(!dir.path().join("node.key").exists());

    let url_c = url.clone();
    let status_http = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
            .env_remove("ENOLA_API_TOKEN")
            .args(["status", "--url", &url_c])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        status_http.status.success(),
        "status --url failed: {}",
        String::from_utf8_lossy(&status_http.stderr)
    );

    let data_c = dir.path().to_path_buf();
    let status_locked = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
            .args(["status", "--data", data_c.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!status_locked.status.success());
    let stderr = String::from_utf8_lossy(&status_locked.stderr);
    assert!(
        stderr.contains("locked by a running enola server"),
        "{stderr}"
    );
}

#[cfg(feature = "mesh")]
#[tokio::test]
async fn scoped_object_handler_blocks_sensitive_files_and_allows_immutable_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("node.key"), b"super-secret-ed25519-key").unwrap();
    fs::write(dir.path().join("manifest.db"), b"sqlite-manifest").unwrap();
    fs::write(dir.path().join("state.db"), b"sqlite-state").unwrap();
    fs::write(dir.path().join("LOCK"), b"1234").unwrap();
    fs::create_dir_all(dir.path().join("wal")).unwrap();
    fs::write(dir.path().join("wal/00000000000000000001.elog"), b"wal").unwrap();
    fs::create_dir_all(dir.path().join("blocks/L0")).unwrap();
    fs::write(dir.path().join("blocks/L0/00000001.eblk"), b"segdata").unwrap();

    let handler = scoped_local_object_handler(dir.path()).unwrap();
    for forbidden in [
        "node.key",
        "manifest.db",
        "state.db",
        "LOCK",
        "wal/00000000000000000001.elog",
    ] {
        assert!(handler.head(forbidden).await.is_err(), "{forbidden}");
        assert!(
            handler.get_range(forbidden, 0, 16).await.is_err(),
            "{forbidden}"
        );
        assert!(handler.delete(forbidden).await.is_err(), "{forbidden}");
    }
    assert_eq!(
        handler.head("blocks/L0/00000001.eblk").await.unwrap(),
        Some(7)
    );
    assert_eq!(
        handler
            .get_range("blocks/L0/00000001.eblk", 0, 7)
            .await
            .unwrap(),
        b"segdata"
    );
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tcp.read_to_end(&mut resp).await.unwrap();
    String::from_utf8(resp).unwrap()
}

#[tokio::test]
async fn metrics_http_server_serves_healthz_readyz_and_openmetrics() {
    let node_id = NodeId::from_public_key(b"metrics-node");
    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        node_id,
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let ready = Arc::new(AtomicBool::new(true));
    let stats = Arc::new(MaintenanceStats::default());
    stats.seals.store(7, Ordering::Relaxed);
    let source = Arc::new(MetricsSource {
        kernel: kernel.client(),
        store: None,
        maintenance: stats,
        ready: Arc::clone(&ready),
        active_sessions_fn: Arc::new(|| 3),
    });
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = MetricsServerHandle::start(bind, source).await.unwrap();
    let addr = server.local_addr();

    let healthz = http_get(addr, "/healthz").await;
    assert!(healthz.starts_with("HTTP/1.1 200 OK"));
    assert!(healthz.ends_with("\r\n\r\nok\n"));

    let readyz = http_get(addr, "/readyz").await;
    assert!(readyz.starts_with("HTTP/1.1 200 OK"));

    let metrics = http_get(addr, "/metrics").await;
    assert!(metrics.starts_with("HTTP/1.1 200 OK"));
    assert!(metrics.contains("enola_writer_stored_events_total 0"));
    assert!(metrics.contains("enola_bus_active_remote_sessions 3"));
    assert!(metrics.contains("enola_maintenance_seals_total 7"));

    ready.store(false, Ordering::Release);
    let not_ready = http_get(addr, "/readyz").await;
    assert!(not_ready.starts_with("HTTP/1.1 503 Service Unavailable"));

    server.stop().await;
    kernel.stop().await.unwrap();
}

#[test]
fn verify_snapshot_and_restore_from_dir_recovers_segments_and_detects_bitrot() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let snap_dir = tempfile::tempdir().unwrap();
    let snap_file = snap_dir.path().join("snapshot.json");

    let codecs = Arc::new(build_codecs(Some(src_dir.path())).unwrap());
    {
        let store = Store::open(
            StoreConfig::new(src_dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();

        let node = NodeId::from_public_key(b"dr-local-node");
        let ev = Event {
            source: InstanceName::try_from("ops").unwrap(),
            kind: Kind::try_from("note").unwrap(),
            version: 1,
            stream: Stream::try_from("audit").unwrap(),
            key: None,
            at: Timestamp::from_millis(1_700_000_000_000),
            ingested_at: Timestamp::from_millis(1_700_000_000_100),
            origin: Some(Origin {
                node,
                sequence: Sequence::new(NonZeroU64::new(1).unwrap()),
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"critical provenance event".as_slice()),
        };
        store.append(&[ev]).unwrap();
        store.seal_wal().unwrap();
    }

    let ok_report = verify_data_dir(src_dir.path()).unwrap();
    assert_eq!(ok_report.segments_verified, 1);
    assert!(ok_report.errors.is_empty());

    let snap = export_snapshot(src_dir.path(), &snap_file).unwrap();
    assert_eq!(snap.segments.len(), 1);
    assert!(snap.packs.is_empty());

    let restored = restore_from_dir(&snap_file, dst_dir.path(), src_dir.path(), false).unwrap();
    assert_eq!(restored.segments_restored, 1);
    assert_eq!(restored.packs_restored, 0);

    let verified_dst = verify_data_dir(dst_dir.path()).unwrap();
    assert!(verified_dst.errors.is_empty());
    assert_eq!(verified_dst.segments_verified, 1);

    let dst_codecs = Arc::new(build_codecs(Some(dst_dir.path())).unwrap());
    let dst_store = Store::open(StoreConfig::new(dst_dir.path()), dst_codecs, Vec::new()).unwrap();
    let rows = dst_store.query(&Query::default()).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event.payload.as_ref(), b"critical provenance event");
    drop(dst_store);

    let seg_path = dst_dir.path().join(&snap.segments[0].rel_path);
    let mut bytes = fs::read(&seg_path).unwrap();
    bytes[20] ^= 0xff;
    fs::write(&seg_path, bytes).unwrap();
    let corrupt_report = verify_data_dir(dst_dir.path()).unwrap();
    assert!(!corrupt_report.errors.is_empty());

    let mut evil_snap = snap.clone();
    evil_snap.segments[0].rel_path = "../escape.eblk".to_owned();
    let evil_path = snap_dir.path().join("evil.json");
    fs::write(&evil_path, serde_json::to_vec(&evil_snap).unwrap()).unwrap();
    let evil_target = tempfile::tempdir().unwrap();
    assert!(restore_from_dir(&evil_path, evil_target.path(), src_dir.path(), false).is_err());

    #[cfg(not(feature = "files"))]
    {
        let mut pack_snap = snap;
        pack_snap.packs.push(store::PackMeta {
            pack_id: store::PackId(1),
            rel_path: "files/packs/p0000000000000001.pack".to_owned(),
            epoch: 1,
            size_bytes: 128,
            sha256: [0; 32],
            entry_count: 1,
            replicas: store::REPLICA_BIT_LOCAL,
            created_at_ms: 0,
        });
        let pack_snap_path = snap_dir.path().join("pack_snap.json");
        fs::write(&pack_snap_path, serde_json::to_vec(&pack_snap).unwrap()).unwrap();
        let pack_target = tempfile::tempdir().unwrap();
        let err = restore_from_dir(&pack_snap_path, pack_target.path(), src_dir.path(), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--features files"), "{err}");
    }
}

#[cfg(feature = "mesh")]
#[tokio::test]
async fn verify_snapshot_and_restore_recover_segments_and_packs_and_detect_bitrot() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let snap_file = tempfile::tempdir().unwrap().path().join("snapshot.json");

    let codecs = Arc::new(build_codecs(Some(src_dir.path())).unwrap());
    let saved_hash;
    let blob_data = b"disaster recovery verified pack payload".repeat(32);
    {
        let store = Store::open(
            StoreConfig::new(src_dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        let files = FileStore::open_with_manifest(
            FileStoreConfig::new(src_dir.path()),
            Arc::clone(&codecs),
            store.manifest_arc().unwrap(),
        )
        .unwrap();

        let node = NodeId::from_public_key(b"dr-node");
        let ev = Event {
            source: InstanceName::try_from("ops").unwrap(),
            kind: Kind::try_from("note").unwrap(),
            version: 1,
            stream: Stream::try_from("audit").unwrap(),
            key: None,
            at: Timestamp::from_millis(1_700_000_000_000),
            ingested_at: Timestamp::from_millis(1_700_000_000_100),
            origin: Some(Origin {
                node,
                sequence: Sequence::new(NonZeroU64::new(1).unwrap()),
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"critical provenance event".as_slice()),
        };
        store.append(&[ev]).unwrap();
        store.seal_wal().unwrap();

        let saved = files.put_bytes(&blob_data, MediaHint::Document).unwrap();
        saved_hash = saved.hash;
        files.seal_active_pack().unwrap().unwrap();
    }

    let ok_report = verify_data_dir(src_dir.path()).unwrap();
    assert_eq!(ok_report.segments_verified, 1);
    assert_eq!(ok_report.packs_verified, 1);
    assert!(ok_report.shards_verified >= 1);
    assert!(ok_report.errors.is_empty());

    let snap = export_snapshot(src_dir.path(), &snap_file).unwrap();
    assert_eq!(snap.segments.len(), 1);
    assert_eq!(snap.packs.len(), 1);

    let backup_backend = Arc::new(LocalFsBackend::new(src_dir.path()).unwrap());
    let restored = restore_from_snapshot(&snap_file, dst_dir.path(), backup_backend, false)
        .await
        .unwrap();
    assert_eq!(restored.segments_restored, 1);
    assert_eq!(restored.packs_restored, 1);

    let verified_dst = verify_data_dir(dst_dir.path()).unwrap();
    assert!(verified_dst.errors.is_empty());
    assert_eq!(verified_dst.segments_verified, 1);
    assert_eq!(verified_dst.packs_verified, 1);

    let dst_codecs = Arc::new(build_codecs(Some(dst_dir.path())).unwrap());
    let dst_store = Store::open(
        StoreConfig::new(dst_dir.path()),
        Arc::clone(&dst_codecs),
        Vec::new(),
    )
    .unwrap();
    let rows = dst_store.query(&Query::default()).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event.payload.as_ref(), b"critical provenance event");
    let dst_files = FileStore::open_with_manifest(
        FileStoreConfig::new(dst_dir.path()),
        dst_codecs,
        dst_store.manifest_arc().unwrap(),
    )
    .unwrap();
    assert_eq!(
        dst_files.get_bytes(&saved_hash).unwrap().unwrap().bytes,
        blob_data
    );
    drop(dst_files);
    drop(dst_store);

    let seg_path = dst_dir.path().join(&snap.segments[0].rel_path);
    let mut bytes = fs::read(&seg_path).unwrap();
    bytes[20] ^= 0xff;
    fs::write(&seg_path, bytes).unwrap();
    let corrupt_report = verify_data_dir(dst_dir.path()).unwrap();
    assert!(!corrupt_report.errors.is_empty());
}

#[cfg(feature = "chat-codecs")]
#[test]
fn train_dict_hardened_skips_symlink_cycles() {
    let dir = tempfile::tempdir().unwrap();
    let samples = dir.path().join("samples");
    fs::create_dir_all(&samples).unwrap();
    fs::write(
        samples.join("a.txt"),
        "repeated intelligence message sample payload https://example.org/test ".repeat(64),
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&samples, samples.join("loop")).unwrap();
    }
    let out = dir.path().join("trained.dict");
    let (id, len, count) = train_dict_hardened(&samples, &out, 64).unwrap();
    assert_eq!(count, 1);
    assert!(len > 0);
    assert!(out.exists());
    assert_eq!(id, codec::DictId::of(&fs::read(&out).unwrap()));
}

#[cfg(feature = "chat-codecs")]
#[test]
fn active_chat2_dict_registers_verifies_snapshots_and_restores() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let samples = work.path().join("samples.txt");
    let sample_text = "intelligence dispatch https://example.org/item status=verified channel=ops ";
    fs::write(&samples, sample_text.repeat(128)).unwrap();

    let tmp_dict = work.path().join("trained.dict");
    let (dict_id, _, _) = train_dict_hardened(&samples, &tmp_dict, 256).unwrap();
    let dict_rel = format!("dicts/{}", dict_id.filename());
    fs::create_dir_all(src_dir.path().join("dicts")).unwrap();
    fs::copy(&tmp_dict, src_dir.path().join(&dict_rel)).unwrap();

    let (codecs, _) = build_codecs_with_dicts(Some(src_dir.path()), Some(dict_id)).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(src_dir.path());
    cfg.text_codec = "chat-2".to_owned();
    let payloads: Vec<Vec<u8>> = (0..32)
        .map(|i| format!("{sample_text} event={i} ").repeat(4).into_bytes())
        .collect();
    {
        let store = Store::open(cfg, codecs, Vec::new()).unwrap();
        register_active_dict(&store, src_dir.path(), dict_id).unwrap();
        let gen_after_first = store.manifest().unwrap().generation().unwrap();
        register_active_dict(&store, src_dir.path(), dict_id).unwrap();
        assert_eq!(
            store.manifest().unwrap().generation().unwrap(),
            gen_after_first
        );

        let missing_id = codec::DictId([0xaa; 8]);
        assert!(register_active_dict(&store, src_dir.path(), missing_id).is_err());

        let node = NodeId::from_public_key(b"chat2-node");
        let events: Vec<Event> = payloads
            .iter()
            .enumerate()
            .map(|(idx, body)| {
                let offset = i64::try_from(idx).unwrap() * 1000;
                Event {
                    source: InstanceName::try_from("ops").unwrap(),
                    kind: Kind::try_from("post").unwrap(),
                    version: 1,
                    stream: Stream::try_from("feed").unwrap(),
                    key: None,
                    at: Timestamp::from_millis(1_700_000_000_000 + offset),
                    ingested_at: Timestamp::from_millis(1_700_000_000_500 + offset),
                    origin: Some(Origin {
                        node,
                        sequence: Sequence::new(NonZeroU64::new(idx as u64 + 1).unwrap()),
                    }),
                    parent: None,
                    dedup_key: None,
                    payload: Payload::from(body.as_slice()),
                }
            })
            .collect();
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        store.compact_all().unwrap();
    }

    let report = verify_data_dir(src_dir.path()).unwrap();
    assert!(report.errors.is_empty());
    assert_eq!(report.dicts_verified, 1);
    assert!(report.segments_verified >= 1);

    let snap_path = work.path().join("snapshot.json");
    let snap = export_snapshot(src_dir.path(), &snap_path).unwrap();
    assert_eq!(snap.dicts.len(), 1);
    assert_eq!(snap.dicts[0].dict_id, dict_id.0);
    assert_eq!(snap.dicts[0].rel_path, dict_rel);

    let restored = restore_from_dir(&snap_path, dst_dir.path(), src_dir.path(), false).unwrap();
    assert_eq!(restored.dicts_restored, 1);
    assert_eq!(restored.segments_restored, snap.segments.len());

    let verified_dst = verify_data_dir(dst_dir.path()).unwrap();
    assert!(verified_dst.errors.is_empty());
    assert_eq!(verified_dst.dicts_verified, 1);

    let dst_codecs = build_codecs(Some(dst_dir.path())).unwrap();
    let dst_store = Store::open(
        StoreConfig::new(dst_dir.path()),
        Arc::new(dst_codecs),
        Vec::new(),
    )
    .unwrap();
    let rows = dst_store.query(&Query::default()).unwrap();
    assert_eq!(rows.len(), payloads.len());
    for (row, expected) in rows.iter().zip(&payloads) {
        assert_eq!(row.event.payload.as_ref(), expected.as_slice());
    }
}

#[test]
fn restore_from_dir_rejects_disallowed_prefixes_and_drive_paths() {
    let src_dir = tempfile::tempdir().unwrap();
    let snap_dir = tempfile::tempdir().unwrap();

    for bad_path in [
        "LOCK",
        "manifest.db",
        "node.id",
        "C:/evil",
        "C:foo",
        "blocks/../../etc/passwd",
        "blocks/L0/00000001.eblk",
    ] {
        let snap = ManifestSnapshot {
            partition: PartitionSpec::default(),
            generation: 1,
            epoch: 1,
            max_assigned_seq: None,
            retention_floor_seq: None,
            filters_rel_path: None,
            filters_sha256: None,
            prev_checkpoint_sha256: None,
            segments: Vec::new(),
            packs: Vec::new(),
            dicts: vec![DictMeta {
                dict_id: [1u8; 8],
                rel_path: bad_path.to_owned(),
                size_bytes: 4,
                sha256: [0u8; 32],
                replicas: REPLICA_BIT_LOCAL,
                created_at_ms: 0,
            }],
            segment_pack_refs: Vec::new(),
        };
        let snap_path = snap_dir.path().join("bad_dict.json");
        fs::write(&snap_path, serde_json::to_vec(&snap).unwrap()).unwrap();
        let target_dir = tempfile::tempdir().unwrap();
        fs::write(target_dir.path().join("node.id"), [0x77u8; 16]).unwrap();

        assert!(
            restore_from_dir(&snap_path, target_dir.path(), src_dir.path(), false).is_err(),
            "expected dict.rel_path={bad_path:?} to be rejected"
        );
        assert_eq!(
            fs::read(target_dir.path().join("node.id")).unwrap(),
            [0x77u8; 16]
        );
    }
}

#[cfg(unix)]
#[test]
fn restore_from_dir_rejects_symlinks_in_source_and_target() {
    let real_src = tempfile::tempdir().unwrap();
    let snap_dir = tempfile::tempdir().unwrap();
    let snap_path = snap_dir.path().join("snapshot.json");

    let codecs = Arc::new(build_codecs(Some(real_src.path())).unwrap());
    {
        let store = Store::open(
            StoreConfig::new(real_src.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        let ev = Event::new(
            InstanceName::try_from("ops").unwrap(),
            Stream::try_from("audit").unwrap(),
            Kind::try_from("note").unwrap(),
            b"symlink security test".as_slice(),
        );
        store.append(&[ev]).unwrap();
        store.seal_wal().unwrap();
    }
    let snap = export_snapshot(real_src.path(), &snap_path).unwrap();
    let seg_rel = &snap.segments[0].rel_path;
    let real_seg_abs = real_src.path().join(seg_rel);

    // 1) Symlink file inside source_dir
    let sym_src_file = tempfile::tempdir().unwrap();
    let sym_seg_path = sym_src_file.path().join(seg_rel);
    fs::create_dir_all(sym_seg_path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real_seg_abs, &sym_seg_path).unwrap();
    let dst_a = tempfile::tempdir().unwrap();
    assert!(restore_from_dir(&snap_path, dst_a.path(), sym_src_file.path(), false).is_err());

    // 2) Symlink directory inside source_dir
    let sym_src_dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(
        real_src.path().join("blocks"),
        sym_src_dir.path().join("blocks"),
    )
    .unwrap();
    let dst_b = tempfile::tempdir().unwrap();
    assert!(restore_from_dir(&snap_path, dst_b.path(), sym_src_dir.path(), false).is_err());

    // 3) Pre-existing symlink directory inside target_dir (blocks -> outside)
    let outside = tempfile::tempdir().unwrap();
    let dst_c = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), dst_c.path().join("blocks")).unwrap();
    assert!(restore_from_dir(&snap_path, dst_c.path(), real_src.path(), false).is_err());
    assert!(
        fs::read_dir(outside.path()).unwrap().next().is_none(),
        "restore wrote through symlinked target blocks directory"
    );

    // 4) Pre-existing symlink directory inside target_dir (dicts -> outside)
    let outside_dicts = tempfile::tempdir().unwrap();
    let dst_d = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside_dicts.path(), dst_d.path().join("dicts")).unwrap();
    assert!(restore_from_dir(&snap_path, dst_d.path(), real_src.path(), false).is_err());
    assert!(
        fs::read_dir(outside_dicts.path()).unwrap().next().is_none(),
        "restore wrote through symlinked target dicts directory"
    );
}

#[cfg(feature = "mesh")]
#[tokio::test]
async fn restore_from_snapshot_rejects_disallowed_prefix_and_target_symlink() {
    let real_src = tempfile::tempdir().unwrap();
    let snap_dir = tempfile::tempdir().unwrap();
    let snap_path = snap_dir.path().join("snapshot.json");

    let codecs = Arc::new(build_codecs(Some(real_src.path())).unwrap());
    {
        let store = Store::open(
            StoreConfig::new(real_src.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        let ev = Event::new(
            InstanceName::try_from("ops").unwrap(),
            Stream::try_from("audit").unwrap(),
            Kind::try_from("note").unwrap(),
            b"snapshot prefix security test".as_slice(),
        );
        store.append(&[ev]).unwrap();
        store.seal_wal().unwrap();
    }
    let snap = export_snapshot(real_src.path(), &snap_path).unwrap();
    let backend: Arc<dyn store::ObjectBackend> =
        Arc::new(LocalFsBackend::new(real_src.path()).unwrap());

    let mut evil = snap;
    evil.dicts.push(DictMeta {
        dict_id: [2u8; 8],
        rel_path: "node.id".to_owned(),
        size_bytes: 16,
        sha256: [0u8; 32],
        replicas: REPLICA_BIT_LOCAL,
        created_at_ms: 0,
    });
    let evil_path = snap_dir.path().join("evil_snapshot.json");
    fs::write(&evil_path, serde_json::to_vec(&evil).unwrap()).unwrap();
    let dst_prefix = tempfile::tempdir().unwrap();
    assert!(
        restore_from_snapshot(&evil_path, dst_prefix.path(), Arc::clone(&backend), false)
            .await
            .is_err()
    );

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let dst_sym = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dst_sym.path().join("blocks")).unwrap();
        assert!(
            restore_from_snapshot(&snap_path, dst_sym.path(), backend, false)
                .await
                .is_err()
        );
        assert!(
            fs::read_dir(outside.path()).unwrap().next().is_none(),
            "restore_from_snapshot wrote through symlinked blocks directory"
        );
    }
}

#[test]
fn contending_serve_does_not_mutate_locked_data_dir() {
    let dir = tempfile::tempdir().unwrap();
    let _lock = DataDirLock::acquire(dir.path()).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
        .args(["serve", "--data", dir.path().to_str().unwrap(), "--no-http"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("locked by a running enola server"),
        "{stderr}"
    );
    assert!(
        !dir.path().join("node.id").exists(),
        "contending serve must not create node.id"
    );
    assert!(
        !dir.path().join("node.key").exists(),
        "contending serve must not create node.key"
    );
    assert!(
        !dir.path().join("dicts").exists(),
        "contending serve must not create dicts/"
    );
}

#[tokio::test]
async fn serve_cli_allow_insecure_non_loopback_overrides_config_before_validation() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let cfg_path = dir.path().join("non_loopback.toml");

    let probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    fs::write(
        &cfg_path,
        format!(
            r#"
[api]
listen = "0.0.0.0:{port}"

[[api.tokens]]
name = "ingest"
tokenEnv = "ENOLA_TEST_OVERRIDE_TOKEN"
capabilities = ["emit"]
"#
        ),
    )
    .unwrap();

    let rejected = std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
        .env("ENOLA_TEST_OVERRIDE_TOKEN", "0123456789abcdef0123456789")
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--data",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("allowInsecureNonLoopback"), "{stderr}");
    assert!(!data_dir.join("node.id").exists());

    let child = std::process::Command::new(env!("CARGO_BIN_EXE_enola"))
        .env("ENOLA_TEST_OVERRIDE_TOKEN", "0123456789abcdef0123456789")
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--data",
            data_dir.to_str().unwrap(),
            "--allow-insecure-non-loopback",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let connect_addr = format!("127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(mut tcp) = TcpStream::connect(&connect_addr).await {
            let req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            if tcp.write_all(req).await.is_ok() {
                let mut resp = Vec::new();
                if tcp.read_to_end(&mut resp).await.is_ok() && resp.starts_with(b"HTTP/1.1 200 OK")
                {
                    ready = true;
                    break;
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "enola serve with --allow-insecure-non-loopback override did not start on {connect_addr}"
    );
}

fn copy_dir_tree(src: &std::path::Path, dst: &std::path::Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_tree(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[cfg(feature = "files")]
fn find_first_idx_rel(root: &std::path::Path) -> std::path::PathBuf {
    for sub in fs::read_dir(root.join("files/index")).unwrap() {
        let sub_path = sub.unwrap().path();
        if !sub_path.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&sub_path).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("idx") {
                return path.strip_prefix(root).unwrap().to_path_buf();
            }
        }
    }
    panic!("expected at least one .idx shard under {}", root.display());
}

fn assert_verify_detects_corruption(
    base: &std::path::Path,
    label: &str,
    rel: &std::path::Path,
    mutate: impl FnOnce(&mut Vec<u8>),
) {
    let copy = tempfile::tempdir().unwrap();
    copy_dir_tree(base, copy.path());
    let target = copy.path().join(rel);
    let mut bytes = fs::read(&target).unwrap();
    mutate(&mut bytes);
    fs::write(&target, bytes).unwrap();
    let report = verify_data_dir(copy.path()).unwrap();
    assert!(
        !report.errors.is_empty(),
        "verify_data_dir must report errors for {label}"
    );
}

#[test]
fn verify_data_dir_reports_truncated_and_bitflipped_segments_packs_and_shards() {
    let base = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(base.path())).unwrap());

    let (seg_rel, pack_and_shard) = {
        let store = Store::open(
            StoreConfig::new(base.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        let ev = Event {
            source: InstanceName::try_from("ops").unwrap(),
            kind: Kind::try_from("note").unwrap(),
            version: 1,
            stream: Stream::try_from("verify-corrupt").unwrap(),
            key: None,
            at: Timestamp::from_millis(1_700_000_000_000),
            ingested_at: Timestamp::from_millis(1_700_000_000_050),
            origin: Some(Origin {
                node: NodeId::from_public_key(b"verify-node"),
                sequence: Sequence::FIRST,
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"payload for verify_data_dir corruption matrix".as_slice()),
        };
        store.append(&[ev]).unwrap();
        store.seal_wal().unwrap();
        let seg_rel = store.manifest().unwrap().live_segments().unwrap()[0]
            .rel_path
            .clone();

        #[cfg(feature = "files")]
        let pack_and_shard = {
            let file_store = FileStore::open_with_manifest(
                FileStoreConfig::new(base.path()),
                Arc::clone(&codecs),
                store.manifest_arc().unwrap(),
            )
            .unwrap();
            file_store
                .put_bytes(b"verify-pack-raw-blob", MediaHint::Raw)
                .unwrap();
            file_store
                .put_bytes(&b"verify-pack-zstd-blob-".repeat(16), MediaHint::Auto)
                .unwrap();
            file_store.seal_active_pack().unwrap();
            let pack_rel = store.manifest().unwrap().live_packs().unwrap()[0]
                .rel_path
                .clone();
            drop(file_store);
            (pack_rel, find_first_idx_rel(base.path()))
        };
        #[cfg(not(feature = "files"))]
        let pack_and_shard = ();

        (seg_rel, pack_and_shard)
    };

    let clean = verify_data_dir(base.path()).unwrap();
    assert!(
        clean.errors.is_empty(),
        "unexpected errors: {:?}",
        clean.errors
    );
    assert_eq!(clean.segments_verified, 1);
    #[cfg(feature = "files")]
    {
        assert_eq!(clean.packs_verified, 1);
        assert!(clean.shards_verified >= 1);
    }

    let seg_path = std::path::Path::new(&seg_rel);
    assert_verify_detects_corruption(base.path(), "segment-truncated-half", seg_path, |b| {
        b.truncate(b.len() / 2);
    });
    assert_verify_detects_corruption(base.path(), "segment-truncated-zero", seg_path, Vec::clear);
    assert_verify_detects_corruption(base.path(), "segment-bitflip-body", seg_path, |b| {
        b[24] ^= 0xff;
    });
    assert_verify_detects_corruption(base.path(), "segment-bitflip-trailer", seg_path, |b| {
        let idx = b.len() - 4;
        b[idx] ^= 0xff;
    });

    #[cfg(feature = "files")]
    {
        let (pack_rel, shard_rel) = pack_and_shard;
        let pack_path = std::path::Path::new(&pack_rel);
        assert_verify_detects_corruption(base.path(), "pack-truncated", pack_path, |b| {
            b.truncate(b.len() / 2);
        });
        assert_verify_detects_corruption(base.path(), "pack-bitflip", pack_path, |b| {
            let idx = b.len() - 10;
            b[idx] ^= 0xff;
        });
        assert_verify_detects_corruption(base.path(), "shard-truncated", &shard_rel, |b| {
            b.truncate(12);
        });
        assert_verify_detects_corruption(base.path(), "shard-bitflip-entry", &shard_rel, |b| {
            let idx = b.len() - 1;
            b[idx] ^= 0xff;
        });
    }
    #[cfg(not(feature = "files"))]
    let () = pack_and_shard;
}

#[test]
fn ops_commands_work_on_non_default_sharded_partition() {
    let sharded_spec = PartitionSpec {
        partition_id: 2,
        bucket_start: 64,
        bucket_end: 127,
    };
    let data_dir = tempfile::tempdir().unwrap();
    let snap_file = tempfile::tempdir().unwrap().path().join("snapshot.json");
    let bundle_dir = tempfile::tempdir().unwrap();
    let branch_dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(build_codecs(Some(data_dir.path())).unwrap());

    {
        let mut cfg = StoreConfig::new(data_dir.path());
        cfg.partition = sharded_spec;
        let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();
        let ev = Event {
            source: InstanceName::try_from("shard").unwrap(),
            kind: Kind::try_from("msg").unwrap(),
            version: 1,
            stream: Stream::try_from("s1").unwrap(),
            key: None,
            at: Timestamp::from_millis(10_000),
            ingested_at: Timestamp::from_millis(10_000),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"sharded-payload".as_slice()),
        };
        store.append(&[ev]).unwrap();
        store.seal_wal().unwrap();
    }

    let verified = verify_data_dir(data_dir.path()).unwrap();
    assert!(
        verified.errors.is_empty(),
        "verify errors: {:?}",
        verified.errors
    );
    assert_eq!(verified.segments_verified, 1);

    let exported = export_snapshot(data_dir.path(), &snap_file).unwrap();
    assert_eq!(exported.partition, sharded_spec);

    let bundle = create_snapshot_bundle(data_dir.path(), bundle_dir.path(), None, None).unwrap();
    assert_eq!(bundle.segments, 1);

    let branched =
        branch_data_dir(data_dir.path(), branch_dir.path(), BranchOptions::default()).unwrap();
    assert_eq!(branched.segments_linked, 1);

    let branched_manifest =
        ManifestDb::open_existing(branch_dir.path().join("manifest.db")).unwrap();
    assert_eq!(branched_manifest.partition(), sharded_spec);
}
