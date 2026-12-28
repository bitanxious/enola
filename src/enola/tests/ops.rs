#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bus::{NodeSecret, ObjectHandler, PeerRole};
use enola::config::NodeConfig;
use enola::maintenance::MaintenanceStats;
use enola::metrics::{MetricsServerHandle, MetricsSource};
use enola::ops::{
    DataDirLock, build_codecs, export_snapshot, register_active_dict, restore_from_snapshot,
    scoped_local_object_handler, train_dict_hardened, verify_data_dir,
};
use kernel::{
    Capabilities, Config, Event, Files, InstanceName, JournalReader, JournalWriter, Kernel, Kind,
    MediaHint, MemoryFiles, MemoryJournal, MemoryState, NodeId, Origin, Payload, Query, Registry,
    Sequence, Stream, Timestamp,
};
use store::{FileStore, FileStoreConfig, LocalFsBackend, Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn node_config_parses_full_enola_toml_and_validates() {
    let secret = NodeSecret::generate().unwrap();
    let pub_key = secret.public_key().unwrap();
    let toml = format!(
        r#"
[node]
dataDir = "/tmp/enola-node"
logFormat = "json"
stillQuality = 60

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
    assert_eq!(cfg.node.still_quality, 60);
    assert_eq!(cfg.storage.text_codec, "chat-2");
    let trusted = cfg.build_trusted_peers().unwrap();
    let guard = trusted.read();
    let policy = guard.get(&pub_key).unwrap();
    assert_eq!(policy.role, PeerRole::RelayEdge);
    assert!(policy.capabilities.contains(Capabilities::RELAY_EMIT));
    assert!(policy.capabilities.contains(Capabilities::WRITE_FILES));

    assert!("[node]\nstillQuality = 0\n".parse::<NodeConfig>().is_err());
    assert!(
        "[storage]\ntextCodec = \"unknown\"\n"
            .parse::<NodeConfig>()
            .is_err()
    );
    assert!(
        "[cluster]\ndurability = \"syncRemote\"\nminSyncReplicas = 0\n"
            .parse::<NodeConfig>()
            .is_err()
    );
}

#[test]
fn data_dir_lock_rejects_concurrent_process_and_releases_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let lock1 = DataDirLock::acquire(dir.path()).unwrap();
    assert!(DataDirLock::acquire(dir.path()).is_err());
    drop(lock1);
    let _lock2 = DataDirLock::acquire(dir.path()).unwrap();
}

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

#[tokio::test]
async fn verify_snapshot_and_restore_recover_segments_and_packs_and_detect_bitrot() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let snap_file = tempfile::tempdir().unwrap().path().join("snapshot.json");

    let (codecs, _) = build_codecs(Some(src_dir.path()), 55, None).unwrap();
    let codecs = Arc::new(codecs);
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
            store.manifest_arc(),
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

    let (dst_codecs, _) = build_codecs(Some(dst_dir.path()), 55, None).unwrap();
    let dst_codecs = Arc::new(dst_codecs);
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
        dst_store.manifest_arc(),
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

#[tokio::test]
async fn active_chat2_dict_registers_verifies_snapshots_and_restores() {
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

    let (codecs, _) = build_codecs(Some(src_dir.path()), 55, Some(dict_id)).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(src_dir.path());
    cfg.text_codec = "chat-2".to_owned();
    let payloads: Vec<Vec<u8>> = (0..32)
        .map(|i| format!("{sample_text} event={i} ").repeat(4).into_bytes())
        .collect();
    {
        let store = Store::open(cfg, codecs, Vec::new()).unwrap();
        register_active_dict(&store, src_dir.path(), dict_id, None, None).unwrap();
        let gen_after_first = store.manifest().generation().unwrap();
        register_active_dict(&store, src_dir.path(), dict_id, None, None).unwrap();
        assert_eq!(store.manifest().generation().unwrap(), gen_after_first);

        let missing_id = codec::DictId([0xaa; 8]);
        assert!(register_active_dict(&store, src_dir.path(), missing_id, None, None).is_err());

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

    let backend = Arc::new(LocalFsBackend::new(src_dir.path()).unwrap());
    let restored = restore_from_snapshot(&snap_path, dst_dir.path(), backend, false)
        .await
        .unwrap();
    assert_eq!(restored.dicts_restored, 1);
    assert_eq!(restored.segments_restored, snap.segments.len());

    let verified_dst = verify_data_dir(dst_dir.path()).unwrap();
    assert!(verified_dst.errors.is_empty());
    assert_eq!(verified_dst.dicts_verified, 1);

    let (dst_codecs, _) = build_codecs(Some(dst_dir.path()), 55, None).unwrap();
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
