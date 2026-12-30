#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::io::Write as _;
use std::sync::Arc;

use kernel::{Codecs, Event, InstanceName, JournalWriter, Kind, Payload, Query, Stream, Timestamp};
use sha2::{Digest, Sha256};
use store::{
    BranchOptions, MAX_SNAPSHOT_FILTERS_RAW_BYTES, ManifestError, ManifestSnapshot, PartitionSpec,
    SNAPSHOT_BLOCK_PREFIX, SegmentId, SnapshotError, Store, StoreConfig, decode_filters_zst,
    encode_filters_zst, snapshot_signature_digest_from_sha, validate_snapshot_paths,
    validate_snapshot_rel_path, verify_snapshot_bundle_with, verify_snapshot_chain_with,
    write_snapshot_bundle,
};

fn test_codecs() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

fn make_event(source: &str, stream: &str, kind: &str, at_ms: i64, body: &str) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: None,
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms + 5),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: Payload::from(body.as_bytes()),
    }
}

#[test]
fn snapshot_bundle_roundtrip_tamper_3gen_chain_zipbomb_and_path_traversal() {
    let data_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();
    let store = Store::open(StoreConfig::new(data_dir.path()), codecs, Vec::new()).unwrap();

    // Deterministic mock Ed25519-shaped signer/verifier so this test runs even without `mesh`.
    let fake_pk = [0x42u8; 32];
    let fake_sign = |snap_sha: &[u8; 32]| -> Result<[u8; 64], SnapshotError> {
        let digest = snapshot_signature_digest_from_sha(snap_sha);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&digest);
        sig[32..].copy_from_slice(&Sha256::digest(digest));
        Ok(sig)
    };
    let fake_verify =
        |pk: &[u8; 32], snap_sha: &[u8; 32], sig: &[u8; 64]| -> Result<(), SnapshotError> {
            if pk != &fake_pk {
                return Err(SnapshotError::InvalidSignature("wrong key".to_owned()));
            }
            let expected = fake_sign(snap_sha)?;
            if sig == &expected {
                Ok(())
            } else {
                Err(SnapshotError::InvalidSignature(
                    "signature mismatch".to_owned(),
                ))
            }
        };

    // Generation 1 -> 2 -> 3 hash-linked chain.
    let mut prev_sha = None;
    let mut reports = Vec::new();
    for gen_idx in 1..=3i64 {
        store
            .append(&[
                make_event(
                    "app",
                    "room-a",
                    "msg",
                    1_000 * gen_idx,
                    &format!("gen-{gen_idx}-a"),
                ),
                make_event(
                    "app",
                    "room-b",
                    "alert",
                    1_000 * gen_idx + 1,
                    &format!("gen-{gen_idx}-b"),
                ),
            ])
            .unwrap();
        store.seal_wal().unwrap();
        let manifest = store.manifest().unwrap();
        let report =
            write_snapshot_bundle(manifest, out_dir.path(), prev_sha, Some(&fake_sign)).unwrap();
        assert!(report.signed);
        assert!(report.filters >= usize::try_from(gen_idx).unwrap());
        let bundle_dir = report.snapshot_path.parent().unwrap();
        verify_snapshot_bundle_with(bundle_dir, Some(&fake_pk), fake_verify).unwrap();
        prev_sha = Some(report.snapshot_sha256);
        reports.push(report);
    }

    // Verify full 3-gen chain continuity.
    let snapshots_root = out_dir.path().join("snapshots");
    let chain = verify_snapshot_chain_with(&snapshots_root, Some(&fake_pk), fake_verify).unwrap();
    assert_eq!(chain.len(), 3);
    assert!(chain[0].generation < chain[1].generation);
    assert!(chain[1].generation < chain[2].generation);

    // Tamper tests on a copy of gen 2 bundle.
    let gen2_dir = reports[1].snapshot_path.parent().unwrap();
    let tamper_root = tempfile::tempdir().unwrap();
    let copy_dir = tamper_root.path().join("bundle");
    fs::create_dir_all(&copy_dir).unwrap();
    for name in ["snapshot.json", "snapshot.filters.zst", "snapshot.sig"] {
        fs::copy(gen2_dir.join(name), copy_dir.join(name)).unwrap();
    }
    verify_snapshot_bundle_with(&copy_dir, Some(&fake_pk), fake_verify).unwrap();

    // 1. Tamper snapshot.sig
    let orig_sig = fs::read(copy_dir.join("snapshot.sig")).unwrap();
    let mut bad_sig = orig_sig.clone();
    bad_sig[0] ^= 0x01;
    fs::write(copy_dir.join("snapshot.sig"), &bad_sig).unwrap();
    assert!(verify_snapshot_bundle_with(&copy_dir, Some(&fake_pk), fake_verify).is_err());
    fs::write(copy_dir.join("snapshot.sig"), &orig_sig).unwrap();

    // 2. Tamper snapshot.filters.zst
    let orig_filt = fs::read(copy_dir.join("snapshot.filters.zst")).unwrap();
    let mut bad_filt = orig_filt.clone();
    let last_idx = bad_filt.len() - 1;
    bad_filt[last_idx] ^= 0xff;
    fs::write(copy_dir.join("snapshot.filters.zst"), &bad_filt).unwrap();
    assert!(verify_snapshot_bundle_with(&copy_dir, Some(&fake_pk), fake_verify).is_err());
    fs::write(copy_dir.join("snapshot.filters.zst"), &orig_filt).unwrap();

    // 3. Tamper snapshot.json (invalidates signature)
    let orig_json = fs::read(copy_dir.join("snapshot.json")).unwrap();
    let mut bad_json = orig_json.clone();
    bad_json.push(b' ');
    fs::write(copy_dir.join("snapshot.json"), &bad_json).unwrap();
    assert!(verify_snapshot_bundle_with(&copy_dir, Some(&fake_pk), fake_verify).is_err());
    fs::write(copy_dir.join("snapshot.json"), &orig_json).unwrap();

    // 4. Break prev_checkpoint_sha256 in gen 2 and verify chain rejection.
    let mut gen2_snap: ManifestSnapshot =
        serde_json::from_slice(&fs::read(&reports[1].snapshot_path).unwrap()).unwrap();
    gen2_snap.prev_checkpoint_sha256 = Some([0x99u8; 32]);
    let broken_bytes = serde_json::to_vec_pretty(&gen2_snap).unwrap();
    let broken_sha: [u8; 32] = Sha256::digest(&broken_bytes).into();
    let broken_sig = fake_sign(&broken_sha).unwrap();
    fs::write(&reports[1].snapshot_path, &broken_bytes).unwrap();
    fs::write(gen2_dir.join("snapshot.sig"), broken_sig).unwrap();
    assert!(verify_snapshot_chain_with(&snapshots_root, Some(&fake_pk), fake_verify).is_err());

    // 4b. Symlinked snapshot.json / snapshot.filters.zst / snapshot.sig / latest.json must be rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let gen1_dir = reports[0].snapshot_path.parent().unwrap();
        let sym_root = tempfile::tempdir().unwrap();
        let sym_dir = sym_root.path().join("bundle");
        fs::create_dir_all(&sym_dir).unwrap();
        for name in ["snapshot.json", "snapshot.filters.zst", "snapshot.sig"] {
            fs::copy(gen1_dir.join(name), sym_dir.join(name)).unwrap();
        }
        verify_snapshot_bundle_with(&sym_dir, Some(&fake_pk), fake_verify).unwrap();
        for target_name in ["snapshot.json", "snapshot.filters.zst", "snapshot.sig"] {
            let backup = sym_root.path().join(format!("{target_name}.real"));
            fs::rename(sym_dir.join(target_name), &backup).unwrap();
            symlink(&backup, sym_dir.join(target_name)).unwrap();
            let err = verify_snapshot_bundle_with(&sym_dir, Some(&fake_pk), fake_verify)
                .expect_err("symlinked bundle file must be rejected");
            assert!(
                matches!(err, SnapshotError::Symlink(_)),
                "expected Symlink error for {target_name}, got {err:?}"
            );
            fs::remove_file(sym_dir.join(target_name)).unwrap();
            fs::rename(&backup, sym_dir.join(target_name)).unwrap();
        }
    }

    // 5. Zip-bomb cap rejection (> MAX_SNAPSHOT_FILTERS_RAW_BYTES = 256 MiB).
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    let chunk = vec![0u8; 1 << 20];
    let target_mib = (MAX_SNAPSHOT_FILTERS_RAW_BYTES / (1 << 20)) + 1;
    for _ in 0..target_mib {
        enc.write_all(&chunk).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < (1 << 20), "zero zstd stream must be tiny");
    let bomb_sha: [u8; 32] = Sha256::digest(&bomb).into();
    let err = decode_filters_zst(&bomb, Some(bomb_sha)).unwrap_err();
    assert!(
        matches!(err, SnapshotError::FiltersTooLarge { .. }),
        "expected FiltersTooLarge, got {err:?}"
    );

    // Verify normal encode/decode round-trip + CRC32C check.
    let zst = encode_filters_zst(&[
        (SegmentId(1), b"filt-a".to_vec()),
        (SegmentId(2), b"filt-b".to_vec()),
    ])
    .unwrap();
    let sha: [u8; 32] = Sha256::digest(&zst).into();
    let decoded = decode_filters_zst(&zst, Some(sha)).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0], (SegmentId(1), b"filt-a".to_vec()));
    assert_eq!(decoded[1], (SegmentId(2), b"filt-b".to_vec()));

    // 6. Path-traversal & bad-prefix rejections.
    for bad in [
        "../etc/passwd",
        "/etc/passwd",
        "blocks/L0/../../escape.eblk",
        "blocks/L0/bad\0name.eblk",
        "blocks/L0/./dot.eblk",
        "C:/evil/file.eblk",
        "manifest.db",
        "snapshots/../../../evil.json",
    ] {
        assert!(
            validate_snapshot_rel_path(bad, SNAPSHOT_BLOCK_PREFIX).is_err(),
            "expected bad path rejected: {bad:?}"
        );
    }
    let bad_snap = ManifestSnapshot {
        partition: PartitionSpec::default(),
        generation: 1,
        epoch: 1,
        max_assigned_seq: None,
        retention_floor_seq: None,
        filters_rel_path: Some("snapshots/../../escape.zst".to_owned()),
        filters_sha256: None,
        prev_checkpoint_sha256: None,
        segments: Vec::new(),
        packs: Vec::new(),
        dicts: Vec::new(),
        segment_pack_refs: Vec::new(),
    };
    assert!(validate_snapshot_paths(&bad_snap).is_err());

    // filters_rel_path without filters_sha256 must be rejected.
    let unsigned_filters_snap = ManifestSnapshot {
        partition: PartitionSpec::default(),
        generation: 1,
        epoch: 1,
        max_assigned_seq: None,
        retention_floor_seq: None,
        filters_rel_path: Some("snapshots/gen-0000000000000001/snapshot.filters.zst".to_owned()),
        filters_sha256: None,
        prev_checkpoint_sha256: None,
        segments: Vec::new(),
        packs: Vec::new(),
        dicts: Vec::new(),
        segment_pack_refs: Vec::new(),
    };
    assert!(validate_snapshot_paths(&unsigned_filters_snap).is_err());
}

#[test]
fn zero_copy_online_branch_hardlinks_monotonic_seq_independent_compaction_and_cow_guard() {
    let src_dir = tempfile::tempdir().unwrap();
    let branch_dir = tempfile::tempdir().unwrap();
    let cow_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(src_dir.path());
    cfg.l0_compaction_trigger = 2;
    let src = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();

    // Seal two L0 segments and keep a live unsealed event in WAL while source stays open.
    src.append(&[
        make_event("app", "s1", "msg", 1_000, "sealed-1"),
        make_event("app", "s1", "msg", 1_001, "sealed-2"),
    ])
    .unwrap();
    src.seal_wal().unwrap();
    src.append(&[make_event("app", "s2", "msg", 2_000, "sealed-3")])
        .unwrap();
    src.seal_wal().unwrap();
    src.append(&[make_event("app", "s2", "msg", 3_000, "hot-unsealed")])
        .unwrap();

    let src_max_seq = JournalWriter::last(&src).unwrap().unwrap().get();
    let report = src
        .branch_to(branch_dir.path(), BranchOptions::default())
        .unwrap();
    assert_eq!(report.segments_linked, 2);
    assert_eq!(report.segments_copied, 0);
    assert!(report.delete_remote_allowed);
    assert_eq!(report.max_assigned_seq, src_max_seq);

    // Verify Unix hardlink count (nlink >= 2) on branched segment files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for seg in src.manifest().unwrap().live_segments().unwrap() {
            let meta = fs::metadata(branch_dir.path().join(&seg.rel_path)).unwrap();
            assert!(
                meta.nlink() >= 2,
                "expected hardlink nlink >= 2 for {}, got {}",
                seg.rel_path,
                meta.nlink()
            );
        }
    }

    // Open branch store: verify sealed events readable, new write > max_assigned_seq, independent compaction.
    let mut br_cfg = StoreConfig::new(branch_dir.path());
    br_cfg.l0_compaction_trigger = 2;
    let branch = Store::open(br_cfg, Arc::clone(&codecs), Vec::new()).unwrap();
    let br_rows = branch.query(&Query::default()).unwrap();
    assert_eq!(br_rows.len(), 3);

    let first_br_seq = branch
        .append(&[make_event("app", "s3", "msg", 4_000, "branch-only")])
        .unwrap();
    assert!(
        first_br_seq.get() > src_max_seq,
        "branch seq {} must be > source max_assigned_seq {src_max_seq}",
        first_br_seq.get()
    );
    branch.compact_all().unwrap();
    assert_eq!(branch.query(&Query::default()).unwrap().len(), 4);

    // Source store must remain completely unaffected (still has its 2 L0 segs + 1 hot WAL = 4 rows).
    let src_rows = src.query(&Query::default()).unwrap();
    assert_eq!(src_rows.len(), 4);
    assert!(
        src_rows
            .iter()
            .all(|r| r.event.payload.as_slice() != b"branch-only")
    );

    // Hybrid CoW branch must permanently disable remote deletes (`delete_remote = "0"`).
    let cow_report = src
        .branch_to(
            cow_dir.path(),
            BranchOptions {
                hybrid_readonly_remote: true,
                ..BranchOptions::default()
            },
        )
        .unwrap();
    assert!(!cow_report.delete_remote_allowed);
    let cow_store = Store::open(StoreConfig::new(cow_dir.path()), codecs, Vec::new()).unwrap();
    let cow_manifest = cow_store.manifest().unwrap();
    assert!(!cow_manifest.delete_remote_allowed().unwrap());
    let err = cow_manifest
        .enqueue_remote_delete("blocks/L0/00000001.eblk", 0)
        .unwrap_err();
    assert!(matches!(err, ManifestError::RemoteDeleteForbidden));
    assert!(
        cow_manifest
            .due_remote_deletes(i64::MAX, 16)
            .unwrap()
            .is_empty()
    );

    // Verify remote_delete_queue grace delay on a normal writable store.
    let src_manifest = src.manifest().unwrap();
    assert!(src_manifest.delete_remote_allowed().unwrap());
    src_manifest
        .enqueue_remote_delete("blocks/L0/old.eblk", 1_000_600_000)
        .unwrap();
    assert!(
        src_manifest
            .due_remote_deletes(1_000_599_999, 16)
            .unwrap()
            .is_empty()
    );
    let due = src_manifest.due_remote_deletes(1_000_600_000, 16).unwrap();
    assert_eq!(due, vec!["blocks/L0/old.eblk".to_owned()]);
    src_manifest
        .complete_remote_delete("blocks/L0/old.eblk")
        .unwrap();
    assert!(
        src_manifest
            .due_remote_deletes(1_000_999_999, 16)
            .unwrap()
            .is_empty()
    );
}

#[cfg(feature = "mesh")]
mod mesh_tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use bus::NodeSecret;
    use kernel::{
        AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, FilterExpr, FilterQuery,
        QueryBudget,
    };
    use parking_lot::Mutex;
    use store::{
        CloudflareR2Backend, DEFAULT_LATEST_SNAPSHOT_KEY, DistributedStorage, ObjectBackend,
        ObjectBackendError, ObjectKey, ObjectMeta, PlacementPolicy, R2Config, RemoteReaderConfig,
        SNAPSHOT_SIG_DOMAIN, SyncOptions, publish_snapshot_bundle, sync_snapshot_delta,
        verify_snapshot_bundle,
    };
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    struct MockR2State {
        objects: Mutex<HashMap<String, (Vec<u8>, String)>>,
        not_modified_hits: AtomicUsize,
        get_hits: AtomicUsize,
        put_hits: AtomicUsize,
    }

    impl MockR2State {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                objects: Mutex::new(HashMap::new()),
                not_modified_hits: AtomicUsize::new(0),
                get_hits: AtomicUsize::new(0),
                put_hits: AtomicUsize::new(0),
            })
        }
    }

    async fn spawn_mock_r2_server(state: Arc<MockR2State>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_mock_r2_conn(socket, st).await;
                });
            }
        });
        addr
    }

    async fn handle_mock_r2_conn(socket: tokio::net::TcpStream, state: Arc<MockR2State>) {
        let mut reader = BufReader::new(socket);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
            return;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("/").to_owned();
        let path = target.split('?').next().unwrap_or("/");
        // Strip `/<bucket>/` prefix.
        let key = path
            .trim_start_matches('/')
            .split_once('/')
            .map_or("", |(_, rest)| rest)
            .to_owned();

        let mut content_len = 0usize;
        let mut if_none_match = None;
        let mut range_hdr = None;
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
                } else if kl == "if-none-match" {
                    if_none_match = Some(val);
                } else if kl == "range" {
                    range_hdr = Some(val);
                }
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
            return;
        }

        let mut sock = reader.into_inner();
        match method.as_str() {
            "PUT" => {
                state.put_hits.fetch_add(1, Ordering::Relaxed);
                let hash = Sha256::digest(&body);
                let etag = format!(
                    "\"{:016x}\"",
                    u64::from_be_bytes(hash[..8].try_into().unwrap())
                );
                state.objects.lock().insert(key, (body, etag.clone()));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
            "GET" => {
                state.get_hits.fetch_add(1, Ordering::Relaxed);
                let entry = state.objects.lock().get(&key).cloned();
                let Some((bytes, etag)) = entry else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                };
                if let Some(inm) = if_none_match
                    && inm.trim_matches('"') == etag.trim_matches('"')
                {
                    state.not_modified_hits.fetch_add(1, Ordering::Relaxed);
                    let resp = format!(
                        "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if let Some(rng) =
                    range_hdr.and_then(|r| r.strip_prefix("bytes=").map(str::to_owned))
                    && let Some((s, e)) = rng.split_once('-')
                    && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                {
                    let end_clamped = end.min(bytes.len().saturating_sub(1));
                    let slice = if start <= end_clamped && start < bytes.len() {
                        &bytes[start..=end_clamped]
                    } else {
                        &[]
                    };
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        slice.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(slice).await;
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&bytes).await;
            }
            "HEAD" => {
                let entry = state
                    .objects
                    .lock()
                    .get(&key)
                    .map(|(b, e)| (b.len(), e.clone()));
                match entry {
                    Some((len, etag)) => {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    None => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            }
            _ => {
                let _ = sock
                    .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
        let _ = sock.flush().await;
    }

    async fn upload_live_segments(src: &Store, backend: &Arc<dyn ObjectBackend>) {
        let dir = src.data_dir().unwrap();
        for seg in src.manifest().unwrap().live_segments().unwrap() {
            let bytes = fs::read(dir.join(&seg.rel_path)).unwrap();
            let sha: [u8; 32] = Sha256::digest(&bytes).into();
            let key = ObjectKey::try_from(seg.rel_path.as_str()).unwrap();
            backend.put(&key, &bytes, sha).await.unwrap();
        }
    }

    #[test]
    fn ed25519_node_secret_sign_and_verify_snapshot_bundle() {
        let data_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let store =
            Store::open(StoreConfig::new(data_dir.path()), test_codecs(), Vec::new()).unwrap();
        store
            .append(&[make_event("app", "s1", "msg", 1_000, "signed-audit")])
            .unwrap();
        store.seal_wal().unwrap();

        let secret = NodeSecret::generate().unwrap();
        let pub_key = secret.public_key().unwrap();
        let wrong_pub = NodeSecret::generate().unwrap().public_key().unwrap();

        let signer = |snap_sha: &[u8; 32]| -> Result<[u8; 64], SnapshotError> {
            secret
                .sign_bytes(SNAPSHOT_SIG_DOMAIN, snap_sha)
                .map_err(|e| SnapshotError::InvalidSignature(e.to_string()))
        };
        let report = write_snapshot_bundle(
            store.manifest().unwrap(),
            out_dir.path(),
            None,
            Some(&signer),
        )
        .unwrap();
        assert!(report.signed);

        // Positive verification via built-in ring verifier & NodePublicKey::verify_bytes.
        let bundle_dir = report.snapshot_path.parent().unwrap();
        verify_snapshot_bundle(bundle_dir, Some(pub_key.as_bytes())).unwrap();
        let sig_bytes: [u8; 64] = fs::read(bundle_dir.join("snapshot.sig"))
            .unwrap()
            .try_into()
            .unwrap();
        pub_key
            .verify_bytes(SNAPSHOT_SIG_DOMAIN, &report.snapshot_sha256, &sig_bytes)
            .unwrap();
        // Wrong public key rejected.
        assert!(verify_snapshot_bundle(bundle_dir, Some(wrong_pub.as_bytes())).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stateless_remote_reader_r2_etag_304_gen_swap_and_slab_pruning() {
        let r2_state = MockR2State::new();
        let addr = spawn_mock_r2_server(Arc::clone(&r2_state)).await;
        let r2_cfg = R2Config::new(
            format!("http://{addr}"),
            "enola-test",
            "AKIA_TEST",
            "SECRET_TEST",
        );
        let r2: Arc<dyn ObjectBackend> = Arc::new(CloudflareR2Backend::new(r2_cfg).unwrap());

        let src_dir = tempfile::tempdir().unwrap();
        let codecs = test_codecs();
        let mut src_cfg = StoreConfig::new(src_dir.path());
        src_cfg.l0_compaction_trigger = 2;
        let src = Store::open(src_cfg, Arc::clone(&codecs), Vec::new()).unwrap();

        let secret = NodeSecret::generate().unwrap();
        let pub_key = secret.public_key().unwrap();
        let signer = |snap_sha: &[u8; 32]| -> Result<[u8; 64], SnapshotError> {
            secret
                .sign_bytes(SNAPSHOT_SIG_DOMAIN, snap_sha)
                .map_err(|e| SnapshotError::InvalidSignature(e.to_string()))
        };

        // Gen 1: publish 2 streams + signed snapshot bundle.
        src.append(&[
            make_event("alpha", "room-a", "msg", 1_000, "remote-alpha-hello"),
            make_event("beta", "room-b", "alert", 2_000, "remote-beta-warning"),
        ])
        .unwrap();
        src.seal_wal().unwrap();
        upload_live_segments(&src, &r2).await;
        let ptr1 = publish_snapshot_bundle(src.manifest().unwrap(), &r2, None, Some(&signer))
            .await
            .unwrap();
        assert!(ptr1.sig_rel_path.is_some());

        // Open stateless remote reader with ZERO local data dir, ZERO SQLite, ZERO DataDirLock.
        let dist = Arc::new(DistributedStorage::new(
            None,
            Vec::new(),
            Some(Arc::clone(&r2)),
            None,
            PlacementPolicy {
                vps_replicas: 0,
                use_r2: true,
                ..PlacementPolicy::default()
            },
        ));
        let reader_cfg = RemoteReaderConfig {
            poll_interval: Duration::from_secs(3_600),
            snapshot_public_key: Some(*pub_key.as_bytes()),
            ..RemoteReaderConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let remote = Store::open_remote_reader(reader_cfg, dist, rt, codecs, Vec::new())
            .await
            .unwrap();

        assert!(remote.is_read_only());
        assert!(remote.manifest().is_none());
        assert!(remote.data_dir().is_none());
        assert!(remote.state().is_none());
        assert_eq!(remote.remote_generation(), Some(ptr1.generation));

        // Writes / maintenance must fail cleanly on read-only remote reader.
        assert!(
            remote
                .append(&[make_event("alpha", "room-a", "msg", 3_000, "nope")])
                .is_err()
        );
        assert!(remote.seal_wal().is_err());
        assert!(remote.compact_step().is_err());

        // Query + FilterQuery (SlabPlanes pruning) + Aggregate directly from remote R2.
        let all = remote.query(&Query::default()).unwrap();
        assert_eq!(all.len(), 2);
        let fq = FilterQuery {
            filter: Some(FilterExpr::Kind {
                kind: Kind::try_from("alert").unwrap(),
            }),
            view: BiTemporalView::default(),
            limit: 10,
            budget: QueryBudget::default(),
            allowed_sources: None,
        };
        let filtered = remote.query_filter(&fq).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].event.payload.as_slice(), b"remote-beta-warning");

        let count = remote
            .aggregate(&AggregateQuery {
                spec: AggregateSpec::Count,
                filter: None,
                view: BiTemporalView::default(),
                budget: QueryBudget::default(),
                allowed_sources: None,
            })
            .unwrap();
        assert_eq!(count, AggregateResult::Count { count: 2 });

        // Unchanged poll -> HTTP 304 Not Modified -> refresh_now() returns Ok(false).
        let changed = remote.refresh_now().await.unwrap();
        assert!(!changed);
        assert!(
            r2_state.not_modified_hits.load(Ordering::Relaxed) >= 1,
            "expected If-None-Match 304 Not Modified hit"
        );

        // Gen 2: append + seal + compact (retiring old L0 seg) + publish Gen 2.
        src.append(&[make_event(
            "alpha",
            "room-a",
            "msg",
            4_000,
            "gen2-fresh-event",
        )])
        .unwrap();
        src.seal_wal().unwrap();
        src.compact_all().unwrap();
        upload_live_segments(&src, &r2).await;
        let ptr2 = publish_snapshot_bundle(
            src.manifest().unwrap(),
            &r2,
            Some(ptr1.snapshot_sha256),
            Some(&signer),
        )
        .await
        .unwrap();
        assert!(ptr2.generation > ptr1.generation);

        // Gen+1 refresh atomically swaps catalog and serves Gen 2 data.
        let changed2 = remote.refresh_now().await.unwrap();
        assert!(changed2);
        assert_eq!(remote.remote_generation(), Some(ptr2.generation));
        let all2 = remote.query(&Query::default()).unwrap();
        assert_eq!(all2.len(), 3);
        assert!(
            all2.iter()
                .any(|e| e.event.payload.as_slice() == b"gen2-fresh-event")
        );
    }

    struct CountingBackend {
        inner: Arc<dyn ObjectBackend>,
        segment_gets: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl ObjectBackend for CountingBackend {
        fn name(&self) -> &'static str {
            "counting"
        }

        async fn put(
            &self,
            key: &ObjectKey,
            bytes: &[u8],
            sha256: [u8; 32],
        ) -> Result<ObjectMeta, ObjectBackendError> {
            self.inner.put(key, bytes, sha256).await
        }

        async fn get_all(
            &self,
            key: &ObjectKey,
        ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
            if key.as_str().starts_with(SNAPSHOT_BLOCK_PREFIX) {
                self.segment_gets.lock().push(key.as_str().to_owned());
            }
            self.inner.get_all(key).await
        }

        async fn get_range(
            &self,
            key: &ObjectKey,
            offset: u64,
            len: u32,
        ) -> Result<Vec<u8>, ObjectBackendError> {
            self.inner.get_range(key, offset, len).await
        }

        async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
            self.inner.head(key).await
        }

        async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn sync_snapshot_delta_transfers_strictly_g2_minus_g1_and_cleans_stale() {
        let r2_state = MockR2State::new();
        let addr = spawn_mock_r2_server(Arc::clone(&r2_state)).await;
        let r2_cfg = R2Config::new(
            format!("http://{addr}"),
            "enola-sync",
            "AKIA_SYNC",
            "SECRET_SYNC",
        );
        let raw_r2: Arc<dyn ObjectBackend> = Arc::new(CloudflareR2Backend::new(r2_cfg).unwrap());
        let counting = Arc::new(CountingBackend {
            inner: Arc::clone(&raw_r2),
            segment_gets: Mutex::new(Vec::new()),
        });
        let backend: Arc<dyn ObjectBackend> = counting.clone();

        let src_dir = tempfile::tempdir().unwrap();
        let sync_dir = tempfile::tempdir().unwrap();
        let codecs = test_codecs();
        let mut src_cfg = StoreConfig::new(src_dir.path());
        src_cfg.l0_compaction_trigger = 100;
        let src = Store::open(src_cfg, Arc::clone(&codecs), Vec::new()).unwrap();

        // Gen 1: two L0 segments (first_seg, kept_seg).
        src.append(&[make_event("app", "s1", "msg", 1_000, "seg-a-row")])
            .unwrap();
        let first_seg = src.seal_wal().unwrap()[0];
        src.append(&[make_event("app", "s2", "msg", 2_000, "seg-b-row")])
            .unwrap();
        let kept_seg = src.seal_wal().unwrap()[0];
        upload_live_segments(&src, &raw_r2).await;
        let ptr1 = publish_snapshot_bundle(src.manifest().unwrap(), &raw_r2, None, None)
            .await
            .unwrap();

        let r1 = sync_snapshot_delta(
            Arc::clone(&backend),
            sync_dir.path(),
            SyncOptions {
                latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                snapshot_public_key: None,
                concurrency: 4,
                delete_remote_allowed: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.from_generation, None);
        assert_eq!(r1.to_generation, ptr1.generation);
        assert_eq!(r1.objects_downloaded, 2);
        assert_eq!(r1.objects_reused, 0);

        // Gen 2: retire first_seg (keep kept_seg intact!) and add added_seg.
        let retired_rel = src
            .manifest()
            .unwrap()
            .live_segments()
            .unwrap()
            .into_iter()
            .find(|s| s.seg_id == first_seg)
            .unwrap()
            .rel_path;
        src.append(&[make_event("app", "s3", "msg", 3_000, "seg-c-row")])
            .unwrap();
        let added_seg = src.seal_wal().unwrap()[0];
        src.manifest()
            .unwrap()
            .commit_compaction(src.writer_epoch(), &[first_seg], &[])
            .unwrap();
        let live_g2 = src.manifest().unwrap().live_segments().unwrap();
        assert_eq!(live_g2.len(), 2);
        assert!(live_g2.iter().any(|s| s.seg_id == kept_seg));
        let added_rel = live_g2
            .iter()
            .find(|s| s.seg_id == added_seg)
            .unwrap()
            .rel_path
            .clone();

        upload_live_segments(&src, &raw_r2).await;
        let ptr2 = publish_snapshot_bundle(
            src.manifest().unwrap(),
            &raw_r2,
            Some(ptr1.snapshot_sha256),
            None,
        )
        .await
        .unwrap();

        // Reset GET log before Gen 2 delta sync.
        counting.segment_gets.lock().clear();
        let r2 = sync_snapshot_delta(
            Arc::clone(&backend),
            sync_dir.path(),
            SyncOptions {
                latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                snapshot_public_key: None,
                concurrency: 4,
                delete_remote_allowed: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.from_generation, Some(ptr1.generation));
        assert_eq!(r2.to_generation, ptr2.generation);
        assert_eq!(r2.objects_downloaded, 1);
        assert_eq!(r2.objects_reused, 1);
        assert_eq!(r2.objects_removed, 1);
        assert_eq!(
            *counting.segment_gets.lock(),
            vec![added_rel],
            "delta sync must transfer strictly G2 \\ G1"
        );
        assert!(
            !sync_dir.path().join(&retired_rel).exists(),
            "stale G1 \\ G2 segment must be unlinked"
        );

        // Verify synced directory opens cleanly and serves strictly Gen 2 events.
        let synced_store =
            Store::open(StoreConfig::new(sync_dir.path()), codecs, Vec::new()).unwrap();
        let rows = synced_store.query(&Query::default()).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .any(|r| r.event.payload.as_slice() == b"seg-b-row")
        );
        assert!(
            rows.iter()
                .any(|r| r.event.payload.as_slice() == b"seg-c-row")
        );
        assert!(
            !synced_store
                .manifest()
                .unwrap()
                .delete_remote_allowed()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn sync_snapshot_delta_preserves_segment_pack_refs_against_orphan_pack_gc() {
        use kernel::{Extracted, FileHash, Files, KindVersion, MediaHint, Shape};
        use store::{FileStore, FileStoreConfig, LocalFsBackend, RetentionPolicy};

        struct FileRefShape;
        impl Shape for FileRefShape {
            fn kind(&self) -> KindVersion {
                KindVersion::static_new("file_ref", 1)
            }

            fn extract(&self, payload: &[u8], out: &mut Extracted) {
                if payload.len() == 32
                    && let Ok(arr) = <[u8; 32]>::try_from(payload)
                {
                    out.file_hashes.push(FileHash::from(arr));
                }
            }
        }

        let src_dir = tempfile::tempdir().unwrap();
        let sync_dir = tempfile::tempdir().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let backend: Arc<dyn ObjectBackend> =
            Arc::new(LocalFsBackend::new(remote_dir.path()).unwrap());

        let codecs = test_codecs();
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(FileRefShape)];
        let src_store = Store::open(
            StoreConfig::new(src_dir.path()),
            Arc::clone(&codecs),
            shapes.clone(),
        )
        .unwrap();
        let src_manifest = src_store.manifest_arc().unwrap();
        let src_files = FileStore::open_with_manifest(
            FileStoreConfig::new(src_dir.path()),
            Arc::clone(&codecs),
            Arc::clone(&src_manifest),
        )
        .unwrap();
        src_store.attach_file_store(src_files.clone());

        let media_bytes = b"critical-live-media-payload-must-survive-sync-and-gc";
        let saved = src_files
            .put_stream(&mut std::io::Cursor::new(media_bytes), MediaHint::Raw)
            .unwrap();
        src_files.seal_active_pack().unwrap();
        let src_packs = src_manifest.live_packs().unwrap();
        assert_eq!(src_packs.len(), 1);
        let pack_id = src_packs[0].pack_id;

        let mut ev = make_event("app", "media", "file_ref", 10_000, "");
        ev.payload = Payload::from(saved.hash.as_bytes().to_vec());
        src_store.append(&[ev]).unwrap();
        let seg_ids = src_store.seal_wal().unwrap();
        assert_eq!(
            src_manifest.segment_pack_refs_for(seg_ids[0]).unwrap(),
            vec![pack_id]
        );

        // Upload segments + packs and publish snapshot bundle.
        upload_live_segments(&src_store, &backend).await;
        for pack in src_manifest.live_packs().unwrap() {
            let bytes = fs::read(src_dir.path().join(&pack.rel_path)).unwrap();
            let sha: [u8; 32] = Sha256::digest(&bytes).into();
            let key = ObjectKey::try_from(pack.rel_path.as_str()).unwrap();
            backend.put(&key, &bytes, sha).await.unwrap();
        }
        publish_snapshot_bundle(&src_manifest, &backend, None, None)
            .await
            .unwrap();

        // Sync snapshot into a fresh node directory.
        let rep = sync_snapshot_delta(
            Arc::clone(&backend),
            sync_dir.path(),
            SyncOptions {
                latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                snapshot_public_key: None,
                concurrency: 4,
                delete_remote_allowed: false,
            },
        )
        .await
        .unwrap();
        assert!(rep.objects_downloaded >= 2);

        // Open synced store with retention enabled and run retention well past orphan_pack_grace_ms.
        let mut sync_cfg = StoreConfig::new(sync_dir.path());
        sync_cfg.retention = RetentionPolicy {
            ttl_ms: Some(30 * 86_400_000),
            orphan_pack_grace_ms: 1_000,
            ..RetentionPolicy::default()
        };
        let synced_store = Store::open(sync_cfg, Arc::clone(&codecs), shapes).unwrap();
        let synced_manifest = synced_store.manifest_arc().unwrap();
        assert_eq!(
            synced_manifest.segment_pack_refs_for(seg_ids[0]).unwrap(),
            vec![pack_id],
            "sync_snapshot_delta must preserve segment_pack_refs"
        );
        let synced_files = FileStore::open_with_manifest(
            FileStoreConfig::new(sync_dir.path()),
            Arc::clone(&codecs),
            Arc::clone(&synced_manifest),
        )
        .unwrap();

        let future_ms = 10_000 + 86_400_000;
        let gc_rep = synced_store
            .run_retention_with_files(future_ms, &synced_files)
            .unwrap();
        assert_eq!(
            gc_rep.retired_packs, 0,
            "live referenced media pack must NOT be retired by orphan pack GC"
        );
        assert_eq!(synced_manifest.live_packs().unwrap().len(), 1);
        let mut reader = synced_files.open(&saved.hash).unwrap().unwrap();
        let mut read_back = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut read_back).unwrap();
        assert_eq!(read_back, media_bytes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tampered_latest_pointer_rollback_and_filter_injection_are_rejected() {
        use store::LocalFsBackend;

        let remote_dir = tempfile::tempdir().unwrap();
        let backend: Arc<dyn ObjectBackend> =
            Arc::new(LocalFsBackend::new(remote_dir.path()).unwrap());
        let src_dir = tempfile::tempdir().unwrap();
        let sync_dir = tempfile::tempdir().unwrap();
        let codecs = test_codecs();
        let src = Store::open(
            StoreConfig::new(src_dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();

        let secret = NodeSecret::generate().unwrap();
        let pub_key = secret.public_key().unwrap();
        let signer = |snap_sha: &[u8; 32]| -> Result<[u8; 64], SnapshotError> {
            secret
                .sign_bytes(SNAPSHOT_SIG_DOMAIN, snap_sha)
                .map_err(|e| SnapshotError::InvalidSignature(e.to_string()))
        };

        // Publish Gen 1 and Gen 2 (both legitimately signed).
        src.append(&[make_event("app", "s1", "msg", 1_000, "g1-row")])
            .unwrap();
        src.seal_wal().unwrap();
        upload_live_segments(&src, &backend).await;
        let ptr1 = publish_snapshot_bundle(src.manifest().unwrap(), &backend, None, Some(&signer))
            .await
            .unwrap();

        src.append(&[make_event("app", "s1", "msg", 2_000, "g2-row")])
            .unwrap();
        src.seal_wal().unwrap();
        upload_live_segments(&src, &backend).await;
        let ptr2 = publish_snapshot_bundle(
            src.manifest().unwrap(),
            &backend,
            Some(ptr1.snapshot_sha256),
            Some(&signer),
        )
        .await
        .unwrap();
        assert!(ptr2.generation > ptr1.generation);

        // Sync sync_dir and open RemoteReader at Gen 2 (with max_concurrent_fetches = 1 to also verify no deadlock).
        sync_snapshot_delta(
            Arc::clone(&backend),
            sync_dir.path(),
            SyncOptions {
                latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                snapshot_public_key: Some(*pub_key.as_bytes()),
                concurrency: 4,
                delete_remote_allowed: false,
            },
        )
        .await
        .unwrap();

        let dist = Arc::new(DistributedStorage::new(
            None,
            Vec::new(),
            Some(Arc::clone(&backend)),
            None,
            PlacementPolicy {
                vps_replicas: 0,
                use_r2: true,
                ..PlacementPolicy::default()
            },
        ));
        let remote = Store::open_remote_reader(
            RemoteReaderConfig {
                poll_interval: Duration::from_secs(3_600),
                snapshot_public_key: Some(*pub_key.as_bytes()),
                max_concurrent_fetches: 1,
                ..RemoteReaderConfig::default()
            },
            dist,
            tokio::runtime::Handle::current(),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .await
        .unwrap();
        assert_eq!(remote.remote_generation(), Some(ptr2.generation));
        assert_eq!(remote.query(&Query::default()).unwrap().len(), 2);

        // Attack A: Tamper latest.json to bump generation above Gen 2 while pointing at signed Gen 1!
        let mut rollback_ptr = ptr1.clone();
        rollback_ptr.generation = ptr2.generation + 10;
        let rollback_json = serde_json::to_vec_pretty(&rollback_ptr).unwrap();
        let rollback_sha: [u8; 32] = Sha256::digest(&rollback_json).into();
        let latest_key = ObjectKey::try_from(DEFAULT_LATEST_SNAPSHOT_KEY).unwrap();
        backend
            .put(&latest_key, &rollback_json, rollback_sha)
            .await
            .unwrap();

        // Both RemoteReader refresh, sync_snapshot_delta, and verify_snapshot_bundle MUST reject!
        assert!(
            remote.refresh_now().await.is_err(),
            "RemoteReader must reject tampered latest.json rollback"
        );
        assert_eq!(remote.remote_generation(), Some(ptr2.generation));
        assert!(
            sync_snapshot_delta(
                Arc::clone(&backend),
                sync_dir.path(),
                SyncOptions {
                    latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                    snapshot_public_key: Some(*pub_key.as_bytes()),
                    concurrency: 4,
                    delete_remote_allowed: false,
                },
            )
            .await
            .is_err(),
            "sync_snapshot_delta must reject tampered latest.json rollback"
        );
        assert!(
            verify_snapshot_bundle(remote_dir.path(), Some(pub_key.as_bytes())).is_err(),
            "verify_snapshot_bundle must reject tampered latest.json generation mismatch"
        );

        // Attack A2: Even an untampered older ptr1 published to latest.json must NOT downgrade sync_dir!
        let ptr1_json = serde_json::to_vec_pretty(&ptr1).unwrap();
        let ptr1_sha: [u8; 32] = Sha256::digest(&ptr1_json).into();
        backend
            .put(&latest_key, &ptr1_json, ptr1_sha)
            .await
            .unwrap();
        assert!(
            sync_snapshot_delta(
                Arc::clone(&backend),
                sync_dir.path(),
                SyncOptions {
                    latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                    snapshot_public_key: Some(*pub_key.as_bytes()),
                    concurrency: 4,
                    delete_remote_allowed: false,
                },
            )
            .await
            .is_err(),
            "sync_snapshot_delta must reject monotonic generation downgrade"
        );

        // Attack B: Tamper latest.json to inject fake filters_rel_path / filters_sha256!
        let evil_filters = encode_filters_zst(&[]).unwrap();
        let evil_sha: [u8; 32] = Sha256::digest(&evil_filters).into();
        let evil_rel = "snapshots/evil-filters.zst";
        let evil_key = ObjectKey::try_from(evil_rel).unwrap();
        backend
            .put(&evil_key, &evil_filters, evil_sha)
            .await
            .unwrap();

        let mut inject_ptr = ptr2.clone();
        inject_ptr.filters_rel_path = Some(evil_rel.to_owned());
        inject_ptr.filters_sha256 = Some(evil_sha);
        let inject_json = serde_json::to_vec_pretty(&inject_ptr).unwrap();
        let inject_sha: [u8; 32] = Sha256::digest(&inject_json).into();
        backend
            .put(&latest_key, &inject_json, inject_sha)
            .await
            .unwrap();

        assert!(
            verify_snapshot_bundle(remote_dir.path(), Some(pub_key.as_bytes())).is_err(),
            "verify_snapshot_bundle must reject filter injection in latest.json"
        );
        let fresh_sync = tempfile::tempdir().unwrap();
        assert!(
            sync_snapshot_delta(
                Arc::clone(&backend),
                fresh_sync.path(),
                SyncOptions {
                    latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                    snapshot_public_key: Some(*pub_key.as_bytes()),
                    concurrency: 4,
                    delete_remote_allowed: false,
                },
            )
            .await
            .is_err(),
            "sync_snapshot_delta must reject filter injection in latest.json"
        );
    }

    #[tokio::test]
    async fn sync_snapshot_delta_stages_colliding_paths_preserving_g1_on_partial_failure() {
        use store::LocalFsBackend;

        let remote_dir = tempfile::tempdir().unwrap();
        let backend: Arc<dyn ObjectBackend> =
            Arc::new(LocalFsBackend::new(remote_dir.path()).unwrap());
        let src_g1_dir = tempfile::tempdir().unwrap();
        let src_g2_dir = tempfile::tempdir().unwrap();
        let sync_dir = tempfile::tempdir().unwrap();
        let codecs = test_codecs();

        // Build G1 with blocks/L0/0000000000000001.eblk.
        let g1 = Store::open(
            StoreConfig::new(src_g1_dir.path()),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .unwrap();
        g1.append(&[make_event("app", "s1", "msg", 1_000, "original-g1-bytes")])
            .unwrap();
        g1.seal_wal().unwrap();
        let g1_seg = g1.manifest().unwrap().live_segments().unwrap()[0].clone();
        let g1_original_bytes = fs::read(src_g1_dir.path().join(&g1_seg.rel_path)).unwrap();
        upload_live_segments(&g1, &backend).await;
        publish_snapshot_bundle(g1.manifest().unwrap(), &backend, None, None)
            .await
            .unwrap();

        sync_snapshot_delta(
            Arc::clone(&backend),
            sync_dir.path(),
            SyncOptions {
                latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                snapshot_public_key: None,
                concurrency: 4,
                delete_remote_allowed: false,
            },
        )
        .await
        .unwrap();

        // Build G2 in a fresh store so seg_id 1 collides on the EXACT same rel_path with different bytes,
        // PLUS a second segment whose object is intentionally missing from remote backend!
        let mut g2_cfg = StoreConfig::new(src_g2_dir.path());
        g2_cfg.l0_compaction_trigger = 100;
        let g2 = Store::open(g2_cfg, Arc::clone(&codecs), Vec::new()).unwrap();
        g2.append(&[make_event("app", "s1", "msg", 2_000, "new-g2-colliding")])
            .unwrap();
        g2.seal_wal().unwrap();
        g2.append(&[make_event("app", "s2", "msg", 3_000, "g2-missing-seg")])
            .unwrap();
        g2.seal_wal().unwrap();
        let g2_segs = g2.manifest().unwrap().live_segments().unwrap();
        assert_eq!(g2_segs.len(), 2);
        let colliding_seg = g2_segs
            .iter()
            .find(|s| s.rel_path == g1_seg.rel_path)
            .expect("expected colliding seg rel_path");
        assert_ne!(colliding_seg.sha256, g1_seg.sha256);

        // Upload ONLY the colliding segment (NOT the second segment), then publish G2 snapshot.
        let colliding_bytes = fs::read(src_g2_dir.path().join(&colliding_seg.rel_path)).unwrap();
        let colliding_key = ObjectKey::try_from(colliding_seg.rel_path.as_str()).unwrap();
        backend
            .put(&colliding_key, &colliding_bytes, colliding_seg.sha256)
            .await
            .unwrap();
        publish_snapshot_bundle(g2.manifest().unwrap(), &backend, None, None)
            .await
            .unwrap();

        // Sync must fail because second segment is missing, AND live G1 file on disk MUST remain untouched!
        let err = sync_snapshot_delta(
            Arc::clone(&backend),
            sync_dir.path(),
            SyncOptions {
                latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
                snapshot_public_key: None,
                concurrency: 4,
                delete_remote_allowed: false,
            },
        )
        .await
        .expect_err("partial G2 sync with missing object must fail");
        let _ = err;

        let on_disk = fs::read(sync_dir.path().join(&g1_seg.rel_path)).unwrap();
        assert_eq!(
            on_disk, g1_original_bytes,
            "failed G2 sync must NEVER overwrite live G1 colliding file"
        );
        // Existing G1 store must still open and read cleanly.
        let reopened = Store::open(StoreConfig::new(sync_dir.path()), codecs, Vec::new()).unwrap();
        let rows = reopened.query(&Query::default()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event.payload.as_slice(), b"original-g1-bytes");
    }
}
