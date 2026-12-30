#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bus::{
    BusServer, BusServerHandle, NodePublicKey, NodeSecret, PeerPolicy, PeerRole,
    RelayReceiverConfig, TrustedPeers,
};
use kernel::{
    Capabilities, Codecs, Config, FileHash, Files, JournalReader, JournalWriter, Kernel,
    KernelHandle, MediaHint, MemoryFiles, MemoryJournal, MemoryState, NodeId, Registry,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use store::{
    CloudflareR2Backend, DiskReadCache, DistributedStorage, DurabilityMode, FileStore,
    FileStoreConfig, LeaseStore, LocalFsBackend, LocalObjectHandler, ManifestDb, ManifestError,
    ObjectBackend, ObjectBackendError, ObjectKey, ObjectMeta, PackId, PartitionSpec,
    PeerNodeBackend, PeerNodeConfig, PeerTarget, PlacementPolicy, PutCondition, R2Config,
    R2LeaseStore, sealed_pack_rel_path,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

fn codecs_full() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

#[derive(Default)]
struct MockR2State {
    objects: HashMap<String, (Vec<u8>, String)>,
    saw_sigv4: bool,
}

struct MockR2Server {
    addr: SocketAddr,
    state: Arc<Mutex<MockR2State>>,
    stop_tx: watch::Sender<bool>,
}

impl MockR2Server {
    async fn start() -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockR2State::default()));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    _ = stop_rx.changed() => break,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let st = Arc::clone(&task_state);
                tokio::spawn(async move {
                    handle_mock_r2_conn(stream, st).await;
                });
            }
        });
        Self {
            addr,
            state,
            stop_tx,
        }
    }

    fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for MockR2Server {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

async fn handle_mock_r2_conn(mut stream: tokio::net::TcpStream, state: Arc<Mutex<MockR2State>>) {
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
        return;
    }

    let auth_ok = headers
        .get("authorization")
        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "));
    if auth_ok {
        state.lock().saw_sigv4 = true;
    } else {
        let _ = write_half
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    }

    let response = dispatch_mock_r2(&method, &path, &headers, body, &state);
    let _ = write_half.write_all(&response).await;
    let _ = write_half.flush().await;
}

fn dispatch_mock_r2(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
    state: &Mutex<MockR2State>,
) -> Vec<u8> {
    let mut guard = state.lock();
    match method {
        "PUT" => {
            if headers.get("if-none-match").map(String::as_str) == Some("*")
                && guard.objects.contains_key(path)
            {
                return b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n".to_vec();
            }
            if let Some(expected) = headers.get("if-match") {
                let current_match = guard.objects.get(path).is_some_and(|(_, cur_etag)| {
                    cur_etag.trim_matches('"') == expected.trim_matches('"')
                });
                if !current_match {
                    return b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n"
                        .to_vec();
                }
            }
            let digest: [u8; 32] = Sha256::digest(&body).into();
            let mut hex = String::with_capacity(64);
            for b in digest {
                let _ = write!(hex, "{b:02x}");
            }
            let etag = format!("\"{hex}\"");
            guard.objects.insert(path.to_owned(), (body, etag.clone()));
            format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\n\r\n").into_bytes()
        }
        "GET" => {
            let Some((data, etag)) = guard.objects.get(path) else {
                return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
            };
            if let Some(range) = headers.get("range").and_then(|v| v.strip_prefix("bytes="))
                && let Some((s_str, e_str)) = range.split_once('-')
                && let (Ok(start), Ok(end)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
            {
                if start >= data.len() {
                    return b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n"
                        .to_vec();
                }
                let slice_end = (end + 1).min(data.len());
                let slice = &data[start..slice_end];
                let mut out = format!(
                    "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
                    slice.len()
                )
                .into_bytes();
                out.extend_from_slice(slice);
                return out;
            }
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
                data.len()
            )
            .into_bytes();
            out.extend_from_slice(data);
            out
        }
        "HEAD" => {
            let Some((data, etag)) = guard.objects.get(path) else {
                return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
            };
            format!(
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
                data.len()
            )
            .into_bytes()
        }
        "DELETE" => {
            if guard.objects.remove(path).is_some() {
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        }
        _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec(),
    }
}

struct RunningPeer {
    kernel: KernelHandle,
    bus: BusServerHandle,
    addr: SocketAddr,
    pub_key: NodePublicKey,
    root: std::path::PathBuf,
}

async fn start_storage_peer(dir: &std::path::Path, hub_pub: NodePublicKey) -> RunningPeer {
    let secret = NodeSecret::generate().unwrap();
    let pub_key = secret.public_key().unwrap();
    let cfg: Config = "[kernel]\nflushMs = 10\nshutdownMs = 500\n"
        .parse()
        .unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        pub_key.node_id(),
        Registry::default(),
        cfg,
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let trusted: TrustedPeers = Arc::new(RwLock::new(HashMap::from([(
        hub_pub,
        PeerPolicy {
            public_key: hub_pub,
            role: PeerRole::StoragePeer,
            capabilities: Capabilities::NONE,
        },
    )])));
    let local_fs = Arc::new(LocalFsBackend::new(dir).unwrap());
    let (bus, addr) = BusServer::new(kernel.client(), trusted, RelayReceiverConfig::default())
        .with_object_handler(Arc::new(LocalObjectHandler::new(local_fs)))
        .start(
            None,
            Some((SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), &secret)),
        )
        .await
        .unwrap();
    RunningPeer {
        kernel,
        bus,
        addr: addr.unwrap(),
        pub_key,
        root: dir.to_path_buf(),
    }
}

#[test]
fn enofil_v2_packs_256_shard_index_4mb_chunks_random_seek_and_reboot() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = Arc::new(
        ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap(),
    );
    let mut cfg = FileStoreConfig::new(dir.path());
    cfg.pack_target_bytes = 24 * 1024;
    cfg.large_blob_threshold = 16 * 1024;
    cfg.chunk_size = 8 * 1024;
    cfg.shard_compaction_trigger = 2;
    cfg.sync_per_blob = false;

    let files =
        FileStore::open_with_manifest(cfg.clone(), codecs_full(), Arc::clone(&manifest)).unwrap();

    let mut small_hashes = Vec::new();
    for i in 0..80usize {
        let payload =
            format!("compressible document #{i} {}", "enola-payload-".repeat(40)).into_bytes();
        let saved = files.put_bytes(&payload, MediaHint::Document).unwrap();
        assert!(saved.is_new);
        assert!(saved.packed_size < payload.len() as u64);
        let dup = files.put_bytes(&payload, MediaHint::Document).unwrap();
        assert!(!dup.is_new);
        assert_eq!(dup.hash, saved.hash);
        small_hashes.push((saved.hash, payload));
    }

    let mut large = vec![0u8; 30_000];
    for (idx, byte) in large.iter_mut().enumerate() {
        *byte = u8::try_from((idx.wrapping_mul(31) ^ (idx >> 5)) & 0xff).unwrap();
    }
    let saved_large = files
        .put_stream(&mut Cursor::new(&large), MediaHint::Video)
        .unwrap();
    assert!(saved_large.is_new);
    assert_eq!(saved_large.hash, FileHash::of(&large));

    let _ = files.seal_active_pack().unwrap();
    assert!(!manifest.live_packs().unwrap().is_empty());
    drop(files);

    let reopened = FileStore::open_with_manifest(cfg, codecs_full(), manifest).unwrap();
    for (hash, expected) in &small_hashes {
        let loaded = reopened.get_bytes(hash).unwrap().unwrap();
        assert_eq!(loaded.bytes, *expected);
        assert!(loaded.meta.is_exact);
    }

    let mut reader = reopened.open(&saved_large.hash).unwrap().unwrap();
    assert_eq!(reader.meta().raw_size, large.len() as u64);
    assert_eq!(reader.seek(SeekFrom::Start(10_000)).unwrap(), 10_000);
    let mut mid = vec![0u8; 7_500];
    reader.read_exact(&mut mid).unwrap();
    assert_eq!(mid, large[10_000..17_500]);

    assert_eq!(reader.seek(SeekFrom::End(-500)).unwrap(), 29_500);
    let mut tail = vec![0u8; 500];
    reader.read_exact(&mut tail).unwrap();
    assert_eq!(tail, large[29_500..30_000]);

    assert_eq!(reader.seek(SeekFrom::Start(0)).unwrap(), 0);
    let mut full = Vec::new();
    reader.read_to_end(&mut full).unwrap();
    assert_eq!(full, large);
}

#[test]
fn pack_lease_defers_eviction_and_active_pack_recovers_partial_tail() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = FileStoreConfig::new(dir.path());
    cfg.sync_per_blob = false;
    let files = FileStore::open(cfg.clone(), codecs_full()).unwrap();
    let data = b"leased blob payload";
    let saved = files.put_bytes(data, MediaHint::Raw).unwrap();
    drop(files);

    let active_path = dir.path().join("files/packs/p0000000000000001.pack.active");
    let mut raw = fs::read(&active_path).unwrap();
    raw.extend_from_slice(&[0xff; 23]);
    fs::write(&active_path, raw).unwrap();

    let recovered = FileStore::open(cfg, codecs_full()).unwrap();
    assert_eq!(
        recovered.get_bytes(&saved.hash).unwrap().unwrap().bytes,
        data
    );

    let sealed = recovered.seal_active_pack().unwrap().unwrap();
    assert_eq!(sealed.pack_id, PackId(1));
    let sealed_path = dir.path().join(sealed_pack_rel_path(PackId(1)));
    assert!(sealed_path.exists());

    let lease = recovered.acquire_pack_lease(PackId(1));
    assert!(!recovered.evict_local_pack(PackId(1)));
    assert!(sealed_path.exists());
    assert_eq!(
        recovered.get_bytes(&saved.hash).unwrap().unwrap().bytes,
        data
    );
    drop(lease);
    assert!(!sealed_path.exists());
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distributed_mtls_peers_r2_hedged_failover_bitrot_and_scrubber() {
    let hub_dir = tempfile::tempdir().unwrap();
    let peer1_dir = tempfile::tempdir().unwrap();
    let peer2_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();

    let hub_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();

    let peer1 = start_storage_peer(peer1_dir.path(), hub_pub).await;
    let peer2 = start_storage_peer(peer2_dir.path(), hub_pub).await;
    let mock_r2 = MockR2Server::start().await;

    let peer1_backend = Arc::new(PeerNodeBackend::new(PeerNodeConfig {
        name: "vps-eu".to_owned(),
        node_id: peer1.pub_key.node_id(),
        addr: peer1.addr,
        server_key: peer1.pub_key,
        secret: Arc::clone(&hub_secret),
        timeout: Duration::from_secs(5),
    }));
    let peer2_backend = Arc::new(PeerNodeBackend::new(PeerNodeConfig {
        name: "vps-us".to_owned(),
        node_id: peer2.pub_key.node_id(),
        addr: peer2.addr,
        server_key: peer2.pub_key,
        secret: Arc::clone(&hub_secret),
        timeout: Duration::from_secs(5),
    }));
    let r2_backend = Arc::new(
        CloudflareR2Backend::new(R2Config::new(
            mock_r2.endpoint(),
            "enola-archive",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
        ))
        .unwrap(),
    );
    let cache = Arc::new(DiskReadCache::open(cache_dir.path(), 16 << 20).unwrap());
    let storage = Arc::new(DistributedStorage::new(
        None,
        vec![
            PeerTarget {
                node_id: peer1.pub_key.node_id(),
                weight: 100,
                zone: "eu-central".to_owned(),
                backend: peer1_backend,
            },
            PeerTarget {
                node_id: peer2.pub_key.node_id(),
                weight: 100,
                zone: "us-east".to_owned(),
                backend: peer2_backend,
            },
        ],
        Some(Arc::clone(&r2_backend) as Arc<dyn store::ObjectBackend>),
        Some(Arc::clone(&cache)),
        PlacementPolicy {
            vps_replicas: 2,
            use_r2: true,
            durability: DurabilityMode::SyncRemote { min_replicas: 3 },
            hedge_delay: Duration::from_millis(25),
            cache_max_bytes: 16 << 20,
        },
    ));

    let manifest = Arc::new(
        ManifestDb::open(
            &hub_dir.path().join("manifest.db"),
            PartitionSpec::default(),
            1,
        )
        .unwrap(),
    );
    let mut cfg = FileStoreConfig::new(hub_dir.path());
    cfg.large_blob_threshold = 12 * 1024;
    cfg.chunk_size = 4 * 1024;
    cfg.sync_per_blob = false;
    let files = FileStore::open_distributed(
        cfg,
        codecs_full(),
        Some(Arc::clone(&manifest)),
        Arc::clone(&storage),
        tokio::runtime::Handle::current(),
    )
    .unwrap();

    let photo = b"distributed archive payload verified end to end across peers and r2";
    let saved_small = files.put_bytes(photo, MediaHint::Document).unwrap();
    let mut video = vec![0u8; 18_000];
    for (idx, b) in video.iter_mut().enumerate() {
        *b = u8::try_from((idx * 17 + 5) & 0xff).unwrap();
    }
    let saved_video = files
        .put_stream(&mut Cursor::new(&video), MediaHint::Video)
        .unwrap();

    let summary = files.seal_active_pack().unwrap().unwrap();
    assert!(mock_r2.state.lock().saw_sigv4);
    let pack_rel = sealed_pack_rel_path(summary.pack_id);
    let pack_key = ObjectKey::try_from(pack_rel.as_str()).unwrap();
    assert!(peer1.root.join(&pack_rel).exists());
    assert!(peer2.root.join(&pack_rel).exists());

    assert!(files.evict_local_pack(summary.pack_id));
    assert!(!hub_dir.path().join(&pack_rel).exists());

    let loaded_small = files.get_bytes(&saved_small.hash).unwrap().unwrap();
    assert_eq!(loaded_small.bytes, photo);
    assert!(cache.cached_bytes() > 0);

    let mut vreader = files.open(&saved_video.hash).unwrap().unwrap();
    vreader.seek(SeekFrom::Start(5_000)).unwrap();
    let mut slice = vec![0u8; 6_000];
    vreader.read_exact(&mut slice).unwrap();
    assert_eq!(slice, video[5_000..11_000]);

    let p1_file = peer1.root.join(&pack_rel);
    let mut corrupt = fs::read(&p1_file).unwrap();
    let corrupt_end = corrupt.len().saturating_sub(32);
    for byte in &mut corrupt[24..corrupt_end] {
        *byte ^= 0xff;
    }
    fs::write(&p1_file, corrupt).unwrap();
    fs::remove_file(peer2.root.join(&pack_rel)).unwrap();

    let loc = files.lookup_location(&saved_small.hash).unwrap().unwrap();
    cache.evict(&pack_key, loc.data_offset, loc.packed_size);
    let healed_read = files.get_bytes(&saved_small.hash).unwrap().unwrap();
    assert_eq!(healed_read.bytes, photo);

    let report = storage
        .scrub_and_repair(&[(pack_key.clone(), summary.sha256)])
        .await;
    assert_eq!(report.checked, 1);
    assert_eq!(report.repaired, 1);
    assert_eq!(report.unrecoverable, 0);

    let p1_after: [u8; 32] = Sha256::digest(fs::read(&p1_file).unwrap()).into();
    let p2_after: [u8; 32] = Sha256::digest(fs::read(peer2.root.join(&pack_rel)).unwrap()).into();
    assert_eq!(p1_after, summary.sha256);
    assert_eq!(p2_after, summary.sha256);

    peer1.bus.stop().await;
    peer1.kernel.stop().await.unwrap();
    peer2.bus.stop().await;
    peer2.kernel.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_conditional_lease_fences_split_brain_failover() {
    let mock_r2 = MockR2Server::start().await;
    let r2_backend = Arc::new(
        CloudflareR2Backend::new(R2Config::new(
            mock_r2.endpoint(),
            "enola-leases",
            "AKIALEASE",
            "SECRETLEASE",
        ))
        .unwrap(),
    );
    let lease_store = R2LeaseStore::new(r2_backend, tokio::runtime::Handle::current());
    let primary = NodeId::from_public_key(b"hub-primary");
    let standby = NodeId::from_public_key(b"hub-standby");

    assert!(lease_store.get(0).unwrap().is_none());
    let l1 = lease_store.acquire_or_promote(0, primary, None).unwrap();
    assert_eq!(l1.epoch, 1);
    assert!(matches!(
        lease_store.acquire_or_promote(0, standby, None),
        Err(ManifestError::LeaseConflict { partition_id: 0 })
    ));

    let l2 = lease_store
        .acquire_or_promote(0, standby, Some(&l1.etag))
        .unwrap();
    assert_eq!(l2.epoch, 2);
    assert_eq!(l2.holder, standby);

    assert!(matches!(
        lease_store.acquire_or_promote(0, primary, Some(&l1.etag)),
        Err(ManifestError::LeaseConflict { partition_id: 0 })
    ));
    let latest = lease_store.get(0).unwrap().unwrap();
    assert_eq!(latest.epoch, 2);
    assert_eq!(latest.holder, standby);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn already_sealed_active_recovery_chunked_peer_range_and_prefix_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let packs_dir = dir.path().join("files/packs");
    fs::create_dir_all(&packs_dir).unwrap();
    let active_path = packs_dir.join("p0000000000000003.pack.active");
    let mut writer = store::ActivePackWriter::create(&active_path, PackId(3), false).unwrap();
    let payload = b"crashed right after seal before rename";
    writer
        .append(
            FileHash::of(payload),
            payload.len() as u64,
            kernel::CodecId(0),
            0,
            payload,
        )
        .unwrap();
    let _ = writer.seal().unwrap();

    let manifest = Arc::new(
        ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap(),
    );
    let files = FileStore::open_with_manifest(
        FileStoreConfig::new(dir.path()),
        codecs_full(),
        Arc::clone(&manifest),
    )
    .unwrap();
    assert_eq!(
        files
            .get_bytes(&FileHash::of(payload))
            .unwrap()
            .unwrap()
            .bytes,
        payload
    );
    assert_eq!(manifest.live_packs().unwrap()[0].pack_id, PackId(3));
    let next_saved = files.put_bytes(b"post-recovery", MediaHint::Raw).unwrap();
    assert!(next_saved.is_new);
    let next_sealed = files.seal_active_pack().unwrap().unwrap();
    assert!(next_sealed.pack_id > PackId(3));

    let peer_dir = tempfile::tempdir().unwrap();
    let hub_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let peer = start_storage_peer(peer_dir.path(), hub_pub).await;
    let peer_backend = PeerNodeBackend::new(PeerNodeConfig {
        name: "vps-chunk".to_owned(),
        node_id: peer.pub_key.node_id(),
        addr: peer.addr,
        server_key: peer.pub_key,
        secret: Arc::clone(&hub_secret),
        timeout: Duration::from_secs(10),
    });

    let big = vec![0x5au8; 9 << 20];
    let big_sha: [u8; 32] = Sha256::digest(&big).into();
    let big_key = ObjectKey::try_from("files/packs/p0000000000000009.pack").unwrap();
    store::ObjectBackend::put(&peer_backend, &big_key, &big, big_sha)
        .await
        .unwrap();
    let ranged = store::ObjectBackend::get_range(&peer_backend, &big_key, 0, 9 << 20)
        .await
        .unwrap();
    assert_eq!(ranged.len(), 9 << 20);
    assert_eq!(ranged, big);

    let scoped_root = tempfile::tempdir().unwrap();
    fs::write(scoped_root.path().join("node.key"), b"top-secret").unwrap();
    let scoped_fs = Arc::new(LocalFsBackend::new(scoped_root.path()).unwrap());
    let handler = LocalObjectHandler::with_allowed_prefixes(
        scoped_fs,
        vec!["blocks/".to_owned(), "files/packs/".to_owned()],
    );
    assert!(
        bus::ObjectHandler::head(&handler, "node.key")
            .await
            .is_err()
    );
    assert!(
        bus::ObjectHandler::get_range(&handler, "node.key", 0, 10)
            .await
            .is_err()
    );
    assert!(
        bus::ObjectHandler::head(&handler, "blocks/L0/00000001.eblk")
            .await
            .unwrap()
            .is_none()
    );

    peer.bus.stop().await;
    peer.kernel.stop().await.unwrap();
}

struct SlowDeadBackend {
    name: String,
    delay: Duration,
}

#[async_trait]
impl ObjectBackend for SlowDeadBackend {
    fn name(&self) -> &str {
        &self.name
    }

    async fn put(
        &self,
        _key: &ObjectKey,
        _bytes: &[u8],
        _sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn put_file(
        &self,
        _key: &ObjectKey,
        _path: &Path,
        _size: u64,
        _sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn put_conditional(
        &self,
        _key: &ObjectKey,
        _bytes: &[u8],
        _sha256: [u8; 32],
        _condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn get_range(
        &self,
        _key: &ObjectKey,
        _offset: u64,
        _len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn get_all(
        &self,
        _key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn verify_sha256(
        &self,
        _key: &ObjectKey,
        _expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn head(&self, _key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }

    async fn delete(&self, _key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        tokio::time::sleep(self.delay).await;
        Err(ObjectBackendError::Timeout)
    }
}

struct NotifyingBackend {
    name: String,
    inner: Arc<LocalFsBackend>,
    puts: AtomicUsize,
    notify: Arc<Notify>,
}

impl NotifyingBackend {
    fn new(name: &str, inner: Arc<LocalFsBackend>) -> Self {
        Self {
            name: name.to_owned(),
            inner,
            puts: AtomicUsize::new(0),
            notify: Arc::new(Notify::new()),
        }
    }

    async fn wait_for_puts(&self, target: usize, within: Duration) {
        let deadline = Instant::now() + within;
        while self.puts.load(Ordering::SeqCst) < target {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for {} puts on {}",
                target,
                self.name
            );
            let _ = tokio::time::timeout(rem, self.notify.notified()).await;
        }
    }
}

#[async_trait]
impl ObjectBackend for NotifyingBackend {
    fn name(&self) -> &str {
        &self.name
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let meta = self.inner.put(key, bytes, sha256).await?;
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
        Ok(meta)
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let meta = self.inner.put_file(key, path, size, sha256).await?;
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
        Ok(meta)
    }

    async fn put_conditional(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
        condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.inner
            .put_conditional(key, bytes, sha256, condition)
            .await
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        self.inner.get_range(key, offset, len).await
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        self.inner.get_all(key).await
    }

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        self.inner.verify_sha256(key, expected_sha256).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        self.inner.head(key).await
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        self.inner.delete(key).await
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_then_async_replicates_healthy_peer_without_dead_peer_hol_and_get_all_hedges() {
    let local_dir = tempfile::tempdir().unwrap();
    let peer_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();

    let local = Arc::new(LocalFsBackend::new(local_dir.path()).unwrap());
    let dead_peer = Arc::new(SlowDeadBackend {
        name: "dead-peer".to_owned(),
        delay: Duration::from_millis(600),
    });
    let healthy_peer = Arc::new(NotifyingBackend::new(
        "healthy-peer",
        Arc::new(LocalFsBackend::new(peer_dir.path()).unwrap()),
    ));
    let healthy_r2 = Arc::new(NotifyingBackend::new(
        "healthy-r2",
        Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()),
    ));

    let storage = DistributedStorage::new(
        Some(local),
        vec![
            PeerTarget {
                node_id: NodeId::from_public_key(b"dead-peer-node"),
                weight: 100,
                zone: "eu-west".to_owned(),
                backend: Arc::clone(&dead_peer) as Arc<dyn ObjectBackend>,
            },
            PeerTarget {
                node_id: NodeId::from_public_key(b"healthy-peer-node"),
                weight: 100,
                zone: "us-east".to_owned(),
                backend: Arc::clone(&healthy_peer) as Arc<dyn ObjectBackend>,
            },
        ],
        Some(Arc::clone(&healthy_r2) as Arc<dyn ObjectBackend>),
        None,
        PlacementPolicy {
            vps_replicas: 2,
            use_r2: true,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: Duration::from_millis(20),
            cache_max_bytes: 0,
        },
    );

    let key_bytes = ObjectKey::try_from("blocks/L2/b00/00000001.eblk").unwrap();
    let payload_bytes = b"parallel async replication bytes payload".repeat(32);
    let sha_bytes: [u8; 32] = Sha256::digest(&payload_bytes).into();

    let start = Instant::now();
    storage
        .put_immutable(&key_bytes, &payload_bytes, sha_bytes)
        .await
        .unwrap();
    healthy_peer
        .wait_for_puts(1, Duration::from_millis(300))
        .await;
    healthy_r2
        .wait_for_puts(1, Duration::from_millis(300))
        .await;
    assert!(
        start.elapsed() < Duration::from_millis(400),
        "healthy targets must not block behind dead peer retries ({:?})",
        start.elapsed()
    );
    assert_eq!(
        healthy_peer.get_all(&key_bytes).await.unwrap().0,
        payload_bytes
    );
    assert_eq!(
        healthy_r2.get_all(&key_bytes).await.unwrap().0,
        payload_bytes
    );

    let key_file = ObjectKey::try_from("files/packs/p0000000000000007.pack").unwrap();
    let src_file_path = local_dir.path().join("upload_src.bin");
    let file_bytes = b"parallel async file replication payload".repeat(64);
    fs::write(&src_file_path, &file_bytes).unwrap();
    let sha_file: [u8; 32] = Sha256::digest(&file_bytes).into();

    let start_file = Instant::now();
    storage
        .put_file_immutable(&key_file, &src_file_path, file_bytes.len() as u64, sha_file)
        .await
        .unwrap();
    healthy_peer
        .wait_for_puts(2, Duration::from_millis(300))
        .await;
    healthy_r2
        .wait_for_puts(2, Duration::from_millis(300))
        .await;
    assert!(
        start_file.elapsed() < Duration::from_millis(400),
        "healthy file targets must not block behind dead peer retries ({:?})",
        start_file.elapsed()
    );
    assert_eq!(healthy_peer.get_all(&key_file).await.unwrap().0, file_bytes);

    // Hedged get_all_verified fails over past dead primary peer to healthy R2 promptly.
    let hedged_reader = DistributedStorage::new(
        None,
        vec![PeerTarget {
            node_id: NodeId::from_public_key(b"dead-primary"),
            weight: 100,
            zone: "eu-west".to_owned(),
            backend: dead_peer as Arc<dyn ObjectBackend>,
        }],
        Some(healthy_r2 as Arc<dyn ObjectBackend>),
        None,
        PlacementPolicy {
            vps_replicas: 1,
            use_r2: true,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: Duration::from_millis(20),
            cache_max_bytes: 0,
        },
    );
    let hedge_start = Instant::now();
    let got = hedged_reader
        .get_all_verified(&key_file, sha_file)
        .await
        .unwrap();
    assert_eq!(got, file_bytes);
    assert!(
        hedge_start.elapsed() < Duration::from_millis(350),
        "get_all_verified should hedge past 600ms dead peer ({:?})",
        hedge_start.elapsed()
    );
}

#[derive(Default)]
struct KeepAliveR2State {
    objects: HashMap<String, (Vec<u8>, String)>,
    uploads: HashMap<String, (String, BTreeMap<u32, Vec<u8>>)>,
    next_upload_id: u64,
    complete_part_order: Vec<u32>,
}

struct KeepAliveMockR2Server {
    addr: SocketAddr,
    state: Arc<Mutex<KeepAliveR2State>>,
    tcp_accepts: Arc<AtomicUsize>,
    max_concurrent_parts: Arc<AtomicUsize>,
    close_after_response: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
}

impl KeepAliveMockR2Server {
    async fn start() -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(KeepAliveR2State::default()));
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let in_flight_parts = Arc::new(AtomicUsize::new(0));
        let max_concurrent_parts = Arc::new(AtomicUsize::new(0));
        let close_after_response = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let st_clone = Arc::clone(&state);
        let acc_clone = Arc::clone(&tcp_accepts);
        let inf_clone = Arc::clone(&in_flight_parts);
        let max_clone = Arc::clone(&max_concurrent_parts);
        let cls_clone = Arc::clone(&close_after_response);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    _ = stop_rx.changed() => break,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                acc_clone.fetch_add(1, Ordering::SeqCst);
                let st = Arc::clone(&st_clone);
                let inf = Arc::clone(&inf_clone);
                let max_c = Arc::clone(&max_clone);
                let cls = Arc::clone(&cls_clone);
                tokio::spawn(async move {
                    handle_keepalive_r2_conn(stream, st, inf, max_c, cls).await;
                });
            }
        });

        Self {
            addr,
            state,
            tcp_accepts,
            max_concurrent_parts,
            close_after_response,
            stop_tx,
        }
    }

    fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for KeepAliveMockR2Server {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

async fn handle_keepalive_r2_conn(
    mut stream: tokio::net::TcpStream,
    state: Arc<Mutex<KeepAliveR2State>>,
    in_flight_parts: Arc<AtomicUsize>,
    max_concurrent_parts: Arc<AtomicUsize>,
    close_after_response: Arc<AtomicBool>,
) {
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    loop {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let method = parts[0].to_owned();
        let target = parts[1].to_owned();

        let mut headers: HashMap<String, String> = HashMap::new();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) if line == "\r\n" || line == "\n" => break,
                Ok(_) => {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
            return;
        }

        let (path, query) = target
            .split_once('?')
            .map_or((target.as_str(), ""), |(p, q)| (p, q));

        if method == "PUT"
            && let Some((part_num, upload_id)) = parse_part_query(query)
        {
            let cur = in_flight_parts.fetch_add(1, Ordering::SeqCst) + 1;
            max_concurrent_parts.fetch_max(cur, Ordering::SeqCst);
            let delay_ms = if part_num == 1 { 80 } else { 20 };
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            in_flight_parts.fetch_sub(1, Ordering::SeqCst);

            let etag = format!("\"part-{part_num}\"");
            {
                let mut guard = state.lock();
                if let Some((_, parts_map)) = guard.uploads.get_mut(&upload_id) {
                    parts_map.insert(part_num, body);
                }
            }
            let resp = format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\n\r\n");
            if write_half.write_all(resp.as_bytes()).await.is_err()
                || write_half.flush().await.is_err()
            {
                return;
            }
            if close_after_response.load(Ordering::SeqCst) {
                return;
            }
            continue;
        }

        let response = dispatch_keepalive_r2(&method, path, query, body, &state);
        if write_half.write_all(&response).await.is_err() || write_half.flush().await.is_err() {
            return;
        }
        if close_after_response.load(Ordering::SeqCst) {
            return;
        }
    }
}

fn parse_part_query(query: &str) -> Option<(u32, String)> {
    let mut part_num = None;
    let mut upload_id = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "partNumber" => part_num = v.parse::<u32>().ok(),
                "uploadId" => upload_id = Some(v.to_owned()),
                _ => {}
            }
        }
    }
    Some((part_num?, upload_id?))
}

fn parse_complete_part_numbers(xml: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<PartNumber>") {
        let after = &rest[start + "<PartNumber>".len()..];
        let Some(end) = after.find("</PartNumber>") else {
            break;
        };
        if let Ok(num) = after[..end].trim().parse::<u32>() {
            out.push(num);
        }
        rest = &after[end + "</PartNumber>".len()..];
    }
    out
}

fn dispatch_keepalive_r2(
    method: &str,
    path: &str,
    query: &str,
    body: Vec<u8>,
    state: &Mutex<KeepAliveR2State>,
) -> Vec<u8> {
    let mut guard = state.lock();
    match method {
        "POST" if query == "uploads=" => {
            guard.next_upload_id += 1;
            let uid = format!("uid-{}", guard.next_upload_id);
            guard
                .uploads
                .insert(uid.clone(), (path.to_owned(), BTreeMap::new()));
            let xml = format!(
                "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{xml}",
                xml.len()
            )
            .into_bytes()
        }
        "POST" if query.starts_with("uploadId=") => {
            let uid = query.trim_start_matches("uploadId=");
            let xml_str = String::from_utf8_lossy(&body);
            let order = parse_complete_part_numbers(&xml_str);
            guard.complete_part_order.clone_from(&order);
            let Some((obj_path, mut parts_map)) = guard.uploads.remove(uid) else {
                return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
            };
            let mut combined = Vec::new();
            for num in &order {
                if let Some(chunk) = parts_map.remove(num) {
                    combined.extend_from_slice(&chunk);
                }
            }
            let etag = format!("\"mp-{}\"", order.len());
            guard.objects.insert(obj_path, (combined, etag.clone()));
            format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\n\r\n").into_bytes()
        }
        "PUT" => {
            let etag = format!("\"len-{}\"", body.len());
            guard.objects.insert(path.to_owned(), (body, etag.clone()));
            format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\n\r\n").into_bytes()
        }
        "GET" => {
            let Some((data, etag)) = guard.objects.get(path) else {
                return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
            };
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
                data.len()
            )
            .into_bytes();
            out.extend_from_slice(data);
            out
        }
        "HEAD" => {
            let Some((data, etag)) = guard.objects.get(path) else {
                return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
            };
            format!(
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
                data.len()
            )
            .into_bytes()
        }
        "DELETE" => {
            if let Some(uid) = query.strip_prefix("uploadId=") {
                guard.uploads.remove(uid);
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if guard.objects.remove(path).is_some() {
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        }
        _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec(),
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_keep_alive_pool_reuse_retry_on_closed_socket_multipart_and_pooled_verify() {
    let dir = tempfile::tempdir().unwrap();
    let server = KeepAliveMockR2Server::start().await;
    let r2 = CloudflareR2Backend::new(R2Config::new(
        server.endpoint(),
        "enola-r2-pool",
        "AKIAPOOLTEST",
        "SECRETPOOLTEST",
    ))
    .unwrap();

    // 1. Keep-alive pool reuse across put_file (single), verify_sha256, get_all.
    let small_path = dir.path().join("small.bin");
    let small_data = b"pooled-r2-single-put-payload-".repeat(2_048);
    let small_sha: [u8; 32] = Sha256::digest(&small_data).into();
    fs::write(&small_path, &small_data).unwrap();
    let k1 = ObjectKey::try_from("blocks/L2/b01/00000001.eblk").unwrap();
    let k2 = ObjectKey::try_from("blocks/L2/b01/00000002.eblk").unwrap();

    r2.put_file(&k1, &small_path, small_data.len() as u64, small_sha)
        .await
        .unwrap();
    assert_eq!(
        r2.verify_sha256(&k1, small_sha).await.unwrap(),
        small_data.len() as u64
    );
    assert_eq!(r2.get_all(&k1).await.unwrap().0, small_data);
    r2.put_file(&k2, &small_path, small_data.len() as u64, small_sha)
        .await
        .unwrap();
    assert_eq!(
        r2.verify_sha256(&k2, small_sha).await.unwrap(),
        small_data.len() as u64
    );
    assert_eq!(
        server.tcp_accepts.load(Ordering::SeqCst),
        1,
        "put_file_single, verify_sha256, and get_all should all reuse 1 pooled keep-alive socket"
    );

    // 2. Transparent 1-shot retry when pooled socket is closed silently after response.
    server.close_after_response.store(true, Ordering::SeqCst);
    let k3 = ObjectKey::try_from("blocks/L2/b01/00000003.eblk").unwrap();
    r2.put_file(&k3, &small_path, small_data.len() as u64, small_sha)
        .await
        .unwrap();
    // Server closed socket #1 right after sending 200 OK; next put_file retries on fresh socket.
    r2.put_file(&k3, &small_path, small_data.len() as u64, small_sha)
        .await
        .unwrap();
    // Server closed socket #2 right after sending 200 OK; verify_sha256 retries on fresh socket.
    server.close_after_response.store(false, Ordering::SeqCst);
    assert_eq!(
        r2.verify_sha256(&k3, small_sha).await.unwrap(),
        small_data.len() as u64
    );
    assert!(server.tcp_accepts.load(Ordering::SeqCst) >= 3);

    // 3. 6-way concurrent multipart upload (97 MiB = 7 parts) + sorted part order + pooled verify.
    let mp_size: usize = 97 << 20;
    let mp_path = dir.path().join("multipart_97m.bin");
    let mut mp_hasher = Sha256::new();
    {
        let mut f = fs::File::create(&mp_path).unwrap();
        let mut chunk = vec![0u8; 1 << 20];
        let last = chunk.len() - 1;
        for mib in 0..97u8 {
            chunk.fill(mib.wrapping_mul(37).wrapping_add(11));
            chunk[0] = mib;
            chunk[last] = !mib;
            f.write_all(&chunk).unwrap();
            mp_hasher.update(&chunk);
        }
        f.flush().unwrap();
    }
    let mp_sha: [u8; 32] = mp_hasher.finalize().into();
    let mp_key = ObjectKey::try_from("blocks/L3/b00/00000099.eblk").unwrap();

    let meta = r2
        .put_file(&mp_key, &mp_path, mp_size as u64, mp_sha)
        .await
        .unwrap();
    assert_eq!(meta.size, mp_size as u64);

    let peak_parts = server.max_concurrent_parts.load(Ordering::SeqCst);
    assert!(
        (2..=6).contains(&peak_parts),
        "expected concurrent multipart uploads in 2..=6, observed peak {peak_parts}"
    );
    assert_eq!(
        server.state.lock().complete_part_order,
        vec![1, 2, 3, 4, 5, 6, 7],
        "CompleteMultipartUpload XML must list parts strictly ascending even when part 1 finishes last"
    );

    let accepts_before_verify = server.tcp_accepts.load(Ordering::SeqCst);
    assert_eq!(
        r2.verify_sha256(&mp_key, mp_sha).await.unwrap(),
        mp_size as u64
    );
    assert_eq!(
        server.tcp_accepts.load(Ordering::SeqCst),
        accepts_before_verify,
        "verify_sha256 should reuse a pooled keep-alive connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_node_pipelined_multichunk_range_all_and_verify_sha256() {
    let peer_dir = tempfile::tempdir().unwrap();
    let hub_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let peer = start_storage_peer(peer_dir.path(), hub_pub).await;

    let peer_backend = Arc::new(PeerNodeBackend::new(PeerNodeConfig {
        name: "vps-pipeline".to_owned(),
        node_id: peer.pub_key.node_id(),
        addr: peer.addr,
        server_key: peer.pub_key,
        secret: Arc::clone(&hub_secret),
        timeout: Duration::from_secs(15),
    }));

    // 13 MiB + 12345 bytes (> 3 chunks of 4 MiB) with position-varying bytes.
    let total_len: usize = (13 << 20) + 12_345;
    let mut blob = vec![0u8; total_len];
    for (idx, byte) in blob.iter_mut().enumerate() {
        *byte = u8::try_from(((idx.wrapping_mul(131)) ^ (idx >> 9) ^ (idx >> 17)) & 0xff).unwrap();
    }
    let blob_sha: [u8; 32] = Sha256::digest(&blob).into();
    let key = ObjectKey::try_from("files/packs/p0000000000000013.pack").unwrap();

    peer_backend.put(&key, &blob, blob_sha).await.unwrap();

    // Full multi-chunk get_range.
    let full_range = peer_backend
        .get_range(&key, 0, u32::try_from(total_len).unwrap())
        .await
        .unwrap();
    assert_eq!(full_range, blob);

    // Mid-object multi-chunk get_range spanning 3 chunks.
    let mid_off: usize = 1_500_000;
    let mid_len: usize = 9 << 20;
    let mid_range = peer_backend
        .get_range(&key, mid_off as u64, u32::try_from(mid_len).unwrap())
        .await
        .unwrap();
    assert_eq!(mid_range, blob[mid_off..mid_off + mid_len]);

    // Multi-chunk get_range extending well past EOF truncates cleanly at exact object end.
    let past_eof = peer_backend
        .get_range(&key, 0, u32::try_from(total_len + (8 << 20)).unwrap())
        .await
        .unwrap();
    assert_eq!(past_eof, blob);

    // Pipelined get_all matches byte-for-byte.
    let (all_bytes, _) = peer_backend.get_all(&key).await.unwrap();
    assert_eq!(all_bytes, blob);

    // Pipelined verify_sha256 matches exact digest and rejects wrong digest.
    assert_eq!(
        peer_backend.verify_sha256(&key, blob_sha).await.unwrap(),
        total_len as u64
    );
    let mut bad_sha = blob_sha;
    bad_sha[0] ^= 0xff;
    assert!(matches!(
        peer_backend.verify_sha256(&key, bad_sha).await,
        Err(ObjectBackendError::ChecksumMismatch)
    ));

    // Concurrent readers exercise lock-free ArcSwapOption fast path simultaneously.
    let mut tasks = JoinSet::new();
    for worker in 0..8usize {
        let backend = Arc::clone(&peer_backend);
        let k = key.clone();
        let off = worker * (1 << 20) + 123;
        let len = 65_536usize;
        let expected = blob[off..off + len].to_vec();
        tasks.spawn(async move {
            let got = backend
                .get_range(&k, off as u64, u32::try_from(len).unwrap())
                .await
                .unwrap();
            assert_eq!(got, expected);
        });
    }
    while let Some(res) = tasks.join_next().await {
        res.unwrap();
    }

    peer.bus.stop().await;
    peer.kernel.stop().await.unwrap();
}
