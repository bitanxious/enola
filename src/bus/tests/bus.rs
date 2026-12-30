#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bus::{
    BusClient, BusServer, ClientError, FLAG_ZSTD, HelloOptions, Message, NodePublicKey, NodeSecret,
    ObjectError, ObjectHandler, PeerPolicy, PeerRole, QueryReplyEncoder, RelayEndpoint,
    RelayReceiverConfig, RelaySender, RelaySenderConfig, SpoolTracker, TransportError,
    TrustedPeers,
};
use kernel::{
    Activity, Capabilities, Config, DedupKey, Draft, Extracted, FileHash, Files, HandleOutcome,
    IngressLane, InstanceName, Interest, JournalReader, JournalWriter, Kernel, KernelHandle, Key,
    Kind, KindVersion, Manifest, MediaHint, MemoryFiles, MemoryJournal, MemoryState, NodeId,
    Origin, Payload, Query, Registry, ReplayOrder, Sequence, Shape, StartPosition, Stream,
    Timestamp,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const POST_KINDS: &[KindVersion] = &[KindVersion::static_new("post", 1)];
const ECHO_COMMANDS: &[Cow<'static, str>] = &[Cow::Borrowed("echo")];

struct FileRefShape;

impl Shape for FileRefShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("post", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let Some(hex) = text.strip_prefix("file:") else {
            return;
        };
        if hex.len() != 64 {
            return;
        }
        let mut bytes = [0u8; 32];
        for (slot, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let Ok(part) = std::str::from_utf8(pair) else {
                return;
            };
            let Ok(byte) = u8::from_str_radix(part, 16) else {
                return;
            };
            *slot = byte;
        }
        out.file_hashes.push(FileHash::from(bytes));
    }
}

#[derive(Default)]
struct MemoryObjects {
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

#[async_trait]
impl ObjectHandler for MemoryObjects {
    async fn put(
        &self,
        key: String,
        total_size: u64,
        sha256: [u8; 32],
        mut chunks: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), ObjectError> {
        let mut data = Vec::new();
        while let Some(chunk) = chunks.recv().await {
            data.extend_from_slice(&chunk);
        }
        if data.len() as u64 != total_size {
            return Err(ObjectError::Failed("size mismatch".to_owned()));
        }
        let actual: [u8; 32] = Sha256::digest(&data).into();
        if actual != sha256 {
            return Err(ObjectError::ChecksumMismatch);
        }
        self.blobs.lock().insert(key, data);
        Ok(())
    }

    async fn get_range(&self, key: &str, offset: u64, len: u32) -> Result<Vec<u8>, ObjectError> {
        let blobs = self.blobs.lock();
        let data = blobs
            .get(key)
            .ok_or_else(|| ObjectError::NotFound(key.to_owned()))?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start > data.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len as usize).min(data.len());
        Ok(data[start..end].to_vec())
    }

    async fn head(&self, key: &str) -> Result<Option<u64>, ObjectError> {
        Ok(self.blobs.lock().get(key).map(|data| data.len() as u64))
    }

    async fn delete(&self, key: &str) -> Result<bool, ObjectError> {
        Ok(self.blobs.lock().remove(key).is_some())
    }
}

struct TestNode {
    handle: KernelHandle,
    journal: Arc<MemoryJournal>,
    files: Arc<MemoryFiles>,
}

fn start_node(node_id: NodeId, registry: Registry, modules: &str) -> TestNode {
    let config: Config = format!(
        "[kernel]\nflushMs = 10\nrestartMinMs = 15\nrestartMaxMs = 60\nshutdownMs = 1000\n{modules}"
    )
    .parse()
    .unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let files = Arc::new(MemoryFiles::default());
    let kernel = Kernel::new(
        node_id,
        registry,
        config,
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::clone(&files) as Arc<dyn Files>,
    )
    .unwrap();
    TestNode {
        handle: kernel.start(),
        journal,
        files,
    }
}

fn trust_one(key: NodePublicKey, role: PeerRole, capabilities: Capabilities) -> TrustedPeers {
    Arc::new(RwLock::new(HashMap::from([(
        key,
        PeerPolicy {
            public_key: key,
            role,
            capabilities,
        },
    )])))
}

fn localhost_any() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn post_draft(text: &str, ingested_at: Option<i64>, parent: Option<Origin>) -> Draft {
    Draft {
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from("room").unwrap(),
        key: Some(Key::try_from("k1").unwrap()),
        at: Timestamp::from_millis(1_700_000_000_000),
        ingested_at: ingested_at.map(Timestamp::from_millis),
        origin: None,
        parent,
        dedup_key: None,
        payload: Payload::from(text.as_bytes()),
    }
}

#[tokio::test]
async fn unix_dynamic_module_emits_answers_commands_subscribes_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("enola.sock");
    let hub_node = NodeSecret::generate().unwrap().node_id().unwrap();
    let hub = start_node(hub_node, Registry::default(), "");
    let (bus_handle, _) = BusServer::new(
        hub.handle.client(),
        Arc::default(),
        RelayReceiverConfig::default(),
    )
    .start(Some(&sock), None)
    .await
    .unwrap();

    let manifest = Manifest::static_new(
        "ext_mod",
        "1.0.0",
        Capabilities::EMIT
            .union(Capabilities::COMMANDS)
            .union(Capabilities::READ_JOURNAL),
        POST_KINDS,
        ECHO_COMMANDS,
    );
    let mod_client = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"ext-client"),
            role: PeerRole::Module,
            instance: Some(InstanceName::try_from("ext_mod").unwrap()),
            manifest: Some(manifest),
        },
    )
    .await
    .unwrap();
    assert_eq!(mod_client.server_node_id(), hub_node);

    let _cmd_task = mod_client
        .spawn_command_handler(|cmd, payload| {
            let text = std::str::from_utf8(payload.as_ref()).unwrap_or("");
            Ok(Payload::from(format!("{cmd}:{text}").into_bytes()))
        })
        .unwrap();

    let mut sub = mod_client
        .subscribe(
            Interest::default(),
            StartPosition::Earliest,
            ReplayOrder::StrictSequence,
        )
        .await
        .unwrap();
    let parent = Origin {
        node: NodeId::from_public_key(b"upstream"),
        sequence: Sequence::new(NonZeroU64::new(9).unwrap()),
    };
    let seq = mod_client
        .emit(
            IngressLane::Live,
            vec![post_draft("derived", Some(1_700_000_002_000), Some(parent))],
            true,
        )
        .await
        .unwrap();
    assert_eq!(seq, Some(Sequence::FIRST));

    let batch = timeout(Duration::from_secs(2), sub.next_batch())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(batch.events[0].event.parent, Some(parent));
    assert_eq!(
        batch.events[0].event.ingested_at,
        Timestamp::from_millis(1_700_000_002_000)
    );
    sub.ack(HandleOutcome::Ack, true).await.unwrap();

    verify_admin_rpc(&sock, parent).await;

    mod_client.close();
    drop(mod_client);
    let ext_name = InstanceName::try_from("ext_mod").unwrap();
    timeout(Duration::from_secs(2), async {
        while hub.handle.status().modules[&ext_name].activity != Activity::Disconnected {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

async fn verify_admin_rpc(sock: &std::path::Path, parent: Origin) {
    let admin = BusClient::connect_unix(
        sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"admin"),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();
    let reply = admin
        .command("ext_mod", "echo", Payload::from(b"hi".as_slice()))
        .await
        .unwrap();
    assert_eq!(reply.as_ref(), b"echo:hi");
    assert_eq!(
        admin.status().await.unwrap().writer.last_ingest_lag_ms,
        Some(2_000)
    );
    let found = admin
        .query(Query {
            parent: Some(parent),
            ..Query::default()
        })
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    admin.close();
}

#[tokio::test]
async fn mtls_enforces_pinned_keys_and_least_privilege_edge_isolation() {
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = NodeSecret::generate().unwrap();
    let rogue_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let hub = start_node(hub_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus_handle, addr) = BusServer::new(
        hub.handle.client(),
        Arc::clone(&trusted),
        RelayReceiverConfig::default(),
    )
    .start(None, Some((localhost_any(), &hub_secret)))
    .await
    .unwrap();
    let addr = addr.unwrap();

    let rogue_hello = HelloOptions {
        node_id: rogue_secret.node_id().unwrap(),
        role: PeerRole::Admin,
        instance: None,
        manifest: None,
    };
    assert!(
        BusClient::connect_mtls(addr, &rogue_secret, hub_pub, rogue_hello)
            .await
            .is_err()
    );

    let edge_hello = HelloOptions {
        node_id: edge_pub.node_id(),
        role: PeerRole::Admin,
        instance: None,
        manifest: None,
    };
    assert!(
        BusClient::connect_mtls(
            addr,
            &edge_secret,
            rogue_secret.public_key().unwrap(),
            edge_hello.clone(),
        )
        .await
        .is_err()
    );

    let edge = BusClient::connect_mtls(addr, &edge_secret, hub_pub, edge_hello.clone())
        .await
        .unwrap();
    assert_eq!(edge.granted(), PeerRole::RelayEdge.default_capabilities());
    assert!(matches!(
        edge.status().await,
        Err(ClientError::Remote { code: 403, .. })
    ));
    assert!(matches!(
        edge.query(Query::default()).await,
        Err(ClientError::Remote { code: 403, .. })
    ));
    assert!(matches!(
        edge.command("x", "y", Payload::default()).await,
        Err(ClientError::Remote { code: 403, .. })
    ));
    assert!(matches!(
        edge.get_file_bytes(FileHash::of(b"secret")).await,
        Err(ClientError::Remote { code: 403, .. })
    ));
    assert!(
        edge.put_file_bytes(b"hello-media".to_vec(), MediaHint::Raw)
            .await
            .unwrap()
            .is_new
    );

    trusted.write().remove(&edge_pub);
    assert!(
        BusClient::connect_mtls(addr, &edge_secret, hub_pub, edge_hello)
            .await
            .is_err()
    );

    edge.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn end_to_end_mtls_relay_transfers_media_and_deduplicates() {
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let mut hub_registry = Registry::default();
    hub_registry.register_shape(FileRefShape);
    let hub = start_node(hub_pub.node_id(), hub_registry, "");
    let edge_beta_secret = NodeSecret::generate().unwrap();
    let edge_beta_pub = edge_beta_secret.public_key().unwrap();
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    trusted.write().insert(
        edge_beta_pub,
        PeerPolicy {
            public_key: edge_beta_pub,
            role: PeerRole::RelayEdge,
            capabilities: PeerRole::RelayEdge.default_capabilities(),
        },
    );
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(None, Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let spool = Arc::new(SpoolTracker::new(vec!["relay_hub".to_owned()]));
    let spool_c = Arc::clone(&spool);
    let edge_secret_c = Arc::clone(&edge_secret);
    let mut edge_registry = Registry::default();
    edge_registry.register_shape(FileRefShape);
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
                    shapes: vec![Arc::new(FileRefShape)],
                    max_bandwidth_bps: Some(50 * 1024 * 1024),
                    spool: Some(Arc::clone(&spool_c)),
                    start_position: StartPosition::Earliest,
                })))
            },
        )
        .unwrap();

    let edge = start_node(edge_pub.node_id(), edge_registry, "[modules.relay_hub]\n");
    let media_bytes = vec![0xab; 131_072];
    let saved = edge
        .files
        .put_bytes(&media_bytes, MediaHint::Photo)
        .unwrap();
    let source = edge
        .handle
        .client()
        .register_dynamic(
            InstanceName::try_from("collector").unwrap(),
            &Manifest::static_new("collector", "1.0.0", Capabilities::EMIT, POST_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();
    let mut raw = post_draft(
        &format!("file:{}", saved.hash),
        Some(1_700_000_003_000),
        None,
    );
    raw.dedup_key = Some(DedupKey::of(b"shared-post"));
    let edge_seq = source.context().emit_stored(raw).await.unwrap();

    timeout(Duration::from_secs(3), async {
        while spool.min_acked() < Some(edge_seq) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(
        hub.files.get_bytes(&saved.hash).unwrap().unwrap().bytes,
        media_bytes
    );
    let hub_events = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(16).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(hub_events.len(), 1);
    assert_eq!(
        hub_events[0].event.origin,
        Some(Origin {
            node: edge_pub.node_id(),
            sequence: edge_seq,
        })
    );
    assert_eq!(
        hub_events[0].event.ingested_at,
        Timestamp::from_millis(1_700_000_003_000)
    );

    verify_relay_guards(
        addr,
        &edge_secret,
        &edge_beta_secret,
        hub_pub,
        &hub_events[0].event,
    )
    .await;

    drop(source);
    edge.handle.stop().await.unwrap();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

async fn verify_relay_guards(
    addr: SocketAddr,
    edge_secret: &NodeSecret,
    edge_beta_secret: &NodeSecret,
    hub_pub: NodePublicKey,
    event: &kernel::Event,
) {
    let edge_node = edge_secret.node_id().unwrap();
    let edge_beta_node = edge_beta_secret.node_id().unwrap();
    let direct = BusClient::connect_mtls(
        addr,
        edge_secret,
        hub_pub,
        HelloOptions {
            node_id: edge_node,
            role: PeerRole::RelayEdge,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let retry = direct
        .send_relay_batch(vec![edge_node], IngressLane::Live, vec![event.clone()])
        .await
        .unwrap();
    assert_eq!((retry.accepted, retry.deduplicated), (0, 1));

    let mut other_edge = event.clone();
    other_edge.origin = Some(Origin {
        node: edge_beta_node,
        sequence: Sequence::FIRST,
    });
    assert!(matches!(
        direct
            .send_relay_batch(
                vec![edge_beta_node],
                IngressLane::Live,
                vec![other_edge.clone()],
            )
            .await,
        Err(ClientError::Remote { code: 403, .. })
    ));

    let beta = BusClient::connect_mtls(
        addr,
        edge_beta_secret,
        hub_pub,
        HelloOptions {
            node_id: edge_beta_node,
            role: PeerRole::RelayEdge,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();
    let semantic = beta
        .send_relay_batch(vec![edge_beta_node], IngressLane::Live, vec![other_edge])
        .await
        .unwrap();
    assert_eq!((semantic.accepted, semantic.deduplicated), (0, 1));
    beta.close();

    let mut dangling = event.clone();
    dangling.origin = Some(Origin {
        node: edge_node,
        sequence: Sequence::new(NonZeroU64::new(99).unwrap()),
    });
    dangling.dedup_key = None;
    dangling.payload = Payload::from(format!("file:{}", FileHash::of(b"missing")).into_bytes());
    assert!(matches!(
        direct
            .send_relay_batch(vec![edge_node], IngressLane::Live, vec![dangling])
            .await,
        Err(ClientError::Remote { code: 422, .. })
    ));

    assert!(matches!(
        direct
            .send_relay_batch(
                vec![hub_pub.node_id()],
                IngressLane::Live,
                vec![event.clone()]
            )
            .await,
        Err(ClientError::Remote { code: 422, .. })
    ));
    direct.close();
}

#[tokio::test]
async fn relay_sender_fails_over_to_standby_hub() {
    let standby_secret = NodeSecret::generate().unwrap();
    let edge_secret = Arc::new(NodeSecret::generate().unwrap());
    let standby_pub = standby_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let standby = start_node(standby_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus_handle, standby_addr) = BusServer::new(
        standby.handle.client(),
        trusted,
        RelayReceiverConfig::default(),
    )
    .start(None, Some((localhost_any(), &standby_secret)))
    .await
    .unwrap();
    let standby_addr = standby_addr.unwrap();

    let dead_listener = tokio::net::TcpListener::bind(localhost_any())
        .await
        .unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let spool = Arc::new(SpoolTracker::new(vec!["relay".to_owned()]));
    let spool_c = Arc::clone(&spool);
    let edge_secret_c = Arc::clone(&edge_secret);
    let mut edge_registry = Registry::default();
    edge_registry
        .subscriber(
            Manifest::static_new("relay", "1.0.0", Capabilities::READ_FILES, &[], &[]),
            move |_| {
                Ok(Box::new(RelaySender::new(RelaySenderConfig {
                    name: "relay".to_owned(),
                    endpoints: vec![
                        RelayEndpoint::Mtls {
                            addr: dead_addr,
                            server_key: standby_pub,
                        },
                        RelayEndpoint::Mtls {
                            addr: standby_addr,
                            server_key: standby_pub,
                        },
                    ],
                    secret: Arc::clone(&edge_secret_c),
                    shapes: Vec::new(),
                    max_bandwidth_bps: None,
                    spool: Some(Arc::clone(&spool_c)),
                    start_position: StartPosition::Earliest,
                })))
            },
        )
        .unwrap();

    let edge = start_node(edge_pub.node_id(), edge_registry, "[modules.relay]\n");
    let src = edge
        .handle
        .client()
        .register_dynamic(
            InstanceName::try_from("src").unwrap(),
            &Manifest::static_new("src", "1.0.0", Capabilities::EMIT, POST_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();
    let seq = src
        .context()
        .emit_stored(post_draft("failover-ok", None, None))
        .await
        .unwrap();
    timeout(Duration::from_secs(3), async {
        while spool.min_acked() < Some(seq) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let delivered = standby
        .journal
        .read_after(
            None,
            NonZeroUsize::new(8).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].event.payload.as_ref(), b"failover-ok");

    drop(src);
    edge.handle.stop().await.unwrap();
    bus_handle.stop().await;
    standby.handle.stop().await.unwrap();
}

#[tokio::test]
async fn storage_peer_serves_object_ranges_over_mtls() {
    let peer_secret = NodeSecret::generate().unwrap();
    let hub_secret = NodeSecret::generate().unwrap();
    let peer_pub = peer_secret.public_key().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();

    let storage_node = start_node(peer_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(hub_pub, PeerRole::StoragePeer, Capabilities::NONE);
    let (bus_handle, addr) = BusServer::new(
        storage_node.handle.client(),
        trusted,
        RelayReceiverConfig::default(),
    )
    .with_object_handler(Arc::new(MemoryObjects::default()))
    .start(None, Some((localhost_any(), &peer_secret)))
    .await
    .unwrap();
    let addr = addr.unwrap();

    let client = BusClient::connect_mtls(
        addr,
        &hub_secret,
        peer_pub,
        HelloOptions {
            node_id: hub_pub.node_id(),
            role: PeerRole::StoragePeer,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let blob = b"0123456789abcdef";
    let sha: [u8; 32] = Sha256::digest(blob).into();
    client.object_put("seg/0001.eblk", blob, sha).await.unwrap();
    assert_eq!(client.object_head("seg/0001.eblk").await.unwrap(), Some(16));
    assert_eq!(
        client
            .object_get_range("seg/0001.eblk", 10, 6)
            .await
            .unwrap(),
        b"abcdef"
    );
    assert!(client.object_delete("seg/0001.eblk").await.unwrap());
    assert_eq!(client.object_head("seg/0001.eblk").await.unwrap(), None);

    client.close();
    bus_handle.stop().await;
    storage_node.handle.stop().await.unwrap();
}

#[tokio::test]
async fn pipelined_relay_stream_delivers_in_order_and_deduplicates_retries() {
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let hub = start_node(hub_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(None, Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let client = BusClient::connect_mtls(
        addr,
        &edge_secret,
        hub_pub,
        HelloOptions {
            node_id: edge_pub.node_id(),
            role: PeerRole::RelayEdge,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let mut stream = client.open_relay_stream();
    let mut seq_num = 1u64;
    let mut first_batch = Vec::new();
    for batch_idx in 0..8usize {
        let mut events = Vec::with_capacity(16);
        for item in 0..16u64 {
            let mut ev = kernel::Event {
                source: InstanceName::try_from("collector").unwrap(),
                kind: Kind::try_from("post").unwrap(),
                version: 1,
                stream: Stream::try_from("pipe").unwrap(),
                key: Some(Key::try_from(format!("p-{batch_idx}-{item}").as_str()).unwrap()),
                at: Timestamp::from_millis(1_700_000_000_000 + seq_num.cast_signed()),
                ingested_at: Timestamp::from_millis(1_700_000_000_100 + seq_num.cast_signed()),
                origin: Some(Origin {
                    node: edge_pub.node_id(),
                    sequence: Sequence::new(NonZeroU64::new(seq_num).unwrap()),
                }),
                parent: None,
                dedup_key: Some(DedupKey::of(format!("pipe-{seq_num}").as_bytes())),
                payload: Payload::from(b"pipelined relay frame".as_slice()),
            };
            if batch_idx == 0 && item == 0 {
                ev.parent = None;
            }
            events.push(ev);
            seq_num += 1;
        }
        if batch_idx == 0 {
            first_batch = events.clone();
        }
        stream
            .send_batch(&[edge_pub.node_id()], IngressLane::Live, &events, false)
            .await
            .unwrap();
    }
    stream
        .send_batch(&[edge_pub.node_id()], IngressLane::Live, &first_batch, true)
        .await
        .unwrap();

    for batch_idx in 0..8usize {
        let ack = stream.recv_ack().await.unwrap();
        assert_eq!((ack.accepted, ack.deduplicated), (16, 0));
        let expected_hwm = ((batch_idx + 1) * 16) as u64;
        assert_eq!(
            ack.high_water,
            vec![(
                edge_pub.node_id(),
                Sequence::new(NonZeroU64::new(expected_hwm).unwrap()),
            )]
        );
    }
    let dup_ack = stream.recv_ack().await.unwrap();
    assert_eq!((dup_ack.accepted, dup_ack.deduplicated), (0, 16));

    let stored = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(256).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(stored.len(), 128);

    client.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
async fn slowloris_live_revocation_client_drop_and_key_permissions() {
    let hub_secret = NodeSecret::generate().unwrap();
    let admin_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let admin_pub = admin_secret.public_key().unwrap();

    let hub = start_node(hub_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(admin_pub, PeerRole::Admin, Capabilities::ALL);
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(None, Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let mut slow_sockets = Vec::new();
    for _ in 0..4 {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow_sockets.push(tcp);
    }

    let client = timeout(
        Duration::from_secs(2),
        BusClient::connect_mtls(
            addr,
            &admin_secret,
            hub_pub,
            HelloOptions {
                node_id: admin_pub.node_id(),
                role: PeerRole::Admin,
                instance: None,
                manifest: None,
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(client.status().await.unwrap().node_id, hub_pub.node_id());
    assert_eq!(bus_handle.active_remote_sessions(), 1);

    drop(client);
    timeout(Duration::from_secs(2), async {
        while bus_handle.active_remote_sessions() > 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let client2 = BusClient::connect_mtls(
        addr,
        &admin_secret,
        hub_pub,
        HelloOptions {
            node_id: admin_pub.node_id(),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(bus_handle.active_remote_sessions(), 1);
    bus_handle.revoke_peer(&admin_pub);
    timeout(Duration::from_secs(2), async {
        while bus_handle.active_remote_sessions() > 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(client2.status().await.is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("loose.key");
        let _ = NodeSecret::load_or_create(&key_path).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(NodeSecret::load(&key_path).is_err());
    }

    drop(slow_sockets);
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn emit_as_multi_frame_query_streams_latest_find_and_streaming_file_get() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("enola.sock");
    let hub_id = NodeId::from_public_key(b"hub-g2");
    let hub = start_node(hub_id, Registry::default(), "");
    let (bus_handle, _) = BusServer::new(
        hub.handle.client(),
        Arc::default(),
        RelayReceiverConfig::default(),
    )
    .start(Some(&sock), None)
    .await
    .unwrap();

    let c1 = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"admin-1"),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();
    let c2 = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"admin-2"),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let src = InstanceName::try_from("friend").unwrap();
    let mut spoofed = post_draft("first", Some(1_000), None);
    spoofed.key = Some(Key::try_from("k1").unwrap());
    spoofed.origin = Some(Origin {
        node: NodeId::from_public_key(b"attacker"),
        sequence: Sequence::new(NonZeroU64::new(999).unwrap()),
    });

    let mut second = post_draft("second", None, None);
    second.key = Some(Key::try_from("k2").unwrap());
    second.at = Timestamp::from_millis(1_700_000_005_000);

    let (r1, r2) = tokio::join!(
        c1.emit_as(src.clone(), IngressLane::Live, vec![spoofed], true),
        c2.emit_as(src.clone(), IngressLane::Backfill, vec![second], true),
    );
    assert!(r1.unwrap().is_some());
    assert!(r2.unwrap().is_some());

    let streams = c1.streams().await.unwrap();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].source, src);
    assert_eq!(streams[0].stream.as_ref(), "room");

    let found_k1 = c1
        .find(streams[0].clone(), Key::try_from("k1").unwrap())
        .await
        .unwrap();
    assert_eq!(found_k1.len(), 1);
    assert_eq!(found_k1[0].event.origin.unwrap().node, hub_id);
    assert!(found_k1[0].event.ingested_at.as_millis() > 1_000_000_000_000);

    let latest_1 = c1.latest(streams[0].clone(), None, 1).await.unwrap();
    assert_eq!(latest_1.len(), 1);
    assert_eq!(latest_1[0].event.payload.as_ref(), b"second");

    let mut big_drafts = Vec::new();
    for idx in 0..5u32 {
        let mut blob = vec![0u8; 2 << 20];
        for (pos, byte) in blob.iter_mut().enumerate() {
            let mixed = (pos.wrapping_mul(31) ^ (idx as usize).wrapping_mul(97)) & 0xff;
            *byte = u8::try_from(mixed).unwrap();
        }
        big_drafts.push(Draft {
            kind: Kind::try_from("blob").unwrap(),
            version: 1,
            stream: Stream::try_from("large").unwrap(),
            key: Some(Key::try_from(format!("b-{idx}").as_str()).unwrap()),
            at: Timestamp::from_millis(1_700_000_010_000 + i64::from(idx)),
            ingested_at: None,
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(blob),
        });
    }
    for draft in big_drafts {
        c1.emit_as(src.clone(), IngressLane::Backfill, vec![draft], true)
            .await
            .unwrap();
    }
    let big_rows = c1
        .query(Query {
            source: Some(src.clone()),
            kind: Some(Kind::try_from("blob").unwrap()),
            ..Query::default()
        })
        .await
        .unwrap();
    assert_eq!(big_rows.len(), 5);
    assert_eq!(big_rows[4].event.payload.len(), 2 << 20);

    let file_data = vec![0x5au8; 512 << 10];
    let saved = c1
        .put_file_bytes(file_data.clone(), MediaHint::Raw)
        .await
        .unwrap();
    let head = c1.file_head(saved.hash).await.unwrap().unwrap();
    assert_eq!(head.raw_size, file_data.len() as u64);
    assert!(
        c1.file_head(FileHash::of(b"missing"))
            .await
            .unwrap()
            .is_none()
    );

    let (meta, downloaded) = c1
        .get_file_to_writer(saved.hash, Vec::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta.hash, saved.hash);
    assert_eq!(downloaded, file_data);

    c1.close();
    c2.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

struct CountingNonMediaShape {
    calls: Arc<AtomicUsize>,
}

impl Shape for CountingNonMediaShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("post", 1)
    }

    fn has_file_hash_fields(&self) -> bool {
        false
    }

    fn extract(&self, _payload: &[u8], _out: &mut Extracted) {
        self.calls.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn unix_skips_zstd_mtls_compresses_and_vectored_burst_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("enola-unix.sock");
    let hub_secret = NodeSecret::generate().unwrap();
    let admin_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let admin_pub = admin_secret.public_key().unwrap();

    let hub = start_node(hub_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(admin_pub, PeerRole::Admin, Capabilities::ALL);
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(Some(&sock), Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let unix_client = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"unix-admin"),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();
    assert!(!unix_client.compress_frames());

    let mtls_client = BusClient::connect_mtls(
        addr,
        &admin_secret,
        hub_pub,
        HelloOptions {
            node_id: admin_pub.node_id(),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();
    assert!(mtls_client.compress_frames());

    let src = InstanceName::try_from("burst").unwrap();
    let repeated = "compressible vectored burst payload ".repeat(64);

    let mut tasks = tokio::task::JoinSet::new();
    for idx in 0..48u32 {
        let client = if idx % 2 == 0 {
            unix_client.clone()
        } else {
            mtls_client.clone()
        };
        let src_c = src.clone();
        let body = format!("{repeated}:{idx}");
        tasks.spawn(async move {
            let mut draft = post_draft(&body, None, None);
            draft.key = Some(Key::try_from(format!("b-{idx}").as_str()).unwrap());
            client
                .emit_as(src_c, IngressLane::Live, vec![draft], true)
                .await
        });
    }
    while let Some(res) = tasks.join_next().await {
        assert!(res.unwrap().unwrap().is_some());
    }

    let unix_rows = unix_client.query(Query::default()).await.unwrap();
    let mtls_rows = mtls_client.query(Query::default()).await.unwrap();
    assert_eq!(unix_rows.len(), 48);
    assert_eq!(mtls_rows, unix_rows);

    let mut raw_enc = QueryReplyEncoder::with_compression(false);
    let mut zstd_enc = QueryReplyEncoder::with_compression(true);
    for row in &unix_rows {
        raw_enc.push(row).unwrap();
        zstd_enc.push(row).unwrap();
    }
    let raw_frame = raw_enc.finish(1, true).unwrap();
    let zstd_frame = zstd_enc.finish(1, true).unwrap();
    assert_eq!(raw_frame.flags & FLAG_ZSTD, 0);
    assert_ne!(zstd_frame.flags & FLAG_ZSTD, 0);
    assert_eq!(
        Message::decode(&raw_frame).unwrap(),
        Message::decode(&zstd_frame).unwrap()
    );

    unix_client.close();
    mtls_client.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pipelined_emit_stream_preserves_order_lanes_dynamic_manifest_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("enola-emit-pipe.sock");
    let hub_node = NodeSecret::generate().unwrap().node_id().unwrap();
    let hub = start_node(hub_node, Registry::default(), "");
    let (bus_handle, _) = BusServer::new(
        hub.handle.client(),
        Arc::default(),
        RelayReceiverConfig::default(),
    )
    .start(Some(&sock), None)
    .await
    .unwrap();

    let admin = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"emit-admin"),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let src = InstanceName::try_from("pipe_src").unwrap();
    let mut stream = admin.open_emit_stream();
    let mut expected_batches = Vec::new();
    for batch_idx in 0..20usize {
        let lane = if batch_idx % 2 == 0 {
            IngressLane::Live
        } else {
            IngressLane::Backfill
        };
        let mut drafts = Vec::with_capacity(8);
        for item in 0..8usize {
            let mut d = post_draft(&format!("batch-{batch_idx}-item-{item}"), None, None);
            d.key = Some(Key::try_from(format!("p-{batch_idx}-{item}").as_str()).unwrap());
            drafts.push(d);
        }
        let end = batch_idx + 1 == 20;
        stream
            .send_as(src.clone(), lane, drafts, true, end)
            .await
            .unwrap();
        expected_batches.push((batch_idx, lane, 8u64));
    }

    let mut prev_live = 0u64;
    let mut prev_backfill = 0u64;
    let mut acked_ranges = Vec::with_capacity(20);
    for (batch_idx, lane, count) in expected_batches {
        let first = stream.recv_ack().await.unwrap().unwrap().get();
        match lane {
            IngressLane::Live => {
                assert!(first > prev_live);
                prev_live = first + count - 1;
            }
            IngressLane::Backfill => {
                assert!(first > prev_backfill);
                prev_backfill = first + count - 1;
            }
        }
        acked_ranges.push((batch_idx, first, count));
    }
    let stored = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(256).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(stored.len(), 160);
    for (batch_idx, first, count) in acked_ranges {
        for item in 0..count {
            let seq_idx = usize::try_from(first + item - 1).unwrap();
            assert_eq!(
                stored[seq_idx].event.payload.as_ref(),
                format!("batch-{batch_idx}-item-{item}").as_bytes()
            );
        }
    }

    let mut same_lane = admin.open_emit_stream();
    for batch_idx in 0..12usize {
        let drafts: Vec<Draft> = (0..4usize)
            .map(|item| post_draft(&format!("mono-{batch_idx}-{item}"), None, None))
            .collect();
        same_lane
            .send_as(
                src.clone(),
                IngressLane::Live,
                drafts,
                true,
                batch_idx + 1 == 12,
            )
            .await
            .unwrap();
    }
    let mut mono_prev = 160u64;
    for _ in 0..12usize {
        let first = same_lane.recv_ack().await.unwrap().unwrap().get();
        assert_eq!(first, mono_prev + 1);
        mono_prev = first + 3;
    }
    assert_eq!(mono_prev, 208);

    let manifest = Manifest::static_new(
        "dyn_pipe",
        "1.0.0",
        Capabilities::EMIT,
        POST_KINDS,
        ECHO_COMMANDS,
    );
    let dyn_client = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"dyn-pipe-client"),
            role: PeerRole::Module,
            instance: Some(InstanceName::try_from("dyn_pipe").unwrap()),
            manifest: Some(manifest),
        },
    )
    .await
    .unwrap();

    let mut dyn_stream = dyn_client.open_emit_stream();
    dyn_stream
        .send(
            IngressLane::Live,
            vec![post_draft("dyn-acked", None, None)],
            true,
            false,
        )
        .await
        .unwrap();
    dyn_stream
        .send(
            IngressLane::Live,
            vec![post_draft("dyn-unacked", None, None)],
            false,
            false,
        )
        .await
        .unwrap();
    dyn_stream
        .send_as(
            InstanceName::try_from("wrong_instance").unwrap(),
            IngressLane::Live,
            vec![post_draft("bad-src", None, None)],
            true,
            true,
        )
        .await
        .unwrap();

    assert!(dyn_stream.recv_ack().await.unwrap().is_some());
    assert!(dyn_stream.recv_ack().await.unwrap().is_none());
    assert!(matches!(
        dyn_stream.recv_ack().await,
        Err(ClientError::Remote { code: 403, .. })
    ));

    let mut bad_kind_stream = dyn_client.open_emit_stream();
    let mut undeclared = post_draft("bad-kind", None, None);
    undeclared.kind = Kind::try_from("other_kind").unwrap();
    bad_kind_stream
        .send(IngressLane::Live, vec![undeclared], true, false)
        .await
        .unwrap();
    assert!(matches!(
        bad_kind_stream.recv_ack().await,
        Err(ClientError::Remote { code: 400, .. })
    ));

    dyn_client.close();
    admin.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn relay_sender_windowed_pipelining_25k_events_and_media_skip() {
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let hub_shape_calls = Arc::new(AtomicUsize::new(0));
    let edge_shape_calls = Arc::new(AtomicUsize::new(0));

    let mut hub_registry = Registry::default();
    hub_registry.register_shape(CountingNonMediaShape {
        calls: Arc::clone(&hub_shape_calls),
    });
    let hub = start_node(hub_pub.node_id(), hub_registry, "");
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(None, Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let spool = Arc::new(SpoolTracker::new(vec!["relay_25k".to_owned()]));
    let spool_c = Arc::clone(&spool);
    let edge_secret_c = Arc::clone(&edge_secret);
    let edge_calls_c = Arc::clone(&edge_shape_calls);
    let mut edge_registry = Registry::default();
    edge_registry
        .subscriber(
            Manifest::static_new("relay_25k", "1.0.0", Capabilities::READ_FILES, &[], &[]),
            move |_| {
                Ok(Box::new(RelaySender::new(RelaySenderConfig {
                    name: "relay_25k".to_owned(),
                    endpoints: vec![RelayEndpoint::Mtls {
                        addr,
                        server_key: hub_pub,
                    }],
                    secret: Arc::clone(&edge_secret_c),
                    shapes: vec![Arc::new(CountingNonMediaShape {
                        calls: Arc::clone(&edge_calls_c),
                    })],
                    max_bandwidth_bps: None,
                    spool: Some(Arc::clone(&spool_c)),
                    start_position: StartPosition::Earliest,
                })))
            },
        )
        .unwrap();

    let total_events: usize = 25_000;
    let payload_body = vec![b'x'; 1_024];
    let edge_id = edge_pub.node_id();
    let edge_journal = Arc::new(MemoryJournal::default());
    let mut preloaded = Vec::with_capacity(total_events);
    for idx in 0..total_events {
        let seq = Sequence::new(NonZeroU64::new(idx as u64 + 1).unwrap());
        preloaded.push(kernel::Event {
            source: InstanceName::try_from("collector").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("bulk").unwrap(),
            key: None,
            at: Timestamp::from_millis(1_700_000_000_000 + i64::try_from(idx).unwrap()),
            ingested_at: Timestamp::from_millis(1_700_000_000_000 + i64::try_from(idx).unwrap()),
            origin: Some(Origin {
                node: edge_id,
                sequence: seq,
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(payload_body.as_slice()),
        });
    }
    edge_journal.append(&preloaded).unwrap();

    let edge_cfg: Config =
        "[kernel]\nflushMs = 10\nrestartMinMs = 15\nrestartMaxMs = 60\nshutdownMs = 2000\n[modules.relay_25k]\n"
            .parse()
            .unwrap();
    let edge_handle = Kernel::new(
        edge_id,
        edge_registry,
        edge_cfg,
        Arc::clone(&edge_journal) as Arc<dyn JournalWriter>,
        Arc::clone(&edge_journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let target_seq = Sequence::new(NonZeroU64::new(total_events as u64).unwrap());
    timeout(Duration::from_secs(15), async {
        while spool.min_acked() < Some(target_seq) {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let delivered = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(total_events + 100).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(delivered.len(), total_events);
    for (idx, stored) in delivered.iter().enumerate() {
        let expected_seq = Sequence::new(NonZeroU64::new(idx as u64 + 1).unwrap());
        assert_eq!(
            stored.event.origin,
            Some(Origin {
                node: edge_id,
                sequence: expected_seq,
            })
        );
    }
    assert_eq!(edge_shape_calls.load(Ordering::Relaxed), 0);
    assert_eq!(hub_shape_calls.load(Ordering::Relaxed), 0);

    edge_handle.stop().await.unwrap();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn relay_sender_reconnect_replays_without_duplicates_and_clears_errored_stream() {
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let hub_journal = Arc::new(MemoryJournal::default());
    let hub_state = Arc::new(MemoryState::default());
    let hub_files = Arc::new(MemoryFiles::default());
    let mut hub_reg1 = Registry::default();
    hub_reg1.register_shape(FileRefShape);
    let hub_cfg: Config =
        "[kernel]\nflushMs = 10\nrestartMinMs = 15\nrestartMaxMs = 60\nshutdownMs = 1000\n"
            .parse()
            .unwrap();
    let hub_k1 = Kernel::new(
        hub_pub.node_id(),
        hub_reg1,
        hub_cfg.clone(),
        Arc::clone(&hub_journal) as Arc<dyn JournalWriter>,
        Arc::clone(&hub_journal) as Arc<dyn JournalReader>,
        Arc::clone(&hub_state) as Arc<dyn kernel::State>,
        Arc::clone(&hub_files) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus1, addr) = BusServer::new(
        hub_k1.client(),
        Arc::clone(&trusted),
        RelayReceiverConfig::default(),
    )
    .start(None, Some((localhost_any(), &hub_secret)))
    .await
    .unwrap();
    let addr = addr.unwrap();

    let spool = Arc::new(SpoolTracker::new(vec!["relay_reconn".to_owned()]));
    let spool_c = Arc::clone(&spool);
    let edge_secret_c = Arc::clone(&edge_secret);
    let mut edge_registry = Registry::default();
    edge_registry
        .subscriber(
            Manifest::static_new("relay_reconn", "1.0.0", Capabilities::READ_FILES, &[], &[]),
            move |_| {
                Ok(Box::new(RelaySender::new(RelaySenderConfig {
                    name: "relay_reconn".to_owned(),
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

    let edge = start_node(
        edge_pub.node_id(),
        edge_registry,
        "[modules.relay_reconn]\n",
    );
    let src = edge
        .handle
        .client()
        .register_dynamic(
            InstanceName::try_from("collector").unwrap(),
            &Manifest::static_new("collector", "1.0.0", Capabilities::EMIT, POST_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    let first_wave: Vec<Draft> = (0..100)
        .map(|i| post_draft(&format!("batch1-{i}"), None, None))
        .collect();
    let seq1 = src
        .context()
        .emit_batch(first_wave, IngressLane::Live)
        .await
        .unwrap()
        .unwrap();
    let seq1_end = seq1.plus(99);
    timeout(Duration::from_secs(5), async {
        while spool.min_acked() < Some(seq1_end) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let missing_blob = b"late-arriving-media-blob";
    let missing_hash = FileHash::of(missing_blob);
    let err_wave = vec![
        post_draft(&format!("file:{missing_hash}"), None, None),
        post_draft("after-missing-media", None, None),
    ];
    let err_seq_first = src
        .context()
        .emit_batch(err_wave, IngressLane::Live)
        .await
        .unwrap()
        .unwrap();
    let err_seq_end = err_seq_first.plus(1);
    sleep(Duration::from_millis(150)).await;
    assert!(spool.min_acked() < Some(err_seq_end));

    hub_files.put_bytes(missing_blob, MediaHint::Raw).unwrap();
    timeout(Duration::from_secs(5), async {
        while spool.min_acked() < Some(err_seq_end) {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    bus1.stop().await;
    hub_k1.stop().await.unwrap();

    let second_wave: Vec<Draft> = (0..150)
        .map(|i| post_draft(&format!("batch2-{i}"), None, None))
        .collect();
    let seq2 = src
        .context()
        .emit_batch(second_wave, IngressLane::Live)
        .await
        .unwrap()
        .unwrap();
    let seq2_end = seq2.plus(149);
    sleep(Duration::from_millis(100)).await;

    let mut hub_reg2 = Registry::default();
    hub_reg2.register_shape(FileRefShape);
    let hub_k2 = Kernel::new(
        hub_pub.node_id(),
        hub_reg2,
        hub_cfg,
        Arc::clone(&hub_journal) as Arc<dyn JournalWriter>,
        Arc::clone(&hub_journal) as Arc<dyn JournalReader>,
        Arc::clone(&hub_state) as Arc<dyn kernel::State>,
        Arc::clone(&hub_files) as Arc<dyn Files>,
    )
    .unwrap()
    .start();
    let (bus2, _) = BusServer::new(hub_k2.client(), trusted, RelayReceiverConfig::default())
        .start(None, Some((addr, &hub_secret)))
        .await
        .unwrap();

    timeout(Duration::from_secs(8), async {
        while spool.min_acked() < Some(seq2_end) {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let all = hub_journal
        .read_after(
            None,
            NonZeroUsize::new(500).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all.len(), 252);
    for (idx, stored) in all.iter().enumerate() {
        assert_eq!(
            stored.event.origin.unwrap().sequence,
            Sequence::new(NonZeroU64::new(idx as u64 + 1).unwrap())
        );
    }

    drop(src);
    edge.handle.stop().await.unwrap();
    bus2.stop().await;
    hub_k2.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn trailing_pipelined_frames_after_stream_error_are_discarded_not_resurrected() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("tombstone.sock");
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let mut hub_registry = Registry::default();
    hub_registry.register_shape(FileRefShape);
    let hub = start_node(hub_pub.node_id(), hub_registry, "");
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(Some(&sock), Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let edge_id = edge_pub.node_id();
    let edge_client = BusClient::connect_mtls(
        addr,
        &edge_secret,
        hub_pub,
        HelloOptions {
            node_id: edge_id,
            role: PeerRole::RelayEdge,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let make_relayed = |seq_n: u64, payload: &str| kernel::Event {
        source: InstanceName::try_from("collector").unwrap(),
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from("room").unwrap(),
        key: None,
        at: Timestamp::from_millis(1_700_000_000_000 + seq_n.cast_signed()),
        ingested_at: Timestamp::from_millis(1_700_000_000_100 + seq_n.cast_signed()),
        origin: Some(Origin {
            node: edge_id,
            sequence: Sequence::new(NonZeroU64::new(seq_n).unwrap()),
        }),
        parent: None,
        dedup_key: None,
        payload: Payload::from(payload.as_bytes()),
    };

    let missing_hash = FileHash::of(b"never-uploaded-media");
    let mut rstream = edge_client.open_relay_stream();
    rstream
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(1, "ok-1")],
            false,
        )
        .await
        .unwrap();
    rstream
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(2, &format!("file:{missing_hash}"))],
            false,
        )
        .await
        .unwrap();
    rstream
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(3, "trailing-should-drop-mid")],
            false,
        )
        .await
        .unwrap();
    rstream
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(4, "trailing-should-drop-end")],
            true,
        )
        .await
        .unwrap();

    let ack1 = rstream.recv_ack().await.unwrap();
    assert_eq!((ack1.accepted, ack1.deduplicated), (1, 0));
    assert!(matches!(
        rstream.recv_ack().await,
        Err(ClientError::Remote { code: 422, .. })
    ));
    drop(rstream);

    let mut rstream_post = edge_client.open_relay_stream();
    rstream_post
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(2, &format!("file:{missing_hash}"))],
            false,
        )
        .await
        .unwrap();
    assert!(matches!(
        rstream_post.recv_ack().await,
        Err(ClientError::Remote { code: 422, .. })
    ));
    let mid_res = rstream_post
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(5, "post-error-mid")],
            false,
        )
        .await;
    assert!(
        mid_res.is_ok() || matches!(mid_res, Err(ClientError::Transport(TransportError::Closed)))
    );
    let end_res = rstream_post
        .send_batch(
            &[edge_id],
            IngressLane::Live,
            &[make_relayed(6, "post-error-end")],
            true,
        )
        .await;
    assert!(
        end_res.is_ok() || matches!(end_res, Err(ClientError::Transport(TransportError::Closed)))
    );
    drop(rstream_post);

    let sync_outcome = edge_client
        .send_relay_batch(
            vec![edge_id],
            IngressLane::Live,
            vec![make_relayed(3, "fresh-3")],
        )
        .await
        .unwrap();
    assert_eq!((sync_outcome.accepted, sync_outcome.deduplicated), (1, 0));

    let relay_rows = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(32).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(relay_rows.len(), 2);
    assert_eq!(relay_rows[0].event.payload.as_ref(), b"ok-1");
    assert_eq!(relay_rows[1].event.payload.as_ref(), b"fresh-3");

    let manifest = Manifest::static_new(
        "tombstone_mod",
        "1.0.0",
        Capabilities::EMIT,
        POST_KINDS,
        ECHO_COMMANDS,
    );
    let mod_client = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"tombstone-mod"),
            role: PeerRole::Module,
            instance: Some(InstanceName::try_from("tombstone_mod").unwrap()),
            manifest: Some(manifest),
        },
    )
    .await
    .unwrap();

    let mut bad_draft = post_draft("bad-undeclared", None, None);
    bad_draft.kind = Kind::try_from("undeclared_kind").unwrap();

    let mut estream = mod_client.open_emit_stream();
    estream
        .send(
            IngressLane::Live,
            vec![post_draft("emit-ok-1", None, None)],
            true,
            false,
        )
        .await
        .unwrap();
    estream
        .send(IngressLane::Live, vec![bad_draft], true, false)
        .await
        .unwrap();
    estream
        .send(
            IngressLane::Live,
            vec![post_draft("emit-trailing-mid", None, None)],
            true,
            false,
        )
        .await
        .unwrap();
    estream
        .send(
            IngressLane::Live,
            vec![post_draft("emit-trailing-end", None, None)],
            true,
            true,
        )
        .await
        .unwrap();

    assert!(estream.recv_ack().await.unwrap().is_some());
    assert!(matches!(
        estream.recv_ack().await,
        Err(ClientError::Remote { code: 400, .. })
    ));
    drop(estream);

    let mut bad_draft2 = post_draft("bad-undeclared-2", None, None);
    bad_draft2.kind = Kind::try_from("undeclared_kind").unwrap();
    let mut estream_post = mod_client.open_emit_stream();
    estream_post
        .send(IngressLane::Live, vec![bad_draft2], true, false)
        .await
        .unwrap();
    assert!(matches!(
        estream_post.recv_ack().await,
        Err(ClientError::Remote { code: 400, .. })
    ));
    let emit_mid_res = estream_post
        .send(
            IngressLane::Live,
            vec![post_draft("emit-post-error-mid", None, None)],
            true,
            false,
        )
        .await;
    assert!(
        emit_mid_res.is_ok()
            || matches!(
                emit_mid_res,
                Err(ClientError::Transport(TransportError::Closed))
            )
    );
    let emit_end_res = estream_post
        .send(
            IngressLane::Live,
            vec![post_draft("emit-post-error-end", None, None)],
            true,
            true,
        )
        .await;
    assert!(
        emit_end_res.is_ok()
            || matches!(
                emit_end_res,
                Err(ClientError::Transport(TransportError::Closed))
            )
    );
    drop(estream_post);

    let sync_seq = mod_client
        .emit(
            IngressLane::Live,
            vec![post_draft("emit-sync-after", None, None)],
            true,
        )
        .await
        .unwrap();
    assert!(sync_seq.is_some());

    let all_rows = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(32).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    let payloads: Vec<&[u8]> = all_rows
        .iter()
        .map(|row| row.event.payload.as_ref())
        .collect();
    assert_eq!(
        payloads,
        vec![
            b"ok-1".as_slice(),
            b"fresh-3".as_slice(),
            b"emit-ok-1".as_slice(),
            b"emit-sync-after".as_slice(),
        ]
    );

    mod_client.close();
    edge_client.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

struct ChunkedPatternReader {
    seed: u8,
    chunk_size: usize,
    chunks_left: usize,
}

impl std::io::Read for ChunkedPatternReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.chunks_left == 0 {
            return Ok(0);
        }
        let take = self.chunk_size.min(buf.len());
        let byte = self
            .seed
            .wrapping_add(u8::try_from(self.chunks_left & 0xff).unwrap());
        buf[..take].fill(byte);
        self.chunks_left -= 1;
        Ok(take)
    }
}

fn chunked_pattern_hash(seed: u8, chunk_size: usize, chunks: usize) -> (FileHash, u64) {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; chunk_size];
    for left in (1..=chunks).rev() {
        let byte = seed.wrapping_add(u8::try_from(left & 0xff).unwrap());
        chunk.fill(byte);
        hasher.update(&chunk);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    (FileHash::from(digest), (chunk_size * chunks) as u64)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn concurrent_multi_chunk_uploads_exceeding_credit_window_and_upload_sem_do_not_deadlock() {
    let hub_secret = NodeSecret::generate().unwrap();
    let admin_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let admin_pub = admin_secret.public_key().unwrap();

    let hub = start_node(hub_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(admin_pub, PeerRole::Admin, Capabilities::ALL);
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .start(None, Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let client = BusClient::connect_mtls(
        addr,
        &admin_secret,
        hub_pub,
        HelloOptions {
            node_id: admin_pub.node_id(),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    // 40 concurrent uploads exceed both default MAX_CONCURRENT_UPLOADS (32) and
    // STREAM_QUEUE (64) with 80 chunk frames (82 total frames) per stream.
    let chunk_size = 4_096usize;
    let chunk_count = 80usize;
    let mut uploads = tokio::task::JoinSet::new();
    for idx in 0..40u8 {
        let client_c = client.clone();
        uploads.spawn(async move {
            let (expected_hash, total_size) = chunked_pattern_hash(idx, chunk_size, chunk_count);
            let reader = ChunkedPatternReader {
                seed: idx,
                chunk_size,
                chunks_left: chunk_count,
            };
            let saved = client_c
                .put_file_reader(expected_hash, MediaHint::Raw, total_size, reader, None)
                .await?;
            Ok::<(FileHash, FileHash), ClientError>((expected_hash, saved.hash))
        });
    }

    let completed = timeout(Duration::from_secs(10), async {
        let mut count = 0usize;
        while let Some(res) = uploads.join_next().await {
            let (expected, actual) = res.unwrap().unwrap();
            assert_eq!(actual, expected);
            count += 1;
        }
        count
    })
    .await
    .expect("40 concurrent multi-chunk uploads deadlocked");
    assert_eq!(completed, 40);

    // Also verify tight custom upload concurrency cap via with_max_concurrent_uploads(4).
    let (tight_handle, tight_addr) = BusServer::new(
        hub.handle.client(),
        trust_one(admin_pub, PeerRole::Admin, Capabilities::ALL),
        RelayReceiverConfig::default(),
    )
    .with_max_concurrent_uploads(4)
    .start(None, Some((localhost_any(), &hub_secret)))
    .await
    .unwrap();
    let tight_client = BusClient::connect_mtls(
        tight_addr.unwrap(),
        &admin_secret,
        hub_pub,
        HelloOptions {
            node_id: admin_pub.node_id(),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let mut tight_uploads = tokio::task::JoinSet::new();
    for idx in 100..112u8 {
        let client_c = tight_client.clone();
        tight_uploads.spawn(async move {
            let (expected_hash, total_size) = chunked_pattern_hash(idx, chunk_size, chunk_count);
            let reader = ChunkedPatternReader {
                seed: idx,
                chunk_size,
                chunks_left: chunk_count,
            };
            let saved = client_c
                .put_file_reader(expected_hash, MediaHint::Raw, total_size, reader, None)
                .await?;
            Ok::<(FileHash, FileHash), ClientError>((expected_hash, saved.hash))
        });
    }

    let tight_done = timeout(Duration::from_secs(10), async {
        let mut count = 0usize;
        while let Some(res) = tight_uploads.join_next().await {
            let (expected, actual) = res.unwrap().unwrap();
            assert_eq!(actual, expected);
            count += 1;
        }
        count
    })
    .await
    .expect("12 concurrent uploads against max_concurrent_uploads(4) deadlocked");
    assert_eq!(tight_done, 12);

    tight_client.close();
    client.close();
    tight_handle.stop().await;
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

struct TrackedReadSeek {
    inner: std::io::Cursor<Vec<u8>>,
    max_chunk: usize,
    chunks_read: Arc<AtomicUsize>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
    reader_dropped: Arc<tokio::sync::Notify>,
}

impl std::io::Read for TrackedReadSeek {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let limit = buf.len().min(self.max_chunk);
        let n = self.inner.read(&mut buf[..limit])?;
        if n > 0 {
            self.chunks_read.fetch_add(1, Ordering::Release);
        }
        Ok(n)
    }
}

impl std::io::Seek for TrackedReadSeek {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl Drop for TrackedReadSeek {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
        self.reader_dropped.notify_waiters();
    }
}

struct TrackedFileStore {
    inner: MemoryFiles,
    max_chunk: usize,
    chunks_read: Arc<AtomicUsize>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
    reader_dropped: Arc<tokio::sync::Notify>,
}

impl Files for TrackedFileStore {
    fn exists(&self, hash: &FileHash) -> Result<Option<kernel::FileMeta>, kernel::StorageError> {
        self.inner.exists(hash)
    }

    fn put_stream(
        &self,
        reader: &mut dyn std::io::Read,
        hint: MediaHint,
    ) -> Result<kernel::SavedFile, kernel::StorageError> {
        self.inner.put_stream(reader, hint)
    }

    fn open(&self, hash: &FileHash) -> Result<Option<kernel::FileReader>, kernel::StorageError> {
        let Some(loaded) = self.inner.get_bytes(hash)? else {
            return Ok(None);
        };
        let tracked = TrackedReadSeek {
            inner: std::io::Cursor::new(loaded.bytes),
            max_chunk: self.max_chunk,
            chunks_read: Arc::clone(&self.chunks_read),
            dropped: Arc::clone(&self.dropped),
            reader_dropped: Arc::clone(&self.reader_dropped),
        };
        Ok(Some(kernel::FileReader::new(
            loaded.meta,
            Box::new(tracked),
        )))
    }
}

#[derive(Debug)]
struct AbortAfterWindowWriter {
    chunks_read: Arc<AtomicUsize>,
    target_chunks: usize,
}

impl std::io::Write for AbortAfterWindowWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while self.chunks_read.load(Ordering::Acquire) < self.target_chunks
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(2));
        }
        // Let the server handler park on the exhausted 64-frame credit semaphore.
        std::thread::sleep(Duration::from_millis(15));
        Err(std::io::Error::other("abort download mid-stream"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn early_receiver_drop_mid_file_get_unblocks_server_and_keeps_connection_healthy() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("early-drop.sock");
    let hub_id = NodeId::from_public_key(b"hub-early-drop");

    let chunks_read = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_dropped = Arc::new(tokio::sync::Notify::new());
    let chunk_bytes = 4_096usize;
    let total_chunks = 96usize;
    let file_store = Arc::new(TrackedFileStore {
        inner: MemoryFiles::default(),
        max_chunk: chunk_bytes,
        chunks_read: Arc::clone(&chunks_read),
        dropped: Arc::clone(&dropped),
        reader_dropped: Arc::clone(&reader_dropped),
    });

    let payload = vec![0x5cu8; chunk_bytes * total_chunks];
    let saved = file_store.put_bytes(&payload, MediaHint::Raw).unwrap();

    let journal = Arc::new(MemoryJournal::default());
    let config: Config =
        "[kernel]\nflushMs = 10\nrestartMinMs = 15\nrestartMaxMs = 60\nshutdownMs = 1000\n"
            .parse()
            .unwrap();
    let kernel_handle = Kernel::new(
        hub_id,
        Registry::default(),
        config,
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::clone(&file_store) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let (bus_handle, _) = BusServer::new(
        kernel_handle.client(),
        Arc::default(),
        RelayReceiverConfig::default(),
    )
    .start(Some(&sock), None)
    .await
    .unwrap();

    let client = BusClient::connect_unix(
        &sock,
        HelloOptions {
            node_id: NodeId::from_public_key(b"admin-early-drop"),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    // Server sends FileGetStart (1) + 63 FileGetChunks (63) = 64 frames, then reads
    // chunk #64 and parks on send_credits semaphore before sending chunk #64.
    let writer = AbortAfterWindowWriter {
        chunks_read: Arc::clone(&chunks_read),
        target_chunks: 64,
    };
    let download_err = client
        .get_file_to_writer(saved.hash, writer)
        .await
        .unwrap_err();
    assert!(matches!(download_err, ClientError::Io(_)));

    // Credit(0) from StreamRx::drop must unblock handle_file_get promptly without
    // waiting for CREDIT_WAIT_TIMEOUT (30s).
    timeout(Duration::from_secs(2), async {
        while !dropped.load(Ordering::Acquire) {
            reader_dropped.notified().await;
        }
    })
    .await
    .expect("server handle_file_get did not unblock promptly after early StreamRx drop");

    assert!(chunks_read.load(Ordering::Acquire) < total_chunks);

    // Subsequent unary calls on the same connection must succeed immediately.
    let status = timeout(Duration::from_secs(2), client.status())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.node_id, hub_id);
    let streams = timeout(Duration::from_secs(2), client.streams())
        .await
        .unwrap()
        .unwrap();
    assert!(streams.is_empty());

    client.close();
    bus_handle.stop().await;
    kernel_handle.stop().await.unwrap();
}

struct StallAfterChunksReader {
    chunk_size: usize,
    initial_chunks: usize,
    sent: usize,
    started_counter: Arc<AtomicUsize>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
}

impl std::io::Read for StallAfterChunksReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.sent < self.initial_chunks {
            let take = self.chunk_size.min(buf.len());
            buf[..take].fill(0x42);
            self.sent += 1;
            if self.sent == self.initial_chunks {
                self.started_counter.fetch_add(1, Ordering::Release);
            }
            return Ok(take);
        }
        while !self.stop_flag.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "client aborted upload",
        ))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn aborted_multi_chunk_uploads_release_upload_sem_promptly() {
    let hub_secret = NodeSecret::generate().unwrap();
    let admin_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let admin_pub = admin_secret.public_key().unwrap();

    let hub = start_node(hub_pub.node_id(), Registry::default(), "");
    let trusted = trust_one(admin_pub, PeerRole::Admin, Capabilities::ALL);
    let (bus_handle, addr) =
        BusServer::new(hub.handle.client(), trusted, RelayReceiverConfig::default())
            .with_max_concurrent_uploads(4)
            .start(None, Some((localhost_any(), &hub_secret)))
            .await
            .unwrap();
    let addr = addr.unwrap();

    let client = BusClient::connect_mtls(
        addr,
        &admin_secret,
        hub_pub,
        HelloOptions {
            node_id: admin_pub.node_id(),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let started = Arc::new(AtomicUsize::new(0));
    let stop_readers = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut aborted_set = tokio::task::JoinSet::new();
    for idx in 0..40u8 {
        let client_c = client.clone();
        let started_c = Arc::clone(&started);
        let stop_c = Arc::clone(&stop_readers);
        aborted_set.spawn(async move {
            let fake_hash = FileHash::of(&[idx; 16]);
            let reader = StallAfterChunksReader {
                chunk_size: 4_096,
                initial_chunks: 4,
                sent: 0,
                started_counter: started_c,
                stop_flag: stop_c,
            };
            let _ = client_c
                .put_file_reader(fake_hash, MediaHint::Raw, 4_096 * 100, reader, None)
                .await;
        });
    }

    timeout(Duration::from_secs(5), async {
        while started.load(Ordering::Acquire) < 40 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for 40 uploads to start");

    // Abort all 40 client uploads mid-stream without ever sending FLAG_END.
    aborted_set.abort_all();
    while aborted_set.join_next().await.is_some() {}
    stop_readers.store(true, Ordering::Release);

    // Subsequent multi-chunk uploads against max_concurrent_uploads(4) must succeed promptly.
    let chunk_size = 4_096usize;
    let chunk_count = 72usize;
    let mut followup = tokio::task::JoinSet::new();
    for idx in 200..208u8 {
        let client_c = client.clone();
        followup.spawn(async move {
            let (expected_hash, total_size) = chunked_pattern_hash(idx, chunk_size, chunk_count);
            let reader = ChunkedPatternReader {
                seed: idx,
                chunk_size,
                chunks_left: chunk_count,
            };
            let saved = client_c
                .put_file_reader(expected_hash, MediaHint::Raw, total_size, reader, None)
                .await?;
            Ok::<(FileHash, FileHash), ClientError>((expected_hash, saved.hash))
        });
    }

    let completed = timeout(Duration::from_secs(5), async {
        let mut count = 0usize;
        while let Some(res) = followup.join_next().await {
            let (expected, actual) = res.unwrap().unwrap();
            assert_eq!(actual, expected);
            count += 1;
        }
        count
    })
    .await
    .expect("upload_sem did not release promptly after 40 aborted uploads");
    assert_eq!(completed, 8);

    client.close();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn full_duplex_saturation_preempts_credits_without_timeout_or_drops() {
    let hub_secret = NodeSecret::generate().unwrap();
    let admin_secret = NodeSecret::generate().unwrap();
    let hub_pub = hub_secret.public_key().unwrap();
    let admin_pub = admin_secret.public_key().unwrap();

    let chunk_bytes = 8_192usize;
    let download_chunks = 96usize;
    let upload_chunks = 128usize;

    let file_store = Arc::new(TrackedFileStore {
        inner: MemoryFiles::default(),
        max_chunk: chunk_bytes,
        chunks_read: Arc::new(AtomicUsize::new(0)),
        dropped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        reader_dropped: Arc::new(tokio::sync::Notify::new()),
    });

    let mut download_targets = Vec::with_capacity(4);
    for idx in 0..4u8 {
        let mut payload = vec![0u8; chunk_bytes * download_chunks];
        for (pos, byte) in payload.iter_mut().enumerate() {
            let mixed = (pos.wrapping_mul(29) ^ usize::from(idx).wrapping_mul(71)) & 0xff;
            *byte = u8::try_from(mixed).unwrap();
        }
        let saved = file_store.put_bytes(&payload, MediaHint::Raw).unwrap();
        download_targets.push((saved.hash, payload));
    }

    let journal = Arc::new(MemoryJournal::default());
    let config: Config =
        "[kernel]\nflushMs = 10\nrestartMinMs = 15\nrestartMaxMs = 60\nshutdownMs = 1000\n"
            .parse()
            .unwrap();
    let kernel_handle = Kernel::new(
        hub_pub.node_id(),
        Registry::default(),
        config,
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::clone(&file_store) as Arc<dyn Files>,
    )
    .unwrap()
    .start();

    let trusted = trust_one(admin_pub, PeerRole::Admin, Capabilities::ALL);
    let (bus_handle, addr) = BusServer::new(
        kernel_handle.client(),
        trusted,
        RelayReceiverConfig::default(),
    )
    .start(None, Some((localhost_any(), &hub_secret)))
    .await
    .unwrap();
    let addr = addr.unwrap();

    let client = BusClient::connect_mtls(
        addr,
        &admin_secret,
        hub_pub,
        HelloOptions {
            node_id: admin_pub.node_id(),
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        },
    )
    .await
    .unwrap();

    let mut tasks = tokio::task::JoinSet::new();
    for idx in 0..8u8 {
        let client_c = client.clone();
        tasks.spawn(async move {
            let (expected_hash, total_size) = chunked_pattern_hash(idx, chunk_bytes, upload_chunks);
            let reader = ChunkedPatternReader {
                seed: idx,
                chunk_size: chunk_bytes,
                chunks_left: upload_chunks,
            };
            let saved = client_c
                .put_file_reader(expected_hash, MediaHint::Raw, total_size, reader, None)
                .await
                .unwrap();
            assert_eq!(saved.hash, expected_hash);
        });
    }
    for (hash, expected) in download_targets {
        let client_c = client.clone();
        tasks.spawn(async move {
            let (meta, downloaded) = client_c
                .get_file_to_writer(hash, Vec::new())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(meta.hash, hash);
            assert_eq!(downloaded, expected);
        });
    }

    timeout(Duration::from_secs(10), async {
        let mut finished = 0usize;
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
            finished += 1;
        }
        assert_eq!(finished, 12);
    })
    .await
    .expect("full-duplex saturation timed out or deadlocked on credit starvation");

    let status = timeout(Duration::from_secs(2), client.status())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.node_id, hub_pub.node_id());

    client.close();
    bus_handle.stop().await;
    kernel_handle.stop().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn relay_sender_uploads_missing_media_concurrently_with_shared_pacer_before_batch() {
    let hub_secret = NodeSecret::generate().unwrap();
    let edge_secret = Arc::new(NodeSecret::generate().unwrap());
    let hub_pub = hub_secret.public_key().unwrap();
    let edge_pub = edge_secret.public_key().unwrap();

    let mut hub_registry = Registry::default();
    hub_registry.register_shape(FileRefShape);
    let hub = start_node(hub_pub.node_id(), hub_registry, "");
    let trusted = trust_one(
        edge_pub,
        PeerRole::RelayEdge,
        PeerRole::RelayEdge.default_capabilities(),
    );
    let (bus_handle, addr) = BusServer::new(
        hub.handle.client(),
        trusted,
        RelayReceiverConfig {
            dedup_window_capacity: 1024,
            enforce_media_present: true,
        },
    )
    .start(None, Some((localhost_any(), &hub_secret)))
    .await
    .unwrap();
    let addr = addr.unwrap();

    let spool = Arc::new(SpoolTracker::new(vec!["relay_concurrent".to_owned()]));
    let spool_c = Arc::clone(&spool);
    let edge_secret_c = Arc::clone(&edge_secret);
    let mut edge_registry = Registry::default();
    edge_registry.register_shape(FileRefShape);
    edge_registry
        .subscriber(
            Manifest::static_new(
                "relay_concurrent",
                "1.0.0",
                Capabilities::READ_FILES,
                &[],
                &[],
            ),
            move |_| {
                Ok(Box::new(RelaySender::new(RelaySenderConfig {
                    name: "relay_concurrent".to_owned(),
                    endpoints: vec![RelayEndpoint::Mtls {
                        addr,
                        server_key: hub_pub,
                    }],
                    secret: Arc::clone(&edge_secret_c),
                    shapes: vec![Arc::new(FileRefShape)],
                    max_bandwidth_bps: Some(20 * 1024 * 1024),
                    spool: Some(Arc::clone(&spool_c)),
                    start_position: StartPosition::Earliest,
                })))
            },
        )
        .unwrap();

    let edge = start_node(
        edge_pub.node_id(),
        edge_registry,
        "[modules.relay_concurrent]\n",
    );
    let source = edge
        .handle
        .client()
        .register_dynamic(
            InstanceName::try_from("collector").unwrap(),
            &Manifest::static_new("collector", "1.0.0", Capabilities::EMIT, POST_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    // Emit 12 distinct media files in a single batch (> MAX_CONCURRENT_RELAY_UPLOADS = 6).
    let mut expected_files = Vec::with_capacity(12);
    let mut drafts = Vec::with_capacity(12);
    for idx in 0..12u8 {
        let mut bytes = vec![0u8; 96 * 1024];
        for (pos, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::try_from((pos.wrapping_mul(17) ^ usize::from(idx).wrapping_mul(53)) & 0xff)
                .unwrap();
        }
        let saved = edge.files.put_bytes(&bytes, MediaHint::Raw).unwrap();
        drafts.push(post_draft(
            &format!("file:{}", saved.hash),
            Some(1_700_000_010_000 + i64::from(idx)),
            None,
        ));
        expected_files.push((saved.hash, bytes));
    }
    let first_seq = source
        .context()
        .emit_batch(drafts, IngressLane::Live)
        .await
        .unwrap()
        .unwrap();
    let last_seq = first_seq.plus(11);

    timeout(Duration::from_secs(10), async {
        while spool.min_acked() < Some(last_seq) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("concurrent 12-file relay upload did not complete");

    for (hash, expected) in &expected_files {
        let got = hub.files.get_bytes(hash).unwrap().unwrap().bytes;
        assert_eq!(&got, expected);
    }
    let hub_events = hub
        .journal
        .read_after(
            None,
            NonZeroUsize::new(32).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(hub_events.len(), 12);

    drop(source);
    edge.handle.stop().await.unwrap();
    bus_handle.stop().await;
    hub.handle.stop().await.unwrap();
}
