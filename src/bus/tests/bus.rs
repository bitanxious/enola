#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bus::{
    BusClient, BusServer, ClientError, HelloOptions, NodePublicKey, NodeSecret, ObjectError,
    ObjectHandler, PeerPolicy, PeerRole, RelayEndpoint, RelayReceiverConfig, RelaySender,
    RelaySenderConfig, SpoolTracker, TrustedPeers,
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
