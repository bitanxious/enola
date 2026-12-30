use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use kernel::{
    AggregateQuery, Capabilities, Cursor, DedupKey, DeliveryMode, DynamicSession, Event, FileHash,
    FilterQuery, HandleOutcome, IngressLane, InstanceName, Interest, JournalReader, KernelClient,
    Key, Manifest, MediaHint, NodeId, Query, ReplayOrder, SavedFile, Sequence, StartPosition,
    StorageError, StoredEvent, StoredEventRef, StreamId,
};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::identity::{NodePublicKey, NodeSecret, PeerRole, TrustedPeers, server_tls_config};
use crate::relay::{DedupWindow, RelayDeduplicator, RelayReceiverConfig, resolve_stride_offsets};
use crate::transport::{
    BusTransport, HANDSHAKE_TIMEOUT, Incoming, Multiplexer, PeerAuth, StreamRx, TlsBusListener,
    TransportError, UnixBusListener, complete_tls_handshake, handshake_and_spawn,
};
use crate::wire::{
    FILE_CHUNK_BYTES, Frame, FrameKind, MAX_BATCH_WIRE_BUDGET, Message, QueryReplyEncoder,
    QuerySortOrder, WireError, estimate_event_wire_bytes,
};

const INITIAL_CREDITS: u32 = 64;
const FILE_PIPE_CHUNKS: usize = 8;
const FILE_GET_PIPELINE: usize = 4;
const RELAY_PIPELINE_DEPTH: usize = 8;
const EMIT_PIPELINE_DEPTH: usize = 8;
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
const MAX_CONCURRENT_CONNECTIONS: usize = 1_024;
const MAX_CONCURRENT_HANDLERS_PER_CONN: usize = 64;
const MAX_CONCURRENT_UPLOADS: usize = 32;
pub(crate) const MAX_BUS_QUERY_LIMIT: usize = 10_000;
const QUERY_STREAM_BUFFER: usize = 8;
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const COMMAND_FORWARD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObjectError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("object checksum mismatch")]
    ChecksumMismatch,
    #[error("object operation failed: {0}")]
    Failed(String),
}

#[async_trait]
pub trait ObjectHandler: Send + Sync + 'static {
    async fn put(
        &self,
        key: String,
        total_size: u64,
        sha256: [u8; 32],
        chunks: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), ObjectError>;

    async fn get_range(&self, key: &str, offset: u64, len: u32) -> Result<Vec<u8>, ObjectError>;

    async fn head(&self, key: &str) -> Result<Option<u64>, ObjectError>;

    async fn delete(&self, key: &str) -> Result<bool, ObjectError>;
}

type ActiveSessions = Arc<Mutex<HashMap<NodePublicKey, Vec<(u64, CancellationToken)>>>>;

pub struct BusServer {
    client: KernelClient,
    trusted: TrustedPeers,
    relay: Arc<RelayDeduplicator>,
    objects: Option<Arc<dyn ObjectHandler>>,
    cancel: CancellationToken,
    handshake_sem: Arc<Semaphore>,
    conn_sem: Arc<Semaphore>,
    upload_sem: Arc<Semaphore>,
    next_session_id: AtomicU64,
    active_sessions: ActiveSessions,
    conn_tasks: Arc<AsyncMutex<JoinSet<()>>>,
}

pub struct BusServerHandle {
    cancel: CancellationToken,
    trusted: TrustedPeers,
    active_sessions: ActiveSessions,
    tasks: JoinSet<()>,
    conn_tasks: Arc<AsyncMutex<JoinSet<()>>>,
}

struct SessionState {
    client: KernelClient,
    trusted: TrustedPeers,
    relay: Arc<RelayDeduplicator>,
    objects: Option<Arc<dyn ObjectHandler>>,
    upload_sem: Arc<Semaphore>,
    role: PeerRole,
    granted: Capabilities,
    peer_key: Option<NodePublicKey>,
    peer_node_id: Option<NodeId>,
    dynamic: Option<Arc<DynamicSession>>,
    conn_cancel: CancellationToken,
}

struct ActiveSessionGuard {
    sessions: ActiveSessions,
    key: NodePublicKey,
    session_id: u64,
}

enum UploadMsg {
    Chunk(Vec<u8>),
    Finish,
}

struct VerifiedChannelReader {
    rx: mpsc::Receiver<UploadMsg>,
    current: Vec<u8>,
    offset: usize,
    hasher: Sha256,
    seen: u64,
    expected_size: u64,
    expected_hash: FileHash,
    finished: bool,
}

enum InFlightRelay {
    Batch {
        accepted: u64,
        deduplicated: u64,
        pending_hwm: Vec<(NodeId, Sequence)>,
        pending_keys: Vec<DedupKey>,
        pending_stride_offsets: Vec<(NodeId, u64, u64, u64)>,
        receipt: Option<oneshot::Receiver<Sequence>>,
        end_stream: bool,
    },
    Error {
        code: u16,
        message: String,
    },
}

struct ReadyRelay {
    accepted: u64,
    deduplicated: u64,
    pending_hwm: Vec<(NodeId, Sequence)>,
    end_stream: bool,
}

enum InFlightEmit {
    Ack {
        receipt: Option<oneshot::Receiver<Sequence>>,
        wait_ack: bool,
        end_stream: bool,
    },
    Error {
        code: u16,
        message: String,
    },
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        let mut guard = self.sessions.lock();
        if let Some(list) = guard.get_mut(&self.key) {
            list.retain(|(id, tok)| *id != self.session_id && !tok.is_cancelled());
            if list.is_empty() {
                guard.remove(&self.key);
            }
        }
    }
}

impl SessionState {
    fn is_still_trusted(&self) -> bool {
        let Some(key) = self.peer_key else {
            return true;
        };
        self.trusted.read().contains_key(&key)
    }
}

impl BusServer {
    pub fn new(
        client: KernelClient,
        trusted: TrustedPeers,
        relay_config: RelayReceiverConfig,
    ) -> Self {
        Self {
            client,
            trusted,
            relay: Arc::new(RelayDeduplicator::new(relay_config)),
            objects: None,
            cancel: CancellationToken::new(),
            handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            upload_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOADS)),
            next_session_id: AtomicU64::new(1),
            active_sessions: Arc::default(),
            conn_tasks: Arc::new(AsyncMutex::new(JoinSet::new())),
        }
    }

    pub fn seed_relay_hwms(&self, entries: impl IntoIterator<Item = (NodeId, Sequence)>) {
        self.relay.seed_hwms(entries);
    }

    #[must_use]
    pub fn with_object_handler(mut self, handler: Arc<dyn ObjectHandler>) -> Self {
        self.objects = Some(handler);
        self
    }

    /// Bounds the number of concurrent streaming file and object uploads accepted by this server.
    #[must_use]
    pub fn with_max_concurrent_uploads(mut self, max: usize) -> Self {
        self.upload_sem = Arc::new(Semaphore::new(max.max(1)));
        self
    }

    async fn spawn_connection_task<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut set = self.conn_tasks.lock().await;
        while set.try_join_next().is_some() {}
        set.spawn(fut);
    }

    #[allow(clippy::too_many_lines)]
    pub async fn start(
        self,
        unix_path: Option<&Path>,
        tls_bind: Option<(SocketAddr, &NodeSecret)>,
    ) -> Result<(BusServerHandle, Option<SocketAddr>), TransportError> {
        let mut tasks = JoinSet::new();
        let shared = Arc::new(self);

        if let Some(path) = unix_path {
            let listener = UnixBusListener::bind(path)?;
            let server = Arc::clone(&shared);
            tasks.spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        res = listener.accept() => res,
                        () = server.cancel.cancelled() => break,
                    };
                    match accepted {
                        Ok((stream, auth)) => {
                            let Ok(permit) = Arc::clone(&server.conn_sem).try_acquire_owned()
                            else {
                                tracing::warn!("unix bus connection limit reached");
                                continue;
                            };
                            let srv = Arc::clone(&server);
                            server
                                .spawn_connection_task(async move {
                                    let _conn_permit = permit;
                                    srv.serve_connection(stream, auth).await;
                                })
                                .await;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "unix bus accept failed");
                            tokio::select! {
                                () = sleep(ACCEPT_ERR_BACKOFF) => {}
                                () = server.cancel.cancelled() => break,
                            }
                        }
                    }
                }
            });
        }

        let mut bound_addr = None;
        if let Some((addr, secret)) = tls_bind {
            let tls_cfg = server_tls_config(secret, Arc::clone(&shared.trusted))
                .map_err(|error| TransportError::Io(io::Error::other(error.to_string())))?;
            let listener = TlsBusListener::bind(addr, tls_cfg).await?;
            bound_addr = Some(listener.local_addr()?);
            let acceptor = listener.acceptor();
            let server = Arc::clone(&shared);
            tasks.spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        res = listener.accept_tcp() => res,
                        () = server.cancel.cancelled() => break,
                    };
                    match accepted {
                        Ok(tcp) => {
                            let Ok(conn_permit) = Arc::clone(&server.conn_sem).try_acquire_owned()
                            else {
                                tracing::warn!("mtls bus connection limit reached");
                                continue;
                            };
                            let Ok(hs_permit) =
                                Arc::clone(&server.handshake_sem).try_acquire_owned()
                            else {
                                tracing::warn!("mtls handshake limit reached");
                                continue;
                            };
                            let srv = Arc::clone(&server);
                            let acc = acceptor.clone();
                            server
                                .spawn_connection_task(async move {
                                    let _conn_permit = conn_permit;
                                    let tls_res = tokio::select! {
                                        res = complete_tls_handshake(acc, tcp) => res,
                                        () = srv.cancel.cancelled() => return,
                                    };
                                    drop(hs_permit);
                                    match tls_res {
                                        Ok((stream, auth)) => {
                                            srv.serve_connection(stream, auth).await;
                                        }
                                        Err(error) => {
                                            tracing::warn!(%error, "mtls handshake failed");
                                        }
                                    }
                                })
                                .await;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "mtls tcp accept failed");
                            tokio::select! {
                                () = sleep(ACCEPT_ERR_BACKOFF) => {}
                                () = server.cancel.cancelled() => break,
                            }
                        }
                    }
                }
            });
        }

        Ok((
            BusServerHandle {
                cancel: shared.cancel.clone(),
                trusted: Arc::clone(&shared.trusted),
                active_sessions: Arc::clone(&shared.active_sessions),
                tasks,
                conn_tasks: Arc::clone(&shared.conn_tasks),
            },
            bound_addr,
        ))
    }

    #[allow(clippy::too_many_lines)]
    async fn serve_connection<S>(&self, stream: S, auth: PeerAuth)
    where
        S: BusTransport,
    {
        let conn_cancel = self.cancel.child_token();
        let compress_frames = matches!(auth, PeerAuth::RemoteMtls { .. });
        let Ok(mut conn) =
            handshake_and_spawn(stream, true, compress_frames, conn_cancel.clone()).await
        else {
            return;
        };
        let hello_recv = tokio::select! {
            res = timeout(HANDSHAKE_TIMEOUT, conn.control.recv()) => res,
            () = conn_cancel.cancelled() => return,
        };
        let Ok(Some(hello_frame)) = hello_recv else {
            conn_cancel.cancel();
            return;
        };
        let Ok(Message::Hello {
            role: requested_role,
            instance,
            manifest,
            ..
        }) = Message::decode_owned(hello_frame)
        else {
            send_error(&conn.mux, 0, 400, "expected hello frame").await;
            conn_cancel.cancel();
            return;
        };

        let (role, granted) = match self.authorize(&auth, requested_role, manifest.as_ref()) {
            Ok(pair) => pair,
            Err(message) => {
                send_error(&conn.mux, 0, 403, &message).await;
                conn_cancel.cancel();
                return;
            }
        };

        let (peer_key, peer_node_id, _session_guard) = match &auth {
            PeerAuth::RemoteMtls { public_key } => {
                let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
                {
                    let mut sessions = self.active_sessions.lock();
                    sessions
                        .entry(*public_key)
                        .or_default()
                        .push((session_id, conn_cancel.clone()));
                }
                let guard = ActiveSessionGuard {
                    sessions: Arc::clone(&self.active_sessions),
                    key: *public_key,
                    session_id,
                };
                (Some(*public_key), Some(public_key.node_id()), Some(guard))
            }
            PeerAuth::LocalUnix { .. } => (None, None, None),
        };

        let dynamic = if instance.is_some() || manifest.is_some() {
            if !matches!(role, PeerRole::Module | PeerRole::Admin) {
                send_error(
                    &conn.mux,
                    0,
                    403,
                    "dynamic module registration requires module or admin role",
                )
                .await;
                conn_cancel.cancel();
                return;
            }
            match register_dynamic_if_requested(
                &self.client,
                instance,
                manifest,
                granted,
                conn_cancel.clone(),
            ) {
                Ok(session) => session.map(Arc::new),
                Err(message) => {
                    send_error(&conn.mux, 0, 409, &message).await;
                    conn_cancel.cancel();
                    return;
                }
            }
        } else {
            None
        };

        conn.mux.mark_authenticated();
        let ack = Message::HelloAck {
            node_id: self.client.node_id(),
            granted,
            credits: INITIAL_CREDITS,
        };
        if conn.mux.send(0, &ack, false).await.is_err() {
            conn_cancel.cancel();
            return;
        }

        if let Some(session) = &dynamic
            && granted.contains(Capabilities::COMMANDS)
        {
            spawn_command_forwarder(
                Arc::clone(session),
                Arc::clone(&conn.mux),
                conn_cancel.clone(),
            );
        }

        spawn_control_loop(conn.control, Arc::clone(&conn.mux), conn_cancel.clone());

        let state = Arc::new(SessionState {
            client: self.client.clone(),
            trusted: Arc::clone(&self.trusted),
            relay: Arc::clone(&self.relay),
            objects: self.objects.clone(),
            upload_sem: Arc::clone(&self.upload_sem),
            role,
            granted,
            peer_key,
            peer_node_id,
            dynamic,
            conn_cancel: conn_cancel.clone(),
        });

        let mut handlers = JoinSet::new();
        loop {
            while handlers.try_join_next().is_some() {}
            while handlers.len() >= MAX_CONCURRENT_HANDLERS_PER_CONN {
                tokio::select! {
                    _ = handlers.join_next() => {}
                    () = conn_cancel.cancelled() => break,
                }
            }
            let next = tokio::select! {
                item = conn.incoming.recv() => item,
                () = conn_cancel.cancelled() => None,
            };
            let Some(item) = next else {
                break;
            };
            if !state.is_still_trusted() {
                send_error(&conn.mux, 0, 403, "peer trust revoked").await;
                break;
            }
            let mux = Arc::clone(&conn.mux);
            let session = Arc::clone(&state);
            let cancel = conn_cancel.clone();
            match item {
                Incoming::Unary { stream_id, frame } => {
                    handlers.spawn(async move {
                        handle_unary(stream_id, frame, &mux, &session).await;
                    });
                }
                Incoming::Stream { stream_id, rx } => {
                    handlers.spawn(async move {
                        handle_stream(stream_id, rx, mux, session, cancel).await;
                    });
                }
            }
        }
        conn_cancel.cancel();
        while handlers.join_next().await.is_some() {}
    }

    fn authorize(
        &self,
        auth: &PeerAuth,
        requested_role: PeerRole,
        manifest: Option<&Manifest>,
    ) -> Result<(PeerRole, Capabilities), String> {
        match auth {
            PeerAuth::LocalUnix { .. } => {
                let caps = match requested_role {
                    PeerRole::Admin => Capabilities::ALL,
                    PeerRole::Module => manifest.map_or(Capabilities::NONE, |m| m.capabilities),
                    role => role.default_capabilities(),
                };
                Ok((requested_role, caps))
            }
            PeerAuth::RemoteMtls { public_key } => {
                let trusted = self.trusted.read();
                let policy = trusted
                    .get(public_key)
                    .ok_or_else(|| "peer key is not authorized".to_owned())?;
                Ok((policy.role, policy.capabilities))
            }
        }
    }
}

impl BusServerHandle {
    pub fn revoke_peer(&self, key: &NodePublicKey) {
        self.trusted.write().remove(key);
        let tokens = self.active_sessions.lock().remove(key);
        if let Some(list) = tokens {
            for (_, token) in list {
                token.cancel();
            }
        }
    }

    pub fn active_remote_sessions(&self) -> usize {
        self.active_sessions.lock().values().map(Vec::len).sum()
    }

    pub async fn stop(mut self) {
        self.cancel.cancel();
        while self.tasks.join_next().await.is_some() {}
        let mut conns = self.conn_tasks.lock().await;
        while conns.join_next().await.is_some() {}
    }
}

impl Drop for BusServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Read for VerifiedChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished {
            return Ok(0);
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(UploadMsg::Chunk(chunk)) => {
                    self.seen = self.seen.saturating_add(chunk.len() as u64);
                    if self.seen > self.expected_size {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "uploaded file exceeds declared size",
                        ));
                    }
                    self.hasher.update(&chunk);
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(UploadMsg::Finish) => {
                    self.finished = true;
                    if self.seen != self.expected_size {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "uploaded file ended before declared size",
                        ));
                    }
                    let digest: [u8; 32] = self.hasher.clone().finalize().into();
                    if FileHash::from(digest) != self.expected_hash {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "uploaded file checksum does not match expected hash",
                        ));
                    }
                    return Ok(0);
                }
                None => {
                    self.finished = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "uploaded file stream closed without finish",
                    ));
                }
            }
        }
        let available = &self.current[self.offset..];
        let take = available.len().min(buf.len());
        buf[..take].copy_from_slice(&available[..take]);
        self.offset += take;
        Ok(take)
    }
}

fn register_dynamic_if_requested(
    client: &KernelClient,
    instance: Option<InstanceName>,
    manifest: Option<Manifest>,
    granted: Capabilities,
    cancel: CancellationToken,
) -> Result<Option<DynamicSession>, String> {
    let (Some(instance), Some(mut manifest)) = (instance, manifest) else {
        return Ok(None);
    };
    manifest.capabilities =
        Capabilities::from_bits_truncate(manifest.capabilities.bits() & granted.bits());
    client
        .register_dynamic(instance, &manifest, cancel)
        .map(Some)
        .map_err(|error| error.to_string())
}

fn spawn_command_forwarder(
    session: Arc<DynamicSession>,
    mux: Arc<Multiplexer>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let ctx = session.context().clone();
        let target = ctx.instance().to_string();
        loop {
            let next = tokio::select! {
                req = ctx.next_request() => req,
                () = cancel.cancelled() => break,
            };
            let Ok(request) = next else {
                break;
            };
            let wire = Message::CommandRequest {
                target: target.clone(),
                command: request.command().to_owned(),
                payload: request.payload().clone(),
            };
            match timeout(COMMAND_FORWARD_TIMEOUT, mux.request(&wire)).await {
                Ok(Ok(Message::CommandReply { outcome })) => request.answer(outcome),
                Ok(Ok(Message::Error { message, .. })) => request.answer(Err(message)),
                Ok(Ok(_)) => {
                    request.answer(Err("unexpected reply from external module".to_owned()));
                }
                Ok(Err(_)) => {
                    request.answer(Err("external module disconnected".to_owned()));
                    break;
                }
                Err(_) => {
                    request.answer(Err("external module command timed out".to_owned()));
                }
            }
        }
    });
}

fn spawn_control_loop(
    mut control_rx: mpsc::Receiver<Frame>,
    mux: Arc<Multiplexer>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                f = control_rx.recv() => f,
                () = cancel.cancelled() => None,
            };
            let Some(frame) = frame else {
                break;
            };
            if frame.kind == FrameKind::Ping
                && let Ok(Message::Ping(nonce)) = Message::decode_owned(frame)
            {
                let _ = mux.send(0, &Message::Pong(nonce), false).await;
            }
        }
    });
}

async fn handle_unary(stream_id: u32, frame: Frame, mux: &Multiplexer, session: &SessionState) {
    if !session.is_still_trusted() {
        send_error(mux, stream_id, 403, "peer trust revoked").await;
        session.conn_cancel.cancel();
        return;
    }
    let Ok(msg) = Message::decode_owned(frame) else {
        send_error(mux, stream_id, 400, "invalid request frame").await;
        return;
    };
    dispatch_unary(stream_id, msg, mux, session).await;
}

async fn dispatch_unary(stream_id: u32, msg: Message, mux: &Multiplexer, session: &SessionState) {
    match msg {
        Message::StatusRequest => {
            if session.role != PeerRole::Admin {
                send_error(mux, stream_id, 403, "admin role required").await;
                return;
            }
            let reply = Message::StatusReply(session.client.status());
            let _ = mux.send(stream_id, &reply, true).await;
        }
        Message::CommandRequest {
            target,
            command,
            payload,
        } => {
            if session.role != PeerRole::Admin && !session.granted.contains(Capabilities::COMMANDS)
            {
                send_error(mux, stream_id, 403, "commands capability required").await;
                return;
            }
            let outcome = session
                .client
                .command(&target, &command, payload)
                .await
                .map_err(|error| error.to_string());
            let _ = mux
                .send(stream_id, &Message::CommandReply { outcome }, true)
                .await;
        }
        Message::QueryRequest(query) => {
            handle_query(stream_id, query, mux, session).await;
        }
        Message::StreamsRequest => {
            handle_streams(stream_id, mux, session).await;
        }
        Message::LatestRequest {
            stream,
            before,
            limit,
        } => {
            handle_latest(stream_id, stream, before, limit, mux, session).await;
        }
        Message::FindRequest { stream, key } => {
            handle_find(stream_id, stream, key, mux, session).await;
        }
        Message::OrderedQueryRequest { query, sort_order } => {
            handle_ordered_query(stream_id, query, sort_order, mux, session).await;
        }
        Message::AggregateRequest(query) => {
            handle_aggregate(stream_id, query, mux, session).await;
        }
        Message::FileHeadRequest { hash } => {
            handle_file_head(stream_id, hash, mux, session).await;
        }
        Message::Emit {
            source,
            lane,
            wait_ack,
            drafts,
        } => {
            handle_emit(stream_id, source, lane, wait_ack, drafts, mux, session).await;
        }
        Message::FileCheck { hashes } => {
            handle_file_check(stream_id, hashes, mux, session).await;
        }
        Message::FileGetRequest { hash } => {
            handle_file_get(stream_id, hash, mux, session).await;
        }
        Message::RelayBatch { via, lane, events } => {
            handle_relay_unary(stream_id, &via, lane, events, mux, session).await;
        }
        Message::ObjectGetRange { key, offset, len } => {
            handle_object_get(stream_id, &key, offset, len, mux, session).await;
        }
        Message::ObjectHead { key } => {
            handle_object_head(stream_id, &key, mux, session).await;
        }
        Message::ObjectDelete { key } => {
            handle_object_delete(stream_id, &key, mux, session).await;
        }
        _ => {
            send_error(mux, stream_id, 400, "unexpected request frame").await;
        }
    }
}

async fn handle_stream(
    stream_id: u32,
    mut rx: StreamRx,
    mux: Arc<Multiplexer>,
    session: Arc<SessionState>,
    cancel: CancellationToken,
) {
    if !session.is_still_trusted() {
        send_error(&mux, stream_id, 403, "peer trust revoked").await;
        session.conn_cancel.cancel();
        return;
    }
    let (first, end) = match rx.recv_message().await {
        Ok(Some(pair)) => pair,
        Err(TransportError::Wire(_)) => {
            drop(rx);
            send_error(&mux, stream_id, 400, "invalid request frame").await;
            return;
        }
        Ok(None) | Err(_) => return,
    };
    match first {
        Message::SubscribeRequest {
            interest,
            start,
            order,
        } => {
            handle_subscribe(
                stream_id, rx, interest, start, order, &mux, &session, cancel,
            )
            .await;
        }
        Message::FilePutStart {
            expected_hash,
            hint,
            total_size,
        } => {
            handle_file_put(
                stream_id,
                rx,
                expected_hash,
                hint,
                total_size,
                &mux,
                &session,
                cancel,
            )
            .await;
        }
        Message::ObjectPutStart {
            key,
            total_size,
            sha256,
        } => {
            handle_object_put(
                stream_id, rx, key, total_size, sha256, &mux, &session, cancel,
            )
            .await;
        }
        Message::RelayBatch { via, lane, events } if !end => {
            handle_relay_stream(stream_id, rx, via, lane, events, mux, session, cancel).await;
        }
        Message::Emit {
            source,
            lane,
            wait_ack,
            drafts,
        } if !end => {
            handle_emit_stream(
                stream_id, rx, source, lane, wait_ack, drafts, mux, session, cancel,
            )
            .await;
        }
        other => {
            dispatch_unary(stream_id, other, &mux, &session).await;
        }
    }
}

fn validate_relay_peer_origins(
    session: &SessionState,
    via: &[NodeId],
    events: &[Event],
) -> Result<Vec<NodeId>, (u16, String)> {
    let mut effective_via = via.to_vec();
    if let Some(peer_node) = session.peer_node_id {
        if session.role == PeerRole::RelayEdge {
            for event in events {
                let Some(origin) = event.origin else {
                    return Err((422, "relayed event is missing its origin stamp".to_owned()));
                };
                if origin.node != peer_node {
                    return Err((
                        403,
                        format!(
                            "relay edge {} cannot emit origin {}",
                            peer_node, origin.node
                        ),
                    ));
                }
            }
        }
        if !effective_via.contains(&peer_node) {
            effective_via.push(peer_node);
        }
    }
    Ok(effective_via)
}

async fn handle_relay_unary(
    stream_id: u32,
    via: &[NodeId],
    lane: IngressLane,
    events: Vec<Event>,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::RELAY_EMIT) {
        send_error(mux, stream_id, 403, "relay_emit capability required").await;
        return;
    }
    let effective_via = match validate_relay_peer_origins(session, via, &events) {
        Ok(v) => v,
        Err((code, msg)) => {
            send_error(mux, stream_id, code, &msg).await;
            return;
        }
    };
    match session
        .relay
        .accept_batch(&session.client, &effective_via, lane, events)
        .await
    {
        Ok(outcome) => {
            let reply = Message::RelayAck {
                accepted: outcome.accepted,
                deduplicated: outcome.deduplicated,
                high_water: outcome.high_water,
            };
            let _ = mux.send(stream_id, &reply, true).await;
        }
        Err(error) => {
            send_error(mux, stream_id, 422, &error.to_string()).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_relay_stream(
    stream_id: u32,
    mut rx: StreamRx,
    first_via: Vec<NodeId>,
    first_lane: IngressLane,
    first_events: Vec<Event>,
    mux: Arc<Multiplexer>,
    session: Arc<SessionState>,
    cancel: CancellationToken,
) {
    if !session.granted.contains(Capabilities::RELAY_EMIT) {
        drop(rx);
        send_error(&mux, stream_id, 403, "relay_emit capability required").await;
        return;
    }
    let (ack_tx, ack_rx) = mpsc::channel::<InFlightRelay>(RELAY_PIPELINE_DEPTH);
    let ack_mux = Arc::clone(&mux);
    let ack_session = Arc::clone(&session);
    let ack_cancel = cancel.clone();
    let ack_task = tokio::spawn(async move {
        run_relay_ack_loop(stream_id, ack_rx, ack_mux, ack_session, ack_cancel).await;
    });

    let mut stream_hwm: HashMap<NodeId, Sequence> = HashMap::new();
    let mut stream_keys = DedupWindow::new(session.relay.dedup_window_capacity().min(65_536));
    if !submit_relay_step(
        &session,
        &first_via,
        first_lane,
        first_events,
        false,
        &mut stream_hwm,
        &mut stream_keys,
        &ack_tx,
    )
    .await
    {
        drop(rx);
        drop(ack_tx);
        let _ = ack_task.await;
        return;
    }

    loop {
        let next = tokio::select! {
            msg = rx.recv_message() => msg,
            () = cancel.cancelled() => break,
        };
        let (msg, end) = match next {
            Ok(Some(pair)) => pair,
            Err(TransportError::Wire(_)) => {
                let _ = ack_tx
                    .send(InFlightRelay::Error {
                        code: 400,
                        message: "invalid relay frame".to_owned(),
                    })
                    .await;
                break;
            }
            Ok(None) | Err(_) => break,
        };
        if !session.is_still_trusted() {
            let _ = ack_tx
                .send(InFlightRelay::Error {
                    code: 403,
                    message: "peer trust revoked".to_owned(),
                })
                .await;
            break;
        }
        let Message::RelayBatch { via, lane, events } = msg else {
            let _ = ack_tx
                .send(InFlightRelay::Error {
                    code: 400,
                    message: "expected relay batch frame".to_owned(),
                })
                .await;
            break;
        };
        let keep_going = submit_relay_step(
            &session,
            &via,
            lane,
            events,
            end,
            &mut stream_hwm,
            &mut stream_keys,
            &ack_tx,
        )
        .await;
        if !keep_going || end {
            break;
        }
    }

    drop(rx);
    drop(ack_tx);
    let _ = ack_task.await;
}

#[allow(clippy::too_many_arguments)]
async fn submit_relay_step(
    session: &SessionState,
    via: &[NodeId],
    lane: IngressLane,
    events: Vec<Event>,
    end_stream: bool,
    stream_hwm: &mut HashMap<NodeId, Sequence>,
    stream_keys: &mut DedupWindow,
    ack_tx: &mpsc::Sender<InFlightRelay>,
) -> bool {
    let effective_via = match validate_relay_peer_origins(session, via, &events) {
        Ok(v) => v,
        Err((code, message)) => {
            let _ = ack_tx.send(InFlightRelay::Error { code, message }).await;
            return false;
        }
    };
    let filtered = match session
        .relay
        .prepare_batch(
            &session.client,
            &effective_via,
            events,
            Some(stream_hwm),
            Some(stream_keys),
        )
        .await
    {
        Ok(filtered) => filtered,
        Err(error) => {
            let _ = ack_tx
                .send(InFlightRelay::Error {
                    code: 422,
                    message: error.to_string(),
                })
                .await;
            return false;
        }
    };
    let receipt = if filtered.accepted_events.is_empty() {
        None
    } else {
        match session
            .client
            .ingest_relayed_submit(filtered.accepted_events, lane)
            .await
        {
            Ok(rx) => rx,
            Err(error) => {
                let _ = ack_tx
                    .send(InFlightRelay::Error {
                        code: 422,
                        message: error.to_string(),
                    })
                    .await;
                return false;
            }
        }
    };
    ack_tx
        .send(InFlightRelay::Batch {
            accepted: filtered.accepted,
            deduplicated: filtered.deduplicated,
            pending_hwm: filtered.pending_hwm,
            pending_keys: filtered.pending_keys,
            pending_stride_offsets: filtered.pending_stride_offsets,
            receipt,
            end_stream,
        })
        .await
        .is_ok()
}

fn drain_ready_relays(
    ack_rx: &mut mpsc::Receiver<InFlightRelay>,
    peeked: &mut Option<InFlightRelay>,
    ready: &mut Vec<ReadyRelay>,
    merged_hwm: &mut Vec<(NodeId, Sequence)>,
    merged_keys: &mut Vec<DedupKey>,
    merged_strides: &mut Vec<(NodeId, u64, Sequence, Sequence)>,
) -> Option<(u16, String)> {
    while let Ok(next) = ack_rx.try_recv() {
        match next {
            InFlightRelay::Error { code, message } => return Some((code, message)),
            InFlightRelay::Batch {
                accepted,
                deduplicated,
                pending_hwm,
                pending_keys,
                pending_stride_offsets,
                mut receipt,
                end_stream,
            } => {
                let first_hub_seq = if let Some(rx) = receipt.as_mut() {
                    match rx.try_recv() {
                        Ok(seq) => Some(seq),
                        Err(oneshot::error::TryRecvError::Empty) => {
                            *peeked = Some(InFlightRelay::Batch {
                                accepted,
                                deduplicated,
                                pending_hwm,
                                pending_keys,
                                pending_stride_offsets,
                                receipt,
                                end_stream,
                            });
                            return None;
                        }
                        Err(oneshot::error::TryRecvError::Closed) => {
                            return Some((500, "hub journal closed during relay".to_owned()));
                        }
                    }
                } else {
                    None
                };
                merged_hwm.extend_from_slice(&pending_hwm);
                merged_keys.extend_from_slice(&pending_keys);
                merged_strides.extend(resolve_stride_offsets(
                    first_hub_seq,
                    &pending_stride_offsets,
                ));
                ready.push(ReadyRelay {
                    accepted,
                    deduplicated,
                    pending_hwm,
                    end_stream,
                });
            }
        }
    }
    None
}

async fn run_relay_ack_loop(
    stream_id: u32,
    mut ack_rx: mpsc::Receiver<InFlightRelay>,
    mux: Arc<Multiplexer>,
    session: Arc<SessionState>,
    cancel: CancellationToken,
) {
    let mut peeked: Option<InFlightRelay> = None;
    let mut ready: Vec<ReadyRelay> = Vec::with_capacity(RELAY_PIPELINE_DEPTH);
    let mut merged_hwm: Vec<(NodeId, Sequence)> = Vec::new();
    let mut merged_keys: Vec<DedupKey> = Vec::new();
    let mut merged_strides: Vec<(NodeId, u64, Sequence, Sequence)> = Vec::new();

    loop {
        let first = if let Some(item) = peeked.take() {
            item
        } else {
            let next = tokio::select! {
                item = ack_rx.recv() => item,
                () = cancel.cancelled() => None,
            };
            let Some(item) = next else {
                break;
            };
            item
        };

        ready.clear();
        merged_hwm.clear();
        merged_keys.clear();
        merged_strides.clear();

        match first {
            InFlightRelay::Error { code, message } => {
                send_error(&mux, stream_id, code, &message).await;
                return;
            }
            InFlightRelay::Batch {
                accepted,
                deduplicated,
                pending_hwm,
                pending_keys,
                pending_stride_offsets,
                receipt,
                end_stream,
            } => {
                let first_hub_seq = if let Some(rx) = receipt {
                    if let Ok(seq) = rx.await {
                        Some(seq)
                    } else {
                        send_error(&mux, stream_id, 500, "hub journal closed during relay").await;
                        return;
                    }
                } else {
                    None
                };
                merged_hwm.extend_from_slice(&pending_hwm);
                merged_keys.extend_from_slice(&pending_keys);
                merged_strides.extend(resolve_stride_offsets(
                    first_hub_seq,
                    &pending_stride_offsets,
                ));
                ready.push(ReadyRelay {
                    accepted,
                    deduplicated,
                    pending_hwm,
                    end_stream,
                });
            }
        }

        let trailing_error = drain_ready_relays(
            &mut ack_rx,
            &mut peeked,
            &mut ready,
            &mut merged_hwm,
            &mut merged_keys,
            &mut merged_strides,
        );

        if let Err(error) = session
            .relay
            .commit_hwms_batch(&session.client, &merged_hwm, &merged_keys, &merged_strides)
            .await
        {
            send_error(&mux, stream_id, 500, &error.to_string()).await;
            return;
        }

        for item in &ready {
            let reply = Message::RelayAck {
                accepted: item.accepted,
                deduplicated: item.deduplicated,
                high_water: item.pending_hwm.clone(),
            };
            if mux.send(stream_id, &reply, item.end_stream).await.is_err() {
                return;
            }
        }

        if let Some((code, message)) = trailing_error {
            send_error(&mux, stream_id, code, &message).await;
            return;
        }
    }
}

async fn stream_query_frames(
    stream_id: u32,
    mux: &Multiplexer,
    mut rx: mpsc::Receiver<Result<Frame, String>>,
    worker: tokio::task::JoinHandle<()>,
) {
    while let Some(item) = rx.recv().await {
        match item {
            Ok(frame) => {
                if mux.send_frame(frame).await.is_err() {
                    break;
                }
            }
            Err(message) => {
                send_error(mux, stream_id, 500, &message).await;
                break;
            }
        }
    }
    drop(rx);
    let _ = worker.await;
}

fn push_query_row(
    stream_id: u32,
    stored: StoredEventRef<'_>,
    encoder: &mut QueryReplyEncoder,
    tx: &mpsc::Sender<Result<Frame, String>>,
    err_slot: &mut Option<String>,
) -> bool {
    if encoder.should_flush_ref(stored) {
        match encoder.take_frame(stream_id, false) {
            Ok(frame) => {
                if tx.blocking_send(Ok(frame)).is_err() {
                    return false;
                }
            }
            Err(err) => {
                *err_slot = Some(err.to_string());
                return false;
            }
        }
    }
    if let Err(err) = encoder.push_ref(stored) {
        *err_slot = Some(err.to_string());
        return false;
    }
    true
}

fn finish_query_stream(
    stream_id: u32,
    encoder: QueryReplyEncoder,
    err_slot: Option<String>,
    visit_res: Result<(), StorageError>,
    tx: &mpsc::Sender<Result<Frame, String>>,
) {
    if let Err(error) = visit_res {
        let _ = tx.blocking_send(Err(error.to_string()));
        return;
    }
    if let Some(err) = err_slot {
        let _ = tx.blocking_send(Err(err));
        return;
    }
    match encoder.finish(stream_id, true) {
        Ok(frame) => {
            let _ = tx.blocking_send(Ok(frame));
        }
        Err(error) => {
            let _ = tx.blocking_send(Err(error.to_string()));
        }
    }
}

async fn handle_query(stream_id: u32, mut query: Query, mux: &Multiplexer, session: &SessionState) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    if query.limit == 0 || query.limit > MAX_BUS_QUERY_LIMIT {
        query.limit = MAX_BUS_QUERY_LIMIT;
    }
    let reader = Arc::clone(session.client.journal());
    let compress = mux.compress_frames();
    let (tx, rx) = mpsc::channel(QUERY_STREAM_BUFFER);
    let worker = tokio::task::spawn_blocking(move || {
        let mut encoder = QueryReplyEncoder::with_compression(compress);
        let mut err_slot = None;
        let visit_res = reader.visit_query(&query, &mut |stored| {
            push_query_row(stream_id, stored, &mut encoder, &tx, &mut err_slot)
        });
        finish_query_stream(stream_id, encoder, err_slot, visit_res, &tx);
    });
    stream_query_frames(stream_id, mux, rx, worker).await;
}

async fn handle_streams(stream_id: u32, mux: &Multiplexer, session: &SessionState) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    let reader = Arc::clone(session.client.journal());
    match tokio::task::spawn_blocking(move || reader.streams()).await {
        Ok(Ok(streams)) => {
            let _ = mux
                .send(stream_id, &Message::StreamsReply(streams), true)
                .await;
        }
        Ok(Err(error)) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
        Err(_) => {
            send_error(mux, stream_id, 500, "streams task interrupted").await;
        }
    }
}

async fn handle_latest(
    stream_id: u32,
    stream: StreamId,
    before: Option<Cursor>,
    limit: u32,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    let capped = (limit as usize).clamp(1, MAX_BUS_QUERY_LIMIT);
    let Some(limit_nz) = NonZeroUsize::new(capped) else {
        return;
    };
    let reader = Arc::clone(session.client.journal());
    let compress = mux.compress_frames();
    let (tx, rx) = mpsc::channel(QUERY_STREAM_BUFFER);
    let worker = tokio::task::spawn_blocking(move || {
        let mut encoder = QueryReplyEncoder::with_compression(compress);
        let mut err_slot = None;
        let visit_res = reader.visit_latest(&stream, before, limit_nz, &mut |stored| {
            push_query_row(stream_id, stored, &mut encoder, &tx, &mut err_slot)
        });
        finish_query_stream(stream_id, encoder, err_slot, visit_res, &tx);
    });
    stream_query_frames(stream_id, mux, rx, worker).await;
}

async fn handle_find(
    stream_id: u32,
    stream: StreamId,
    key: Key,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    let reader = Arc::clone(session.client.journal());
    let compress = mux.compress_frames();
    let (tx, rx) = mpsc::channel(QUERY_STREAM_BUFFER);
    let worker = tokio::task::spawn_blocking(move || {
        let mut encoder = QueryReplyEncoder::with_compression(compress);
        let mut err_slot = None;
        let visit_res = reader.visit_find(&stream, &key, &mut |stored| {
            push_query_row(stream_id, stored, &mut encoder, &tx, &mut err_slot)
        });
        finish_query_stream(stream_id, encoder, err_slot, visit_res, &tx);
    });
    stream_query_frames(stream_id, mux, rx, worker).await;
}

type AtDescRank = (i64, Option<[u8; 16]>, Option<u64>, u64);

struct AtDescHeapRow {
    rank: AtDescRank,
    event: StoredEvent,
}

impl PartialEq for AtDescHeapRow {
    fn eq(&self, other: &Self) -> bool {
        self.rank == other.rank
    }
}

impl Eq for AtDescHeapRow {}

impl PartialOrd for AtDescHeapRow {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AtDescHeapRow {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank.cmp(&other.rank)
    }
}

struct SeqAscHeapRow {
    seq: u64,
    event: StoredEvent,
}

impl PartialEq for SeqAscHeapRow {
    fn eq(&self, other: &Self) -> bool {
        self.seq == other.seq
    }
}

impl Eq for SeqAscHeapRow {}

impl PartialOrd for SeqAscHeapRow {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SeqAscHeapRow {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.seq.cmp(&other.seq)
    }
}

#[inline]
fn at_desc_rank_ref(stored: StoredEventRef<'_>) -> AtDescRank {
    (
        stored.at.as_millis(),
        stored.origin.map(|o| *o.node.as_bytes()),
        stored.origin.map(|o| o.sequence.get()),
        stored.sequence.get(),
    )
}

/// Executes an ordered filter query strictly locally using a bounded `O(limit)` heap.
pub(crate) fn execute_local_ordered_query(
    reader: &dyn JournalReader,
    mut query: FilterQuery,
    sort_order: QuerySortOrder,
) -> Result<Vec<StoredEvent>, StorageError> {
    query.validate()?;
    let limit = if query.limit == 0 || query.limit > MAX_BUS_QUERY_LIMIT {
        MAX_BUS_QUERY_LIMIT
    } else {
        query.limit
    };
    query.limit = 0;

    match sort_order {
        QuerySortOrder::AtDesc => {
            let mut heap: BinaryHeap<Reverse<AtDescHeapRow>> =
                BinaryHeap::with_capacity(limit.min(1_024) + 1);
            reader.visit_filter(&query, &mut |stored| {
                let rank = at_desc_rank_ref(stored);
                if heap.len() < limit {
                    heap.push(Reverse(AtDescHeapRow {
                        rank,
                        event: stored.to_owned(),
                    }));
                } else if let Some(Reverse(min_row)) = heap.peek()
                    && rank > min_row.rank
                {
                    let _ = heap.pop();
                    heap.push(Reverse(AtDescHeapRow {
                        rank,
                        event: stored.to_owned(),
                    }));
                }
                true
            })?;
            let mut out = Vec::with_capacity(heap.len());
            while let Some(Reverse(row)) = heap.pop() {
                out.push(row.event);
            }
            out.reverse();
            Ok(out)
        }
        QuerySortOrder::SequenceAsc => {
            let mut heap: BinaryHeap<SeqAscHeapRow> =
                BinaryHeap::with_capacity(limit.min(1_024) + 1);
            reader.visit_filter(&query, &mut |stored| {
                let seq = stored.sequence.get();
                if heap.len() < limit {
                    heap.push(SeqAscHeapRow {
                        seq,
                        event: stored.to_owned(),
                    });
                } else if let Some(max_row) = heap.peek()
                    && seq < max_row.seq
                {
                    let _ = heap.pop();
                    heap.push(SeqAscHeapRow {
                        seq,
                        event: stored.to_owned(),
                    });
                }
                true
            })?;
            let mut out = Vec::with_capacity(heap.len());
            while let Some(row) = heap.pop() {
                out.push(row.event);
            }
            out.reverse();
            Ok(out)
        }
    }
}

async fn handle_ordered_query(
    stream_id: u32,
    query: FilterQuery,
    sort_order: QuerySortOrder,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    if let Err(err) = query.validate() {
        send_error(mux, stream_id, 400, &err.to_string()).await;
        return;
    }
    let reader = Arc::clone(session.client.journal());
    let compress = mux.compress_frames();
    let (tx, rx) = mpsc::channel(QUERY_STREAM_BUFFER);
    let worker = tokio::task::spawn_blocking(move || {
        let mut encoder = QueryReplyEncoder::with_compression(compress);
        let mut err_slot = None;
        let run_res = execute_local_ordered_query(reader.as_ref(), query, sort_order).map(|rows| {
            for stored in rows {
                if !push_query_row(stream_id, stored.as_ref(), &mut encoder, &tx, &mut err_slot) {
                    break;
                }
            }
        });
        finish_query_stream(stream_id, encoder, err_slot, run_res, &tx);
    });
    stream_query_frames(stream_id, mux, rx, worker).await;
}

async fn handle_aggregate(
    stream_id: u32,
    query: AggregateQuery,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    if let Err(err) = query.validate() {
        send_error(mux, stream_id, 400, &err.to_string()).await;
        return;
    }
    let reader = Arc::clone(session.client.journal());
    match tokio::task::spawn_blocking(move || reader.aggregate_partial(&query)).await {
        Ok(Ok(partial)) => {
            let _ = mux
                .send(stream_id, &Message::AggregateReply(partial), true)
                .await;
        }
        Ok(Err(error)) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
        Err(_) => {
            send_error(mux, stream_id, 500, "aggregate task interrupted").await;
        }
    }
}

async fn handle_file_head(
    stream_id: u32,
    hash: FileHash,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::READ_FILES) {
        send_error(mux, stream_id, 403, "read_files capability required").await;
        return;
    }
    let files = Arc::clone(session.client.files());
    match tokio::task::spawn_blocking(move || files.exists(&hash)).await {
        Ok(Ok(meta)) => {
            let _ = mux
                .send(stream_id, &Message::FileHeadReply { meta }, true)
                .await;
        }
        Ok(Err(error)) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
        Err(_) => {
            send_error(mux, stream_id, 500, "file head task interrupted").await;
        }
    }
}

async fn handle_emit(
    stream_id: u32,
    source: Option<InstanceName>,
    lane: IngressLane,
    wait_ack: bool,
    mut drafts: Vec<kernel::Draft>,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::EMIT) {
        send_error(mux, stream_id, 403, "emit capability required").await;
        return;
    }
    if let Some(dynamic) = &session.dynamic {
        if let Some(ref requested) = source
            && requested != dynamic.context().instance()
        {
            send_error(
                mux,
                stream_id,
                403,
                "emit source must match registered module instance",
            )
            .await;
            return;
        }
        if session.peer_node_id.is_some() {
            for draft in &mut drafts {
                draft.origin = None;
            }
        }
        let ctx = dynamic.context();
        let result = if wait_ack {
            ctx.emit_batch(drafts, lane).await
        } else {
            ctx.emit_many_unacked(drafts, lane).await.map(|()| None)
        };
        match result {
            Ok(first_sequence) => {
                let _ = mux
                    .send(stream_id, &Message::EmitAck { first_sequence }, true)
                    .await;
            }
            Err(error) => {
                send_error(mux, stream_id, 400, &error.to_string()).await;
            }
        }
        return;
    }
    if !matches!(session.role, PeerRole::Admin | PeerRole::Module) {
        send_error(mux, stream_id, 403, "admin or module role required").await;
        return;
    }
    let Some(src) = source else {
        send_error(
            mux,
            stream_id,
            400,
            "source instance required when not registered as dynamic module",
        )
        .await;
        return;
    };
    match session.client.ingest_drafts(src, drafts, lane).await {
        Ok(first_sequence) => {
            let reply_seq = if wait_ack { first_sequence } else { None };
            let _ = mux
                .send(
                    stream_id,
                    &Message::EmitAck {
                        first_sequence: reply_seq,
                    },
                    true,
                )
                .await;
        }
        Err(error) => {
            send_error(mux, stream_id, 400, &error.to_string()).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_emit_stream(
    stream_id: u32,
    mut rx: StreamRx,
    first_source: Option<InstanceName>,
    first_lane: IngressLane,
    first_wait_ack: bool,
    first_drafts: Vec<kernel::Draft>,
    mux: Arc<Multiplexer>,
    session: Arc<SessionState>,
    cancel: CancellationToken,
) {
    if !session.granted.contains(Capabilities::EMIT) {
        drop(rx);
        send_error(&mux, stream_id, 403, "emit capability required").await;
        return;
    }
    let (ack_tx, ack_rx) = mpsc::channel::<InFlightEmit>(EMIT_PIPELINE_DEPTH);
    let ack_mux = Arc::clone(&mux);
    let ack_cancel = cancel.clone();
    let ack_task = tokio::spawn(async move {
        run_emit_ack_loop(stream_id, ack_rx, ack_mux, ack_cancel).await;
    });

    if !submit_emit_step(
        &session,
        first_source,
        first_lane,
        first_wait_ack,
        first_drafts,
        false,
        &ack_tx,
    )
    .await
    {
        drop(rx);
        drop(ack_tx);
        let _ = ack_task.await;
        return;
    }

    loop {
        let next = tokio::select! {
            msg = rx.recv_message() => msg,
            () = cancel.cancelled() => break,
        };
        let (msg, end) = match next {
            Ok(Some(pair)) => pair,
            Err(TransportError::Wire(_)) => {
                let _ = ack_tx
                    .send(InFlightEmit::Error {
                        code: 400,
                        message: "invalid emit frame".to_owned(),
                    })
                    .await;
                break;
            }
            Ok(None) | Err(_) => break,
        };
        if !session.is_still_trusted() {
            let _ = ack_tx
                .send(InFlightEmit::Error {
                    code: 403,
                    message: "peer trust revoked".to_owned(),
                })
                .await;
            break;
        }
        let Message::Emit {
            source,
            lane,
            wait_ack,
            drafts,
        } = msg
        else {
            let _ = ack_tx
                .send(InFlightEmit::Error {
                    code: 400,
                    message: "expected emit frame".to_owned(),
                })
                .await;
            break;
        };
        let keep_going =
            submit_emit_step(&session, source, lane, wait_ack, drafts, end, &ack_tx).await;
        if !keep_going || end {
            break;
        }
    }

    drop(rx);
    drop(ack_tx);
    let _ = ack_task.await;
}

async fn submit_emit_step(
    session: &SessionState,
    source: Option<InstanceName>,
    lane: IngressLane,
    wait_ack: bool,
    mut drafts: Vec<kernel::Draft>,
    end_stream: bool,
    ack_tx: &mpsc::Sender<InFlightEmit>,
) -> bool {
    if let Some(dynamic) = &session.dynamic {
        if let Some(ref requested) = source
            && requested != dynamic.context().instance()
        {
            let _ = ack_tx
                .send(InFlightEmit::Error {
                    code: 403,
                    message: "emit source must match registered module instance".to_owned(),
                })
                .await;
            return false;
        }
        if session.peer_node_id.is_some() {
            for draft in &mut drafts {
                draft.origin = None;
            }
        }
        let ctx = dynamic.context();
        let submitted = if wait_ack {
            ctx.emit_batch_submit(drafts, lane).await
        } else {
            ctx.emit_many_unacked(drafts, lane).await.map(|()| None)
        };
        return match submitted {
            Ok(receipt) => ack_tx
                .send(InFlightEmit::Ack {
                    receipt,
                    wait_ack,
                    end_stream,
                })
                .await
                .is_ok(),
            Err(error) => {
                let _ = ack_tx
                    .send(InFlightEmit::Error {
                        code: 400,
                        message: error.to_string(),
                    })
                    .await;
                false
            }
        };
    }
    if !matches!(session.role, PeerRole::Admin | PeerRole::Module) {
        let _ = ack_tx
            .send(InFlightEmit::Error {
                code: 403,
                message: "admin or module role required".to_owned(),
            })
            .await;
        return false;
    }
    let Some(src) = source else {
        let _ = ack_tx
            .send(InFlightEmit::Error {
                code: 400,
                message: "source instance required when not registered as dynamic module"
                    .to_owned(),
            })
            .await;
        return false;
    };
    match session.client.ingest_drafts_submit(src, drafts, lane).await {
        Ok(receipt) => ack_tx
            .send(InFlightEmit::Ack {
                receipt,
                wait_ack,
                end_stream,
            })
            .await
            .is_ok(),
        Err(error) => {
            let _ = ack_tx
                .send(InFlightEmit::Error {
                    code: 400,
                    message: error.to_string(),
                })
                .await;
            false
        }
    }
}

async fn run_emit_ack_loop(
    stream_id: u32,
    mut ack_rx: mpsc::Receiver<InFlightEmit>,
    mux: Arc<Multiplexer>,
    cancel: CancellationToken,
) {
    loop {
        let next = tokio::select! {
            item = ack_rx.recv() => item,
            () = cancel.cancelled() => None,
        };
        let Some(item) = next else {
            break;
        };
        match item {
            InFlightEmit::Error { code, message } => {
                send_error(&mux, stream_id, code, &message).await;
                return;
            }
            InFlightEmit::Ack {
                receipt,
                wait_ack,
                end_stream,
            } => {
                let first_sequence = if let Some(rx) = receipt {
                    if let Ok(seq) = rx.await {
                        wait_ack.then_some(seq)
                    } else {
                        send_error(&mux, stream_id, 500, "journal closed during emit").await;
                        return;
                    }
                } else {
                    None
                };
                if mux
                    .send(stream_id, &Message::EmitAck { first_sequence }, end_stream)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_subscribe(
    stream_id: u32,
    mut rx: StreamRx,
    interest: Interest,
    start: StartPosition,
    order: ReplayOrder,
    mux: &Multiplexer,
    session: &SessionState,
    cancel: CancellationToken,
) {
    if !session.granted.contains(Capabilities::READ_JOURNAL) {
        send_error(mux, stream_id, 403, "read_journal capability required").await;
        return;
    }
    let mut head_rx = session.client.newest();
    let mut position = match start {
        StartPosition::Earliest => None,
        StartPosition::Latest => *head_rx.borrow(),
        StartPosition::After(seq) => Some(seq),
    };
    let mut caught_up = false;
    let limit = std::num::NonZeroUsize::MIN.saturating_add(511);

    while !cancel.is_cancelled() {
        if !session.is_still_trusted() {
            send_error(mux, stream_id, 403, "peer trust revoked").await;
            return;
        }
        let head = *head_rx.borrow_and_update();
        let page = if (caught_up || order == ReplayOrder::StrictSequence)
            && let Some(ring_page) = session.client.read_live_ring(position, limit.get())
        {
            ring_page
        } else {
            let reader = Arc::clone(session.client.journal());
            let read_pos = position;
            match tokio::task::spawn_blocking(move || reader.read_after(read_pos, limit, order))
                .await
            {
                Ok(Ok(page)) => page,
                Ok(Err(error)) => {
                    send_error(mux, stream_id, 500, &error.to_string()).await;
                    return;
                }
                Err(_) => {
                    send_error(mux, stream_id, 500, "subscribe read interrupted").await;
                    return;
                }
            }
        };
        let Some(page_last) = page.last().map(|entry| entry.sequence) else {
            caught_up = true;
            let changed = tokio::select! {
                res = head_rx.changed() => res.is_ok(),
                () = cancel.cancelled() => false,
            };
            if !changed {
                break;
            }
            continue;
        };
        let mode = if caught_up {
            DeliveryMode::Live
        } else {
            DeliveryMode::Replay
        };
        let wanted: Vec<_> = if interest.is_all() {
            page
        } else {
            page.into_iter()
                .filter(|entry| interest_matches(&interest, entry))
                .collect()
        };
        if wanted.is_empty() {
            position = Some(page_last);
            continue;
        }
        let sub_batches = split_owned_by_wire_budget(wanted);
        let num_sub = sub_batches.len();
        let mut advance_to_page_last = true;
        for (idx, chunk) in sub_batches.into_iter().enumerate() {
            let chunk_last = chunk.last().map_or(page_last, |e| e.sequence);
            let is_final = idx + 1 == num_sub;
            let batch_seqs: Vec<Sequence> = chunk.iter().map(|e| e.sequence).collect();
            let batch = Message::SubscribeBatch {
                events: chunk,
                mode,
                head: head.unwrap_or(page_last).max(page_last),
            };
            if mux.send(stream_id, &batch, false).await.is_err() {
                return;
            }
            let ack = tokio::select! {
                msg = rx.recv_message() => msg,
                () = cancel.cancelled() => return,
            };
            match ack {
                Ok(Some((Message::SubscribeAck { outcome }, end))) => {
                    match outcome {
                        HandleOutcome::Ack => {
                            position = Some(if is_final { page_last } else { chunk_last });
                        }
                        HandleOutcome::DeadLetter { sequence, .. } => {
                            if !batch_seqs.contains(&sequence) {
                                send_error(
                                    mux,
                                    stream_id,
                                    400,
                                    "dead letter sequence outside batch",
                                )
                                .await;
                                return;
                            }
                            position = Some(sequence);
                            advance_to_page_last = false;
                            if end {
                                return;
                            }
                            break;
                        }
                        HandleOutcome::Retry(_) => {
                            advance_to_page_last = false;
                            if end {
                                return;
                            }
                            break;
                        }
                    }
                    if end {
                        return;
                    }
                }
                _ => return,
            }
        }
        if advance_to_page_last {
            position = Some(page_last);
        }
    }
}

fn split_owned_by_wire_budget(events: Vec<StoredEvent>) -> Vec<Vec<StoredEvent>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut acc = 64usize;
    for stored in events {
        let est = estimate_event_wire_bytes(&stored.event) + 8;
        if !cur.is_empty() && acc.saturating_add(est) > MAX_BATCH_WIRE_BUDGET {
            out.push(std::mem::take(&mut cur));
            acc = 64;
        }
        acc = acc.saturating_add(est);
        cur.push(stored);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn interest_matches(interest: &Interest, stored: &StoredEvent) -> bool {
    let event = &stored.event;
    if let Some(source) = &interest.source
        && &event.source != source
    {
        return false;
    }
    if let Some(stream) = &interest.stream
        && &event.stream != stream
    {
        return false;
    }
    match &interest.kinds {
        kernel::KindFilter::All => true,
        kernel::KindFilter::Only(kinds) => kinds
            .iter()
            .any(|wanted| wanted.matches(&event.kind, event.version)),
        _ => false,
    }
}

async fn handle_file_check(
    stream_id: u32,
    hashes: Vec<FileHash>,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::WRITE_FILES)
        && !session.granted.contains(Capabilities::READ_FILES)
    {
        send_error(mux, stream_id, 403, "file capability required").await;
        return;
    }
    let files = Arc::clone(session.client.files());
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<FileHash>, StorageError> {
        let mut missing = Vec::new();
        for hash in hashes {
            if files.exists(&hash)?.is_none() {
                missing.push(hash);
            }
        }
        Ok(missing)
    })
    .await;
    match result {
        Ok(Ok(missing)) => {
            let _ = mux
                .send(stream_id, &Message::FileMissing { hashes: missing }, true)
                .await;
        }
        Ok(Err(error)) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
        Err(_) => {
            send_error(mux, stream_id, 500, "file check interrupted").await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_file_put(
    stream_id: u32,
    mut rx: StreamRx,
    expected_hash: FileHash,
    hint: MediaHint,
    total_size: u64,
    mux: &Multiplexer,
    session: &SessionState,
    cancel: CancellationToken,
) {
    if !session.granted.contains(Capabilities::WRITE_FILES) {
        send_error(mux, stream_id, 403, "write_files capability required").await;
        return;
    }
    let permit_res = tokio::select! {
        res = Arc::clone(&session.upload_sem).acquire_owned() => res,
        () = cancel.cancelled() => return,
    };
    let Ok(_upload_permit) = permit_res else {
        send_error(mux, stream_id, 503, "upload queue unavailable").await;
        return;
    };
    let (chunk_tx, chunk_rx) = mpsc::channel::<UploadMsg>(FILE_PIPE_CHUNKS);
    let files = Arc::clone(session.client.files());
    let writer_task = tokio::task::spawn_blocking(move || -> Result<SavedFile, StorageError> {
        let mut reader = VerifiedChannelReader {
            rx: chunk_rx,
            current: Vec::new(),
            offset: 0,
            hasher: Sha256::new(),
            seen: 0,
            expected_size: total_size,
            expected_hash,
            finished: false,
        };
        files.put_stream(&mut reader, hint)
    });

    let mut transfer_ok = false;
    loop {
        let next = tokio::select! {
            msg = rx.recv_message() => msg,
            () = cancel.cancelled() => break,
        };
        let Ok(Some((msg, _))) = next else {
            break;
        };
        match msg {
            Message::FilePutChunk { data } => {
                if chunk_tx.send(UploadMsg::Chunk(data)).await.is_err() {
                    break;
                }
            }
            Message::FilePutFinish => {
                if chunk_tx.send(UploadMsg::Finish).await.is_ok() {
                    transfer_ok = true;
                }
                break;
            }
            _ => break,
        }
    }
    drop(chunk_tx);

    if !transfer_ok {
        let _ = writer_task.await;
        send_error(mux, stream_id, 400, "incomplete file upload").await;
        return;
    }
    match writer_task.await {
        Ok(Ok(saved)) => {
            let reply = Message::FilePutAck {
                hash: saved.hash,
                packed_size: saved.packed_size,
                is_new: saved.is_new,
            };
            let _ = mux.send(stream_id, &reply, true).await;
        }
        Ok(Err(error)) => {
            send_error(mux, stream_id, 422, &error.to_string()).await;
        }
        Err(_) => {
            send_error(mux, stream_id, 500, "file upload task interrupted").await;
        }
    }
}

fn stream_file_reader_blocking(
    files: &dyn kernel::Files,
    hash: FileHash,
    init_tx: oneshot::Sender<Result<Option<kernel::FileMeta>, String>>,
    chunk_tx: &mpsc::Sender<io::Result<Vec<u8>>>,
) {
    let mut reader = match files.open(&hash) {
        Ok(Some(reader)) => reader,
        Ok(None) => {
            let _ = init_tx.send(Ok(None));
            return;
        }
        Err(error) => {
            let _ = init_tx.send(Err(error.to_string()));
            return;
        }
    };
    if init_tx.send(Ok(Some(reader.meta()))).is_err() {
        return;
    }
    let mut scratch = Vec::new();
    loop {
        if scratch.is_empty() {
            scratch.resize(FILE_CHUNK_BYTES, 0);
        }
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(count) => {
                let chunk = if count >= FILE_CHUNK_BYTES / 2 {
                    let mut owned = std::mem::take(&mut scratch);
                    owned.truncate(count);
                    owned
                } else {
                    scratch[..count].to_vec()
                };
                if chunk_tx.blocking_send(Ok(chunk)).is_err() {
                    break;
                }
            }
            Err(error) => {
                let _ = chunk_tx.blocking_send(Err(error));
                break;
            }
        }
    }
}

async fn handle_file_get(
    stream_id: u32,
    hash: FileHash,
    mux: &Multiplexer,
    session: &SessionState,
) {
    if !session.granted.contains(Capabilities::READ_FILES) {
        send_error(mux, stream_id, 403, "read_files capability required").await;
        return;
    }
    let files = Arc::clone(session.client.files());
    let (init_tx, init_rx) = oneshot::channel::<Result<Option<kernel::FileMeta>, String>>();
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<io::Result<Vec<u8>>>(FILE_GET_PIPELINE);
    let reader_task = tokio::task::spawn_blocking(move || {
        stream_file_reader_blocking(files.as_ref(), hash, init_tx, &chunk_tx);
    });

    let meta = match init_rx.await {
        Ok(Ok(Some(meta))) => meta,
        Ok(Ok(None)) => {
            drop(chunk_rx);
            let _ = reader_task.await;
            send_error(mux, stream_id, 404, "file not found").await;
            return;
        }
        Ok(Err(message)) => {
            drop(chunk_rx);
            let _ = reader_task.await;
            send_error(mux, stream_id, 500, &message).await;
            return;
        }
        Err(_) => {
            drop(chunk_rx);
            let _ = reader_task.await;
            send_error(mux, stream_id, 500, "file open interrupted").await;
            return;
        }
    };

    if mux
        .send_owned(stream_id, Message::FileGetStart { meta }, false)
        .await
        .is_err()
    {
        drop(chunk_rx);
        let _ = reader_task.await;
        return;
    }

    while let Some(step) = chunk_rx.recv().await {
        match step {
            Ok(buf) => {
                if mux
                    .send_owned(stream_id, Message::FileGetChunk { data: buf }, false)
                    .await
                    .is_err()
                {
                    drop(chunk_rx);
                    let _ = reader_task.await;
                    return;
                }
            }
            Err(error) => {
                drop(chunk_rx);
                let _ = reader_task.await;
                send_error(mux, stream_id, 500, &error.to_string()).await;
                return;
            }
        }
    }
    if reader_task.await.is_err() {
        send_error(mux, stream_id, 500, "file read interrupted").await;
        return;
    }
    let _ = mux
        .send_owned(stream_id, Message::FileGetFinish, true)
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_object_put(
    stream_id: u32,
    mut rx: StreamRx,
    key: String,
    total_size: u64,
    sha256: [u8; 32],
    mux: &Multiplexer,
    session: &SessionState,
    cancel: CancellationToken,
) {
    let Some(handler) = require_object_handler(stream_id, mux, session).await else {
        return;
    };
    let permit_res = tokio::select! {
        res = Arc::clone(&session.upload_sem).acquire_owned() => res,
        () = cancel.cancelled() => return,
    };
    let Ok(_upload_permit) = permit_res else {
        send_error(mux, stream_id, 503, "upload queue unavailable").await;
        return;
    };
    let (tx, chunk_rx) = mpsc::channel(FILE_PIPE_CHUNKS);
    let task = tokio::spawn(async move { handler.put(key, total_size, sha256, chunk_rx).await });
    let mut finished = false;
    loop {
        let next = tokio::select! {
            msg = rx.recv_message() => msg,
            () = cancel.cancelled() => break,
        };
        let Ok(Some((msg, _))) = next else {
            break;
        };
        match msg {
            Message::ObjectPutChunk { data } => {
                if tx.send(data).await.is_err() {
                    break;
                }
            }
            Message::ObjectPutFinish => {
                finished = true;
                break;
            }
            _ => break,
        }
    }
    if !finished {
        task.abort();
        drop(tx);
        send_error(mux, stream_id, 400, "incomplete object upload").await;
        return;
    }
    drop(tx);
    match task.await {
        Ok(Ok(())) => {
            let _ = mux.send(stream_id, &Message::ObjectPutAck, true).await;
        }
        Ok(Err(error)) => {
            send_error(mux, stream_id, 422, &error.to_string()).await;
        }
        Err(_) => {
            send_error(mux, stream_id, 500, "object upload interrupted").await;
        }
    }
}

async fn handle_object_get(
    stream_id: u32,
    key: &str,
    offset: u64,
    len: u32,
    mux: &Multiplexer,
    session: &SessionState,
) {
    let Some(handler) = require_object_handler(stream_id, mux, session).await else {
        return;
    };
    match handler.get_range(key, offset, len).await {
        Ok(bytes) => {
            if let Err(TransportError::Wire(WireError::FrameTooLarge(n))) = mux
                .send_owned(stream_id, Message::ObjectData { bytes }, true)
                .await
            {
                send_error(
                    mux,
                    stream_id,
                    413,
                    &format!("requested object range ({n} bytes) exceeds frame limit"),
                )
                .await;
            }
        }
        Err(ObjectError::NotFound(missing)) => {
            send_error(mux, stream_id, 404, &missing).await;
        }
        Err(error) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
    }
}

async fn handle_object_head(stream_id: u32, key: &str, mux: &Multiplexer, session: &SessionState) {
    let Some(handler) = require_object_handler(stream_id, mux, session).await else {
        return;
    };
    match handler.head(key).await {
        Ok(Some(size)) => {
            let _ = mux
                .send(stream_id, &Message::ObjectMeta { exists: true, size }, true)
                .await;
        }
        Ok(None) => {
            let _ = mux
                .send(
                    stream_id,
                    &Message::ObjectMeta {
                        exists: false,
                        size: 0,
                    },
                    true,
                )
                .await;
        }
        Err(error) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
    }
}

async fn handle_object_delete(
    stream_id: u32,
    key: &str,
    mux: &Multiplexer,
    session: &SessionState,
) {
    let Some(handler) = require_object_handler(stream_id, mux, session).await else {
        return;
    };
    match handler.delete(key).await {
        Ok(existed) => {
            let _ = mux
                .send(stream_id, &Message::ObjectDeleted { existed }, true)
                .await;
        }
        Err(error) => {
            send_error(mux, stream_id, 500, &error.to_string()).await;
        }
    }
}

async fn require_object_handler(
    stream_id: u32,
    mux: &Multiplexer,
    session: &SessionState,
) -> Option<Arc<dyn ObjectHandler>> {
    if !matches!(session.role, PeerRole::Admin | PeerRole::StoragePeer) {
        send_error(mux, stream_id, 403, "storage peer role required").await;
        return None;
    }
    let Some(handler) = &session.objects else {
        send_error(mux, stream_id, 501, "object storage handler not enabled").await;
        return None;
    };
    Some(Arc::clone(handler))
}

async fn send_error(mux: &Multiplexer, stream_id: u32, code: u16, message: &str) {
    let _ = mux
        .send(
            stream_id,
            &Message::Error {
                code,
                message: message.to_owned(),
            },
            true,
        )
        .await;
}
