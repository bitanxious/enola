use std::collections::HashMap;
use std::fs;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::identity::{NodePublicKey, peer_public_key};
use crate::wire::{
    BUS_MAGIC, FLAG_END, FLAG_ZSTD, Frame, FrameKind, HEADER_BYTES, Message, WireError,
};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const CREDIT_WAIT_TIMEOUT: Duration = WRITE_TIMEOUT;
const WRITE_QUEUE: usize = 256;
const STREAM_QUEUE: usize = 64;
const CREDIT_REFILL_THRESHOLD: u32 = 32;
const INCOMING_STREAMS: usize = 128;
const MAX_REMOTE_STREAMS: usize = 128;
const MAX_CLOSED_REMOTE_STREAMS: usize = 4_096;
const MAX_CLOSED_SEND_CREDITS: usize = 4_096;
const READ_BUF_BYTES: usize = 64 << 10;
const MAX_VECTORED_FRAMES: usize = 32;
const MAX_VECTORED_BYTES: usize = 256 << 10;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    #[error("transport io failed")]
    Io(#[from] std::io::Error),
    #[error("wire protocol error")]
    Wire(#[from] WireError),
    #[error("invalid protocol magic header")]
    BadMagic,
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("peer uid {actual} does not match owner uid {expected}")]
    UnauthorizedPeer { expected: u32, actual: u32 },
    #[error("peer did not present a verified ed25519 certificate")]
    MissingPeerCertificate,
    #[error("bus connection is closed")]
    Closed,
}

pub trait BusTransport: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type ReadHalf: AsyncRead + Unpin + Send + 'static;
    type WriteHalf: AsyncWrite + Unpin + Send + 'static;

    fn into_halves(self) -> (Self::ReadHalf, Self::WriteHalf);
}

impl BusTransport for UnixStream {
    type ReadHalf = tokio::net::unix::OwnedReadHalf;
    type WriteHalf = tokio::net::unix::OwnedWriteHalf;

    fn into_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        self.into_split()
    }
}

impl BusTransport for TcpStream {
    type ReadHalf = tokio::net::tcp::OwnedReadHalf;
    type WriteHalf = tokio::net::tcp::OwnedWriteHalf;

    fn into_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        self.into_split()
    }
}

impl BusTransport for tokio_rustls::server::TlsStream<TcpStream> {
    type ReadHalf = tokio::io::ReadHalf<Self>;
    type WriteHalf = tokio::io::WriteHalf<Self>;

    fn into_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        tokio::io::split(self)
    }
}

impl BusTransport for tokio_rustls::client::TlsStream<TcpStream> {
    type ReadHalf = tokio::io::ReadHalf<Self>;
    type WriteHalf = tokio::io::WriteHalf<Self>;

    fn into_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        tokio::io::split(self)
    }
}

impl BusTransport for tokio::io::DuplexStream {
    type ReadHalf = tokio::io::ReadHalf<Self>;
    type WriteHalf = tokio::io::WriteHalf<Self>;

    fn into_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        tokio::io::split(self)
    }
}

#[derive(Debug, Clone)]
pub enum PeerAuth {
    LocalUnix { uid: u32 },
    RemoteMtls { public_key: NodePublicKey },
}

enum PendingRx {
    Unary(oneshot::Sender<Frame>),
    Stream(mpsc::Sender<Frame>),
}

pub enum Incoming {
    Unary { stream_id: u32, frame: Frame },
    Stream { stream_id: u32, rx: StreamRx },
}

struct PendingStreams {
    next_stream_id: u32,
    map: HashMap<u32, PendingRx>,
}

struct ClosedNode {
    stream_id: u32,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreditSignal {
    Add(u32),
    Cancel,
}

#[derive(Default)]
struct CreditQueue {
    pending: Mutex<HashMap<u32, CreditSignal>>,
    notify: Notify,
}

enum SendCreditState {
    Active(Arc<Semaphore>),
    Closed,
}

#[derive(Default)]
struct BoundedClosedIds {
    map: HashMap<u32, usize>,
    nodes: Vec<ClosedNode>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

#[derive(Default)]
struct SendCredits {
    states: HashMap<u32, SendCreditState>,
    closed: BoundedClosedIds,
}

#[derive(Default)]
struct RemoteStreams {
    open: HashMap<u32, mpsc::Sender<Frame>>,
    closed: BoundedClosedIds,
}

enum StreamCleanup {
    Local(Arc<Mutex<PendingStreams>>),
    Remote(Arc<Mutex<RemoteStreams>>),
}

pub struct StreamRx {
    stream_id: u32,
    rx: mpsc::Receiver<Frame>,
    credits: Arc<CreditQueue>,
    send_credits: Arc<Mutex<SendCredits>>,
    unacked_credits: u32,
    cleanup: StreamCleanup,
    active: bool,
}

struct UnaryGuard<'a> {
    stream_id: u32,
    pending: &'a Mutex<PendingStreams>,
    armed: bool,
}

pub struct Multiplexer {
    writer: mpsc::Sender<Frame>,
    credits: Arc<CreditQueue>,
    pending: Arc<Mutex<PendingStreams>>,
    send_credits: Arc<Mutex<SendCredits>>,
    is_server: bool,
    compress_frames: bool,
    authed: Arc<AtomicBool>,
    closed: watch::Receiver<bool>,
    cancel: CancellationToken,
}

pub struct MultiplexedConnection {
    pub mux: Arc<Multiplexer>,
    pub incoming: mpsc::Receiver<Incoming>,
    pub control: mpsc::Receiver<Frame>,
}

pub struct UnixBusListener {
    listener: UnixListener,
    owner_uid: u32,
}

pub struct TlsBusListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl PendingStreams {
    fn new(is_server: bool) -> Self {
        Self {
            next_stream_id: if is_server { 2 } else { 1 },
            map: HashMap::new(),
        }
    }

    fn alloc_id(&mut self, is_server: bool) -> u32 {
        let first = if is_server { 2 } else { 1 };
        loop {
            let candidate = self.next_stream_id;
            self.next_stream_id = candidate.wrapping_add(2);
            if candidate == 0 || candidate.is_multiple_of(2) != is_server {
                self.next_stream_id = first;
                continue;
            }
            if !self.map.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn clear(&mut self) {
        self.map.clear();
    }
}

impl CreditQueue {
    fn push_add(&self, stream_id: u32, delta: u32) {
        if delta == 0 {
            return;
        }
        {
            let mut pending = self.pending.lock();
            match pending.get_mut(&stream_id) {
                Some(CreditSignal::Cancel) => {}
                Some(CreditSignal::Add(cur)) => {
                    *cur = cur.saturating_add(delta);
                }
                None => {
                    pending.insert(stream_id, CreditSignal::Add(delta));
                }
            }
        }
        self.notify.notify_one();
    }

    fn push_cancel(&self, stream_id: u32) {
        self.pending.lock().insert(stream_id, CreditSignal::Cancel);
        self.notify.notify_one();
    }

    fn drain_batch(&self, out: &mut Vec<Frame>, max_frames: usize) -> bool {
        if max_frames == 0 {
            return false;
        }
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            return false;
        }
        let take = pending.len().min(max_frames);
        let mut keys = Vec::with_capacity(take);
        for &stream_id in pending.keys().take(take) {
            keys.push(stream_id);
        }
        for stream_id in keys {
            if let Some(signal) = pending.remove(&stream_id) {
                let delta = match signal {
                    CreditSignal::Add(amount) => amount,
                    CreditSignal::Cancel => 0,
                };
                out.push(Frame::credit(stream_id, delta));
            }
        }
        let has_more = !pending.is_empty();
        drop(pending);
        if has_more {
            self.notify.notify_one();
        }
        true
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }
}

impl BoundedClosedIds {
    fn push_tail(&mut self, stream_id: u32) -> usize {
        let prev = self.tail;
        let node = ClosedNode {
            stream_id,
            prev,
            next: None,
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = node;
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(node);
            slot
        };
        match prev {
            Some(tail) => self.nodes[tail].next = Some(idx),
            None => self.head = Some(idx),
        }
        self.tail = Some(idx);
        idx
    }

    fn unlink(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        match prev {
            Some(p) => self.nodes[p].next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].prev = prev,
            None => self.tail = prev,
        }
        self.nodes[idx].prev = None;
        self.nodes[idx].next = None;
        self.free.push(idx);
    }

    fn insert(&mut self, stream_id: u32, max_len: usize) -> Option<u32> {
        if self.map.contains_key(&stream_id) {
            return None;
        }
        let idx = self.push_tail(stream_id);
        self.map.insert(stream_id, idx);
        let mut evicted_last = None;
        while self.map.len() > max_len {
            let Some(oldest) = self.head else {
                break;
            };
            let evicted = self.nodes[oldest].stream_id;
            self.unlink(oldest);
            self.map.remove(&evicted);
            evicted_last = Some(evicted);
        }
        evicted_last
    }

    fn remove(&mut self, stream_id: u32) {
        if let Some(idx) = self.map.remove(&stream_id) {
            self.unlink(idx);
        }
    }

    fn contains(&self, stream_id: u32) -> bool {
        self.map.contains_key(&stream_id)
    }

    fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    #[cfg(test)]
    fn list_len(&self) -> usize {
        let mut count = 0usize;
        let mut cur = self.head;
        while let Some(idx) = cur {
            count += 1;
            cur = self.nodes[idx].next;
        }
        count
    }
}

impl SendCredits {
    fn get_or_init_for_send(
        &mut self,
        stream_id: u32,
        end: bool,
    ) -> Result<Option<Arc<Semaphore>>, TransportError> {
        match self.states.get(&stream_id) {
            Some(SendCreditState::Closed) => Err(TransportError::Closed),
            Some(SendCreditState::Active(sem)) => Ok(Some(Arc::clone(sem))),
            None if end => Ok(None),
            None => {
                let sem = Arc::new(Semaphore::new(STREAM_QUEUE));
                self.states
                    .insert(stream_id, SendCreditState::Active(Arc::clone(&sem)));
                Ok(Some(sem))
            }
        }
    }

    fn add_permits(&self, stream_id: u32, delta: u32) {
        if let Some(SendCreditState::Active(sem)) = self.states.get(&stream_id) {
            let cap = STREAM_QUEUE.saturating_sub(sem.available_permits());
            let add = usize::try_from(delta).unwrap_or(STREAM_QUEUE).min(cap);
            if add > 0 {
                sem.add_permits(add);
            }
        }
    }

    fn mark_closed(&mut self, stream_id: u32) {
        if let Some(SendCreditState::Active(sem)) =
            self.states.insert(stream_id, SendCreditState::Closed)
        {
            sem.close();
        }
        if let Some(evicted) = self.closed.insert(stream_id, MAX_CLOSED_SEND_CREDITS)
            && matches!(self.states.get(&evicted), Some(SendCreditState::Closed))
        {
            self.states.remove(&evicted);
        }
    }

    fn remove_active(&mut self, stream_id: u32) {
        if matches!(
            self.states.get(&stream_id),
            Some(SendCreditState::Active(_))
        ) && let Some(SendCreditState::Active(sem)) = self.states.remove(&stream_id)
        {
            sem.close();
        }
    }

    fn remove_active_if_same(&mut self, stream_id: u32, expected: &Arc<Semaphore>) {
        if matches!(
            self.states.get(&stream_id),
            Some(SendCreditState::Active(cur)) if Arc::ptr_eq(cur, expected)
        ) {
            self.states.remove(&stream_id);
        }
    }

    fn clear_closed_for_reuse(&mut self, stream_id: u32) {
        if matches!(self.states.get(&stream_id), Some(SendCreditState::Closed)) {
            self.states.remove(&stream_id);
        }
        self.closed.remove(stream_id);
    }

    fn clear_and_close_all(&mut self) {
        for (_, state) in self.states.drain() {
            if let SendCreditState::Active(sem) = state {
                sem.close();
            }
        }
        self.closed.clear();
    }
}

impl RemoteStreams {
    fn mark_closed(&mut self, stream_id: u32) {
        self.open.remove(&stream_id);
        let _ = self.closed.insert(stream_id, MAX_CLOSED_REMOTE_STREAMS);
    }

    fn finish_closed(&mut self, stream_id: u32) {
        self.closed.remove(stream_id);
    }

    fn is_closed(&self, stream_id: u32) -> bool {
        self.closed.contains(stream_id)
    }

    fn clear(&mut self) {
        self.open.clear();
        self.closed.clear();
    }

    #[cfg(test)]
    fn closed_list_len(&self) -> usize {
        self.closed.list_len()
    }
}

impl StreamRx {
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub async fn recv(&mut self) -> Option<Frame> {
        let Some(frame) = self.rx.recv().await else {
            self.active = false;
            return None;
        };
        if frame.flags & FLAG_END != 0 {
            self.active = false;
        } else {
            self.unacked_credits = self.unacked_credits.saturating_add(1);
            if self.unacked_credits >= CREDIT_REFILL_THRESHOLD {
                let delta = self.unacked_credits;
                self.unacked_credits = 0;
                self.credits.push_add(self.stream_id, delta);
            }
        }
        Some(frame)
    }

    pub async fn recv_message(&mut self) -> Result<Option<(Message, bool)>, TransportError> {
        let Some(frame) = self.recv().await else {
            return Ok(None);
        };
        let end = frame.flags & FLAG_END != 0;
        let message = Message::decode_owned(frame)?;
        Ok(Some((message, end)))
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        if matches!(self.cleanup, StreamCleanup::Local(_)) {
            self.send_credits.lock().remove_active(self.stream_id);
        }
        if !self.active {
            return;
        }
        match &self.cleanup {
            StreamCleanup::Local(pending) => {
                pending.lock().map.remove(&self.stream_id);
            }
            StreamCleanup::Remote(remote) => {
                remote.lock().mark_closed(self.stream_id);
            }
        }
        self.credits.push_cancel(self.stream_id);
    }
}

impl Drop for UnaryGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pending.lock().map.remove(&self.stream_id);
        }
    }
}

impl Multiplexer {
    pub const fn compress_frames(&self) -> bool {
        self.compress_frames
    }

    pub fn mark_authenticated(&self) {
        self.authed.store(true, Ordering::Release);
    }

    pub fn open_stream(&self) -> (u32, StreamRx) {
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        let stream_id = {
            let mut pending = self.pending.lock();
            let id = pending.alloc_id(self.is_server);
            pending.map.insert(id, PendingRx::Stream(tx));
            id
        };
        self.send_credits.lock().clear_closed_for_reuse(stream_id);
        let receiver = StreamRx {
            stream_id,
            rx,
            credits: Arc::clone(&self.credits),
            send_credits: Arc::clone(&self.send_credits),
            unacked_credits: 0,
            cleanup: StreamCleanup::Local(Arc::clone(&self.pending)),
            active: true,
        };
        (stream_id, receiver)
    }

    pub async fn send_frame(&self, frame: Frame) -> Result<(), TransportError> {
        let stream_id = frame.stream_id;
        let end = frame.flags & FLAG_END != 0;
        let mut held_permit: Option<(Arc<Semaphore>, OwnedSemaphorePermit)> = None;
        if stream_id != 0 && frame.kind != FrameKind::Credit {
            let credit_sem = self
                .send_credits
                .lock()
                .get_or_init_for_send(stream_id, end)?;
            if let Some(sem) = credit_sem {
                let permit = tokio::select! {
                    res = timeout(CREDIT_WAIT_TIMEOUT, Arc::clone(&sem).acquire_owned()) => {
                        if let Ok(Ok(permit)) = res {
                            permit
                        } else {
                            self.send_credits.lock().remove_active_if_same(stream_id, &sem);
                            return Err(TransportError::Closed);
                        }
                    }
                    () = self.cancel.cancelled() => return Err(TransportError::Closed),
                };
                held_permit = Some((sem, permit));
            }
        }
        let send_res = tokio::select! {
            res = self.writer.send(frame) => res.map_err(|_| TransportError::Closed),
            () = self.cancel.cancelled() => Err(TransportError::Closed),
        };
        send_res?;
        if let Some((sem, permit)) = held_permit {
            permit.forget();
            if end {
                self.send_credits
                    .lock()
                    .remove_active_if_same(stream_id, &sem);
            }
        }
        Ok(())
    }

    pub async fn send(
        &self,
        stream_id: u32,
        message: &Message,
        end_stream: bool,
    ) -> Result<(), TransportError> {
        let frame = message.encode_with_compression(stream_id, end_stream, self.compress_frames)?;
        self.send_frame(frame).await
    }

    pub async fn send_owned(
        &self,
        stream_id: u32,
        message: Message,
        end_stream: bool,
    ) -> Result<(), TransportError> {
        let frame = message.encode_owned(stream_id, end_stream, self.compress_frames)?;
        self.send_frame(frame).await
    }

    pub async fn request_with(
        &self,
        encode: impl FnOnce(u32) -> Result<Frame, WireError>,
    ) -> Result<Message, TransportError> {
        let (tx, rx) = oneshot::channel();
        let stream_id = {
            let mut pending = self.pending.lock();
            let id = pending.alloc_id(self.is_server);
            pending.map.insert(id, PendingRx::Unary(tx));
            id
        };
        self.send_credits.lock().clear_closed_for_reuse(stream_id);
        let mut guard = UnaryGuard {
            stream_id,
            pending: &self.pending,
            armed: true,
        };
        let frame = encode(stream_id)?;
        self.send_frame(frame).await?;
        let reply = tokio::select! {
            res = rx => res.map_err(|_| TransportError::Closed)?,
            () = self.cancel.cancelled() => return Err(TransportError::Closed),
        };
        guard.armed = false;
        Ok(Message::decode_owned(reply)?)
    }

    pub async fn request(&self, message: &Message) -> Result<Message, TransportError> {
        let compress = self.compress_frames;
        self.request_with(|stream_id| message.encode_with_compression(stream_id, true, compress))
            .await
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

impl UnixBusListener {
    pub fn bind(path: &Path) -> Result<Self, TransportError> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return Err(TransportError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "unix socket path exists and is not a socket",
                    )));
                }
            }
            let _ = fs::remove_file(path);
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(path)?;
        #[cfg(unix)]
        let owner_uid = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            fs::metadata(path)?.uid()
        };
        #[cfg(not(unix))]
        let owner_uid = 0;
        Ok(Self {
            listener,
            owner_uid,
        })
    }

    pub async fn accept(&self) -> Result<(UnixStream, PeerAuth), TransportError> {
        let (stream, _) = self.listener.accept().await?;
        let cred = stream.peer_cred()?;
        if cred.uid() != self.owner_uid {
            return Err(TransportError::UnauthorizedPeer {
                expected: self.owner_uid,
                actual: cred.uid(),
            });
        }
        Ok((stream, PeerAuth::LocalUnix { uid: cred.uid() }))
    }
}

impl TlsBusListener {
    pub async fn bind(addr: SocketAddr, config: Arc<ServerConfig>) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(config),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }

    pub async fn accept_tcp(&self) -> Result<TcpStream, TransportError> {
        let (tcp, _) = self.listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    pub async fn accept(
        &self,
    ) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, PeerAuth), TransportError> {
        let tcp = self.accept_tcp().await?;
        complete_tls_handshake(self.acceptor.clone(), tcp).await
    }
}

pub async fn complete_tls_handshake(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, PeerAuth), TransportError> {
    let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    let public_key = peer_public_key(tls.get_ref().1.peer_certificates())
        .ok_or(TransportError::MissingPeerCertificate)?;
    Ok((tls, PeerAuth::RemoteMtls { public_key }))
}

pub async fn connect_unix(path: &Path) -> Result<UnixStream, TransportError> {
    let stream = timeout(HANDSHAKE_TIMEOUT, UnixStream::connect(path))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    Ok(stream)
}

pub async fn connect_tls(
    addr: SocketAddr,
    config: Arc<ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransportError> {
    let tcp = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(config);
    let server_name = ServerName::try_from("enola.internal")
        .map_err(|_| TransportError::BadMagic)?
        .to_owned();
    let tls = timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    Ok(tls)
}

pub async fn handshake_and_spawn<S>(
    mut stream: S,
    is_server: bool,
    compress_frames: bool,
    cancel: CancellationToken,
) -> Result<MultiplexedConnection, TransportError>
where
    S: BusTransport,
{
    timeout(HANDSHAKE_TIMEOUT, exchange_magic(&mut stream))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;

    let (reader, writer) = stream.into_halves();
    let reader = BufReader::with_capacity(READ_BUF_BYTES, reader);
    let (write_tx, write_rx) = mpsc::channel::<Frame>(WRITE_QUEUE);
    let (incoming_tx, incoming_rx) = mpsc::channel::<Incoming>(INCOMING_STREAMS);
    let (control_tx, control_rx) = mpsc::channel::<Frame>(STREAM_QUEUE);
    let pending = Arc::new(Mutex::new(PendingStreams::new(is_server)));
    let credits = Arc::new(CreditQueue::default());
    let send_credits: Arc<Mutex<SendCredits>> = Arc::default();
    let authed = Arc::new(AtomicBool::new(!is_server));
    let (closed_tx, closed_rx) = watch::channel(false);
    let conn_cancel = cancel.child_token();

    spawn_writer_task(
        writer,
        write_rx,
        Arc::clone(&credits),
        closed_tx.clone(),
        conn_cancel.clone(),
    );

    spawn_reader_task(
        reader,
        is_server,
        Arc::clone(&pending),
        Arc::clone(&credits),
        Arc::clone(&send_credits),
        write_tx.clone(),
        Arc::clone(&authed),
        incoming_tx,
        control_tx,
        closed_tx,
        conn_cancel.clone(),
    );
    let mux = Arc::new(Multiplexer {
        writer: write_tx,
        credits,
        pending,
        send_credits,
        is_server,
        compress_frames,
        authed,
        closed: closed_rx,
        cancel: conn_cancel,
    });
    Ok(MultiplexedConnection {
        mux,
        incoming: incoming_rx,
        control: control_rx,
    })
}

fn spawn_writer_task<W>(
    mut writer: W,
    mut write_rx: mpsc::Receiver<Frame>,
    credits: Arc<CreditQueue>,
    closed_tx: watch::Sender<bool>,
    cancel: CancellationToken,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut frames = Vec::with_capacity(MAX_VECTORED_FRAMES);
        let mut headers = [[0u8; HEADER_BYTES]; MAX_VECTORED_FRAMES];
        loop {
            frames.clear();
            let drained_credits = credits.drain_batch(&mut frames, MAX_VECTORED_FRAMES);
            if !drained_credits {
                let first_data = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = credits.notified() => {
                        let _ = credits.drain_batch(&mut frames, MAX_VECTORED_FRAMES);
                        None
                    }
                    maybe = write_rx.recv() => match maybe {
                        Some(frame) => Some(frame),
                        None => break,
                    },
                };
                if let Some(first) = first_data {
                    let _ = credits.drain_batch(&mut frames, MAX_VECTORED_FRAMES - 1);
                    frames.push(first);
                } else if frames.is_empty() {
                    continue;
                }
            }
            let mut batch_bytes = frames.iter().fold(0usize, |acc, frame| {
                acc.saturating_add(HEADER_BYTES)
                    .saturating_add(frame.body.len())
            });
            while frames.len() < MAX_VECTORED_FRAMES && batch_bytes < MAX_VECTORED_BYTES {
                let prev_len = frames.len();
                if credits.drain_batch(&mut frames, MAX_VECTORED_FRAMES - prev_len) {
                    for frame in &frames[prev_len..] {
                        batch_bytes = batch_bytes
                            .saturating_add(HEADER_BYTES)
                            .saturating_add(frame.body.len());
                    }
                    continue;
                }
                match write_rx.try_recv() {
                    Ok(frame) => {
                        batch_bytes = batch_bytes
                            .saturating_add(HEADER_BYTES)
                            .saturating_add(frame.body.len());
                        frames.push(frame);
                    }
                    Err(_) => break,
                }
            }
            let mut header_ok = true;
            for (slot, frame) in headers.iter_mut().zip(frames.iter()) {
                if let Ok(hdr) = frame.header() {
                    *slot = hdr;
                } else {
                    header_ok = false;
                    break;
                }
            }
            if !header_ok {
                break;
            }
            let write_io = write_frames_vectored(&mut writer, &headers[..frames.len()], &frames);
            let write_ok = tokio::select! {
                res = timeout(WRITE_TIMEOUT, write_io) => matches!(res, Ok(Ok(()))),
                () = cancel.cancelled() => false,
            };
            frames.clear();
            if !write_ok {
                break;
            }
        }
        cancel.cancel();
        let _ = timeout(Duration::from_secs(2), writer.shutdown()).await;
        let _ = closed_tx.send(true);
    });
}

async fn write_frames_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    headers: &[[u8; HEADER_BYTES]],
    frames: &[Frame],
) -> std::io::Result<()> {
    let mut parts: [&[u8]; MAX_VECTORED_FRAMES * 2] = [&[]; MAX_VECTORED_FRAMES * 2];
    let mut count = 0usize;
    for (hdr, frame) in headers.iter().zip(frames.iter()) {
        parts[count] = hdr.as_slice();
        count += 1;
        if !frame.body.is_empty() {
            parts[count] = &frame.body;
            count += 1;
        }
    }
    let mut idx = 0usize;
    let mut off = 0usize;
    let mut iov = [IoSlice::new(&[]); MAX_VECTORED_FRAMES * 2];
    while idx < count {
        iov[0] = IoSlice::new(&parts[idx][off..]);
        let mut iov_len = 1usize;
        for part in &parts[idx + 1..count] {
            iov[iov_len] = IoSlice::new(part);
            iov_len += 1;
        }
        let written = writer.write_vectored(&iov[..iov_len]).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write vectored bus frames",
            ));
        }
        let mut adv = written;
        while idx < count && adv > 0 {
            let rem = parts[idx].len() - off;
            if adv < rem {
                off += adv;
                adv = 0;
            } else {
                adv -= rem;
                idx += 1;
                off = 0;
            }
        }
    }
    writer.flush().await
}

fn try_send_busy_error(write_tx: &mpsc::Sender<Frame>, stream_id: u32) {
    let busy = Message::Error {
        code: 503,
        message: "server overloaded".to_owned(),
    };
    if let Ok(frame) = busy.encode_with_compression(stream_id, true, false) {
        let _ = write_tx.try_send(frame);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_reader_task<R>(
    mut reader: R,
    is_server: bool,
    pending: Arc<Mutex<PendingStreams>>,
    credits: Arc<CreditQueue>,
    send_credits: Arc<Mutex<SendCredits>>,
    write_tx: mpsc::Sender<Frame>,
    authed: Arc<AtomicBool>,
    incoming_tx: mpsc::Sender<Incoming>,
    control_tx: mpsc::Sender<Frame>,
    closed_tx: watch::Sender<bool>,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let remote_streams: Arc<Mutex<RemoteStreams>> = Arc::default();
        loop {
            let frame = tokio::select! {
                read = read_frame(&mut reader) => read,
                () = cancel.cancelled() => break,
            };
            let Ok(frame) = frame else {
                break;
            };
            let stream_id = frame.stream_id;
            let end = frame.flags & FLAG_END != 0;
            if stream_id == 0 {
                if control_tx.try_send(frame).is_err() {
                    break;
                }
                continue;
            }
            if !authed.load(Ordering::Acquire) {
                break;
            }
            let is_remote = if is_server {
                stream_id % 2 == 1
            } else {
                stream_id % 2 == 0
            };
            if frame.kind == FrameKind::Credit {
                if frame.body.len() != 4 || (frame.flags & FLAG_ZSTD) != 0 {
                    break;
                }
                let delta = u32::from_be_bytes([
                    frame.body[0],
                    frame.body[1],
                    frame.body[2],
                    frame.body[3],
                ]);
                if delta == 0 {
                    send_credits.lock().mark_closed(stream_id);
                    if is_remote {
                        remote_streams.lock().mark_closed(stream_id);
                    }
                } else {
                    send_credits.lock().add_permits(stream_id, delta);
                }
                continue;
            }
            if is_remote {
                let (was_closed, existing) = {
                    let mut map = remote_streams.lock();
                    if map.is_closed(stream_id) {
                        if end {
                            map.finish_closed(stream_id);
                        }
                        (true, None)
                    } else if end {
                        (false, map.open.remove(&stream_id))
                    } else {
                        (false, map.open.get(&stream_id).cloned())
                    }
                };
                if was_closed {
                    continue;
                }
                if let Some(tx) = existing {
                    match tx.try_send(frame) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            let mut map = remote_streams.lock();
                            if end {
                                map.finish_closed(stream_id);
                            } else {
                                map.mark_closed(stream_id);
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => break,
                    }
                } else if end {
                    match incoming_tx.try_send(Incoming::Unary { stream_id, frame }) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            try_send_busy_error(&write_tx, stream_id);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                } else {
                    let (stx, srx) = mpsc::channel(STREAM_QUEUE);
                    {
                        let mut map = remote_streams.lock();
                        if map.open.len() >= MAX_REMOTE_STREAMS {
                            break;
                        }
                        map.open.insert(stream_id, stx.clone());
                    }
                    let rx = StreamRx {
                        stream_id,
                        rx: srx,
                        credits: Arc::clone(&credits),
                        send_credits: Arc::clone(&send_credits),
                        unacked_credits: 0,
                        cleanup: StreamCleanup::Remote(Arc::clone(&remote_streams)),
                        active: true,
                    };
                    match incoming_tx.try_send(Incoming::Stream { stream_id, rx }) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(rejected)) => {
                            drop(rejected);
                            remote_streams.lock().mark_closed(stream_id);
                            try_send_busy_error(&write_tx, stream_id);
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed(rejected)) => {
                            drop(rejected);
                            remote_streams.lock().open.remove(&stream_id);
                            break;
                        }
                    }
                    match stx.try_send(frame) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            remote_streams.lock().mark_closed(stream_id);
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => break,
                    }
                }
            } else {
                let entry = {
                    let mut pending_guard = pending.lock();
                    if end || matches!(pending_guard.map.get(&stream_id), Some(PendingRx::Unary(_)))
                    {
                        pending_guard.map.remove(&stream_id)
                    } else {
                        match pending_guard.map.get(&stream_id) {
                            Some(PendingRx::Stream(tx)) => Some(PendingRx::Stream(tx.clone())),
                            _ => None,
                        }
                    }
                };
                match entry {
                    Some(PendingRx::Unary(tx)) => {
                        let _ = tx.send(frame);
                    }
                    Some(PendingRx::Stream(tx)) => match tx.try_send(frame) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            pending.lock().map.remove(&stream_id);
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => break,
                    },
                    None => {}
                }
            }
        }
        pending.lock().clear();
        remote_streams.lock().clear();
        send_credits.lock().clear_and_close_all();
        cancel.cancel();
        let _ = closed_tx.send(true);
    });
}

async fn exchange_magic<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), TransportError> {
    stream.write_all(BUS_MAGIC).await?;
    stream.flush().await?;
    let mut magic = [0u8; 8];
    stream.read_exact(&mut magic).await?;
    if &magic != BUS_MAGIC {
        return Err(TransportError::BadMagic);
    }
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, TransportError> {
    let mut header = [0u8; HEADER_BYTES];
    reader.read_exact(&mut header).await?;
    let (len, stream_id, kind, flags) = Frame::parse_header(header)?;
    let mut body = Vec::with_capacity(len);
    if len > 0 {
        let mut limited = reader.take(len as u64);
        while body.len() < len {
            let n = limited.read_buf(&mut body).await?;
            if n == 0 {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof while reading bus frame body",
                )));
            }
        }
    }
    Ok(Frame {
        stream_id,
        kind,
        flags,
        body,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    struct ShortWriter {
        out: Vec<u8>,
        max_per_call: usize,
        zero_after: Option<usize>,
    }

    impl AsyncWrite for ShortWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if let Some(limit) = self.zero_after
                && self.out.len() >= limit
            {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(self.max_per_call);
            self.out.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            if let Some(limit) = self.zero_after
                && self.out.len() >= limit
            {
                return Poll::Ready(Ok(0));
            }
            let mut left = self.max_per_call;
            let mut written = 0usize;
            for slice in bufs {
                if left == 0 {
                    break;
                }
                let take = slice.len().min(left);
                self.out.extend_from_slice(&slice[..take]);
                written += take;
                left -= take;
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct TrickleReader {
        data: Vec<u8>,
        pos: usize,
        max_per_read: usize,
    }

    impl AsyncRead for TrickleReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let rem = self.data.len().saturating_sub(self.pos);
            let take = rem.min(self.max_per_read).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn vectored_frame_writes_handle_short_writes_and_trickle_reads() {
        let frames: Vec<Frame> = (0..MAX_VECTORED_FRAMES)
            .map(|i| Frame {
                stream_id: u32::try_from(i * 2 + 1).unwrap(),
                kind: FrameKind::Ping,
                flags: if i % 2 == 0 { FLAG_END } else { 0 },
                body: if i % 5 == 0 {
                    Vec::new()
                } else {
                    vec![u8::try_from(i).unwrap(); 13 + i * 7]
                },
            })
            .collect();
        let headers: Vec<[u8; HEADER_BYTES]> = frames.iter().map(|f| f.header().unwrap()).collect();

        for step in [1usize, 3, 7, 17, 64] {
            let mut writer = ShortWriter {
                out: Vec::new(),
                max_per_call: step,
                zero_after: None,
            };
            write_frames_vectored(&mut writer, &headers, &frames)
                .await
                .unwrap();

            let mut reader = BufReader::with_capacity(
                64,
                TrickleReader {
                    data: writer.out,
                    pos: 0,
                    max_per_read: step,
                },
            );
            for expected in &frames {
                let got = read_frame(&mut reader).await.unwrap();
                assert_eq!(&got, expected);
            }
        }

        let mut broken = ShortWriter {
            out: Vec::new(),
            max_per_call: 8,
            zero_after: Some(12),
        };
        let err = write_frames_vectored(&mut broken, &headers[..2], &frames[..2])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
    }

    #[test]
    fn remote_streams_tombstone_is_bounded_and_clears_on_end() {
        let mut streams = RemoteStreams::default();
        streams.mark_closed(1);
        streams.mark_closed(3);
        streams.mark_closed(5);
        assert!(streams.is_closed(1));
        assert!(streams.is_closed(3));
        assert!(streams.is_closed(5));
        assert_eq!(streams.closed_list_len(), 3);
        streams.finish_closed(3);
        streams.finish_closed(1);
        streams.finish_closed(5);
        assert!(!streams.is_closed(1));
        assert!(!streams.is_closed(3));
        assert!(!streams.is_closed(5));
        assert_eq!(streams.closed_list_len(), 0);

        for id in 1..=(u32::try_from(MAX_CLOSED_REMOTE_STREAMS).unwrap() + 10) {
            streams.mark_closed(id * 2 + 1);
        }
        assert_eq!(streams.closed.map.len(), MAX_CLOSED_REMOTE_STREAMS);
        assert_eq!(streams.closed_list_len(), MAX_CLOSED_REMOTE_STREAMS);
        assert!(streams.closed.nodes.len() <= MAX_CLOSED_REMOTE_STREAMS + 1);
        assert!(!streams.is_closed(3));
        assert!(
            streams.is_closed((u32::try_from(MAX_CLOSED_REMOTE_STREAMS).unwrap() + 10) * 2 + 1)
        );
    }

    #[test]
    fn pending_streams_alloc_id_wraps_cleanly_without_zero_or_collision() {
        let mut client = PendingStreams::new(false);
        client.next_stream_id = u32::MAX;
        assert_eq!(client.alloc_id(false), u32::MAX);
        let (tx, _rx) = oneshot::channel();
        client.map.insert(1, PendingRx::Unary(tx));
        assert_eq!(client.alloc_id(false), 3);

        let mut server = PendingStreams::new(true);
        server.next_stream_id = u32::MAX - 1;
        assert_eq!(server.alloc_id(true), u32::MAX - 1);
        assert_eq!(server.alloc_id(true), 2);
    }

    #[test]
    fn credit_queue_coalesces_adds_and_preserves_cancel() {
        let queue = CreditQueue::default();
        queue.push_add(1, 32);
        queue.push_add(1, 32);
        queue.push_add(3, 16);
        queue.push_cancel(3);
        queue.push_add(3, 32);

        let mut frames = Vec::new();
        assert!(queue.drain_batch(&mut frames, MAX_VECTORED_FRAMES));
        assert_eq!(frames.len(), 2);
        frames.sort_by_key(|f| f.stream_id);
        assert_eq!(frames[0], Frame::credit(1, 64));
        assert_eq!(frames[1], Frame::credit(3, 0));
        assert!(!queue.drain_batch(&mut frames, MAX_VECTORED_FRAMES));
    }

    #[test]
    fn send_credits_tombstone_rejects_resurrection_and_is_bounded() {
        let mut credits = SendCredits::default();
        credits.mark_closed(7);
        assert!(matches!(
            credits.get_or_init_for_send(7, false),
            Err(TransportError::Closed)
        ));
        assert!(matches!(
            credits.get_or_init_for_send(7, true),
            Err(TransportError::Closed)
        ));

        let sem = credits.get_or_init_for_send(9, false).unwrap().unwrap();
        assert_eq!(sem.available_permits(), STREAM_QUEUE);
        credits.mark_closed(9);
        assert!(sem.is_closed());
        assert!(matches!(
            credits.get_or_init_for_send(9, false),
            Err(TransportError::Closed)
        ));

        for id in 0..=(u32::try_from(MAX_CLOSED_SEND_CREDITS).unwrap() + 10) {
            credits.mark_closed(id * 2 + 11);
        }
        assert_eq!(credits.closed.map.len(), MAX_CLOSED_SEND_CREDITS);
        assert_eq!(credits.closed.list_len(), MAX_CLOSED_SEND_CREDITS);
        assert!(credits.states.len() <= MAX_CLOSED_SEND_CREDITS);
    }

    #[tokio::test]
    async fn send_frame_returns_credit_permit_when_cancelled_awaiting_writer() {
        let (write_tx, _write_rx) = mpsc::channel::<Frame>(1);
        write_tx.try_send(Frame::credit(0, 1)).unwrap();

        let mux = Multiplexer {
            writer: write_tx,
            credits: Arc::default(),
            pending: Arc::new(Mutex::new(PendingStreams::new(false))),
            send_credits: Arc::default(),
            is_server: false,
            compress_frames: false,
            authed: Arc::new(AtomicBool::new(true)),
            closed: watch::channel(false).1,
            cancel: CancellationToken::new(),
        };

        let frame = Frame {
            stream_id: 1,
            kind: FrameKind::Ping,
            flags: 0,
            body: Vec::new(),
        };
        let timed_out = timeout(Duration::from_millis(20), mux.send_frame(frame)).await;
        assert!(timed_out.is_err());

        let sem = mux
            .send_credits
            .lock()
            .get_or_init_for_send(1, false)
            .unwrap()
            .unwrap();
        assert_eq!(sem.available_permits(), STREAM_QUEUE);
    }
}
