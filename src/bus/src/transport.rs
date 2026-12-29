use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::identity::{NodePublicKey, peer_public_key};
use crate::wire::{BUS_MAGIC, FLAG_END, Frame, HEADER_BYTES, Message, WireError};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_QUEUE: usize = 256;
const STREAM_QUEUE: usize = 64;
const INCOMING_STREAMS: usize = 128;
const MAX_REMOTE_STREAMS: usize = 128;
const MAX_CLOSED_REMOTE_STREAMS: usize = 4_096;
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

#[derive(Default)]
struct RemoteStreams {
    open: HashMap<u32, mpsc::Sender<Frame>>,
    closed: HashSet<u32>,
    closed_order: VecDeque<u32>,
}

enum StreamCleanup {
    Local(Arc<Mutex<HashMap<u32, PendingRx>>>),
    Remote(Arc<Mutex<RemoteStreams>>),
}

pub struct StreamRx {
    stream_id: u32,
    rx: mpsc::Receiver<Frame>,
    cleanup: StreamCleanup,
    active: bool,
}

struct UnaryGuard<'a> {
    stream_id: u32,
    pending: &'a Mutex<HashMap<u32, PendingRx>>,
    armed: bool,
}

pub struct Multiplexer {
    writer: mpsc::Sender<Frame>,
    pending: Arc<Mutex<HashMap<u32, PendingRx>>>,
    next_stream_id: AtomicU32,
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

impl RemoteStreams {
    fn mark_closed(&mut self, stream_id: u32) {
        self.open.remove(&stream_id);
        if self.closed.insert(stream_id) {
            self.closed_order.push_back(stream_id);
            while self.closed_order.len() > MAX_CLOSED_REMOTE_STREAMS {
                if let Some(evicted) = self.closed_order.pop_front() {
                    self.closed.remove(&evicted);
                }
            }
        }
    }

    fn finish_closed(&mut self, stream_id: u32) {
        if self.closed.remove(&stream_id)
            && let Some(pos) = self.closed_order.iter().position(|&id| id == stream_id)
        {
            self.closed_order.remove(pos);
        }
    }

    fn is_closed(&self, stream_id: u32) -> bool {
        self.closed.contains(&stream_id)
    }

    fn clear(&mut self) {
        self.open.clear();
        self.closed.clear();
        self.closed_order.clear();
    }
}

impl StreamRx {
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub async fn recv(&mut self) -> Option<Frame> {
        let frame = self.rx.recv().await?;
        if frame.flags & FLAG_END != 0 {
            self.active = false;
        }
        Some(frame)
    }

    pub async fn recv_message(&mut self) -> Result<Option<(Message, bool)>, TransportError> {
        let Some(frame) = self.recv().await else {
            return Ok(None);
        };
        let end = frame.flags & FLAG_END != 0;
        let message = Message::decode(&frame)?;
        Ok(Some((message, end)))
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        match &self.cleanup {
            StreamCleanup::Local(pending) => {
                pending.lock().remove(&self.stream_id);
            }
            StreamCleanup::Remote(remote) => {
                remote.lock().mark_closed(self.stream_id);
            }
        }
    }
}

impl Drop for UnaryGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pending.lock().remove(&self.stream_id);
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

    fn alloc_stream_id(&self, map: &HashMap<u32, PendingRx>) -> u32 {
        let first = if self.is_server { 2 } else { 1 };
        loop {
            let candidate = self.next_stream_id.fetch_add(2, Ordering::SeqCst);
            if candidate == 0 || candidate.is_multiple_of(2) != self.is_server {
                self.next_stream_id.store(first, Ordering::SeqCst);
                continue;
            }
            if !map.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    pub fn open_stream(&self) -> (u32, StreamRx) {
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        let stream_id = {
            let mut map = self.pending.lock();
            let id = self.alloc_stream_id(&map);
            map.insert(id, PendingRx::Stream(tx));
            id
        };
        let receiver = StreamRx {
            stream_id,
            rx,
            cleanup: StreamCleanup::Local(Arc::clone(&self.pending)),
            active: true,
        };
        (stream_id, receiver)
    }

    pub async fn send_frame(&self, frame: Frame) -> Result<(), TransportError> {
        tokio::select! {
            res = self.writer.send(frame) => res.map_err(|_| TransportError::Closed),
            () = self.cancel.cancelled() => Err(TransportError::Closed),
        }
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

    pub async fn request_with(
        &self,
        encode: impl FnOnce(u32) -> Result<Frame, WireError>,
    ) -> Result<Message, TransportError> {
        let (tx, rx) = oneshot::channel();
        let stream_id = {
            let mut map = self.pending.lock();
            let id = self.alloc_stream_id(&map);
            map.insert(id, PendingRx::Unary(tx));
            id
        };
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
        Ok(Message::decode(&reply)?)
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
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    timeout(HANDSHAKE_TIMEOUT, exchange_magic(&mut stream))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;

    let (reader, writer) = tokio::io::split(stream);
    let reader = BufReader::with_capacity(READ_BUF_BYTES, reader);
    let (write_tx, write_rx) = mpsc::channel::<Frame>(WRITE_QUEUE);
    let (incoming_tx, incoming_rx) = mpsc::channel::<Incoming>(INCOMING_STREAMS);
    let (control_tx, control_rx) = mpsc::channel::<Frame>(STREAM_QUEUE);
    let pending: Arc<Mutex<HashMap<u32, PendingRx>>> = Arc::default();
    let authed = Arc::new(AtomicBool::new(!is_server));
    let (closed_tx, closed_rx) = watch::channel(false);
    let conn_cancel = cancel.child_token();

    spawn_writer_task(writer, write_rx, closed_tx.clone(), conn_cancel.clone());

    let first_id = if is_server { 2 } else { 1 };
    spawn_reader_task(
        reader,
        is_server,
        Arc::clone(&pending),
        Arc::clone(&authed),
        incoming_tx,
        control_tx,
        closed_tx,
        conn_cancel.clone(),
    );
    let mux = Arc::new(Multiplexer {
        writer: write_tx,
        pending,
        next_stream_id: AtomicU32::new(first_id),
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
    closed_tx: watch::Sender<bool>,
    cancel: CancellationToken,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut frames = Vec::with_capacity(MAX_VECTORED_FRAMES);
        let mut headers = [[0u8; HEADER_BYTES]; MAX_VECTORED_FRAMES];
        loop {
            let next = tokio::select! {
                frame = write_rx.recv() => frame,
                () = cancel.cancelled() => None,
            };
            let Some(first) = next else {
                break;
            };
            frames.clear();
            let mut batch_bytes = HEADER_BYTES.saturating_add(first.body.len());
            frames.push(first);
            while frames.len() < MAX_VECTORED_FRAMES && batch_bytes < MAX_VECTORED_BYTES {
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_reader_task<R>(
    mut reader: R,
    is_server: bool,
    pending: Arc<Mutex<HashMap<u32, PendingRx>>>,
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
                let sent = tokio::select! {
                    res = control_tx.send(frame) => res.is_ok(),
                    () = cancel.cancelled() => false,
                };
                if !sent {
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
                    let sent = tokio::select! {
                        res = tx.send(frame) => res.is_ok(),
                        () = cancel.cancelled() => false,
                    };
                    if !sent {
                        let mut map = remote_streams.lock();
                        if end {
                            map.finish_closed(stream_id);
                        } else {
                            map.mark_closed(stream_id);
                        }
                    }
                } else if end {
                    let sent = tokio::select! {
                        res = incoming_tx.send(Incoming::Unary { stream_id, frame }) => res.is_ok(),
                        () = cancel.cancelled() => false,
                    };
                    if !sent {
                        break;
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
                        cleanup: StreamCleanup::Remote(Arc::clone(&remote_streams)),
                        active: true,
                    };
                    let dispatched = tokio::select! {
                        res = incoming_tx.send(Incoming::Stream { stream_id, rx }) => res.is_ok(),
                        () = cancel.cancelled() => false,
                    };
                    if !dispatched {
                        remote_streams.lock().open.remove(&stream_id);
                        break;
                    }
                    let sent = tokio::select! {
                        res = stx.send(frame) => res.is_ok(),
                        () = cancel.cancelled() => false,
                    };
                    if !sent {
                        remote_streams.lock().mark_closed(stream_id);
                    }
                }
            } else {
                let entry = {
                    let mut map = pending.lock();
                    if end || matches!(map.get(&stream_id), Some(PendingRx::Unary(_))) {
                        map.remove(&stream_id)
                    } else {
                        match map.get(&stream_id) {
                            Some(PendingRx::Stream(tx)) => Some(PendingRx::Stream(tx.clone())),
                            _ => None,
                        }
                    }
                };
                match entry {
                    Some(PendingRx::Unary(tx)) => {
                        let _ = tx.send(frame);
                    }
                    Some(PendingRx::Stream(tx)) => {
                        let _ = tokio::select! {
                            res = tx.send(frame) => res.is_ok(),
                            () = cancel.cancelled() => false,
                        };
                    }
                    None => {}
                }
            }
        }
        pending.lock().clear();
        remote_streams.lock().clear();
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
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).await?;
    }
    Ok(Frame {
        stream_id,
        kind,
        flags,
        body: Arc::from(body),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;
    use crate::wire::FrameKind;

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
                    Arc::from([])
                } else {
                    Arc::from(vec![u8::try_from(i).unwrap(); 13 + i * 7])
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
        assert!(streams.is_closed(1));
        streams.finish_closed(1);
        assert!(!streams.is_closed(1));

        for id in 1..=(u32::try_from(MAX_CLOSED_REMOTE_STREAMS).unwrap() + 10) {
            streams.mark_closed(id * 2 + 1);
        }
        assert_eq!(streams.closed.len(), MAX_CLOSED_REMOTE_STREAMS);
        assert_eq!(streams.closed_order.len(), MAX_CLOSED_REMOTE_STREAMS);
        assert!(!streams.is_closed(3));
        assert!(
            streams.is_closed((u32::try_from(MAX_CLOSED_REMOTE_STREAMS).unwrap() + 10) * 2 + 1)
        );
    }
}
