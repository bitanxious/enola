use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::identity::{NodePublicKey, peer_public_key};
use crate::wire::{BUS_MAGIC, FLAG_END, Frame, HEADER_BYTES, Message, WireError};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_QUEUE: usize = 256;
const STREAM_QUEUE: usize = 64;
const INCOMING_STREAMS: usize = 128;
const COALESCE_MAX_BYTES: usize = 64 << 10;
const WRITE_BUF_CAP_MAX: usize = 256 << 10;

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

pub struct StreamRx {
    stream_id: u32,
    rx: mpsc::Receiver<Frame>,
    pending: Arc<Mutex<HashMap<u32, PendingRx>>>,
    is_local_open: bool,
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

impl StreamRx {
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub async fn recv(&mut self) -> Option<Frame> {
        let frame = self.rx.recv().await?;
        if frame.flags & FLAG_END != 0 {
            self.is_local_open = false;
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
        if self.is_local_open {
            self.pending.lock().remove(&self.stream_id);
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
    pub fn open_stream(&self) -> (u32, StreamRx) {
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        self.pending.lock().insert(stream_id, PendingRx::Stream(tx));
        let receiver = StreamRx {
            stream_id,
            rx,
            pending: Arc::clone(&self.pending),
            is_local_open: true,
        };
        (stream_id, receiver)
    }

    pub async fn send_frame(&self, frame: Frame) -> Result<(), TransportError> {
        self.writer
            .send(frame)
            .await
            .map_err(|_| TransportError::Closed)
    }

    pub async fn send(
        &self,
        stream_id: u32,
        message: &Message,
        end_stream: bool,
    ) -> Result<(), TransportError> {
        let frame = message.encode(stream_id, end_stream)?;
        self.send_frame(frame).await
    }

    pub async fn request_with(
        &self,
        encode: impl FnOnce(u32) -> Result<Frame, WireError>,
    ) -> Result<Message, TransportError> {
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::SeqCst);
        let frame = encode(stream_id)?;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(stream_id, PendingRx::Unary(tx));
        let mut guard = UnaryGuard {
            stream_id,
            pending: &self.pending,
            armed: true,
        };
        self.send_frame(frame).await?;
        let reply = rx.await.map_err(|_| TransportError::Closed)?;
        guard.armed = false;
        Ok(Message::decode(&reply)?)
    }

    pub async fn request(&self, message: &Message) -> Result<Message, TransportError> {
        self.request_with(|stream_id| message.encode(stream_id, true))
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
        if path.exists() {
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

    pub async fn accept(
        &self,
    ) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, PeerAuth), TransportError> {
        let (tcp, _) = self.listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let tls = timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(tcp))
            .await
            .map_err(|_| TransportError::HandshakeTimeout)??;
        let public_key = peer_public_key(tls.get_ref().1.peer_certificates())
            .ok_or(TransportError::MissingPeerCertificate)?;
        Ok((tls, PeerAuth::RemoteMtls { public_key }))
    }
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
    cancel: CancellationToken,
) -> Result<MultiplexedConnection, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    timeout(HANDSHAKE_TIMEOUT, exchange_magic(&mut stream))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;

    let (reader, writer) = tokio::io::split(stream);
    let (write_tx, write_rx) = mpsc::channel::<Frame>(WRITE_QUEUE);
    let (incoming_tx, incoming_rx) = mpsc::channel::<Incoming>(INCOMING_STREAMS);
    let (control_tx, control_rx) = mpsc::channel::<Frame>(STREAM_QUEUE);
    let pending: Arc<Mutex<HashMap<u32, PendingRx>>> = Arc::default();
    let (closed_tx, closed_rx) = watch::channel(false);
    let conn_cancel = cancel.child_token();

    spawn_writer_task(writer, write_rx, closed_tx.clone(), conn_cancel.clone());

    let first_id = if is_server { 2 } else { 1 };
    spawn_reader_task(
        reader,
        is_server,
        Arc::clone(&pending),
        incoming_tx,
        control_tx,
        closed_tx,
        conn_cancel.clone(),
    );
    let mux = Arc::new(Multiplexer {
        writer: write_tx,
        pending,
        next_stream_id: AtomicU32::new(first_id),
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
        let mut write_buf = Vec::with_capacity(16 << 10);
        loop {
            let next = tokio::select! {
                frame = write_rx.recv() => frame,
                () = cancel.cancelled() => None,
            };
            let Some(first) = next else {
                break;
            };
            write_buf.clear();
            if append_frame(&mut write_buf, &first).is_err() {
                break;
            }
            while write_buf.len() < COALESCE_MAX_BYTES {
                match write_rx.try_recv() {
                    Ok(frame) => {
                        if append_frame(&mut write_buf, &frame).is_err() {
                            write_buf.clear();
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if write_buf.is_empty() {
                break;
            }
            if writer.write_all(&write_buf).await.is_err() || writer.flush().await.is_err() {
                break;
            }
            if write_buf.capacity() > WRITE_BUF_CAP_MAX {
                write_buf.clear();
                write_buf.shrink_to(COALESCE_MAX_BYTES);
            }
        }
        let _ = writer.shutdown().await;
        let _ = closed_tx.send(true);
    });
}

fn append_frame(buf: &mut Vec<u8>, frame: &Frame) -> Result<(), WireError> {
    let header = frame.header()?;
    buf.reserve(HEADER_BYTES + frame.body.len());
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&frame.body);
    Ok(())
}

fn spawn_reader_task<R>(
    mut reader: R,
    is_server: bool,
    pending: Arc<Mutex<HashMap<u32, PendingRx>>>,
    incoming_tx: mpsc::Sender<Incoming>,
    control_tx: mpsc::Sender<Frame>,
    closed_tx: watch::Sender<bool>,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut remote_streams: HashMap<u32, mpsc::Sender<Frame>> = HashMap::new();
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
                if control_tx.send(frame).await.is_err() {
                    break;
                }
                continue;
            }
            let is_remote = if is_server {
                stream_id % 2 == 1
            } else {
                stream_id % 2 == 0
            };
            if is_remote {
                if let Some(existing) = remote_streams.get(&stream_id).cloned() {
                    if end {
                        remote_streams.remove(&stream_id);
                    }
                    if existing.send(frame).await.is_err() {
                        remote_streams.remove(&stream_id);
                    }
                } else if end {
                    if incoming_tx
                        .send(Incoming::Unary { stream_id, frame })
                        .await
                        .is_err()
                    {
                        break;
                    }
                } else {
                    let (stx, srx) = mpsc::channel(STREAM_QUEUE);
                    remote_streams.insert(stream_id, stx.clone());
                    let rx = StreamRx {
                        stream_id,
                        rx: srx,
                        pending: Arc::clone(&pending),
                        is_local_open: false,
                    };
                    if incoming_tx
                        .send(Incoming::Stream { stream_id, rx })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if stx.send(frame).await.is_err() {
                        remote_streams.remove(&stream_id);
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
                        let _ = tx.send(frame).await;
                    }
                    None => {}
                }
            }
        }
        pending.lock().clear();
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
        body,
    })
}
