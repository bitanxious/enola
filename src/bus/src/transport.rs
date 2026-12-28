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
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::identity::{NodePublicKey, peer_public_key};
use crate::wire::{BUS_MAGIC, FLAG_END, Frame, HEADER_BYTES, Message, WireError};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_QUEUE: usize = 256;
const STREAM_QUEUE: usize = 64;
const INCOMING_STREAMS: usize = 128;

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

pub struct StreamRx {
    stream_id: u32,
    rx: mpsc::Receiver<Frame>,
    pending: Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>,
}

pub struct Multiplexer {
    writer: mpsc::Sender<Frame>,
    pending: Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>,
    next_stream_id: AtomicU32,
    closed: watch::Receiver<bool>,
    cancel: CancellationToken,
}

pub struct MultiplexedConnection {
    pub mux: Arc<Multiplexer>,
    pub incoming: mpsc::Receiver<(u32, StreamRx)>,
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
        self.rx.recv().await
    }

    pub async fn recv_message(&mut self) -> Result<Option<(Message, bool)>, TransportError> {
        let Some(frame) = self.rx.recv().await else {
            return Ok(None);
        };
        let end = frame.flags & FLAG_END != 0;
        let message = Message::decode(&frame)?;
        Ok(Some((message, end)))
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        self.pending.lock().remove(&self.stream_id);
    }
}

impl Multiplexer {
    pub fn open_stream(&self) -> (u32, StreamRx) {
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        self.pending.lock().insert(stream_id, tx);
        let receiver = StreamRx {
            stream_id,
            rx,
            pending: Arc::clone(&self.pending),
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

    pub async fn request(&self, message: &Message) -> Result<Message, TransportError> {
        let (stream_id, mut rx) = self.open_stream();
        self.send(stream_id, message, true).await?;
        let Some((reply, _)) = rx.recv_message().await? else {
            return Err(TransportError::Closed);
        };
        Ok(reply)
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

    let (reader, mut writer) = tokio::io::split(stream);
    let (write_tx, mut write_rx) = mpsc::channel::<Frame>(WRITE_QUEUE);
    let (incoming_tx, incoming_rx) = mpsc::channel::<(u32, StreamRx)>(INCOMING_STREAMS);
    let (control_tx, control_rx) = mpsc::channel::<Frame>(STREAM_QUEUE);
    let pending: Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>> = Arc::default();
    let (closed_tx, closed_rx) = watch::channel(false);
    let conn_cancel = cancel.child_token();

    let writer_cancel = conn_cancel.clone();
    let writer_closed = closed_tx.clone();
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                frame = write_rx.recv() => frame,
                () = writer_cancel.cancelled() => None,
            };
            let Some(frame) = next else {
                break;
            };
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
        let _ = writer_closed.send(true);
    });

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

fn spawn_reader_task<R>(
    mut reader: R,
    is_server: bool,
    pending: Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>,
    incoming_tx: mpsc::Sender<(u32, StreamRx)>,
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
                let tx = if let Some(existing) = remote_streams.get(&stream_id) {
                    existing.clone()
                } else {
                    let (stx, srx) = mpsc::channel(STREAM_QUEUE);
                    remote_streams.insert(stream_id, stx.clone());
                    let handle = StreamRx {
                        stream_id,
                        rx: srx,
                        pending: Arc::clone(&pending),
                    };
                    if incoming_tx.send((stream_id, handle)).await.is_err() {
                        break;
                    }
                    stx
                };
                if end {
                    remote_streams.remove(&stream_id);
                }
                if tx.send(frame).await.is_err() {
                    remote_streams.remove(&stream_id);
                }
            } else {
                let tx = if end {
                    pending.lock().remove(&stream_id)
                } else {
                    pending.lock().get(&stream_id).cloned()
                };
                if let Some(tx) = tx {
                    let _ = tx.send(frame).await;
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

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), TransportError> {
    let header = frame.header()?;
    writer.write_all(&header).await?;
    if !frame.body.is_empty() {
        writer.write_all(&frame.body).await?;
    }
    writer.flush().await?;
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
