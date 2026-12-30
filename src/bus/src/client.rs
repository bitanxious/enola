use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use kernel::{
    AggregateQuery, Capabilities, Cursor, DeliveryMode, Draft, Event, FileHash, FileMeta,
    FilterQuery, HandleOutcome, IngressLane, InstanceName, Interest, KernelStatus, Key, Manifest,
    MediaHint, NodeId, PartialAggregate, Payload, Query, ReplayOrder, SavedFile, Sequence,
    StartPosition, StoredEvent, StreamId,
};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::identity::{IdentityError, NodePublicKey, NodeSecret, PeerRole, client_tls_config};
use crate::relay::{BandwidthPacer, RelayOutcome};
use crate::transport::{
    BusTransport, HANDSHAKE_TIMEOUT, Incoming, Multiplexer, StreamRx, TransportError, connect_tls,
    connect_unix, handshake_and_spawn,
};
use crate::wire::{FILE_CHUNK_BYTES, FrameKind, Message, QuerySortOrder};

const INITIAL_CREDITS: u32 = 64;
const FILE_STREAM_PIPELINE: usize = 4;
const MAX_FILE_GET_BYTES: usize = 256 << 20;
const MAX_CLIENT_QUERY_BYTES: usize = 64 << 20;

type IncomingStreams = Arc<Mutex<Option<mpsc::Receiver<Incoming>>>>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error("identity configuration error")]
    Identity(#[from] IdentityError),
    #[error("transport failed")]
    Transport(#[from] TransportError),
    #[error("remote bus returned error {code}: {message}")]
    Remote { code: u16, message: String },
    #[error("unexpected reply message from server")]
    UnexpectedReply,
    #[error("local io error during streaming")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct HelloOptions {
    pub node_id: NodeId,
    pub role: PeerRole,
    pub instance: Option<InstanceName>,
    pub manifest: Option<Manifest>,
}

struct MuxCloseGuard(Arc<Multiplexer>);

impl Drop for MuxCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

enum FilePacer<'a> {
    Exclusive(&'a mut BandwidthPacer),
    Shared(Arc<Mutex<BandwidthPacer>>),
}

enum DownloadMsg {
    Chunk(Vec<u8>),
    Finish,
}

#[derive(Clone)]
pub struct BusClient {
    mux: Arc<Multiplexer>,
    lifetime: Arc<MuxCloseGuard>,
    server_node_id: NodeId,
    granted: Capabilities,
    incoming: IncomingStreams,
}

pub struct RemoteSubscription {
    mux: Arc<Multiplexer>,
    _lifetime: Arc<MuxCloseGuard>,
    stream_id: u32,
    rx: StreamRx,
}

pub struct RelayStream {
    mux: Arc<Multiplexer>,
    _lifetime: Arc<MuxCloseGuard>,
    stream_id: u32,
    rx: StreamRx,
}

pub struct EmitStream {
    mux: Arc<Multiplexer>,
    _lifetime: Arc<MuxCloseGuard>,
    stream_id: u32,
    rx: StreamRx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteBatch {
    pub events: Vec<StoredEvent>,
    pub mode: DeliveryMode,
    pub head: Sequence,
}

impl BusClient {
    pub async fn connect_unix(path: &Path, hello: HelloOptions) -> Result<Self, ClientError> {
        let stream = connect_unix(path).await?;
        Self::handshake(stream, hello, false).await
    }

    pub async fn connect_mtls(
        addr: SocketAddr,
        secret: &NodeSecret,
        expected_server: NodePublicKey,
        hello: HelloOptions,
    ) -> Result<Self, ClientError> {
        let tls_config = client_tls_config(secret, expected_server)?;
        let stream = connect_tls(addr, tls_config).await?;
        Self::handshake(stream, hello, true).await
    }

    async fn handshake<S>(
        stream: S,
        hello: HelloOptions,
        compress_frames: bool,
    ) -> Result<Self, ClientError>
    where
        S: BusTransport,
    {
        let cancel = CancellationToken::new();
        let mut conn = handshake_and_spawn(stream, false, compress_frames, cancel).await?;
        let hello_msg = Message::Hello {
            node_id: hello.node_id,
            role: hello.role,
            instance: hello.instance,
            manifest: hello.manifest,
            credits: INITIAL_CREDITS,
        };
        conn.mux.send(0, &hello_msg, false).await?;
        let Some(reply_frame) = timeout(HANDSHAKE_TIMEOUT, conn.control.recv())
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
        else {
            return Err(ClientError::Transport(TransportError::Closed));
        };
        let reply = Message::decode_owned(reply_frame).map_err(TransportError::Wire)?;
        let (server_node_id, granted) = match reply {
            Message::HelloAck {
                node_id, granted, ..
            } => (node_id, granted),
            Message::Error { code, message } => {
                conn.mux.close();
                return Err(ClientError::Remote { code, message });
            }
            _ => {
                conn.mux.close();
                return Err(ClientError::UnexpectedReply);
            }
        };

        let weak_mux = Arc::downgrade(&conn.mux);
        let mut control_rx = conn.control;
        tokio::spawn(async move {
            while let Some(frame) = control_rx.recv().await {
                let Some(mux) = weak_mux.upgrade() else {
                    break;
                };
                if frame.kind == FrameKind::Ping
                    && let Ok(Message::Ping(nonce)) = Message::decode_owned(frame)
                {
                    let _ = mux.send(0, &Message::Pong(nonce), false).await;
                }
            }
        });

        let lifetime = Arc::new(MuxCloseGuard(Arc::clone(&conn.mux)));
        Ok(Self {
            mux: conn.mux,
            lifetime,
            server_node_id,
            granted,
            incoming: Arc::new(Mutex::new(Some(conn.incoming))),
        })
    }

    pub const fn server_node_id(&self) -> NodeId {
        self.server_node_id
    }

    pub const fn granted(&self) -> Capabilities {
        self.granted
    }

    pub fn compress_frames(&self) -> bool {
        self.mux.compress_frames()
    }

    pub fn is_closed(&self) -> bool {
        self.mux.is_closed()
    }

    pub fn close(&self) {
        self.mux.close();
    }

    pub async fn status(&self) -> Result<KernelStatus, ClientError> {
        match self.mux.request(&Message::StatusRequest).await? {
            Message::StatusReply(status) => Ok(status),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn command(
        &self,
        target: &str,
        command: &str,
        payload: Payload,
    ) -> Result<Payload, ClientError> {
        let req = Message::CommandRequest {
            target: target.to_owned(),
            command: command.to_owned(),
            payload,
        };
        match self.mux.request(&req).await? {
            Message::CommandReply { outcome } => {
                outcome.map_err(|message| ClientError::Remote { code: 400, message })
            }
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    async fn recv_query_stream(mut rx: StreamRx) -> Result<Vec<StoredEvent>, ClientError> {
        let mut all = Vec::new();
        let mut approx_bytes = 0usize;
        while let Some((msg, end)) = rx.recv_message().await? {
            match msg {
                Message::QueryReply(events) => {
                    for stored in &events {
                        approx_bytes =
                            approx_bytes.saturating_add(stored.event.payload.as_ref().len() + 128);
                    }
                    if approx_bytes > MAX_CLIENT_QUERY_BYTES {
                        return Err(ClientError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "remote query reply exceeded client memory limit",
                        )));
                    }
                    all.extend(events);
                    if end {
                        return Ok(all);
                    }
                }
                Message::Error { code, message } => {
                    return Err(ClientError::Remote { code, message });
                }
                _ => return Err(ClientError::UnexpectedReply),
            }
        }
        Err(ClientError::Transport(TransportError::Closed))
    }

    pub async fn query(&self, query: Query) -> Result<Vec<StoredEvent>, ClientError> {
        let (stream_id, rx) = self.mux.open_stream();
        self.mux
            .send(stream_id, &Message::QueryRequest(query), true)
            .await?;
        Self::recv_query_stream(rx).await
    }

    pub async fn streams(&self) -> Result<Vec<StreamId>, ClientError> {
        match self.mux.request(&Message::StreamsRequest).await? {
            Message::StreamsReply(streams) => Ok(streams),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn latest(
        &self,
        stream: StreamId,
        before: Option<Cursor>,
        limit: u32,
    ) -> Result<Vec<StoredEvent>, ClientError> {
        let (stream_id, rx) = self.mux.open_stream();
        self.mux
            .send(
                stream_id,
                &Message::LatestRequest {
                    stream,
                    before,
                    limit,
                },
                true,
            )
            .await?;
        Self::recv_query_stream(rx).await
    }

    pub async fn find(&self, stream: StreamId, key: Key) -> Result<Vec<StoredEvent>, ClientError> {
        let (stream_id, rx) = self.mux.open_stream();
        self.mux
            .send(stream_id, &Message::FindRequest { stream, key }, true)
            .await?;
        Self::recv_query_stream(rx).await
    }

    /// Executes an ordered filter query on the remote bus node, streaming sorted top-K rows back.
    pub async fn query_ordered(
        &self,
        query: FilterQuery,
        sort_order: QuerySortOrder,
    ) -> Result<Vec<StoredEvent>, ClientError> {
        let (stream_id, rx) = self.mux.open_stream();
        self.mux
            .send(
                stream_id,
                &Message::OrderedQueryRequest { query, sort_order },
                true,
            )
            .await?;
        Self::recv_query_stream(rx).await
    }

    /// Executes a local partial aggregation on the remote bus node and returns its monoid state.
    pub async fn aggregate_partial(
        &self,
        query: AggregateQuery,
    ) -> Result<PartialAggregate, ClientError> {
        match self.mux.request(&Message::AggregateRequest(query)).await? {
            Message::AggregateReply(partial) => Ok(partial),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn file_head(&self, hash: FileHash) -> Result<Option<FileMeta>, ClientError> {
        match self.mux.request(&Message::FileHeadRequest { hash }).await? {
            Message::FileHeadReply { meta } => Ok(meta),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn emit(
        &self,
        lane: IngressLane,
        drafts: Vec<Draft>,
        wait_ack: bool,
    ) -> Result<Option<Sequence>, ClientError> {
        self.emit_impl(None, lane, drafts, wait_ack).await
    }

    pub async fn emit_as(
        &self,
        source: InstanceName,
        lane: IngressLane,
        drafts: Vec<Draft>,
        wait_ack: bool,
    ) -> Result<Option<Sequence>, ClientError> {
        self.emit_impl(Some(source), lane, drafts, wait_ack).await
    }

    async fn emit_impl(
        &self,
        source: Option<InstanceName>,
        lane: IngressLane,
        drafts: Vec<Draft>,
        wait_ack: bool,
    ) -> Result<Option<Sequence>, ClientError> {
        let req = Message::Emit {
            source,
            lane,
            wait_ack,
            drafts,
        };
        match self.mux.request(&req).await? {
            Message::EmitAck { first_sequence } => Ok(first_sequence),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn subscribe(
        &self,
        interest: Interest,
        start: StartPosition,
        order: ReplayOrder,
    ) -> Result<RemoteSubscription, ClientError> {
        let (stream_id, rx) = self.mux.open_stream();
        let req = Message::SubscribeRequest {
            interest,
            start,
            order,
        };
        self.mux.send(stream_id, &req, false).await?;
        Ok(RemoteSubscription {
            mux: Arc::clone(&self.mux),
            _lifetime: Arc::clone(&self.lifetime),
            stream_id,
            rx,
        })
    }

    pub async fn file_check(&self, hashes: &[FileHash]) -> Result<Vec<FileHash>, ClientError> {
        let req = Message::FileCheck {
            hashes: hashes.to_vec(),
        };
        match self.mux.request(&req).await? {
            Message::FileMissing { hashes } => Ok(hashes),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn put_file_bytes(
        &self,
        bytes: Vec<u8>,
        hint: MediaHint,
    ) -> Result<SavedFile, ClientError> {
        let hash = FileHash::of(&bytes);
        let total_size = bytes.len() as u64;
        self.put_file_reader(hash, hint, total_size, std::io::Cursor::new(bytes), None)
            .await
    }

    pub async fn put_file_reader<R: Read + Send + 'static>(
        &self,
        expected_hash: FileHash,
        hint: MediaHint,
        total_size: u64,
        reader: R,
        pacer: Option<&mut BandwidthPacer>,
    ) -> Result<SavedFile, ClientError> {
        self.put_file_reader_inner(
            expected_hash,
            hint,
            total_size,
            reader,
            pacer.map(FilePacer::Exclusive),
        )
        .await
    }

    pub(crate) async fn put_file_reader_shared<R: Read + Send + 'static>(
        &self,
        expected_hash: FileHash,
        hint: MediaHint,
        total_size: u64,
        reader: R,
        pacer: Arc<Mutex<BandwidthPacer>>,
    ) -> Result<SavedFile, ClientError> {
        self.put_file_reader_inner(
            expected_hash,
            hint,
            total_size,
            reader,
            Some(FilePacer::Shared(pacer)),
        )
        .await
    }

    async fn put_file_reader_inner<R: Read + Send + 'static>(
        &self,
        expected_hash: FileHash,
        hint: MediaHint,
        total_size: u64,
        mut reader: R,
        mut pacer: Option<FilePacer<'_>>,
    ) -> Result<SavedFile, ClientError> {
        let (stream_id, mut rx) = self.mux.open_stream();
        let start = Message::FilePutStart {
            expected_hash,
            hint,
            total_size,
        };
        self.mux.send_owned(stream_id, start, false).await?;

        let (chunk_tx, mut chunk_rx) =
            mpsc::channel::<std::io::Result<Vec<u8>>>(FILE_STREAM_PIPELINE);
        let reader_task = tokio::task::spawn_blocking(move || {
            let mut scratch = Vec::new();
            loop {
                if scratch.is_empty() {
                    scratch.resize(FILE_CHUNK_BYTES, 0);
                }
                match reader.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = take_read_chunk(&mut scratch, n);
                        if chunk_tx.blocking_send(Ok(chunk)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = chunk_tx.blocking_send(Err(err));
                        break;
                    }
                }
            }
        });

        while let Some(step) = chunk_rx.recv().await {
            let buf = match step {
                Ok(buf) => buf,
                Err(err) => {
                    drop(chunk_rx);
                    let _ = reader_task.await;
                    return Err(ClientError::Io(err));
                }
            };
            match pacer.as_mut() {
                Some(FilePacer::Exclusive(p)) => p.acquire(buf.len()).await,
                Some(FilePacer::Shared(p)) => {
                    let _ =
                        BandwidthPacer::acquire_shared(p, buf.len(), std::future::pending()).await;
                }
                None => {}
            }
            if let Err(err) = self
                .mux
                .send_owned(stream_id, Message::FilePutChunk { data: buf }, false)
                .await
            {
                drop(chunk_rx);
                let _ = reader_task.await;
                return Err(ClientError::Transport(err));
            }
        }
        reader_task.await.map_err(|_| TransportError::Closed)?;

        self.mux
            .send_owned(stream_id, Message::FilePutFinish, true)
            .await?;
        match rx.recv_message().await? {
            Some((
                Message::FilePutAck {
                    hash,
                    packed_size,
                    is_new,
                },
                _,
            )) => Ok(SavedFile {
                hash,
                packed_size,
                is_new,
            }),
            Some((Message::Error { code, message }, _)) => {
                Err(ClientError::Remote { code, message })
            }
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn get_file_bytes(
        &self,
        hash: FileHash,
    ) -> Result<Option<(FileMeta, Vec<u8>)>, ClientError> {
        let (stream_id, mut rx) = self.mux.open_stream();
        self.mux
            .send(stream_id, &Message::FileGetRequest { hash }, true)
            .await?;
        let meta = match rx.recv_message().await? {
            Some((Message::FileGetStart { meta }, _)) => meta,
            Some((Message::Error { code: 404, .. }, _)) => return Ok(None),
            Some((Message::Error { code, message }, _)) => {
                return Err(ClientError::Remote { code, message });
            }
            _ => return Err(ClientError::UnexpectedReply),
        };
        if meta.raw_size > MAX_FILE_GET_BYTES as u64 {
            return Err(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "remote file exceeds maximum in-memory size",
            )));
        }
        let cap = usize::try_from(meta.raw_size).unwrap_or(0).min(4 << 20);
        let mut bytes = Vec::with_capacity(cap);
        while let Some((msg, _)) = rx.recv_message().await? {
            match msg {
                Message::FileGetChunk { data } => {
                    if bytes.len().saturating_add(data.len()) > MAX_FILE_GET_BYTES {
                        return Err(ClientError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "remote file stream exceeded maximum size",
                        )));
                    }
                    bytes.extend_from_slice(&data);
                }
                Message::FileGetFinish => {
                    if meta.is_exact && FileHash::of(&bytes) != hash {
                        return Err(ClientError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "downloaded file checksum mismatch",
                        )));
                    }
                    return Ok(Some((meta, bytes)));
                }
                Message::Error { code, message } => {
                    return Err(ClientError::Remote { code, message });
                }
                _ => return Err(ClientError::UnexpectedReply),
            }
        }
        Err(ClientError::Transport(TransportError::Closed))
    }

    pub async fn get_file_to_writer<W: Write + Send + 'static>(
        &self,
        hash: FileHash,
        mut writer: W,
    ) -> Result<Option<(FileMeta, W)>, ClientError> {
        let (stream_id, mut rx) = self.mux.open_stream();
        self.mux
            .send_owned(stream_id, Message::FileGetRequest { hash }, true)
            .await?;
        let meta = match rx.recv_message().await? {
            Some((Message::FileGetStart { meta }, _)) => meta,
            Some((Message::Error { code: 404, .. }, _)) => return Ok(None),
            Some((Message::Error { code, message }, _)) => {
                return Err(ClientError::Remote { code, message });
            }
            _ => return Err(ClientError::UnexpectedReply),
        };
        let (chunk_tx, mut chunk_rx) = mpsc::channel::<DownloadMsg>(FILE_STREAM_PIPELINE);
        let verify_hash = meta.is_exact.then_some(hash);
        let writer_task = tokio::task::spawn_blocking(move || -> std::io::Result<W> {
            let mut hasher = verify_hash.map(|_| Sha256::new());
            let mut completed = false;
            while let Some(msg) = chunk_rx.blocking_recv() {
                match msg {
                    DownloadMsg::Chunk(data) => {
                        if let Some(h) = hasher.as_mut() {
                            h.update(&data);
                        }
                        writer.write_all(&data)?;
                    }
                    DownloadMsg::Finish => {
                        completed = true;
                        break;
                    }
                }
            }
            if !completed {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "download stream aborted before finish",
                ));
            }
            writer.flush()?;
            if let (Some(expected), Some(h)) = (verify_hash, hasher) {
                let digest: [u8; 32] = h.finalize().into();
                if FileHash::from(digest) != expected {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "downloaded file checksum mismatch",
                    ));
                }
            }
            Ok(writer)
        });

        loop {
            let msg = match rx.recv_message().await {
                Ok(Some((msg, _))) => msg,
                Ok(None) => break,
                Err(err) => {
                    drop(chunk_tx);
                    let _ = writer_task.await;
                    return Err(err.into());
                }
            };
            match msg {
                Message::FileGetChunk { data } => {
                    if chunk_tx.send(DownloadMsg::Chunk(data)).await.is_err() {
                        drop(rx);
                        drop(chunk_tx);
                        let res = writer_task.await.map_err(|_| TransportError::Closed)?;
                        res?;
                        return Err(ClientError::Transport(TransportError::Closed));
                    }
                }
                Message::FileGetFinish => {
                    let _ = chunk_tx.send(DownloadMsg::Finish).await;
                    drop(chunk_tx);
                    let writer = writer_task.await.map_err(|_| TransportError::Closed)??;
                    return Ok(Some((meta, writer)));
                }
                Message::Error { code, message } => {
                    drop(chunk_tx);
                    let _ = writer_task.await;
                    return Err(ClientError::Remote { code, message });
                }
                _ => {
                    drop(chunk_tx);
                    let _ = writer_task.await;
                    return Err(ClientError::UnexpectedReply);
                }
            }
        }
        drop(chunk_tx);
        let _ = writer_task.await;
        Err(ClientError::Transport(TransportError::Closed))
    }

    pub fn open_emit_stream(&self) -> EmitStream {
        let (stream_id, rx) = self.mux.open_stream();
        EmitStream {
            mux: Arc::clone(&self.mux),
            _lifetime: Arc::clone(&self.lifetime),
            stream_id,
            rx,
        }
    }

    pub fn open_relay_stream(&self) -> RelayStream {
        let (stream_id, rx) = self.mux.open_stream();
        RelayStream {
            mux: Arc::clone(&self.mux),
            _lifetime: Arc::clone(&self.lifetime),
            stream_id,
            rx,
        }
    }

    pub async fn send_relay_batch(
        &self,
        via: Vec<NodeId>,
        lane: IngressLane,
        events: Vec<Event>,
    ) -> Result<RelayOutcome, ClientError> {
        let compress = self.mux.compress_frames();
        let reply = self
            .mux
            .request_with(|stream_id| {
                Message::encode_relay_events_with_compression(
                    stream_id, true, &via, lane, &events, compress,
                )
            })
            .await?;
        match reply {
            Message::RelayAck {
                accepted,
                deduplicated,
                high_water,
            } => Ok(RelayOutcome {
                accepted,
                deduplicated,
                high_water,
            }),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn object_put(
        &self,
        key: &str,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<(), ClientError> {
        let (stream_id, mut rx) = self.mux.open_stream();
        self.mux
            .send(
                stream_id,
                &Message::ObjectPutStart {
                    key: key.to_owned(),
                    total_size: bytes.len() as u64,
                    sha256,
                },
                false,
            )
            .await?;
        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            self.mux
                .send_owned(
                    stream_id,
                    Message::ObjectPutChunk {
                        data: chunk.to_vec(),
                    },
                    false,
                )
                .await?;
        }
        self.mux
            .send(stream_id, &Message::ObjectPutFinish, true)
            .await?;
        match rx.recv_message().await? {
            Some((Message::ObjectPutAck, _)) => Ok(()),
            Some((Message::Error { code, message }, _)) => {
                Err(ClientError::Remote { code, message })
            }
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn object_put_file(
        &self,
        key: &str,
        path: &Path,
        total_size: u64,
        sha256: [u8; 32],
    ) -> Result<(), ClientError> {
        let (stream_id, mut rx) = self.mux.open_stream();
        self.mux
            .send_owned(
                stream_id,
                Message::ObjectPutStart {
                    key: key.to_owned(),
                    total_size,
                    sha256,
                },
                false,
            )
            .await?;

        let owned_path = path.to_path_buf();
        let (tx, mut rx_chunks) =
            mpsc::channel::<Result<Vec<u8>, std::io::Error>>(FILE_STREAM_PIPELINE);
        let reader_handle = tokio::task::spawn_blocking(move || {
            let mut file = match std::fs::File::open(&owned_path) {
                Ok(f) => f,
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    return;
                }
            };
            let mut scratch = Vec::new();
            loop {
                if scratch.is_empty() {
                    scratch.resize(FILE_CHUNK_BYTES, 0);
                }
                match file.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = take_read_chunk(&mut scratch, n);
                        if tx.blocking_send(Ok(chunk)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.blocking_send(Err(err));
                        break;
                    }
                }
            }
        });

        let mut sent = 0u64;
        while let Some(item) = rx_chunks.recv().await {
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(err) => {
                    drop(rx_chunks);
                    let _ = reader_handle.await;
                    return Err(ClientError::Transport(TransportError::Io(err)));
                }
            };
            sent = sent.saturating_add(chunk.len() as u64);
            if let Err(err) = self
                .mux
                .send_owned(stream_id, Message::ObjectPutChunk { data: chunk }, false)
                .await
            {
                drop(rx_chunks);
                let _ = reader_handle.await;
                return Err(ClientError::Transport(err));
            }
        }
        reader_handle.await.map_err(|_| TransportError::Closed)?;
        if sent != total_size {
            return Err(ClientError::Transport(TransportError::Io(
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "file size changed during streaming object upload",
                ),
            )));
        }
        self.mux
            .send(stream_id, &Message::ObjectPutFinish, true)
            .await?;
        match rx.recv_message().await? {
            Some((Message::ObjectPutAck, _)) => Ok(()),
            Some((Message::Error { code, message }, _)) => {
                Err(ClientError::Remote { code, message })
            }
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn object_get_range(
        &self,
        key: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ClientError> {
        let req = Message::ObjectGetRange {
            key: key.to_owned(),
            offset,
            len,
        };
        match self.mux.request(&req).await? {
            Message::ObjectData { bytes } => Ok(bytes),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn object_head(&self, key: &str) -> Result<Option<u64>, ClientError> {
        match self
            .mux
            .request(&Message::ObjectHead {
                key: key.to_owned(),
            })
            .await?
        {
            Message::ObjectMeta { exists, size } => Ok(exists.then_some(size)),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn object_delete(&self, key: &str) -> Result<bool, ClientError> {
        match self
            .mux
            .request(&Message::ObjectDelete {
                key: key.to_owned(),
            })
            .await?
        {
            Message::ObjectDeleted { existed } => Ok(existed),
            Message::Error { code, message } => Err(ClientError::Remote { code, message }),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub fn spawn_command_handler<F>(&self, handler: F) -> Option<tokio::task::JoinHandle<()>>
    where
        F: Fn(&str, Payload) -> Result<Payload, String> + Send + Sync + 'static,
    {
        let mut incoming = self.incoming.lock().take()?;
        let mux = Arc::clone(&self.mux);
        let lifetime = Arc::clone(&self.lifetime);
        Some(tokio::spawn(async move {
            let _keep = lifetime;
            while let Some(next) = incoming.recv().await {
                let (stream_id, msg) = match next {
                    Incoming::Unary { stream_id, frame } => {
                        let Ok(decoded) = Message::decode_owned(frame) else {
                            continue;
                        };
                        (stream_id, decoded)
                    }
                    Incoming::Stream { stream_id, mut rx } => {
                        let Ok(Some((decoded, _))) = rx.recv_message().await else {
                            continue;
                        };
                        (stream_id, decoded)
                    }
                };
                if let Message::CommandRequest {
                    command, payload, ..
                } = msg
                {
                    let outcome = handler(&command, payload);
                    let _ = mux
                        .send(stream_id, &Message::CommandReply { outcome }, true)
                        .await;
                }
            }
        }))
    }
}

impl EmitStream {
    pub async fn send(
        &self,
        lane: IngressLane,
        drafts: Vec<Draft>,
        wait_ack: bool,
        end_stream: bool,
    ) -> Result<(), ClientError> {
        self.send_impl(None, lane, drafts, wait_ack, end_stream)
            .await
    }

    pub async fn send_as(
        &self,
        source: InstanceName,
        lane: IngressLane,
        drafts: Vec<Draft>,
        wait_ack: bool,
        end_stream: bool,
    ) -> Result<(), ClientError> {
        self.send_impl(Some(source), lane, drafts, wait_ack, end_stream)
            .await
    }

    async fn send_impl(
        &self,
        source: Option<InstanceName>,
        lane: IngressLane,
        drafts: Vec<Draft>,
        wait_ack: bool,
        end_stream: bool,
    ) -> Result<(), ClientError> {
        let req = Message::Emit {
            source,
            lane,
            wait_ack,
            drafts,
        };
        self.mux.send(self.stream_id, &req, end_stream).await?;
        Ok(())
    }

    pub async fn recv_ack(&mut self) -> Result<Option<Sequence>, ClientError> {
        match self.rx.recv_message().await? {
            Some((Message::EmitAck { first_sequence }, _)) => Ok(first_sequence),
            Some((Message::Error { code, message }, _)) => {
                Err(ClientError::Remote { code, message })
            }
            None => Err(ClientError::Transport(TransportError::Closed)),
            _ => Err(ClientError::UnexpectedReply),
        }
    }
}

impl RelayStream {
    pub async fn send_stored(
        &self,
        via: &[NodeId],
        lane: IngressLane,
        events: &[StoredEvent],
        end_stream: bool,
    ) -> Result<(), ClientError> {
        let frame = Message::encode_relay_stored_with_compression(
            self.stream_id,
            end_stream,
            via,
            lane,
            events,
            self.mux.compress_frames(),
        )
        .map_err(TransportError::Wire)?;
        self.mux.send_frame(frame).await?;
        Ok(())
    }

    pub async fn send_batch(
        &self,
        via: &[NodeId],
        lane: IngressLane,
        events: &[Event],
        end_stream: bool,
    ) -> Result<(), ClientError> {
        let frame = Message::encode_relay_events_with_compression(
            self.stream_id,
            end_stream,
            via,
            lane,
            events,
            self.mux.compress_frames(),
        )
        .map_err(TransportError::Wire)?;
        self.mux.send_frame(frame).await?;
        Ok(())
    }

    pub async fn recv_ack(&mut self) -> Result<RelayOutcome, ClientError> {
        match self.rx.recv_message().await? {
            Some((
                Message::RelayAck {
                    accepted,
                    deduplicated,
                    high_water,
                },
                _,
            )) => Ok(RelayOutcome {
                accepted,
                deduplicated,
                high_water,
            }),
            Some((Message::Error { code, message }, _)) => {
                Err(ClientError::Remote { code, message })
            }
            None => Err(ClientError::Transport(TransportError::Closed)),
            _ => Err(ClientError::UnexpectedReply),
        }
    }
}

impl RemoteSubscription {
    pub async fn next_batch(&mut self) -> Result<Option<RemoteBatch>, ClientError> {
        match self.rx.recv_message().await? {
            Some((Message::SubscribeBatch { events, mode, head }, _)) => {
                Ok(Some(RemoteBatch { events, mode, head }))
            }
            Some((Message::Error { code, message }, _)) => {
                Err(ClientError::Remote { code, message })
            }
            None => Ok(None),
            _ => Err(ClientError::UnexpectedReply),
        }
    }

    pub async fn ack(&self, outcome: HandleOutcome, finish: bool) -> Result<(), ClientError> {
        self.mux
            .send(self.stream_id, &Message::SubscribeAck { outcome }, finish)
            .await?;
        Ok(())
    }
}

fn take_read_chunk(scratch: &mut Vec<u8>, n: usize) -> Vec<u8> {
    if n >= FILE_CHUNK_BYTES / 2 {
        let mut owned = std::mem::take(scratch);
        owned.truncate(n);
        owned
    } else {
        scratch[..n].to_vec()
    }
}
