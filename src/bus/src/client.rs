use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use kernel::{
    Capabilities, DeliveryMode, Draft, Event, FileHash, FileMeta, HandleOutcome, IngressLane,
    InstanceName, Interest, KernelStatus, Manifest, MediaHint, NodeId, Payload, Query, ReplayOrder,
    SavedFile, Sequence, StartPosition, StoredEvent,
};
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::identity::{IdentityError, NodePublicKey, NodeSecret, PeerRole, client_tls_config};
use crate::relay::{BandwidthPacer, RelayOutcome};
use crate::transport::{
    Incoming, Multiplexer, StreamRx, TransportError, connect_tls, connect_unix, handshake_and_spawn,
};
use crate::wire::{FILE_CHUNK_BYTES, FrameKind, Message};

const INITIAL_CREDITS: u32 = 128;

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

#[derive(Clone)]
pub struct BusClient {
    mux: Arc<Multiplexer>,
    server_node_id: NodeId,
    granted: Capabilities,
    incoming: IncomingStreams,
}

pub struct RemoteSubscription {
    mux: Arc<Multiplexer>,
    stream_id: u32,
    rx: StreamRx,
}

pub struct RelayStream {
    mux: Arc<Multiplexer>,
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
        Self::handshake(stream, hello).await
    }

    pub async fn connect_mtls(
        addr: SocketAddr,
        secret: &NodeSecret,
        expected_server: NodePublicKey,
        hello: HelloOptions,
    ) -> Result<Self, ClientError> {
        let tls_config = client_tls_config(secret, expected_server)?;
        let stream = connect_tls(addr, tls_config).await?;
        Self::handshake(stream, hello).await
    }

    async fn handshake<S>(stream: S, hello: HelloOptions) -> Result<Self, ClientError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let cancel = CancellationToken::new();
        let mut conn = handshake_and_spawn(stream, false, cancel).await?;
        let hello_msg = Message::Hello {
            node_id: hello.node_id,
            role: hello.role,
            instance: hello.instance,
            manifest: hello.manifest,
            credits: INITIAL_CREDITS,
        };
        conn.mux.send(0, &hello_msg, false).await?;
        let Some(reply_frame) = conn.control.recv().await else {
            return Err(ClientError::Transport(TransportError::Closed));
        };
        let reply = Message::decode(&reply_frame).map_err(TransportError::Wire)?;
        let (server_node_id, granted) = match reply {
            Message::HelloAck {
                node_id, granted, ..
            } => (node_id, granted),
            Message::Error { code, message } => {
                return Err(ClientError::Remote { code, message });
            }
            _ => return Err(ClientError::UnexpectedReply),
        };

        let control_mux = Arc::clone(&conn.mux);
        let mut control_rx = conn.control;
        tokio::spawn(async move {
            while let Some(frame) = control_rx.recv().await {
                if frame.kind == FrameKind::Ping
                    && let Ok(Message::Ping(nonce)) = Message::decode(&frame)
                {
                    let _ = control_mux.send(0, &Message::Pong(nonce), false).await;
                }
            }
        });

        Ok(Self {
            mux: conn.mux,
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

    pub async fn query(&self, query: Query) -> Result<Vec<StoredEvent>, ClientError> {
        match self.mux.request(&Message::QueryRequest(query)).await? {
            Message::QueryReply(events) => Ok(events),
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
        let req = Message::Emit {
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
        mut reader: R,
        mut pacer: Option<&mut BandwidthPacer>,
    ) -> Result<SavedFile, ClientError> {
        let (stream_id, mut rx) = self.mux.open_stream();
        let start = Message::FilePutStart {
            expected_hash,
            hint,
            total_size,
        };
        self.mux.send(stream_id, &start, false).await?;
        loop {
            let step = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; FILE_CHUNK_BYTES];
                let res = reader.read(&mut buf);
                (reader, buf, res)
            })
            .await
            .map_err(|_| TransportError::Closed)?;
            reader = step.0;
            let mut buf = step.1;
            let count = step.2?;
            if count == 0 {
                break;
            }
            buf.truncate(count);
            if let Some(pacer) = pacer.as_deref_mut() {
                pacer.acquire(buf.len()).await;
            }
            self.mux
                .send(stream_id, &Message::FilePutChunk { data: buf }, false)
                .await?;
        }
        self.mux
            .send(stream_id, &Message::FilePutFinish, true)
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
        let cap = usize::try_from(meta.raw_size).unwrap_or(0);
        let mut bytes = Vec::with_capacity(cap);
        while let Some((msg, _)) = rx.recv_message().await? {
            match msg {
                Message::FileGetChunk { data } => bytes.extend_from_slice(&data),
                Message::FileGetFinish => return Ok(Some((meta, bytes))),
                Message::Error { code, message } => {
                    return Err(ClientError::Remote { code, message });
                }
                _ => return Err(ClientError::UnexpectedReply),
            }
        }
        Err(ClientError::Transport(TransportError::Closed))
    }

    pub fn open_relay_stream(&self) -> RelayStream {
        let (stream_id, rx) = self.mux.open_stream();
        RelayStream {
            mux: Arc::clone(&self.mux),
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
        let reply = self
            .mux
            .request_with(|stream_id| {
                Message::encode_relay_events(stream_id, true, &via, lane, &events)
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
                .send(
                    stream_id,
                    &Message::ObjectPutChunk {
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
        Some(tokio::spawn(async move {
            while let Some(next) = incoming.recv().await {
                let (stream_id, msg) = match next {
                    Incoming::Unary { stream_id, frame } => {
                        let Ok(decoded) = Message::decode(&frame) else {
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

impl RelayStream {
    pub async fn send_stored(
        &self,
        via: &[NodeId],
        lane: IngressLane,
        events: &[StoredEvent],
        end_stream: bool,
    ) -> Result<(), ClientError> {
        let frame = Message::encode_relay_stored(self.stream_id, end_stream, via, lane, events)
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
        let frame = Message::encode_relay_events(self.stream_id, end_stream, via, lane, events)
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
