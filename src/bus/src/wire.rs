use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use kernel::{
    Activity, AggregateQuery, Capabilities, CodecId, Cursor, DedupKey, DeliveryMode, Draft, Event,
    FileHash, FileMeta, FilterQuery, HandleOutcome, IngressLane, InstanceName, Interest,
    KernelStatus, Key, Kind, KindFilter, KindVersion, Manifest, MediaHint, ModuleStatus, NodeId,
    Origin, PartialAggregate, Payload, Query, ReplayOrder, Sequence, StartPosition, StoredEvent,
    StoredEventRef, Stream, StreamId, Timestamp, WriterStatus,
};

use crate::identity::PeerRole;

pub const BUS_MAGIC: &[u8; 8] = b"ENOBUS\0\x01";
pub const HEADER_BYTES: usize = 10;
pub const MAX_FRAME_BYTES: usize = 8 << 20;
pub const FILE_CHUNK_BYTES: usize = 256 << 10;
pub const FLAG_ZSTD: u8 = 0x01;
pub const FLAG_END: u8 = 0x02;
pub(crate) const MAX_BATCH_WIRE_BUDGET: usize = MAX_FRAME_BYTES - (512 << 10);

const ZSTD_MIN_BYTES: usize = 512;
const ZSTD_LEVEL: i32 = 1;
const WIRE_ZSTD_SCRATCH_TRIM_BYTES: usize = 512 << 10;
const MAX_ITEMS: usize = 65_536;
const MAX_JSON_REQUEST_BYTES: usize = 256 << 10;
const INTERN_CACHE_SLOTS: usize = 8;

thread_local! {
    static WIRE_ZSTD_COMP: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static WIRE_ZSTD_DECOMP: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
    static WIRE_ZSTD_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    #[error("unexpected end of frame")]
    Truncated,
    #[error("frame of {0} bytes exceeds limit")]
    FrameTooLarge(usize),
    #[error("unknown frame kind {0}")]
    UnknownKind(u8),
    #[error("invalid protocol field: {0}")]
    Invalid(&'static str),
    #[error("invalid utf-8 string")]
    Utf8,
    #[error("zstd decompression failed")]
    Decompress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    Hello = 1,
    HelloAck = 2,
    Credit = 3,
    Ping = 4,
    Pong = 5,
    Error = 6,
    Emit = 10,
    EmitAck = 11,
    CommandRequest = 12,
    CommandReply = 13,
    StatusRequest = 14,
    StatusReply = 15,
    QueryRequest = 16,
    QueryReply = 17,
    SubscribeRequest = 18,
    SubscribeBatch = 19,
    SubscribeAck = 20,
    StreamsRequest = 21,
    StreamsReply = 22,
    LatestRequest = 23,
    FindRequest = 24,
    FileHeadRequest = 25,
    FileHeadReply = 26,
    FileCheck = 30,
    FileMissing = 31,
    FilePutStart = 32,
    FilePutChunk = 33,
    FilePutFinish = 34,
    FilePutAck = 35,
    FileGetRequest = 36,
    FileGetStart = 37,
    FileGetChunk = 38,
    FileGetFinish = 39,
    RelayBatch = 40,
    RelayAck = 41,
    ObjectPutStart = 50,
    ObjectPutChunk = 51,
    ObjectPutFinish = 52,
    ObjectPutAck = 53,
    ObjectGetRange = 54,
    ObjectData = 55,
    ObjectHead = 56,
    ObjectMeta = 57,
    ObjectDelete = 58,
    ObjectDeleted = 59,
    OrderedQueryRequest = 60,
    AggregateRequest = 61,
    AggregateReply = 62,
}

/// Ordering requested for distributed `OrderedQueryRequest` execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum QuerySortOrder {
    /// Ascending by local journal sequence number.
    #[default]
    SequenceAsc = 0,
    /// Descending by `(at, origin_node, origin_seq, sequence)`.
    AtDesc = 1,
}

impl TryFrom<u8> for QuerySortOrder {
    type Error = WireError;

    fn try_from(byte: u8) -> Result<Self, WireError> {
        match byte {
            0 => Ok(Self::SequenceAsc),
            1 => Ok(Self::AtDesc),
            _ => Err(WireError::Invalid("unknown query sort order")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream_id: u32,
    pub kind: FrameKind,
    pub flags: u8,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello {
        node_id: NodeId,
        role: PeerRole,
        instance: Option<InstanceName>,
        manifest: Option<Manifest>,
        credits: u32,
    },
    HelloAck {
        node_id: NodeId,
        granted: Capabilities,
        credits: u32,
    },
    Credit {
        delta: u32,
    },
    Ping(u64),
    Pong(u64),
    Error {
        code: u16,
        message: String,
    },
    Emit {
        source: Option<InstanceName>,
        lane: IngressLane,
        wait_ack: bool,
        drafts: Vec<Draft>,
    },
    EmitAck {
        first_sequence: Option<Sequence>,
    },
    CommandRequest {
        target: String,
        command: String,
        payload: Payload,
    },
    CommandReply {
        outcome: Result<Payload, String>,
    },
    StatusRequest,
    StatusReply(KernelStatus),
    QueryRequest(Query),
    QueryReply(Vec<StoredEvent>),
    SubscribeRequest {
        interest: Interest,
        start: StartPosition,
        order: ReplayOrder,
    },
    SubscribeBatch {
        events: Vec<StoredEvent>,
        mode: DeliveryMode,
        head: Sequence,
    },
    SubscribeAck {
        outcome: HandleOutcome,
    },
    StreamsRequest,
    StreamsReply(Vec<StreamId>),
    LatestRequest {
        stream: StreamId,
        before: Option<Cursor>,
        limit: u32,
    },
    FindRequest {
        stream: StreamId,
        key: Key,
    },
    FileHeadRequest {
        hash: FileHash,
    },
    FileHeadReply {
        meta: Option<FileMeta>,
    },
    FileCheck {
        hashes: Vec<FileHash>,
    },
    FileMissing {
        hashes: Vec<FileHash>,
    },
    FilePutStart {
        expected_hash: FileHash,
        hint: MediaHint,
        total_size: u64,
    },
    FilePutChunk {
        data: Vec<u8>,
    },
    FilePutFinish,
    FilePutAck {
        hash: FileHash,
        packed_size: u64,
        is_new: bool,
    },
    FileGetRequest {
        hash: FileHash,
    },
    FileGetStart {
        meta: FileMeta,
    },
    FileGetChunk {
        data: Vec<u8>,
    },
    FileGetFinish,
    RelayBatch {
        via: Vec<NodeId>,
        lane: IngressLane,
        events: Vec<Event>,
    },
    RelayAck {
        accepted: u64,
        deduplicated: u64,
        high_water: Vec<(NodeId, Sequence)>,
    },
    ObjectPutStart {
        key: String,
        total_size: u64,
        sha256: [u8; 32],
    },
    ObjectPutChunk {
        data: Vec<u8>,
    },
    ObjectPutFinish,
    ObjectPutAck,
    ObjectGetRange {
        key: String,
        offset: u64,
        len: u32,
    },
    ObjectData {
        bytes: Vec<u8>,
    },
    ObjectHead {
        key: String,
    },
    ObjectMeta {
        exists: bool,
        size: u64,
    },
    ObjectDelete {
        key: String,
    },
    ObjectDeleted {
        existed: bool,
    },
    OrderedQueryRequest {
        query: FilterQuery,
        sort_order: QuerySortOrder,
    },
    AggregateRequest(AggregateQuery),
    AggregateReply(PartialAggregate),
}

struct Writer(Vec<u8>);

pub struct QueryReplyEncoder {
    writer: Writer,
    count: u32,
    compress: bool,
}

struct InternCache<T, const N: usize> {
    entries: [Option<T>; N],
    next: usize,
}

struct Reader<'a> {
    backing: &'a Arc<Vec<u8>>,
    bytes: &'a [u8],
    at: usize,
}

impl TryFrom<u8> for FrameKind {
    type Error = WireError;

    fn try_from(byte: u8) -> Result<Self, WireError> {
        match byte {
            1 => Ok(Self::Hello),
            2 => Ok(Self::HelloAck),
            3 => Ok(Self::Credit),
            4 => Ok(Self::Ping),
            5 => Ok(Self::Pong),
            6 => Ok(Self::Error),
            10 => Ok(Self::Emit),
            11 => Ok(Self::EmitAck),
            12 => Ok(Self::CommandRequest),
            13 => Ok(Self::CommandReply),
            14 => Ok(Self::StatusRequest),
            15 => Ok(Self::StatusReply),
            16 => Ok(Self::QueryRequest),
            17 => Ok(Self::QueryReply),
            18 => Ok(Self::SubscribeRequest),
            19 => Ok(Self::SubscribeBatch),
            20 => Ok(Self::SubscribeAck),
            21 => Ok(Self::StreamsRequest),
            22 => Ok(Self::StreamsReply),
            23 => Ok(Self::LatestRequest),
            24 => Ok(Self::FindRequest),
            25 => Ok(Self::FileHeadRequest),
            26 => Ok(Self::FileHeadReply),
            30 => Ok(Self::FileCheck),
            31 => Ok(Self::FileMissing),
            32 => Ok(Self::FilePutStart),
            33 => Ok(Self::FilePutChunk),
            34 => Ok(Self::FilePutFinish),
            35 => Ok(Self::FilePutAck),
            36 => Ok(Self::FileGetRequest),
            37 => Ok(Self::FileGetStart),
            38 => Ok(Self::FileGetChunk),
            39 => Ok(Self::FileGetFinish),
            40 => Ok(Self::RelayBatch),
            41 => Ok(Self::RelayAck),
            50 => Ok(Self::ObjectPutStart),
            51 => Ok(Self::ObjectPutChunk),
            52 => Ok(Self::ObjectPutFinish),
            53 => Ok(Self::ObjectPutAck),
            54 => Ok(Self::ObjectGetRange),
            55 => Ok(Self::ObjectData),
            56 => Ok(Self::ObjectHead),
            57 => Ok(Self::ObjectMeta),
            58 => Ok(Self::ObjectDelete),
            59 => Ok(Self::ObjectDeleted),
            60 => Ok(Self::OrderedQueryRequest),
            61 => Ok(Self::AggregateRequest),
            62 => Ok(Self::AggregateReply),
            other => Err(WireError::UnknownKind(other)),
        }
    }
}

impl Frame {
    /// Creates an uncompressed `Credit` flow-control frame for `stream_id`.
    #[must_use]
    pub fn credit(stream_id: u32, delta: u32) -> Self {
        Self {
            stream_id,
            kind: FrameKind::Credit,
            flags: 0,
            body: delta.to_be_bytes().to_vec(),
        }
    }

    pub fn header(&self) -> Result<[u8; HEADER_BYTES], WireError> {
        let len = u32::try_from(self.body.len())
            .map_err(|_| WireError::FrameTooLarge(self.body.len()))?;
        if self.body.len() > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge(self.body.len()));
        }
        let mut out = [0u8; HEADER_BYTES];
        out[0..4].copy_from_slice(&len.to_be_bytes());
        out[4..8].copy_from_slice(&self.stream_id.to_be_bytes());
        out[8] = self.kind as u8;
        out[9] = self.flags;
        Ok(out)
    }

    pub fn parse_header(
        header: [u8; HEADER_BYTES],
    ) -> Result<(usize, u32, FrameKind, u8), WireError> {
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if len > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge(len));
        }
        let stream_id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let kind = FrameKind::try_from(header[8])?;
        let flags = header[9];
        Ok((len, stream_id, kind, flags))
    }
}

impl QueryReplyEncoder {
    #[must_use]
    pub fn new() -> Self {
        Self::with_compression(true)
    }

    #[must_use]
    pub fn with_compression(compress: bool) -> Self {
        let mut buf = Vec::with_capacity(1_024);
        buf.extend_from_slice(&0u32.to_be_bytes());
        Self {
            writer: Writer(buf),
            count: 0,
            compress,
        }
    }

    pub fn push(&mut self, stored: &StoredEvent) -> Result<(), WireError> {
        self.push_ref(stored.as_ref())
    }

    /// Appends a borrowed [`StoredEventRef`] to the in-progress query reply frame.
    pub fn push_ref(&mut self, stored: StoredEventRef<'_>) -> Result<(), WireError> {
        if (self.count as usize) >= MAX_ITEMS {
            return Err(WireError::Invalid("list too large"));
        }
        self.writer.stored_event_ref(stored)?;
        if self.writer.0.len() > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge(self.writer.0.len()));
        }
        self.count += 1;
        Ok(())
    }

    pub fn should_flush(&self, next: &StoredEvent) -> bool {
        self.should_flush_ref(next.as_ref())
    }

    /// Returns `true` if flushing before appending `next` avoids exceeding batch budgets.
    pub fn should_flush_ref(&self, next: StoredEventRef<'_>) -> bool {
        self.count > 0
            && ((self.count as usize) >= MAX_ITEMS
                || self
                    .writer
                    .0
                    .len()
                    .saturating_add(estimate_event_ref_wire_bytes(next) + 16)
                    > MAX_BATCH_WIRE_BUDGET)
    }

    pub fn take_frame(&mut self, stream_id: u32, end_stream: bool) -> Result<Frame, WireError> {
        let compress = self.compress;
        let finished = std::mem::replace(self, Self::with_compression(compress));
        finished.finish(stream_id, end_stream)
    }

    pub fn finish(mut self, stream_id: u32, end_stream: bool) -> Result<Frame, WireError> {
        self.writer.0[0..4].copy_from_slice(&self.count.to_be_bytes());
        finish_frame(
            stream_id,
            FrameKind::QueryReply,
            end_stream,
            self.compress,
            self.writer.0,
        )
    }
}

impl Default for QueryReplyEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Message {
    pub fn encode(&self, stream_id: u32, end_stream: bool) -> Result<Frame, WireError> {
        self.encode_with_compression(stream_id, end_stream, true)
    }

    pub fn encode_with_compression(
        &self,
        stream_id: u32,
        end_stream: bool,
        compress: bool,
    ) -> Result<Frame, WireError> {
        let (kind, compressible, raw) = self.serialize_body()?;
        finish_frame(stream_id, kind, end_stream, compress && compressible, raw)
    }

    pub fn encode_owned(
        self,
        stream_id: u32,
        end_stream: bool,
        compress: bool,
    ) -> Result<Frame, WireError> {
        match self {
            Self::FilePutChunk { data } => {
                finish_frame(stream_id, FrameKind::FilePutChunk, end_stream, false, data)
            }
            Self::FileGetChunk { data } => {
                finish_frame(stream_id, FrameKind::FileGetChunk, end_stream, false, data)
            }
            Self::ObjectPutChunk { data } => finish_frame(
                stream_id,
                FrameKind::ObjectPutChunk,
                end_stream,
                false,
                data,
            ),
            Self::ObjectData { bytes } => {
                finish_frame(stream_id, FrameKind::ObjectData, end_stream, false, bytes)
            }
            other => other.encode_with_compression(stream_id, end_stream, compress),
        }
    }

    pub fn encode_relay_stored(
        stream_id: u32,
        end_stream: bool,
        via: &[NodeId],
        lane: IngressLane,
        events: &[StoredEvent],
    ) -> Result<Frame, WireError> {
        Self::encode_relay_stored_with_compression(stream_id, end_stream, via, lane, events, true)
    }

    pub fn encode_relay_stored_with_compression(
        stream_id: u32,
        end_stream: bool,
        via: &[NodeId],
        lane: IngressLane,
        events: &[StoredEvent],
        compress: bool,
    ) -> Result<Frame, WireError> {
        let approx = 9
            + via.len() * 16
            + events
                .iter()
                .map(|stored| stored.event.payload.as_ref().len() + 96)
                .sum::<usize>();
        let mut writer = Writer(Vec::with_capacity(approx.min(MAX_FRAME_BYTES)));
        writer.u32(checked_len(via.len())?);
        for node in via {
            writer.bytes(node.as_bytes());
        }
        writer.u8(encode_lane(lane));
        writer.u32(checked_len(events.len())?);
        for stored in events {
            writer.event(&stored.event)?;
        }
        finish_frame(
            stream_id,
            FrameKind::RelayBatch,
            end_stream,
            compress,
            writer.0,
        )
    }

    pub fn encode_relay_events(
        stream_id: u32,
        end_stream: bool,
        via: &[NodeId],
        lane: IngressLane,
        events: &[Event],
    ) -> Result<Frame, WireError> {
        Self::encode_relay_events_with_compression(stream_id, end_stream, via, lane, events, true)
    }

    pub fn encode_relay_events_with_compression(
        stream_id: u32,
        end_stream: bool,
        via: &[NodeId],
        lane: IngressLane,
        events: &[Event],
        compress: bool,
    ) -> Result<Frame, WireError> {
        let approx = 9
            + via.len() * 16
            + events
                .iter()
                .map(|event| event.payload.as_ref().len() + 96)
                .sum::<usize>();
        let mut writer = Writer(Vec::with_capacity(approx.min(MAX_FRAME_BYTES)));
        writer.u32(checked_len(via.len())?);
        for node in via {
            writer.bytes(node.as_bytes());
        }
        writer.u8(encode_lane(lane));
        writer.list(events, Writer::event)?;
        finish_frame(
            stream_id,
            FrameKind::RelayBatch,
            end_stream,
            compress,
            writer.0,
        )
    }

    pub fn decode(frame: &Frame) -> Result<Self, WireError> {
        Self::decode_owned(frame.clone())
    }

    pub fn decode_owned(frame: Frame) -> Result<Self, WireError> {
        let raw: Vec<u8> = if frame.flags & FLAG_ZSTD != 0 {
            if matches!(
                frame.kind,
                FrameKind::Hello
                    | FrameKind::HelloAck
                    | FrameKind::Credit
                    | FrameKind::Ping
                    | FrameKind::Pong
                    | FrameKind::Error
            ) {
                return Err(WireError::Invalid("compressed control frame disallowed"));
            }
            if frame.body.len() < 4 {
                return Err(WireError::Truncated);
            }
            let raw_len =
                u32::from_be_bytes([frame.body[0], frame.body[1], frame.body[2], frame.body[3]])
                    as usize;
            if raw_len > MAX_FRAME_BYTES {
                return Err(WireError::FrameTooLarge(raw_len));
            }
            let unpacked = decompress_wire_zstd_bounded(&frame.body[4..], raw_len)
                .ok_or(WireError::Decompress)?;
            if unpacked.len() != raw_len {
                return Err(WireError::Decompress);
            }
            unpacked
        } else {
            frame.body
        };
        match frame.kind {
            FrameKind::FilePutChunk => return Ok(Self::FilePutChunk { data: raw }),
            FrameKind::FileGetChunk => return Ok(Self::FileGetChunk { data: raw }),
            FrameKind::ObjectPutChunk => return Ok(Self::ObjectPutChunk { data: raw }),
            FrameKind::ObjectData => return Ok(Self::ObjectData { bytes: raw }),
            _ => {}
        }
        let backing = Arc::new(raw);
        let mut reader = Reader::new(&backing);
        let message = Self::deserialize_body(frame.kind, &mut reader)?;
        if reader.remaining() != 0 {
            return Err(WireError::Invalid("trailing bytes in frame"));
        }
        Ok(message)
    }

    fn estimated_body_len(&self) -> usize {
        match self {
            Self::RelayBatch { via, events, .. } => {
                9 + via.len() * 16
                    + events
                        .iter()
                        .map(|event| event.payload.as_ref().len() + 96)
                        .sum::<usize>()
            }
            Self::QueryReply(events) | Self::SubscribeBatch { events, .. } => {
                16 + events
                    .iter()
                    .map(|stored| stored.event.payload.as_ref().len() + 104)
                    .sum::<usize>()
            }
            Self::Emit { drafts, .. } => {
                8 + drafts
                    .iter()
                    .map(|draft| draft.payload.as_ref().len() + 80)
                    .sum::<usize>()
            }
            Self::FilePutChunk { data }
            | Self::FileGetChunk { data }
            | Self::ObjectPutChunk { data }
            | Self::ObjectData { bytes: data } => data.len(),
            _ => 64,
        }
    }

    fn serialize_body(&self) -> Result<(FrameKind, bool, Vec<u8>), WireError> {
        let mut writer = Writer(Vec::with_capacity(
            self.estimated_body_len().min(MAX_FRAME_BYTES),
        ));
        let (kind, compressible) = match self {
            Self::Hello { .. }
            | Self::HelloAck { .. }
            | Self::Credit { .. }
            | Self::Ping(_)
            | Self::Pong(_)
            | Self::Error { .. } => self.serialize_session(&mut writer)?,
            Self::Emit { .. }
            | Self::EmitAck { .. }
            | Self::CommandRequest { .. }
            | Self::CommandReply { .. }
            | Self::StatusRequest
            | Self::StatusReply(_)
            | Self::QueryRequest(_)
            | Self::QueryReply(_)
            | Self::SubscribeRequest { .. }
            | Self::SubscribeBatch { .. }
            | Self::SubscribeAck { .. } => self.serialize_module(&mut writer)?,
            Self::StreamsRequest
            | Self::StreamsReply(_)
            | Self::LatestRequest { .. }
            | Self::FindRequest { .. }
            | Self::FileHeadRequest { .. }
            | Self::FileHeadReply { .. }
            | Self::OrderedQueryRequest { .. }
            | Self::AggregateRequest(_)
            | Self::AggregateReply(_) => self.serialize_query_and_head(&mut writer)?,
            Self::FileCheck { .. }
            | Self::FileMissing { .. }
            | Self::FilePutStart { .. }
            | Self::FilePutChunk { .. }
            | Self::FilePutFinish
            | Self::FilePutAck { .. }
            | Self::FileGetRequest { .. }
            | Self::FileGetStart { .. }
            | Self::FileGetChunk { .. }
            | Self::FileGetFinish
            | Self::RelayBatch { .. }
            | Self::RelayAck { .. } => self.serialize_media_and_relay(&mut writer)?,
            Self::ObjectPutStart { .. }
            | Self::ObjectPutChunk { .. }
            | Self::ObjectPutFinish
            | Self::ObjectPutAck
            | Self::ObjectGetRange { .. }
            | Self::ObjectData { .. }
            | Self::ObjectHead { .. }
            | Self::ObjectMeta { .. }
            | Self::ObjectDelete { .. }
            | Self::ObjectDeleted { .. } => self.serialize_object(&mut writer)?,
        };
        Ok((kind, compressible, writer.0))
    }

    fn serialize_session(&self, writer: &mut Writer) -> Result<(FrameKind, bool), WireError> {
        Ok(match self {
            Self::Hello {
                node_id,
                role,
                instance,
                manifest,
                credits,
            } => {
                writer.bytes(node_id.as_bytes());
                writer.u8(role.code());
                writer.u32(*credits);
                writer.opt_str(instance.as_ref().map(AsRef::as_ref))?;
                writer.opt(manifest.as_ref(), Writer::manifest)?;
                (FrameKind::Hello, false)
            }
            Self::HelloAck {
                node_id,
                granted,
                credits,
            } => {
                writer.bytes(node_id.as_bytes());
                writer.u32(granted.bits());
                writer.u32(*credits);
                (FrameKind::HelloAck, false)
            }
            Self::Credit { delta } => {
                writer.u32(*delta);
                (FrameKind::Credit, false)
            }
            Self::Ping(nonce) => {
                writer.u64(*nonce);
                (FrameKind::Ping, false)
            }
            Self::Pong(nonce) => {
                writer.u64(*nonce);
                (FrameKind::Pong, false)
            }
            Self::Error { code, message } => {
                writer.u16(*code);
                writer.str(message)?;
                (FrameKind::Error, false)
            }
            _ => return Err(WireError::Invalid("unexpected session message")),
        })
    }

    fn serialize_module(&self, writer: &mut Writer) -> Result<(FrameKind, bool), WireError> {
        Ok(match self {
            Self::Emit {
                source,
                lane,
                wait_ack,
                drafts,
            } => {
                writer.opt_str(source.as_ref().map(AsRef::as_ref))?;
                writer.u8(encode_lane(*lane));
                writer.bool(*wait_ack);
                writer.list(drafts, Writer::draft)?;
                (FrameKind::Emit, true)
            }
            Self::EmitAck { first_sequence } => {
                writer.opt_seq(*first_sequence);
                (FrameKind::EmitAck, false)
            }
            Self::CommandRequest {
                target,
                command,
                payload,
            } => {
                writer.str(target)?;
                writer.str(command)?;
                writer.blob(payload.as_ref())?;
                (FrameKind::CommandRequest, false)
            }
            Self::CommandReply { outcome } => {
                match outcome {
                    Ok(payload) => {
                        writer.u8(0);
                        writer.blob(payload.as_ref())?;
                    }
                    Err(reason) => {
                        writer.u8(1);
                        writer.str(reason)?;
                    }
                }
                (FrameKind::CommandReply, false)
            }
            Self::StatusRequest => (FrameKind::StatusRequest, false),
            Self::StatusReply(status) => {
                writer.kernel_status(status)?;
                (FrameKind::StatusReply, false)
            }
            Self::QueryRequest(query) => {
                writer.query(query)?;
                (FrameKind::QueryRequest, false)
            }
            Self::QueryReply(events) => {
                writer.list(events, Writer::stored_event)?;
                (FrameKind::QueryReply, true)
            }
            Self::SubscribeRequest {
                interest,
                start,
                order,
            } => {
                writer.interest(interest)?;
                writer.start_position(*start);
                writer.u8(encode_replay_order(*order));
                (FrameKind::SubscribeRequest, false)
            }
            Self::SubscribeBatch { events, mode, head } => {
                writer.u8(encode_delivery_mode(*mode));
                writer.u64(head.get());
                writer.list(events, Writer::stored_event)?;
                (FrameKind::SubscribeBatch, true)
            }
            Self::SubscribeAck { outcome } => {
                writer.handle_outcome(outcome)?;
                (FrameKind::SubscribeAck, false)
            }
            _ => return Err(WireError::Invalid("unexpected module message")),
        })
    }

    fn serialize_query_and_head(
        &self,
        writer: &mut Writer,
    ) -> Result<(FrameKind, bool), WireError> {
        Ok(match self {
            Self::StreamsRequest => (FrameKind::StreamsRequest, false),
            Self::StreamsReply(streams) => {
                writer.list(streams, |w, sid| {
                    w.str(sid.source.as_ref())?;
                    w.str(sid.stream.as_ref())
                })?;
                (FrameKind::StreamsReply, true)
            }
            Self::LatestRequest {
                stream,
                before,
                limit,
            } => {
                writer.str(stream.source.as_ref())?;
                writer.str(stream.stream.as_ref())?;
                writer.opt(before.as_ref(), |w, cur| {
                    w.i64(cur.at.as_millis());
                    w.u64(cur.sequence.get());
                    Ok(())
                })?;
                writer.u32(*limit);
                (FrameKind::LatestRequest, false)
            }
            Self::FindRequest { stream, key } => {
                writer.str(stream.source.as_ref())?;
                writer.str(stream.stream.as_ref())?;
                writer.str(key.as_ref())?;
                (FrameKind::FindRequest, false)
            }
            Self::FileHeadRequest { hash } => {
                writer.bytes(hash.as_bytes());
                (FrameKind::FileHeadRequest, false)
            }
            Self::FileHeadReply { meta } => {
                writer.opt(meta.as_ref(), |w, m| {
                    w.bytes(m.hash.as_bytes());
                    w.u64(m.raw_size);
                    w.u64(m.packed_size);
                    w.u16(m.codec.0);
                    w.bool(m.is_exact);
                    Ok(())
                })?;
                (FrameKind::FileHeadReply, false)
            }
            Self::OrderedQueryRequest { query, sort_order } => {
                writer.u8(*sort_order as u8);
                writer.json(query, MAX_JSON_REQUEST_BYTES)?;
                (FrameKind::OrderedQueryRequest, true)
            }
            Self::AggregateRequest(query) => {
                writer.json(query, MAX_JSON_REQUEST_BYTES)?;
                (FrameKind::AggregateRequest, true)
            }
            Self::AggregateReply(partial) => {
                writer.json(partial, MAX_FRAME_BYTES)?;
                (FrameKind::AggregateReply, true)
            }
            _ => return Err(WireError::Invalid("unexpected query message")),
        })
    }

    fn serialize_media_and_relay(
        &self,
        writer: &mut Writer,
    ) -> Result<(FrameKind, bool), WireError> {
        Ok(match self {
            Self::FileCheck { hashes } => {
                writer.u32(checked_len(hashes.len())?);
                for hash in hashes {
                    writer.bytes(hash.as_bytes());
                }
                (FrameKind::FileCheck, false)
            }
            Self::FileMissing { hashes } => {
                writer.u32(checked_len(hashes.len())?);
                for hash in hashes {
                    writer.bytes(hash.as_bytes());
                }
                (FrameKind::FileMissing, false)
            }
            Self::FilePutStart {
                expected_hash,
                hint,
                total_size,
            } => {
                writer.bytes(expected_hash.as_bytes());
                writer.u8(encode_media_hint(*hint));
                writer.u64(*total_size);
                (FrameKind::FilePutStart, false)
            }
            Self::FilePutChunk { data } => {
                writer.bytes(data);
                (FrameKind::FilePutChunk, false)
            }
            Self::FilePutFinish => (FrameKind::FilePutFinish, false),
            Self::FilePutAck {
                hash,
                packed_size,
                is_new,
            } => {
                writer.bytes(hash.as_bytes());
                writer.u64(*packed_size);
                writer.bool(*is_new);
                (FrameKind::FilePutAck, false)
            }
            Self::FileGetRequest { hash } => {
                writer.bytes(hash.as_bytes());
                (FrameKind::FileGetRequest, false)
            }
            Self::FileGetStart { meta } => {
                writer.bytes(meta.hash.as_bytes());
                writer.u64(meta.raw_size);
                writer.u64(meta.packed_size);
                writer.u16(meta.codec.0);
                writer.bool(meta.is_exact);
                (FrameKind::FileGetStart, false)
            }
            Self::FileGetChunk { data } => {
                writer.bytes(data);
                (FrameKind::FileGetChunk, false)
            }
            Self::FileGetFinish => (FrameKind::FileGetFinish, false),
            Self::RelayBatch { via, lane, events } => {
                writer.u32(checked_len(via.len())?);
                for node in via {
                    writer.bytes(node.as_bytes());
                }
                writer.u8(encode_lane(*lane));
                writer.list(events, Writer::event)?;
                (FrameKind::RelayBatch, true)
            }
            Self::RelayAck {
                accepted,
                deduplicated,
                high_water,
            } => {
                writer.u64(*accepted);
                writer.u64(*deduplicated);
                writer.u32(checked_len(high_water.len())?);
                for (node, seq) in high_water {
                    writer.bytes(node.as_bytes());
                    writer.u64(seq.get());
                }
                (FrameKind::RelayAck, false)
            }
            _ => return Err(WireError::Invalid("unexpected media message")),
        })
    }

    fn serialize_object(&self, writer: &mut Writer) -> Result<(FrameKind, bool), WireError> {
        Ok(match self {
            Self::ObjectPutStart {
                key,
                total_size,
                sha256,
            } => {
                writer.str(key)?;
                writer.u64(*total_size);
                writer.bytes(sha256);
                (FrameKind::ObjectPutStart, false)
            }
            Self::ObjectPutChunk { data } => {
                writer.bytes(data);
                (FrameKind::ObjectPutChunk, false)
            }
            Self::ObjectPutFinish => (FrameKind::ObjectPutFinish, false),
            Self::ObjectPutAck => (FrameKind::ObjectPutAck, false),
            Self::ObjectGetRange { key, offset, len } => {
                writer.str(key)?;
                writer.u64(*offset);
                writer.u32(*len);
                (FrameKind::ObjectGetRange, false)
            }
            Self::ObjectData { bytes } => {
                writer.bytes(bytes);
                (FrameKind::ObjectData, false)
            }
            Self::ObjectHead { key } => {
                writer.str(key)?;
                (FrameKind::ObjectHead, false)
            }
            Self::ObjectMeta { exists, size } => {
                writer.bool(*exists);
                writer.u64(*size);
                (FrameKind::ObjectMeta, false)
            }
            Self::ObjectDelete { key } => {
                writer.str(key)?;
                (FrameKind::ObjectDelete, false)
            }
            Self::ObjectDeleted { existed } => {
                writer.bool(*existed);
                (FrameKind::ObjectDeleted, false)
            }
            _ => return Err(WireError::Invalid("unexpected object message")),
        })
    }

    fn deserialize_body(kind: FrameKind, r: &mut Reader<'_>) -> Result<Self, WireError> {
        match kind {
            FrameKind::Hello
            | FrameKind::HelloAck
            | FrameKind::Credit
            | FrameKind::Ping
            | FrameKind::Pong
            | FrameKind::Error
            | FrameKind::Emit
            | FrameKind::EmitAck
            | FrameKind::CommandRequest
            | FrameKind::CommandReply
            | FrameKind::StatusRequest
            | FrameKind::StatusReply
            | FrameKind::QueryRequest
            | FrameKind::QueryReply
            | FrameKind::SubscribeRequest
            | FrameKind::SubscribeBatch
            | FrameKind::SubscribeAck => Self::deserialize_control(kind, r),
            FrameKind::StreamsRequest
            | FrameKind::StreamsReply
            | FrameKind::LatestRequest
            | FrameKind::FindRequest
            | FrameKind::FileHeadRequest
            | FrameKind::FileHeadReply
            | FrameKind::OrderedQueryRequest
            | FrameKind::AggregateRequest
            | FrameKind::AggregateReply => Self::deserialize_query_and_head(kind, r),
            FrameKind::FileCheck
            | FrameKind::FileMissing
            | FrameKind::FilePutStart
            | FrameKind::FilePutChunk
            | FrameKind::FilePutFinish
            | FrameKind::FilePutAck
            | FrameKind::FileGetRequest
            | FrameKind::FileGetStart
            | FrameKind::FileGetChunk
            | FrameKind::FileGetFinish
            | FrameKind::RelayBatch
            | FrameKind::RelayAck => Self::deserialize_media_and_relay(kind, r),
            FrameKind::ObjectPutStart
            | FrameKind::ObjectPutChunk
            | FrameKind::ObjectPutFinish
            | FrameKind::ObjectPutAck
            | FrameKind::ObjectGetRange
            | FrameKind::ObjectData
            | FrameKind::ObjectHead
            | FrameKind::ObjectMeta
            | FrameKind::ObjectDelete
            | FrameKind::ObjectDeleted => Self::deserialize_object(kind, r),
        }
    }

    fn deserialize_control(kind: FrameKind, r: &mut Reader<'_>) -> Result<Self, WireError> {
        match kind {
            FrameKind::Hello => Ok(Self::Hello {
                node_id: NodeId::from(r.array::<16>()?),
                role: PeerRole::from_code(r.u8()?)
                    .ok_or(WireError::Invalid("unknown peer role"))?,
                credits: r.u32()?,
                instance: r
                    .opt_str_slice()?
                    .map(|text| {
                        InstanceName::try_from(text).map_err(|_| WireError::Invalid("instance"))
                    })
                    .transpose()?,
                manifest: r.opt(Reader::manifest)?,
            }),
            FrameKind::HelloAck => Ok(Self::HelloAck {
                node_id: NodeId::from(r.array::<16>()?),
                granted: Capabilities::from_bits_truncate(r.u32()?),
                credits: r.u32()?,
            }),
            FrameKind::Credit => Ok(Self::Credit { delta: r.u32()? }),
            FrameKind::Ping => Ok(Self::Ping(r.u64()?)),
            FrameKind::Pong => Ok(Self::Pong(r.u64()?)),
            FrameKind::Error => Ok(Self::Error {
                code: r.u16()?,
                message: r.string()?,
            }),
            FrameKind::Emit => Ok(Self::Emit {
                source: r
                    .opt_str_slice()?
                    .map(|text| {
                        InstanceName::try_from(text).map_err(|_| WireError::Invalid("source"))
                    })
                    .transpose()?,
                lane: decode_lane(r.u8()?)?,
                wait_ack: r.bool()?,
                drafts: r.list_drafts()?,
            }),
            FrameKind::EmitAck => Ok(Self::EmitAck {
                first_sequence: r.opt_seq()?,
            }),
            FrameKind::CommandRequest => Ok(Self::CommandRequest {
                target: r.string()?,
                command: r.string()?,
                payload: r.blob_payload()?,
            }),
            FrameKind::CommandReply => {
                let tag = r.u8()?;
                let outcome = match tag {
                    0 => Ok(r.blob_payload()?),
                    1 => Err(r.string()?),
                    _ => return Err(WireError::Invalid("command reply tag")),
                };
                Ok(Self::CommandReply { outcome })
            }
            FrameKind::StatusRequest => Ok(Self::StatusRequest),
            FrameKind::StatusReply => Ok(Self::StatusReply(r.kernel_status()?)),
            FrameKind::QueryRequest => Ok(Self::QueryRequest(r.query()?)),
            FrameKind::QueryReply => Ok(Self::QueryReply(r.list_stored_events()?)),
            FrameKind::SubscribeRequest => Ok(Self::SubscribeRequest {
                interest: r.interest()?,
                start: r.start_position()?,
                order: decode_replay_order(r.u8()?)?,
            }),
            FrameKind::SubscribeBatch => Ok(Self::SubscribeBatch {
                mode: decode_delivery_mode(r.u8()?)?,
                head: r.seq()?,
                events: r.list_stored_events()?,
            }),
            FrameKind::SubscribeAck => Ok(Self::SubscribeAck {
                outcome: r.handle_outcome()?,
            }),
            _ => Err(WireError::Invalid("unexpected control frame")),
        }
    }

    fn deserialize_query_and_head(kind: FrameKind, r: &mut Reader<'_>) -> Result<Self, WireError> {
        match kind {
            FrameKind::StreamsRequest => Ok(Self::StreamsRequest),
            FrameKind::StreamsReply => Ok(Self::StreamsReply(r.list(|reader| {
                let source = InstanceName::try_from(reader.str_slice()?)
                    .map_err(|_| WireError::Invalid("stream source"))?;
                let stream = Stream::try_from(reader.str_slice()?)
                    .map_err(|_| WireError::Invalid("stream name"))?;
                Ok(StreamId { source, stream })
            })?)),
            FrameKind::LatestRequest => {
                let source = InstanceName::try_from(r.str_slice()?)
                    .map_err(|_| WireError::Invalid("stream source"))?;
                let stream = Stream::try_from(r.str_slice()?)
                    .map_err(|_| WireError::Invalid("stream name"))?;
                let before = r.opt(|reader| {
                    Ok(Cursor {
                        at: Timestamp::from_millis(reader.i64()?),
                        sequence: reader.seq()?,
                    })
                })?;
                let limit = r.u32()?;
                Ok(Self::LatestRequest {
                    stream: StreamId { source, stream },
                    before,
                    limit,
                })
            }
            FrameKind::FindRequest => {
                let source = InstanceName::try_from(r.str_slice()?)
                    .map_err(|_| WireError::Invalid("stream source"))?;
                let stream = Stream::try_from(r.str_slice()?)
                    .map_err(|_| WireError::Invalid("stream name"))?;
                let key = Key::try_from(r.str_slice()?).map_err(|_| WireError::Invalid("key"))?;
                Ok(Self::FindRequest {
                    stream: StreamId { source, stream },
                    key,
                })
            }
            FrameKind::FileHeadRequest => Ok(Self::FileHeadRequest {
                hash: FileHash::from(r.array::<32>()?),
            }),
            FrameKind::FileHeadReply => Ok(Self::FileHeadReply {
                meta: r.opt(|reader| {
                    Ok(FileMeta {
                        hash: FileHash::from(reader.array::<32>()?),
                        raw_size: reader.u64()?,
                        packed_size: reader.u64()?,
                        codec: CodecId(reader.u16()?),
                        is_exact: reader.bool()?,
                    })
                })?,
            }),
            FrameKind::OrderedQueryRequest => {
                let sort_order = QuerySortOrder::try_from(r.u8()?)?;
                let bytes = r.bounded_blob_slice(MAX_JSON_REQUEST_BYTES)?;
                let query: FilterQuery = serde_json::from_slice(bytes)
                    .map_err(|_| WireError::Invalid("invalid ordered query json"))?;
                Ok(Self::OrderedQueryRequest { query, sort_order })
            }
            FrameKind::AggregateRequest => {
                let bytes = r.bounded_blob_slice(MAX_JSON_REQUEST_BYTES)?;
                let query: AggregateQuery = serde_json::from_slice(bytes)
                    .map_err(|_| WireError::Invalid("invalid aggregate query json"))?;
                Ok(Self::AggregateRequest(query))
            }
            FrameKind::AggregateReply => {
                let bytes = r.bounded_blob_slice(MAX_FRAME_BYTES)?;
                let partial: PartialAggregate = serde_json::from_slice(bytes)
                    .map_err(|_| WireError::Invalid("invalid aggregate reply json"))?;
                Ok(Self::AggregateReply(partial))
            }
            _ => Err(WireError::Invalid("unexpected query frame")),
        }
    }

    fn deserialize_media_and_relay(kind: FrameKind, r: &mut Reader<'_>) -> Result<Self, WireError> {
        match kind {
            FrameKind::FileCheck => Ok(Self::FileCheck {
                hashes: r.hash_list()?,
            }),
            FrameKind::FileMissing => Ok(Self::FileMissing {
                hashes: r.hash_list()?,
            }),
            FrameKind::FilePutStart => Ok(Self::FilePutStart {
                expected_hash: FileHash::from(r.array::<32>()?),
                hint: decode_media_hint(r.u8()?)?,
                total_size: r.u64()?,
            }),
            FrameKind::FilePutChunk => Ok(Self::FilePutChunk {
                data: r.rest().to_vec(),
            }),
            FrameKind::FilePutFinish => Ok(Self::FilePutFinish),
            FrameKind::FilePutAck => Ok(Self::FilePutAck {
                hash: FileHash::from(r.array::<32>()?),
                packed_size: r.u64()?,
                is_new: r.bool()?,
            }),
            FrameKind::FileGetRequest => Ok(Self::FileGetRequest {
                hash: FileHash::from(r.array::<32>()?),
            }),
            FrameKind::FileGetStart => Ok(Self::FileGetStart {
                meta: FileMeta {
                    hash: FileHash::from(r.array::<32>()?),
                    raw_size: r.u64()?,
                    packed_size: r.u64()?,
                    codec: CodecId(r.u16()?),
                    is_exact: r.bool()?,
                },
            }),
            FrameKind::FileGetChunk => Ok(Self::FileGetChunk {
                data: r.rest().to_vec(),
            }),
            FrameKind::FileGetFinish => Ok(Self::FileGetFinish),
            FrameKind::RelayBatch => {
                let via_count = r.count()?;
                let mut via = Vec::with_capacity(via_count.min(256));
                for _ in 0..via_count {
                    via.push(NodeId::from(r.array::<16>()?));
                }
                let lane = decode_lane(r.u8()?)?;
                let events = r.list_events()?;
                Ok(Self::RelayBatch { via, lane, events })
            }
            FrameKind::RelayAck => {
                let accepted = r.u64()?;
                let deduplicated = r.u64()?;
                let count = r.count()?;
                let mut high_water = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let node = NodeId::from(r.array::<16>()?);
                    let seq = r.seq()?;
                    high_water.push((node, seq));
                }
                Ok(Self::RelayAck {
                    accepted,
                    deduplicated,
                    high_water,
                })
            }
            _ => Err(WireError::Invalid("unexpected media frame")),
        }
    }

    fn deserialize_object(kind: FrameKind, r: &mut Reader<'_>) -> Result<Self, WireError> {
        match kind {
            FrameKind::ObjectPutStart => Ok(Self::ObjectPutStart {
                key: r.string()?,
                total_size: r.u64()?,
                sha256: r.array::<32>()?,
            }),
            FrameKind::ObjectPutChunk => Ok(Self::ObjectPutChunk {
                data: r.rest().to_vec(),
            }),
            FrameKind::ObjectPutFinish => Ok(Self::ObjectPutFinish),
            FrameKind::ObjectPutAck => Ok(Self::ObjectPutAck),
            FrameKind::ObjectGetRange => Ok(Self::ObjectGetRange {
                key: r.string()?,
                offset: r.u64()?,
                len: r.u32()?,
            }),
            FrameKind::ObjectData => Ok(Self::ObjectData {
                bytes: r.rest().to_vec(),
            }),
            FrameKind::ObjectHead => Ok(Self::ObjectHead { key: r.string()? }),
            FrameKind::ObjectMeta => Ok(Self::ObjectMeta {
                exists: r.bool()?,
                size: r.u64()?,
            }),
            FrameKind::ObjectDelete => Ok(Self::ObjectDelete { key: r.string()? }),
            FrameKind::ObjectDeleted => Ok(Self::ObjectDeleted { existed: r.bool()? }),
            _ => Err(WireError::Invalid("unexpected object frame")),
        }
    }
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data);
    }

    fn blob(&mut self, data: &[u8]) -> Result<(), WireError> {
        let len = u32::try_from(data.len()).map_err(|_| WireError::FrameTooLarge(data.len()))?;
        self.u32(len);
        self.bytes(data);
        Ok(())
    }

    fn json<T: serde::Serialize>(&mut self, value: &T, max_len: usize) -> Result<(), WireError> {
        let encoded = serde_json::to_vec(value)
            .map_err(|_| WireError::Invalid("json serialization failed"))?;
        if encoded.len() > max_len {
            return Err(WireError::FrameTooLarge(encoded.len()));
        }
        self.blob(&encoded)
    }

    fn str(&mut self, text: &str) -> Result<(), WireError> {
        self.blob(text.as_bytes())
    }

    fn opt_str(&mut self, text: Option<&str>) -> Result<(), WireError> {
        if let Some(value) = text {
            self.u8(1);
            self.str(value)
        } else {
            self.u8(0);
            Ok(())
        }
    }

    fn opt<T>(
        &mut self,
        value: Option<&T>,
        encode: impl FnOnce(&mut Self, &T) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        if let Some(item) = value {
            self.u8(1);
            encode(self, item)
        } else {
            self.u8(0);
            Ok(())
        }
    }

    fn list<T>(
        &mut self,
        items: &[T],
        mut encode: impl FnMut(&mut Self, &T) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        self.u32(checked_len(items.len())?);
        for item in items {
            encode(self, item)?;
        }
        Ok(())
    }

    fn opt_seq(&mut self, seq: Option<Sequence>) {
        self.u64(seq.map_or(0, Sequence::get));
    }

    fn opt_i64(&mut self, val: Option<i64>) {
        match val {
            Some(v) => {
                self.u8(1);
                self.i64(v);
            }
            None => self.u8(0),
        }
    }

    fn opt_origin(&mut self, origin: Option<Origin>) {
        match origin {
            Some(origin) => {
                self.u8(1);
                self.bytes(origin.node.as_bytes());
                self.u64(origin.sequence.get());
            }
            None => self.u8(0),
        }
    }

    fn manifest(&mut self, manifest: &Manifest) -> Result<(), WireError> {
        self.str(manifest.name.as_ref())?;
        self.str(manifest.version.as_ref())?;
        self.u32(manifest.capabilities.bits());
        self.list(manifest.emits.as_ref(), |w, kv| {
            w.str(kv.kind.as_ref())?;
            w.u16(kv.version);
            Ok(())
        })?;
        self.list(manifest.commands.as_ref(), |w, cmd| w.str(cmd.as_ref()))
    }

    fn draft(&mut self, draft: &Draft) -> Result<(), WireError> {
        self.str(draft.kind.as_ref())?;
        self.u16(draft.version);
        self.str(draft.stream.as_ref())?;
        self.opt_str(draft.key.as_ref().map(AsRef::as_ref))?;
        self.i64(draft.at.as_millis());
        self.opt_i64(draft.ingested_at.map(Timestamp::as_millis));
        self.opt_origin(draft.origin);
        self.opt_origin(draft.parent);
        self.opt(draft.dedup_key.as_ref(), |w, key| {
            w.bytes(key.as_bytes());
            Ok(())
        })?;
        self.blob(draft.payload.as_ref())
    }

    fn event(&mut self, event: &Event) -> Result<(), WireError> {
        self.str(event.source.as_ref())?;
        self.str(event.kind.as_ref())?;
        self.u16(event.version);
        self.str(event.stream.as_ref())?;
        self.opt_str(event.key.as_ref().map(AsRef::as_ref))?;
        self.i64(event.at.as_millis());
        self.i64(event.ingested_at.as_millis());
        self.opt_origin(event.origin);
        self.opt_origin(event.parent);
        self.opt(event.dedup_key.as_ref(), |w, key| {
            w.bytes(key.as_bytes());
            Ok(())
        })?;
        self.blob(event.payload.as_ref())
    }

    fn stored_event(&mut self, stored: &StoredEvent) -> Result<(), WireError> {
        self.stored_event_ref(stored.as_ref())
    }

    fn stored_event_ref(&mut self, stored: StoredEventRef<'_>) -> Result<(), WireError> {
        self.u64(stored.sequence.get());
        self.str(stored.source.as_ref())?;
        self.str(stored.kind.as_ref())?;
        self.u16(stored.version);
        self.str(stored.stream.as_ref())?;
        self.opt_str(stored.key)?;
        self.i64(stored.at.as_millis());
        self.i64(stored.ingested_at.as_millis());
        self.opt_origin(stored.origin);
        self.opt_origin(stored.parent);
        self.opt(stored.dedup_key.as_ref(), |w, key| {
            w.bytes(key.as_bytes());
            Ok(())
        })?;
        self.blob(stored.payload)
    }

    fn query(&mut self, query: &Query) -> Result<(), WireError> {
        self.opt_str(query.source.as_ref().map(AsRef::as_ref))?;
        self.opt(query.stream.as_ref(), |w, sid| {
            w.str(sid.source.as_ref())?;
            w.str(sid.stream.as_ref())
        })?;
        self.opt_str(query.kind.as_ref().map(AsRef::as_ref))?;
        self.opt_i64(query.sender);
        self.opt_str(query.text.as_deref())?;
        self.opt_i64(query.since.map(Timestamp::as_millis));
        self.opt_i64(query.until.map(Timestamp::as_millis));
        self.opt_i64(query.ingested_since.map(Timestamp::as_millis));
        self.opt_i64(query.ingested_until.map(Timestamp::as_millis));
        self.opt_origin(query.parent);
        self.u32(u32::try_from(query.limit).unwrap_or(u32::MAX));
        Ok(())
    }

    fn interest(&mut self, interest: &Interest) -> Result<(), WireError> {
        self.opt_str(interest.source.as_ref().map(AsRef::as_ref))?;
        self.opt_str(interest.stream.as_ref().map(AsRef::as_ref))?;
        match &interest.kinds {
            KindFilter::All => {
                self.u8(0);
                Ok(())
            }
            KindFilter::Only(kinds) => {
                self.u8(1);
                self.list(kinds, |w, kv| {
                    w.str(kv.kind.as_ref())?;
                    w.u16(kv.version);
                    Ok(())
                })
            }
            _ => Err(WireError::Invalid("unknown kind filter")),
        }
    }

    fn start_position(&mut self, start: StartPosition) {
        match start {
            StartPosition::Earliest => self.u8(0),
            StartPosition::Latest => self.u8(1),
            StartPosition::After(seq) => {
                self.u8(2);
                self.u64(seq.get());
            }
        }
    }

    fn handle_outcome(&mut self, outcome: &HandleOutcome) -> Result<(), WireError> {
        match outcome {
            HandleOutcome::Ack => {
                self.u8(0);
                Ok(())
            }
            HandleOutcome::Retry(reason) => {
                self.u8(1);
                self.str(reason)
            }
            HandleOutcome::DeadLetter { sequence, reason } => {
                self.u8(2);
                self.u64(sequence.get());
                self.str(reason)
            }
        }
    }

    fn kernel_status(&mut self, status: &KernelStatus) -> Result<(), WireError> {
        self.bytes(status.node_id.as_bytes());
        self.u64(status.writer.stored);
        self.u64(status.writer.failed_writes);
        self.opt_str(status.writer.last_error.as_deref())?;
        self.opt_seq(status.writer.last);
        self.opt_i64(status.writer.last_ingest_lag_ms);
        self.u32(checked_len(status.modules.len())?);
        for (name, module) in &status.modules {
            self.str(name.as_ref())?;
            self.u8(encode_activity(module.activity));
            self.u64(module.restarts);
            self.u64(module.dead_letters);
            self.opt_str(module.last_error.as_deref())?;
            self.opt_seq(module.position);
        }
        Ok(())
    }
}

impl<T: AsRef<str> + Clone, const N: usize> InternCache<T, N> {
    fn new() -> Self {
        Self {
            entries: std::array::from_fn(|_| None),
            next: 0,
        }
    }

    fn get_or_parse<'r, E>(
        &mut self,
        raw: &'r str,
        parse: impl FnOnce(&'r str) -> Result<T, E>,
    ) -> Result<T, E> {
        for entry in self.entries.iter().flatten() {
            if entry.as_ref() == raw {
                return Ok(entry.clone());
            }
        }
        let parsed = parse(raw)?;
        self.entries[self.next] = Some(parsed.clone());
        self.next = (self.next + 1) % N;
        Ok(parsed)
    }
}

impl<'a> Reader<'a> {
    fn new(backing: &'a Arc<Vec<u8>>) -> Self {
        Self {
            backing,
            bytes: backing.as_slice(),
            at: 0,
        }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        if self.remaining() < len {
            return Err(WireError::Truncated);
        }
        let slice = &self.bytes[self.at..self.at + len];
        self.at += len;
        Ok(slice)
    }

    fn rest(&mut self) -> &'a [u8] {
        let slice = &self.bytes[self.at..];
        self.at = self.bytes.len();
        slice
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let slice = self.take(N)?;
        slice.try_into().map_err(|_| WireError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::Invalid("bool")),
        }
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    fn i64(&mut self) -> Result<i64, WireError> {
        Ok(i64::from_be_bytes(self.array::<8>()?))
    }

    fn seq(&mut self) -> Result<Sequence, WireError> {
        let raw = self.u64()?;
        NonZeroU64::new(raw)
            .map(Sequence::new)
            .ok_or(WireError::Invalid("zero sequence"))
    }

    fn opt_seq(&mut self) -> Result<Option<Sequence>, WireError> {
        let raw = self.u64()?;
        Ok(NonZeroU64::new(raw).map(Sequence::new))
    }

    fn opt_i64(&mut self) -> Result<Option<i64>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.i64()?)),
            _ => Err(WireError::Invalid("option tag")),
        }
    }

    fn opt_origin(&mut self) -> Result<Option<Origin>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(Origin {
                node: NodeId::from(self.array::<16>()?),
                sequence: self.seq()?,
            })),
            _ => Err(WireError::Invalid("origin tag")),
        }
    }

    fn blob_payload(&mut self) -> Result<Payload, WireError> {
        let len = self.u32()? as usize;
        if len > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge(len));
        }
        if self.remaining() < len {
            return Err(WireError::Truncated);
        }
        let start = self.at;
        self.at += len;
        if len == 0 {
            return Ok(Payload::default());
        }
        Payload::from_shared_vec(Arc::clone(self.backing), start, len)
            .ok_or(WireError::Invalid("payload slice"))
    }

    fn bounded_blob_slice(&mut self, max_len: usize) -> Result<&'a [u8], WireError> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(WireError::FrameTooLarge(len));
        }
        self.take(len)
    }

    fn str_slice(&mut self) -> Result<&'a str, WireError> {
        let len = self.u32()? as usize;
        let slice = self.take(len)?;
        std::str::from_utf8(slice).map_err(|_| WireError::Utf8)
    }

    fn opt_str_slice(&mut self) -> Result<Option<&'a str>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str_slice()?)),
            _ => Err(WireError::Invalid("option tag")),
        }
    }

    fn string(&mut self) -> Result<String, WireError> {
        Ok(self.str_slice()?.to_owned())
    }

    fn opt_str(&mut self) -> Result<Option<String>, WireError> {
        Ok(self.opt_str_slice()?.map(str::to_owned))
    }

    fn opt<T>(
        &mut self,
        decode: impl FnOnce(&mut Self) -> Result<T, WireError>,
    ) -> Result<Option<T>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(decode(self)?)),
            _ => Err(WireError::Invalid("option tag")),
        }
    }

    fn count(&mut self) -> Result<usize, WireError> {
        let count = self.u32()? as usize;
        if count > MAX_ITEMS {
            return Err(WireError::Invalid("list too large"));
        }
        Ok(count)
    }

    fn list<T>(
        &mut self,
        mut decode: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(1_024));
        for _ in 0..count {
            out.push(decode(self)?);
        }
        Ok(out)
    }

    fn hash_list(&mut self) -> Result<Vec<FileHash>, WireError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(1_024));
        for _ in 0..count {
            out.push(FileHash::from(self.array::<32>()?));
        }
        Ok(out)
    }

    fn manifest(&mut self) -> Result<Manifest, WireError> {
        let name = Cow::Owned(self.string()?);
        let version = Cow::Owned(self.string()?);
        let capabilities = Capabilities::from_bits_truncate(self.u32()?);
        let emits = self.list(|r| Ok(KindVersion::owned(r.string()?, r.u16()?)))?;
        let commands: Vec<Cow<'static, str>> = self.list(|r| Ok(Cow::Owned(r.string()?)))?;
        Ok(Manifest {
            name,
            version,
            capabilities,
            emits: Cow::Owned(emits),
            commands: Cow::Owned(commands),
        })
    }

    fn list_drafts(&mut self) -> Result<Vec<Draft>, WireError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(2_048));
        let mut kinds = InternCache::<Kind, INTERN_CACHE_SLOTS>::new();
        let mut streams = InternCache::<Stream, INTERN_CACHE_SLOTS>::new();
        for _ in 0..count {
            out.push(self.draft_cached(&mut kinds, &mut streams)?);
        }
        Ok(out)
    }

    fn list_events(&mut self) -> Result<Vec<Event>, WireError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(2_048));
        let mut sources = InternCache::<InstanceName, INTERN_CACHE_SLOTS>::new();
        let mut kinds = InternCache::<Kind, INTERN_CACHE_SLOTS>::new();
        let mut streams = InternCache::<Stream, INTERN_CACHE_SLOTS>::new();
        for _ in 0..count {
            out.push(self.event_cached(&mut sources, &mut kinds, &mut streams)?);
        }
        Ok(out)
    }

    fn list_stored_events(&mut self) -> Result<Vec<StoredEvent>, WireError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(2_048));
        let mut sources = InternCache::<InstanceName, INTERN_CACHE_SLOTS>::new();
        let mut kinds = InternCache::<Kind, INTERN_CACHE_SLOTS>::new();
        let mut streams = InternCache::<Stream, INTERN_CACHE_SLOTS>::new();
        for _ in 0..count {
            let sequence = self.seq()?;
            let event = self.event_cached(&mut sources, &mut kinds, &mut streams)?;
            out.push(StoredEvent { sequence, event });
        }
        Ok(out)
    }

    fn draft_cached(
        &mut self,
        kinds: &mut InternCache<Kind, INTERN_CACHE_SLOTS>,
        streams: &mut InternCache<Stream, INTERN_CACHE_SLOTS>,
    ) -> Result<Draft, WireError> {
        let kind_raw = self.str_slice()?;
        let kind = kinds
            .get_or_parse(kind_raw, Kind::try_from)
            .map_err(|_| WireError::Invalid("kind"))?;
        let version = self.u16()?;
        let stream_raw = self.str_slice()?;
        let stream = streams
            .get_or_parse(stream_raw, Stream::try_from)
            .map_err(|_| WireError::Invalid("stream"))?;
        let key = self
            .opt_str_slice()?
            .map(|text| Key::try_from(text).map_err(|_| WireError::Invalid("key")))
            .transpose()?;
        let at = Timestamp::from_millis(self.i64()?);
        let ingested_at = self.opt_i64()?.map(Timestamp::from_millis);
        let origin = self.opt_origin()?;
        let parent = self.opt_origin()?;
        let dedup_key = self.opt(|r| Ok(DedupKey::from(r.array::<16>()?)))?;
        let payload = self.blob_payload()?;
        Ok(Draft {
            kind,
            version,
            stream,
            key,
            at,
            ingested_at,
            origin,
            parent,
            dedup_key,
            payload,
        })
    }

    fn event_cached(
        &mut self,
        sources: &mut InternCache<InstanceName, INTERN_CACHE_SLOTS>,
        kinds: &mut InternCache<Kind, INTERN_CACHE_SLOTS>,
        streams: &mut InternCache<Stream, INTERN_CACHE_SLOTS>,
    ) -> Result<Event, WireError> {
        let source_raw = self.str_slice()?;
        let source = sources
            .get_or_parse(source_raw, InstanceName::try_from)
            .map_err(|_| WireError::Invalid("source"))?;
        let kind_raw = self.str_slice()?;
        let kind = kinds
            .get_or_parse(kind_raw, Kind::try_from)
            .map_err(|_| WireError::Invalid("kind"))?;
        let version = self.u16()?;
        let stream_raw = self.str_slice()?;
        let stream = streams
            .get_or_parse(stream_raw, Stream::try_from)
            .map_err(|_| WireError::Invalid("stream"))?;
        let key = self
            .opt_str_slice()?
            .map(|text| Key::try_from(text).map_err(|_| WireError::Invalid("key")))
            .transpose()?;
        let at = Timestamp::from_millis(self.i64()?);
        let ingested_at = Timestamp::from_millis(self.i64()?);
        let origin = self.opt_origin()?;
        let parent = self.opt_origin()?;
        let dedup_key = self.opt(|r| Ok(DedupKey::from(r.array::<16>()?)))?;
        let payload = self.blob_payload()?;
        Ok(Event {
            source,
            kind,
            version,
            stream,
            key,
            at,
            ingested_at,
            origin,
            parent,
            dedup_key,
            payload,
        })
    }

    fn query(&mut self) -> Result<Query, WireError> {
        let source = self
            .opt_str_slice()?
            .map(|text| InstanceName::try_from(text).map_err(|_| WireError::Invalid("source")))
            .transpose()?;
        let stream = self.opt(|r| {
            let source = InstanceName::try_from(r.str_slice()?)
                .map_err(|_| WireError::Invalid("stream source"))?;
            let stream =
                Stream::try_from(r.str_slice()?).map_err(|_| WireError::Invalid("stream name"))?;
            Ok(StreamId { source, stream })
        })?;
        let kind = self
            .opt_str_slice()?
            .map(|text| Kind::try_from(text).map_err(|_| WireError::Invalid("kind")))
            .transpose()?;
        let sender = self.opt_i64()?;
        let text = self.opt_str()?;
        let since = self.opt_i64()?.map(Timestamp::from_millis);
        let until = self.opt_i64()?.map(Timestamp::from_millis);
        let ingested_since = self.opt_i64()?.map(Timestamp::from_millis);
        let ingested_until = self.opt_i64()?.map(Timestamp::from_millis);
        let parent = self.opt_origin()?;
        let limit = self.u32()? as usize;
        Ok(Query {
            source,
            stream,
            kind,
            sender,
            text,
            since,
            until,
            ingested_since,
            ingested_until,
            parent,
            limit,
        })
    }

    fn interest(&mut self) -> Result<Interest, WireError> {
        let source = self
            .opt_str_slice()?
            .map(|text| InstanceName::try_from(text).map_err(|_| WireError::Invalid("source")))
            .transpose()?;
        let stream = self
            .opt_str_slice()?
            .map(|text| Stream::try_from(text).map_err(|_| WireError::Invalid("stream")))
            .transpose()?;
        let kinds = match self.u8()? {
            0 => KindFilter::All,
            1 => KindFilter::Only(self.list(|r| Ok(KindVersion::owned(r.string()?, r.u16()?)))?),
            _ => return Err(WireError::Invalid("kind filter")),
        };
        Ok(Interest {
            source,
            stream,
            kinds,
        })
    }

    fn start_position(&mut self) -> Result<StartPosition, WireError> {
        match self.u8()? {
            0 => Ok(StartPosition::Earliest),
            1 => Ok(StartPosition::Latest),
            2 => Ok(StartPosition::After(self.seq()?)),
            _ => Err(WireError::Invalid("start position")),
        }
    }

    fn handle_outcome(&mut self) -> Result<HandleOutcome, WireError> {
        match self.u8()? {
            0 => Ok(HandleOutcome::Ack),
            1 => Ok(HandleOutcome::Retry(self.string()?)),
            2 => Ok(HandleOutcome::DeadLetter {
                sequence: self.seq()?,
                reason: self.string()?,
            }),
            _ => Err(WireError::Invalid("handle outcome")),
        }
    }

    fn kernel_status(&mut self) -> Result<KernelStatus, WireError> {
        let mut status = KernelStatus::default();
        status.node_id = NodeId::from(self.array::<16>()?);
        let mut writer = WriterStatus::default();
        writer.stored = self.u64()?;
        writer.failed_writes = self.u64()?;
        writer.last_error = self.opt_str()?;
        writer.last = self.opt_seq()?;
        writer.last_ingest_lag_ms = self.opt_i64()?;
        status.writer = writer;
        let count = self.count()?;
        let mut modules = BTreeMap::new();
        for _ in 0..count {
            let name = InstanceName::try_from(self.string()?)
                .map_err(|_| WireError::Invalid("module name"))?;
            let mut module = ModuleStatus::default();
            module.activity = decode_activity(self.u8()?)?;
            module.restarts = self.u64()?;
            module.dead_letters = self.u64()?;
            module.last_error = self.opt_str()?;
            module.position = self.opt_seq()?;
            modules.insert(name, module);
        }
        status.modules = modules;
        Ok(status)
    }
}

pub(crate) fn estimate_event_wire_bytes(event: &Event) -> usize {
    128usize
        .saturating_add(event.source.as_ref().len())
        .saturating_add(event.kind.as_ref().len())
        .saturating_add(event.stream.as_ref().len())
        .saturating_add(event.key.as_ref().map_or(0, |k| k.as_ref().len()))
        .saturating_add(event.payload.as_ref().len())
}

pub(crate) fn estimate_event_ref_wire_bytes(stored: StoredEventRef<'_>) -> usize {
    128usize
        .saturating_add(stored.source.as_ref().len())
        .saturating_add(stored.kind.as_ref().len())
        .saturating_add(stored.stream.as_ref().len())
        .saturating_add(stored.key.map_or(0, str::len))
        .saturating_add(stored.payload.len())
}

fn finish_frame(
    stream_id: u32,
    kind: FrameKind,
    end_stream: bool,
    compressible: bool,
    raw: Vec<u8>,
) -> Result<Frame, WireError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(raw.len()));
    }
    let mut flags = if end_stream { FLAG_END } else { 0 };
    let body = if compressible && raw.len() >= ZSTD_MIN_BYTES {
        if let Some(prefixed) = compress_wire_zstd_prefixed(&raw) {
            flags |= FLAG_ZSTD;
            prefixed
        } else {
            raw
        }
    } else {
        raw
    };
    if body.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(body.len()));
    }
    Ok(Frame {
        stream_id,
        kind,
        flags,
        body,
    })
}

fn compress_wire_zstd_prefixed(raw: &[u8]) -> Option<Vec<u8>> {
    let max_packed = raw.len().checked_sub(5)?;
    let raw_len = u32::try_from(raw.len()).ok()?;
    WIRE_ZSTD_COMP.with(|comp_cell| {
        let mut comp_guard = comp_cell.borrow_mut();
        if comp_guard.is_none() {
            *comp_guard = zstd::bulk::Compressor::new(ZSTD_LEVEL).ok();
        }
        let comp = comp_guard.as_mut()?;
        WIRE_ZSTD_SCRATCH.with(|scratch_cell| {
            let mut scratch = scratch_cell.borrow_mut();
            if scratch.len() < max_packed {
                scratch.resize(max_packed, 0);
            }
            let result = comp
                .compress_to_buffer(raw, &mut scratch[..max_packed])
                .ok()
                .map(|written| {
                    let mut prefixed = Vec::with_capacity(4 + written);
                    prefixed.extend_from_slice(&raw_len.to_be_bytes());
                    prefixed.extend_from_slice(&scratch[..written]);
                    prefixed
                });
            if scratch.capacity() > WIRE_ZSTD_SCRATCH_TRIM_BYTES {
                scratch.clear();
                scratch.shrink_to(WIRE_ZSTD_SCRATCH_TRIM_BYTES);
            }
            result
        })
    })
}

fn decompress_wire_zstd_bounded(packed: &[u8], raw_len: usize) -> Option<Vec<u8>> {
    if raw_len > MAX_FRAME_BYTES {
        return None;
    }
    match zstd::zstd_safe::get_frame_content_size(packed) {
        Ok(Some(size)) if size == raw_len as u64 => {}
        _ => return None,
    }
    WIRE_ZSTD_DECOMP.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.is_none() {
            *guard = zstd::bulk::Decompressor::new().ok();
        }
        guard
            .as_mut()
            .and_then(|decomp| decomp.decompress(packed, raw_len).ok())
            .filter(|out| out.len() == raw_len)
    })
}

fn checked_len(len: usize) -> Result<u32, WireError> {
    if len > MAX_ITEMS {
        return Err(WireError::Invalid("list too large"));
    }
    u32::try_from(len).map_err(|_| WireError::Invalid("list too large"))
}

const fn encode_lane(lane: IngressLane) -> u8 {
    match lane {
        IngressLane::Live => 0,
        IngressLane::Backfill => 1,
    }
}

fn decode_lane(byte: u8) -> Result<IngressLane, WireError> {
    match byte {
        0 => Ok(IngressLane::Live),
        1 => Ok(IngressLane::Backfill),
        _ => Err(WireError::Invalid("lane")),
    }
}

const fn encode_replay_order(order: ReplayOrder) -> u8 {
    match order {
        ReplayOrder::StrictSequence => 0,
        ReplayOrder::SegmentOrder => 1,
    }
}

fn decode_replay_order(byte: u8) -> Result<ReplayOrder, WireError> {
    match byte {
        0 => Ok(ReplayOrder::StrictSequence),
        1 => Ok(ReplayOrder::SegmentOrder),
        _ => Err(WireError::Invalid("replay order")),
    }
}

const fn encode_delivery_mode(mode: DeliveryMode) -> u8 {
    match mode {
        DeliveryMode::Replay => 0,
        DeliveryMode::Live => 1,
    }
}

fn decode_delivery_mode(byte: u8) -> Result<DeliveryMode, WireError> {
    match byte {
        0 => Ok(DeliveryMode::Replay),
        1 => Ok(DeliveryMode::Live),
        _ => Err(WireError::Invalid("delivery mode")),
    }
}

const fn encode_media_hint(hint: MediaHint) -> u8 {
    match hint {
        MediaHint::Photo => 1,
        MediaHint::Video => 2,
        MediaHint::Audio => 3,
        MediaHint::Document => 4,
        MediaHint::Raw => 5,
        _ => 0,
    }
}

fn decode_media_hint(byte: u8) -> Result<MediaHint, WireError> {
    match byte {
        0 => Ok(MediaHint::Auto),
        1 => Ok(MediaHint::Photo),
        2 => Ok(MediaHint::Video),
        3 => Ok(MediaHint::Audio),
        4 => Ok(MediaHint::Document),
        5 => Ok(MediaHint::Raw),
        _ => Err(WireError::Invalid("media hint")),
    }
}

const fn encode_activity(activity: Activity) -> u8 {
    match activity {
        Activity::Running => 1,
        Activity::WaitingToRestart => 2,
        Activity::Degraded => 3,
        Activity::Halted => 4,
        Activity::Finished => 5,
        Activity::Stopped => 6,
        Activity::Disconnected => 7,
        _ => 0,
    }
}

fn decode_activity(byte: u8) -> Result<Activity, WireError> {
    match byte {
        0 => Ok(Activity::Starting),
        1 => Ok(Activity::Running),
        2 => Ok(Activity::WaitingToRestart),
        3 => Ok(Activity::Degraded),
        4 => Ok(Activity::Halted),
        5 => Ok(Activity::Finished),
        6 => Ok(Activity::Stopped),
        7 => Ok(Activity::Disconnected),
        _ => Err(WireError::Invalid("activity")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_batch_preserves_provenance_ingested_at_and_compresses() {
        let edge = NodeId::from_public_key(b"edge");
        let hub = NodeId::from_public_key(b"hub");
        let raw_origin = Origin {
            node: edge,
            sequence: Sequence::FIRST,
        };
        let events: Vec<Event> = (0..32u64)
            .map(|i| Event {
                source: InstanceName::try_from("collector").unwrap(),
                kind: Kind::try_from("ocr").unwrap(),
                version: 1,
                stream: Stream::try_from("room-1").unwrap(),
                key: Some(Key::try_from("msg-1").unwrap()),
                at: Timestamp::from_millis(1_700_000_000_000 + i.cast_signed()),
                ingested_at: Timestamp::from_millis(1_700_000_000_500 + i.cast_signed()),
                origin: Some(Origin {
                    node: hub,
                    sequence: Sequence::FIRST.plus(i),
                }),
                parent: Some(raw_origin),
                dedup_key: Some(DedupKey::of(b"same-fact")),
                payload: Payload::from(b"repeated extracted intelligence text ".repeat(4)),
            })
            .collect();
        let message = Message::RelayBatch {
            via: vec![edge, hub],
            lane: IngressLane::Backfill,
            events,
        };
        let frame = message.encode(3, true).unwrap();
        assert_ne!(frame.flags & FLAG_ZSTD, 0);
        assert_ne!(frame.flags & FLAG_END, 0);
        let decoded = Message::decode(&frame).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn credit_frame_round_trips_uncompressed() {
        let frame = Frame::credit(9, 32);
        assert_eq!(frame.stream_id, 9);
        assert_eq!(frame.kind, FrameKind::Credit);
        assert_eq!(frame.flags, 0);
        assert_eq!(frame.body.len(), 4);
        assert_eq!(
            Message::decode(&frame).unwrap(),
            Message::Credit { delta: 32 }
        );

        let cancel = Frame::credit(11, 0);
        assert_eq!(
            Message::decode(&cancel).unwrap(),
            Message::Credit { delta: 0 }
        );
    }

    #[test]
    fn truncated_and_oversized_headers_are_refused() {
        let bad = [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 1, 0];
        assert!(matches!(
            Frame::parse_header(bad),
            Err(WireError::FrameTooLarge(_))
        ));
        let frame = Frame {
            stream_id: 1,
            kind: FrameKind::Hello,
            flags: 0,
            body: vec![1u8, 2, 3],
        };
        assert_eq!(Message::decode(&frame), Err(WireError::Truncated));
    }

    #[test]
    fn compression_toggle_and_zstd_bomb_guards_work() {
        let edge = NodeId::from_public_key(b"edge-zstd");
        let events: Vec<Event> = (0..16u64)
            .map(|i| Event {
                source: InstanceName::try_from("collector").unwrap(),
                kind: Kind::try_from("msg").unwrap(),
                version: 1,
                stream: Stream::try_from("room-1").unwrap(),
                key: None,
                at: Timestamp::from_millis(1_700_000_000_000 + i.cast_signed()),
                ingested_at: Timestamp::from_millis(1_700_000_000_100 + i.cast_signed()),
                origin: Some(Origin {
                    node: edge,
                    sequence: Sequence::FIRST.plus(i),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(b"highly compressible repeated wire body ".repeat(4)),
            })
            .collect();
        let msg = Message::RelayBatch {
            via: vec![edge],
            lane: IngressLane::Live,
            events,
        };
        let raw_frame = msg.encode_with_compression(1, true, false).unwrap();
        assert_eq!(raw_frame.flags & FLAG_ZSTD, 0);
        assert_eq!(Message::decode(&raw_frame).unwrap(), msg);

        let zstd_frame = msg.encode_with_compression(1, true, true).unwrap();
        assert_ne!(zstd_frame.flags & FLAG_ZSTD, 0);
        assert_eq!(Message::decode(&zstd_frame).unwrap(), msg);

        let mut forged_raw_len = zstd_frame.body.clone();
        forged_raw_len[0..4]
            .copy_from_slice(&(u32::try_from(MAX_FRAME_BYTES).unwrap()).to_be_bytes());
        let bomb_frame = Frame {
            stream_id: 1,
            kind: FrameKind::RelayBatch,
            flags: FLAG_ZSTD | FLAG_END,
            body: forged_raw_len,
        };
        assert_eq!(Message::decode(&bomb_frame), Err(WireError::Decompress));

        let mut oversized_hdr = zstd_frame.body.clone();
        oversized_hdr[0..4]
            .copy_from_slice(&(u32::try_from(MAX_FRAME_BYTES + 1).unwrap()).to_be_bytes());
        let oversized_frame = Frame {
            stream_id: 1,
            kind: FrameKind::RelayBatch,
            flags: FLAG_ZSTD | FLAG_END,
            body: oversized_hdr,
        };
        assert!(matches!(
            Message::decode(&oversized_frame),
            Err(WireError::FrameTooLarge(_))
        ));

        let truncated_zstd = Frame {
            stream_id: 1,
            kind: FrameKind::RelayBatch,
            flags: FLAG_ZSTD | FLAG_END,
            body: zstd_frame.body[..12].to_vec(),
        };
        assert_eq!(Message::decode(&truncated_zstd), Err(WireError::Decompress));

        let compressed_ctrl = Frame {
            stream_id: 0,
            kind: FrameKind::Ping,
            flags: FLAG_ZSTD,
            body: zstd_frame.body,
        };
        assert!(matches!(
            Message::decode(&compressed_ctrl),
            Err(WireError::Invalid(_))
        ));

        let streamed_zstd = zstd::stream::encode_all(b"tiny".as_slice(), 1).unwrap();
        assert!(matches!(
            zstd::zstd_safe::get_frame_content_size(&streamed_zstd),
            Ok(None)
        ));
        let mut unknown_size_bomb = Vec::with_capacity(4 + streamed_zstd.len());
        unknown_size_bomb
            .extend_from_slice(&(u32::try_from(MAX_FRAME_BYTES).unwrap()).to_be_bytes());
        unknown_size_bomb.extend_from_slice(&streamed_zstd);
        let unknown_frame = Frame {
            stream_id: 1,
            kind: FrameKind::RelayBatch,
            flags: FLAG_ZSTD | FLAG_END,
            body: unknown_size_bomb,
        };
        assert_eq!(Message::decode(&unknown_frame), Err(WireError::Decompress));
    }

    #[test]
    fn encode_owned_and_decode_owned_move_bulk_buffers_without_copy_and_enforce_limit() {
        let raw = vec![0x7au8; 16_384];
        let ptr_before = raw.as_ptr();
        let frame = Message::FilePutChunk { data: raw }
            .encode_owned(7, false, true)
            .unwrap();
        assert_eq!(frame.body.as_ptr(), ptr_before);
        assert_eq!(frame.flags & FLAG_ZSTD, 0);
        let decoded = Message::decode_owned(frame).unwrap();
        match decoded {
            Message::FilePutChunk { data } => {
                assert_eq!(data.as_ptr(), ptr_before);
                assert_eq!(data.len(), 16_384);
            }
            _ => panic!("expected FilePutChunk"),
        }

        let obj_raw = vec![0x33u8; 8_192];
        let obj_ptr = obj_raw.as_ptr();
        let obj_frame = Message::ObjectData { bytes: obj_raw }
            .encode_owned(9, true, true)
            .unwrap();
        assert_eq!(obj_frame.body.as_ptr(), obj_ptr);
        match Message::decode_owned(obj_frame).unwrap() {
            Message::ObjectData { bytes } => assert_eq!(bytes.as_ptr(), obj_ptr),
            _ => panic!("expected ObjectData"),
        }

        let too_big = vec![0u8; MAX_FRAME_BYTES + 1];
        assert!(matches!(
            Message::FileGetChunk { data: too_big }.encode_owned(1, false, false),
            Err(WireError::FrameTooLarge(_))
        ));
    }
}
