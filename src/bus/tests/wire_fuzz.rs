#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::num::NonZeroU64;

use bus::{FLAG_END, FLAG_ZSTD, Frame, FrameKind, Message, PeerRole, QuerySortOrder, WireError};
use kernel::{
    Activity, AggregateQuery, AggregateSpec, BiTemporalView, Capabilities, CodecId, Cursor,
    DedupKey, DeliveryMode, Draft, Event, FileHash, FileMeta, FilterExpr, FilterQuery, GroupField,
    HandleOutcome, IngressLane, InstanceName, Interest, KernelStatus, Key, Kind, KindFilter,
    KindVersion, Manifest, MediaHint, ModuleStatus, NodeId, Origin, PartialAggregate, Payload,
    Query, QueryBudget, ReplayOrder, Sequence, StartPosition, StoredEvent, Stream, StreamId,
    Timestamp, WriterStatus,
};

const DEFAULT_SEED: u64 = 0xb055_f022_2026_0005;
const DEFAULT_CASES: usize = 350;
const MAX_FRAME_BYTES: usize = 8 << 20;
const MAX_ITEMS_PLUS_ONE: u32 = 65_537;

const ALL_KINDS: [FrameKind; 48] = [
    FrameKind::Hello,
    FrameKind::HelloAck,
    FrameKind::Credit,
    FrameKind::Ping,
    FrameKind::Pong,
    FrameKind::Error,
    FrameKind::Emit,
    FrameKind::EmitAck,
    FrameKind::CommandRequest,
    FrameKind::CommandReply,
    FrameKind::StatusRequest,
    FrameKind::StatusReply,
    FrameKind::QueryRequest,
    FrameKind::QueryReply,
    FrameKind::SubscribeRequest,
    FrameKind::SubscribeBatch,
    FrameKind::SubscribeAck,
    FrameKind::StreamsRequest,
    FrameKind::StreamsReply,
    FrameKind::LatestRequest,
    FrameKind::FindRequest,
    FrameKind::FileHeadRequest,
    FrameKind::FileHeadReply,
    FrameKind::FileCheck,
    FrameKind::FileMissing,
    FrameKind::FilePutStart,
    FrameKind::FilePutChunk,
    FrameKind::FilePutFinish,
    FrameKind::FilePutAck,
    FrameKind::FileGetRequest,
    FrameKind::FileGetStart,
    FrameKind::FileGetChunk,
    FrameKind::FileGetFinish,
    FrameKind::RelayBatch,
    FrameKind::RelayAck,
    FrameKind::ObjectPutStart,
    FrameKind::ObjectPutChunk,
    FrameKind::ObjectPutFinish,
    FrameKind::ObjectPutAck,
    FrameKind::ObjectGetRange,
    FrameKind::ObjectData,
    FrameKind::ObjectHead,
    FrameKind::ObjectMeta,
    FrameKind::ObjectDelete,
    FrameKind::ObjectDeleted,
    FrameKind::OrderedQueryRequest,
    FrameKind::AggregateRequest,
    FrameKind::AggregateReply,
];

const ALL_FLAGS: [u8; 4] = [0, FLAG_END, FLAG_ZSTD, FLAG_ZSTD | FLAG_END];

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
}

fn fuzz_seed() -> u64 {
    std::env::var("ENOLA_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SEED)
}

fn fuzz_cases(default: usize) -> usize {
    std::env::var("ENOLA_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn mutate_bytes(rng: &mut SplitMix64, buf: &mut Vec<u8>) {
    match rng.gen_range(6) {
        0 if !buf.is_empty() => {
            let flips = 1 + rng.gen_range(4);
            for _ in 0..flips {
                let idx = rng.gen_range(buf.len());
                buf[idx] ^= 1u8 << rng.gen_range(8);
            }
        }
        1 if !buf.is_empty() => {
            let cut = rng.gen_range(buf.len());
            buf.truncate(cut);
        }
        2 => {
            let extra = 1 + rng.gen_range(32);
            let old = buf.len();
            buf.resize(old + extra, 0);
            rng.fill_bytes(&mut buf[old..]);
        }
        3 if buf.len() >= 4 => {
            let idx = rng.gen_range(buf.len() - 3);
            let counts: [u32; 6] = [0, 1, MAX_ITEMS_PLUS_ONE, 0x00ff_ffff, 0x7fff_ffff, u32::MAX];
            let val = counts[rng.gen_range(counts.len())].to_be_bytes();
            buf[idx..idx + 4].copy_from_slice(&val);
        }
        4 if buf.len() >= 3 => {
            // Inject invalid UTF-8 bytes into the payload.
            let idx = rng.gen_range(buf.len() - 2);
            buf[idx..idx + 3].copy_from_slice(&[0xff, 0xfe, 0x80]);
        }
        _ => {
            let len = rng.gen_range(160);
            buf.resize(len, 0);
            rng.fill_bytes(buf);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn sample_messages() -> Vec<Message> {
    let node = NodeId::from_public_key(b"fuzz-node");
    let source = InstanceName::try_from("fuzz-src").unwrap();
    let stream = Stream::try_from("room-1").unwrap();
    let sid = StreamId {
        source: source.clone(),
        stream: stream.clone(),
    };
    let kind = Kind::try_from("post").unwrap();
    let key = Key::try_from("k-1").unwrap();
    let seq = Sequence::new(NonZeroU64::new(42).unwrap());
    let origin = Origin {
        node,
        sequence: seq,
    };
    let hash = FileHash::of(b"fuzz-file");
    let meta = FileMeta {
        hash,
        raw_size: 128,
        packed_size: 64,
        codec: CodecId(1),
        is_exact: true,
    };
    let event = Event {
        source: source.clone(),
        kind: kind.clone(),
        version: 1,
        stream: stream.clone(),
        key: Some(key.clone()),
        at: Timestamp::from_millis(1_700_000_000_000),
        ingested_at: Timestamp::from_millis(1_700_000_000_050),
        origin: Some(origin),
        parent: Some(origin),
        dedup_key: Some(DedupKey::of(b"dedup")),
        payload: Payload::from(b"hello wire fuzz payload".as_slice()),
    };
    let stored = StoredEvent {
        sequence: seq,
        event: event.clone(),
    };
    let draft = Draft {
        kind: kind.clone(),
        version: 1,
        stream,
        key: Some(key.clone()),
        at: Timestamp::from_millis(1_700_000_000_000),
        ingested_at: Some(Timestamp::from_millis(1_700_000_000_050)),
        origin: Some(origin),
        parent: Some(origin),
        dedup_key: Some(DedupKey::of(b"dedup")),
        payload: Payload::from(b"draft payload".as_slice()),
    };
    let mut mod_status = ModuleStatus::default();
    mod_status.activity = Activity::Running;
    mod_status.restarts = 1;
    mod_status.position = Some(seq);
    let mut modules = BTreeMap::new();
    modules.insert(source.clone(), mod_status);
    let mut writer = WriterStatus::default();
    writer.stored = 10;
    writer.last = Some(seq);
    writer.last_ingest_lag_ms = Some(5);
    let mut status = KernelStatus::default();
    status.node_id = node;
    status.writer = writer;
    status.modules = modules;
    let caps = Capabilities::from_bits_truncate(3);
    let manifest = Manifest {
        name: Cow::Borrowed("fuzz-mod"),
        version: Cow::Borrowed("0.1.0"),
        capabilities: caps,
        emits: Cow::Owned(vec![KindVersion::static_new("post", 1)]),
        commands: Cow::Owned(vec![Cow::Borrowed("ping")]),
    };

    vec![
        Message::Hello {
            node_id: node,
            role: PeerRole::Module,
            instance: Some(source.clone()),
            manifest: Some(manifest),
            credits: 64,
        },
        Message::HelloAck {
            node_id: node,
            granted: caps,
            credits: 64,
        },
        Message::Credit { delta: 16 },
        Message::Ping(12345),
        Message::Pong(12345),
        Message::Error {
            code: 400,
            message: "bad request".to_owned(),
        },
        Message::Emit {
            source: Some(source.clone()),
            lane: IngressLane::Live,
            wait_ack: true,
            drafts: vec![draft],
        },
        Message::EmitAck {
            first_sequence: Some(seq),
        },
        Message::CommandRequest {
            target: "mod-a".to_owned(),
            command: "status".to_owned(),
            payload: Payload::from(b"{}".as_slice()),
        },
        Message::CommandReply {
            outcome: Ok(Payload::from(b"ok".as_slice())),
        },
        Message::StatusRequest,
        Message::StatusReply(status),
        Message::QueryRequest(Query {
            source: Some(source),
            stream: Some(sid.clone()),
            kind: Some(kind.clone()),
            sender: Some(7),
            text: Some("hello".to_owned()),
            since: Some(Timestamp::from_millis(1)),
            until: Some(Timestamp::from_millis(9_999_999_999_999)),
            ingested_since: Some(Timestamp::from_millis(1)),
            ingested_until: Some(Timestamp::from_millis(9_999_999_999_999)),
            parent: Some(origin),
            limit: 10,
        }),
        Message::QueryReply(vec![stored.clone()]),
        Message::SubscribeRequest {
            interest: Interest {
                source: None,
                stream: None,
                kinds: KindFilter::Only(vec![KindVersion::static_new("post", 1)]),
            },
            start: StartPosition::Latest,
            order: ReplayOrder::StrictSequence,
        },
        Message::SubscribeBatch {
            events: vec![stored],
            mode: DeliveryMode::Live,
            head: seq,
        },
        Message::SubscribeAck {
            outcome: HandleOutcome::Ack,
        },
        Message::StreamsRequest,
        Message::StreamsReply(vec![sid.clone()]),
        Message::LatestRequest {
            stream: sid.clone(),
            before: Some(Cursor {
                at: Timestamp::from_millis(1_700_000_000_000),
                sequence: seq,
            }),
            limit: 5,
        },
        Message::FindRequest { stream: sid, key },
        Message::FileHeadRequest { hash },
        Message::FileHeadReply { meta: Some(meta) },
        Message::FileCheck { hashes: vec![hash] },
        Message::FileMissing { hashes: vec![hash] },
        Message::FilePutStart {
            expected_hash: hash,
            hint: MediaHint::Document,
            total_size: 128,
        },
        Message::FilePutChunk {
            data: vec![1, 2, 3, 4],
        },
        Message::FilePutFinish,
        Message::FilePutAck {
            hash,
            packed_size: 64,
            is_new: true,
        },
        Message::FileGetRequest { hash },
        Message::FileGetStart { meta },
        Message::FileGetChunk {
            data: vec![5, 6, 7],
        },
        Message::FileGetFinish,
        Message::RelayBatch {
            via: vec![node],
            lane: IngressLane::Backfill,
            events: vec![event],
        },
        Message::RelayAck {
            accepted: 1,
            deduplicated: 0,
            high_water: vec![(node, seq)],
        },
        Message::ObjectPutStart {
            key: "blocks/0001.eblk".to_owned(),
            total_size: 128,
            sha256: [0xaa; 32],
        },
        Message::ObjectPutChunk { data: vec![9; 16] },
        Message::ObjectPutFinish,
        Message::ObjectPutAck,
        Message::ObjectGetRange {
            key: "blocks/0001.eblk".to_owned(),
            offset: 0,
            len: 64,
        },
        Message::ObjectData {
            bytes: vec![0xbb; 8],
        },
        Message::ObjectHead {
            key: "blocks/0001.eblk".to_owned(),
        },
        Message::ObjectMeta {
            exists: true,
            size: 128,
        },
        Message::ObjectDelete {
            key: "blocks/0001.eblk".to_owned(),
        },
        Message::ObjectDeleted { existed: true },
        Message::OrderedQueryRequest {
            query: FilterQuery {
                filter: Some(FilterExpr::Kind { kind: kind.clone() }),
                view: BiTemporalView {
                    as_of_ingested: None,
                    final_view: true,
                },
                limit: 25,
                budget: QueryBudget::default(),
                allowed_sources: None,
            },
            sort_order: QuerySortOrder::AtDesc,
        },
        Message::AggregateRequest(AggregateQuery {
            spec: AggregateSpec::GroupBy {
                field: GroupField::Kind,
            },
            filter: Some(FilterExpr::Kind { kind }),
            view: BiTemporalView::default(),
            budget: QueryBudget::default(),
            allowed_sources: None,
        }),
        Message::AggregateReply(PartialAggregate::Count { count: 99 }),
    ]
}

fn check_headers_and_bombs(rng: &mut SplitMix64, cases: usize) {
    for kind_byte in 0..=255u8 {
        let mut hdr = [0u8; 10];
        hdr[0..4].copy_from_slice(&64u32.to_be_bytes());
        hdr[8] = kind_byte;
        let _ = Frame::parse_header(hdr);
    }
    for bad_len in [
        u32::try_from(MAX_FRAME_BYTES + 1).unwrap(),
        0x7fff_ffff,
        u32::MAX,
    ] {
        let mut hdr = [0u8; 10];
        hdr[0..4].copy_from_slice(&bad_len.to_be_bytes());
        hdr[8] = FrameKind::Ping as u8;
        assert!(matches!(
            Frame::parse_header(hdr),
            Err(WireError::FrameTooLarge(_))
        ));
    }
    for _ in 0..cases {
        let mut hdr = [0u8; 10];
        rng.fill_bytes(&mut hdr);
        let _ = Frame::parse_header(hdr);
    }

    let zero_bomb_zstd = zstd::bulk::compress(&vec![0u8; 512 << 10], 1).unwrap();
    let streamed_bomb = zstd::stream::encode_all(vec![0u8; 256 << 10].as_slice(), 1).unwrap();
    let mut over_max_items = Vec::with_capacity(16);
    over_max_items.extend_from_slice(&MAX_ITEMS_PLUS_ONE.to_be_bytes());
    over_max_items.extend_from_slice(&[0u8; 12]);

    for &kind in &ALL_KINDS {
        let _ = Message::decode(&Frame {
            stream_id: 1,
            kind,
            flags: FLAG_END,
            body: over_max_items.clone(),
        });

        let mut huge_raw = Vec::with_capacity(4 + zero_bomb_zstd.len());
        huge_raw.extend_from_slice(&u32::try_from(MAX_FRAME_BYTES + 1).unwrap().to_be_bytes());
        huge_raw.extend_from_slice(&zero_bomb_zstd);
        let _ = Message::decode(&Frame {
            stream_id: 1,
            kind,
            flags: FLAG_ZSTD | FLAG_END,
            body: huge_raw,
        });

        let mut mismatched_bomb = Vec::with_capacity(4 + streamed_bomb.len());
        mismatched_bomb.extend_from_slice(&64u32.to_be_bytes());
        mismatched_bomb.extend_from_slice(&streamed_bomb);
        let _ = Message::decode(&Frame {
            stream_id: 1,
            kind,
            flags: FLAG_ZSTD,
            body: mismatched_bomb,
        });

        for &flags in &ALL_FLAGS {
            let _ = Message::decode(&Frame {
                stream_id: 0,
                kind,
                flags,
                body: Vec::new(),
            });
        }
    }
}

#[test]
fn fuzz_frame_header_and_message_decode_across_all_kinds_never_panic_or_oom() {
    let seed = fuzz_seed();
    let cases = fuzz_cases(DEFAULT_CASES);
    let mut rng = SplitMix64::new(seed);

    check_headers_and_bombs(&mut rng, cases);

    let samples = sample_messages();
    assert_eq!(samples.len(), ALL_KINDS.len());
    let encoded_samples: Vec<Frame> = samples
        .iter()
        .enumerate()
        .map(|(idx, msg)| {
            let frame = msg
                .encode_with_compression(u32::try_from(idx + 1).unwrap(), true, false)
                .unwrap();
            assert_eq!(Message::decode(&frame).unwrap(), *msg);
            assert_eq!(Message::decode_owned(frame.clone()).unwrap(), *msg);
            frame
        })
        .collect();

    for case in 0..cases {
        let base = &encoded_samples[case % encoded_samples.len()];

        let mut mutated = base.body.clone();
        mutate_bytes(&mut rng, &mut mutated);
        let flags = ALL_FLAGS[rng.gen_range(ALL_FLAGS.len())];
        let _ = Message::decode(&Frame {
            stream_id: base.stream_id,
            kind: base.kind,
            flags,
            body: mutated.clone(),
        });

        if let Ok(compressed) = zstd::bulk::compress(&mutated, 1) {
            let mut zbody = Vec::with_capacity(4 + compressed.len());
            zbody.extend_from_slice(&u32::try_from(mutated.len()).unwrap().to_be_bytes());
            zbody.extend_from_slice(&compressed);
            let _ = Message::decode(&Frame {
                stream_id: base.stream_id,
                kind: base.kind,
                flags: FLAG_ZSTD | FLAG_END,
                body: zbody,
            });
        }

        let rand_kind = ALL_KINDS[rng.gen_range(ALL_KINDS.len())];
        let rand_flags = u8::try_from(rng.next_u64() & 0xff).unwrap();
        let rand_len = rng.gen_range(256);
        let mut rand_body = vec![0u8; rand_len];
        rng.fill_bytes(&mut rand_body);
        let _ = Message::decode(&Frame {
            stream_id: u32::try_from(rng.next_u64() & 0xffff_ffff).unwrap(),
            kind: rand_kind,
            flags: rand_flags,
            body: rand_body,
        });
    }
}
