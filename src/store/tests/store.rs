#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::fs;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use kernel::{
    Codecs, Cursor, DedupKey, Event, Extracted, InstanceName, JournalReader, JournalWriter, Key,
    Kind, KindVersion, NodeId, Origin, Payload, Query, ReplayOrder, Sequence, Shape, Stream,
    StreamId, Timestamp,
};
use store::{
    ColumnKind, LeaseStore, ManifestError, MemoryLeaseStore, PartitionSpec, SegmentError,
    SegmentLevel, SegmentReader, Store, StoreConfig, StoreError, stream_bucket,
};

struct StructuredPostShape;

impl Shape for StructuredPostShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("post", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let Some(rest) = text.strip_prefix("sender=") else {
            return;
        };
        let Some(sep) = rest.find("|text=") else {
            return;
        };
        if let Ok(sender) = rest[..sep].parse::<i64>() {
            out.sender = Some(sender);
        }
        let body_start = "sender=".len() + sep + "|text=".len();
        if body_start < payload.len() {
            out.text_spans.push(body_start..payload.len());
        }
    }
}

fn codecs_with_chat() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

fn make_event(stream: &str, key: Option<&str>, at: i64, ingested_at: i64, payload: &str) -> Event {
    Event {
        source: InstanceName::try_from("collector").unwrap(),
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at),
        ingested_at: Timestamp::from_millis(ingested_at),
        origin: Some(Origin {
            node: NodeId::from_public_key(b"edge-1"),
            sequence: Sequence::new(NonZeroU64::new(at.cast_unsigned().max(1)).unwrap()),
        }),
        parent: None,
        dedup_key: None,
        payload: Payload::from(payload.as_bytes()),
    }
}

fn compact_config(dir: &std::path::Path) -> StoreConfig {
    let mut cfg = StoreConfig::new(dir);
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg
}

#[test]
fn wal_seal_2d_lsm_compaction_and_restart_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(StructuredPostShape)];
    let store = Store::open(
        compact_config(dir.path()),
        Arc::clone(&codecs),
        shapes.clone(),
    )
    .unwrap();

    let streams = ["alpha", "beta", "gamma", "delta"];
    let mut expected_count = 0usize;
    for batch in 0..8i64 {
        let mut events = Vec::new();
        for (idx, room) in streams.iter().enumerate() {
            let at = 1_700_000_000_000 + batch * 1000 + i64::try_from(idx).unwrap();
            let body = format!(
                "sender={}|text=hey is anyone here batch {batch} room {room}",
                100 + idx
            );
            events.push(make_event(
                room,
                Some(&format!("m-{batch}-{idx}")),
                at,
                at + 50,
                &body,
            ));
        }
        expected_count += events.len();
        store.append(&events).unwrap();
        let sealed = store.seal_wal().unwrap();
        assert_eq!(sealed.len(), 1);
        while store.compact_step().unwrap() {}
    }

    let live = store.manifest().live_segments().unwrap();
    assert!(!live.is_empty());
    assert!(live.iter().any(
        |seg| matches!(seg.level, SegmentLevel::L2 | SegmentLevel::L3) && seg.bucket.is_some()
    ));
    for seg in &live {
        if let Some(bucket) = seg.bucket {
            assert!(seg.rel_path.contains(&format!("/b{bucket:02x}/")));
        }
    }
    drop(store);

    let reopened = Store::open(compact_config(dir.path()), codecs, shapes).unwrap();
    assert_eq!(
        JournalReader::last(&reopened).unwrap().unwrap().get(),
        expected_count as u64
    );

    let strict = reopened
        .read_after(
            None,
            NonZeroUsize::new(100).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(strict.len(), expected_count);
    for pair in strict.windows(2) {
        assert!(pair[0].sequence < pair[1].sequence);
    }

    let seg_order = reopened
        .read_after(
            None,
            NonZeroUsize::new(100).unwrap(),
            ReplayOrder::SegmentOrder,
        )
        .unwrap();
    assert_eq!(seg_order.len(), expected_count);
    assert_eq!(reopened.streams().unwrap().len(), 4);
}

fn seed_query_events(raw_origin: Origin) -> Vec<Event> {
    let mut raw = make_event(
        "intel",
        Some("msg-1"),
        1_700_000_000_000,
        1_700_000_010_000,
        "sender=777|text=Binance transfer привет 你好世界 https://t.me/enola",
    );
    raw.origin = Some(raw_origin);
    let mut edited = make_event(
        "intel",
        Some("msg-1"),
        1_700_000_000_500,
        1_700_000_010_500,
        "sender=777|text=ok updated text",
    );
    edited.origin = Some(Origin {
        node: raw_origin.node,
        sequence: raw_origin.sequence.plus(1),
    });
    let mut derived = make_event(
        "intel",
        Some("ocr-1"),
        1_700_000_000_000,
        1_700_000_020_000,
        "sender=999|text=OCR extracted invoice number 88421",
    );
    derived.parent = Some(raw_origin);
    let noise = make_event(
        "other",
        Some("msg-9"),
        1_700_000_001_000,
        1_700_000_001_200,
        "sender=123|text=ordinary chatter with no parents",
    );
    vec![raw, edited, derived, noise]
}

#[test]
fn native_query_engine_handles_fts_sender_parent_ingested_time_and_overlays() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(StructuredPostShape)];
    let store = Store::open(compact_config(dir.path()), Arc::clone(&codecs), shapes).unwrap();
    let raw_origin = Origin {
        node: NodeId::from_public_key(b"edge-alpha"),
        sequence: Sequence::new(NonZeroU64::new(500).unwrap()),
    };
    store.append(&seed_query_events(raw_origin)).unwrap();
    store.compact_all().unwrap();

    for needle in ["binance", "прив", "你好世", "t.me/eno", "invoice"] {
        let hits = store
            .query(&Query {
                text: Some(needle.to_owned()),
                ..Query::default()
            })
            .unwrap();
        assert_eq!(hits.len(), 1, "expected 1 hit for {needle}");
    }

    let short_hits = store
        .query(&Query {
            text: Some("ok".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(short_hits.len(), 1);

    let sender_hits = store
        .query(&Query {
            sender: Some(777),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(sender_hits.len(), 2);

    let children = store
        .query(&Query {
            parent: Some(raw_origin),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].event.key.as_ref().unwrap().as_ref(), "ocr-1");

    let collected = store
        .query(&Query {
            ingested_since: Some(Timestamp::from_millis(1_700_000_015_000)),
            ingested_until: Some(Timestamp::from_millis(1_700_000_025_000)),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].event.key.as_ref().unwrap().as_ref(), "ocr-1");

    let intel = StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("intel").unwrap(),
    };
    let key = Key::try_from("msg-1").unwrap();
    assert_eq!(store.find(&intel, &key).unwrap().len(), 2);

    let newest = store
        .newest_of(&intel, &HashSet::from([key.clone()]))
        .unwrap();
    assert!(
        std::str::from_utf8(newest[&key].event.payload.as_ref())
            .unwrap()
            .contains("updated")
    );

    let top = store
        .latest(&intel, None, NonZeroUsize::new(2).unwrap())
        .unwrap();
    assert_eq!(top.len(), 2);
    let older = store
        .latest(
            &intel,
            Some(Cursor::of(&top[0])),
            NonZeroUsize::new(5).unwrap(),
        )
        .unwrap();
    assert_eq!(older.len(), 2);

    verify_overlays_and_sparse_parents(
        dir.path(),
        &store,
        codecs,
        &intel,
        &key,
        newest[&key].sequence,
    );
}

fn verify_overlays_and_sparse_parents(
    data_dir: &std::path::Path,
    store: &Store,
    codecs: Arc<Codecs>,
    intel: &StreamId,
    key: &Key,
    expected_latest: Sequence,
) {
    let segs = store.manifest().live_segments().unwrap();
    let seg_path = data_dir.join(&segs[0].rel_path);
    let reader = SegmentReader::open(&seg_path, codecs).unwrap();
    let overlay = reader.overlay_for(intel, key).unwrap().unwrap();
    assert_eq!(overlay.latest_seq, expected_latest);
    assert!(!overlay.deleted);

    let other_stream = StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("other").unwrap(),
    };
    let other_blocks = reader.blocks_for_stream(&other_stream).unwrap();
    assert_eq!(other_blocks.len(), 1);
    assert!(!other_blocks[0].has_parents);
    assert!(
        reader
            .read_column(&other_blocks[0], ColumnKind::Parents)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn compaction_folds_delayed_cross_edge_duplicates_deterministically() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(compact_config(dir.path()), codecs_with_chat(), Vec::new()).unwrap();
    let dedup = DedupKey::of(b"same-cross-edge-message");

    let mut late_edge = make_event("chat", Some("m1"), 2_000, 2_100, "from edge b");
    late_edge.origin = Some(Origin {
        node: NodeId::from_public_key(b"edge-b"),
        sequence: Sequence::FIRST,
    });
    late_edge.dedup_key = Some(dedup);
    store.append(&[late_edge]).unwrap();
    store.seal_wal().unwrap();

    let mut early_edge = make_event("chat", Some("m1"), 1_000, 3_000, "from edge a");
    early_edge.origin = Some(Origin {
        node: NodeId::from_public_key(b"edge-a"),
        sequence: Sequence::FIRST,
    });
    early_edge.dedup_key = Some(dedup);
    store.append(&[early_edge]).unwrap();
    store.seal_wal().unwrap();

    assert!(store.compact_step().unwrap());
    let all = store
        .read_after(
            None,
            NonZeroUsize::new(10).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].event.payload.as_ref(), b"from edge a");
    assert_eq!(all[0].event.at, Timestamp::from_millis(1_000));
}

#[test]
fn segment_lease_prevents_enoent_and_epoch_fences_stale_primary() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let store = Store::open(compact_config(dir.path()), Arc::clone(&codecs), Vec::new()).unwrap();

    store
        .append(&[make_event("s", Some("1"), 10, 20, "one")])
        .unwrap();
    let seg1 = store.seal_wal().unwrap()[0];
    let seg1_path = dir
        .path()
        .join(&store.manifest().live_segments().unwrap()[0].rel_path);
    let lease = store.acquire_lease(seg1);

    store
        .append(&[make_event("s", Some("2"), 11, 21, "two")])
        .unwrap();
    store.seal_wal().unwrap();
    assert!(store.compact_step().unwrap());

    assert!(seg1_path.exists());
    let leased_reader = SegmentReader::open(&seg1_path, Arc::clone(&codecs)).unwrap();
    assert_eq!(leased_reader.event_count(), 1);
    drop(leased_reader);
    drop(lease);
    assert!(!seg1_path.exists());

    let lease_store = MemoryLeaseStore::default();
    let l1 = lease_store
        .acquire_or_promote(0, NodeId::from_public_key(b"hub-a"), None)
        .unwrap();
    let l2 = lease_store
        .acquire_or_promote(0, NodeId::from_public_key(b"hub-b"), Some(&l1.etag))
        .unwrap();
    store.manifest().set_epoch(l2.epoch).unwrap();

    store
        .append(&[make_event("s", Some("3"), 12, 22, "fenced")])
        .unwrap();
    assert!(matches!(
        store.seal_wal(),
        Err(StoreError::Manifest(ManifestError::FencedEpoch {
            writer: 1,
            actual: 2
        }))
    ));

    let snap = store.snapshot().unwrap();
    assert_eq!(snap.epoch, 2);
    assert_eq!(snap.segments.len(), 1);
}

#[test]
fn column_crc_detects_bit_rot_and_partition_rejects_foreign_buckets() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let store = Store::open(compact_config(dir.path()), Arc::clone(&codecs), Vec::new()).unwrap();
    store
        .append(&[make_event(
            "room",
            Some("k"),
            100,
            110,
            "integrity check payload",
        )])
        .unwrap();
    store.seal_wal().unwrap();

    let seg = &store.manifest().live_segments().unwrap()[0];
    let path = dir.path().join(&seg.rel_path);
    let mut raw = fs::read(&path).unwrap();
    let target_byte = 8 + store::SEGMENT_MAGIC.len() + 230;
    raw[target_byte] ^= 0x01;
    fs::write(&path, raw).unwrap();

    let reader = SegmentReader::open(&path, codecs).unwrap();
    let blocks = reader.all_blocks().unwrap();
    assert!(matches!(
        reader.read_block(&blocks[0]),
        Err(SegmentError::Corrupt { .. })
    ));

    let pdir = tempfile::tempdir().unwrap();
    let mut pcfg = StoreConfig::new(pdir.path());
    pcfg.partition = PartitionSpec {
        partition_id: 1,
        bucket_start: 0,
        bucket_end: 127,
    };
    let part_store = Store::open(pcfg, codecs_with_chat(), Vec::new()).unwrap();
    let mut foreign = None;
    for i in 0..1_000 {
        let name = format!("room-{i}");
        let sid = StreamId {
            source: InstanceName::try_from("collector").unwrap(),
            stream: Stream::try_from(name.as_str()).unwrap(),
        };
        if stream_bucket(&sid) >= 128 {
            foreign = Some(name);
            break;
        }
    }
    let foreign_room = foreign.unwrap();
    assert!(
        part_store
            .append(&[make_event(&foreign_room, None, 1, 2, "x")])
            .is_err()
    );
}

#[test]
fn leader_follower_concurrent_append_zero_copy_visitors_and_wal_hwms_work() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(compact_config(dir.path()), codecs_with_chat(), Vec::new()).unwrap());

    let mut handles = Vec::new();
    for worker in 0..4u64 {
        let st = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            let node = NodeId::from_public_key(format!("edge-{worker}").as_bytes());
            let mut batch = Vec::with_capacity(16);
            for i in 1..=16u64 {
                let mut ev = make_event(
                    "shared",
                    Some(&format!("w{worker}-k{i}")),
                    1_700_000_000_000 + (worker * 100 + i).cast_signed(),
                    1_700_000_001_000 + (worker * 100 + i).cast_signed(),
                    "concurrent wal group commit",
                );
                ev.origin = Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(i).unwrap()),
                });
                batch.push(ev);
            }
            st.append(&batch).unwrap()
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let hwms = store.wal_origin_hwms();
    assert_eq!(hwms.len(), 4);
    for worker in 0..4u64 {
        let node = NodeId::from_public_key(format!("edge-{worker}").as_bytes());
        assert_eq!(hwms.get(&node).map(|s| s.get()), Some(16));
    }

    store.compact_all().unwrap();
    let stream = StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("shared").unwrap(),
    };
    let mut visited_latest = 0usize;
    store
        .visit_latest(&stream, None, NonZeroUsize::new(10).unwrap(), &mut |_| {
            visited_latest += 1;
            true
        })
        .unwrap();
    assert_eq!(visited_latest, 10);

    let key = Key::try_from("w2-k7").unwrap();
    let mut visited_find = Vec::new();
    store
        .visit_find(&stream, &key, &mut |stored| {
            visited_find.push(stored.sequence);
            true
        })
        .unwrap();
    assert_eq!(visited_find.len(), 1);
}

struct BinaryFramedShape;

impl Shape for BinaryFramedShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("binpost", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if payload.len() > 2 && payload[0] == 0xff && payload[1] == 0xfe {
            out.text_spans.push(2..payload.len());
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn seq_monotonicity_ingested_window_unicode_binary_shape_and_segment_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = compact_config(dir.path());
    cfg.block_events = 2;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;

    let shapes: Vec<Arc<dyn Shape>> =
        vec![Arc::new(StructuredPostShape), Arc::new(BinaryFramedShape)];

    {
        let store = Store::open(cfg.clone(), codecs_with_chat(), shapes.clone()).unwrap();
        let dup_key = DedupKey::of(b"same-tail-event");
        let mut first = make_event(
            "alpha",
            Some("k1"),
            1_700_000_000_000,
            1_700_000_000_000,
            "v1",
        );
        first.dedup_key = Some(dup_key);
        let mut second = make_event(
            "alpha",
            Some("k1"),
            1_700_000_000_000,
            1_700_000_120_000,
            "v2",
        );
        second.dedup_key = Some(dup_key);

        let mut bin_payload = vec![0xffu8, 0xfe];
        bin_payload.extend_from_slice("ΧΡΗΣΤΟΣ alpha".as_bytes());
        let mut bin_event = make_event(
            "beta",
            Some("bk1"),
            1_700_000_005_000,
            1_700_000_060_000,
            "",
        );
        bin_event.kind = Kind::try_from("binpost").unwrap();
        bin_event.payload = Payload::from(bin_payload);

        let edit1 = make_event(
            "gamma",
            Some("ed"),
            1_700_000_001_000,
            1_700_000_001_000,
            "old",
        );
        let filler1 = make_event(
            "gamma",
            Some("f1"),
            1_700_000_002_000,
            1_700_000_002_000,
            "pad1",
        );
        let filler2 = make_event(
            "gamma",
            Some("f2"),
            1_700_000_003_000,
            1_700_000_003_000,
            "pad2",
        );
        let edit2 = make_event(
            "gamma",
            Some("ed"),
            1_700_000_004_000,
            1_700_000_180_000,
            "new",
        );

        store.append(&[first, bin_event, edit1, filler1]).unwrap();
        store.seal_wal().unwrap();
        store.append(&[filler2, edit2, second]).unwrap();
        store.compact_all().unwrap();
    }

    let reopened = Store::open(cfg, codecs_with_chat(), shapes).unwrap();
    assert_eq!(JournalReader::last(&reopened).unwrap().unwrap().get(), 7);
    let next_seq = reopened
        .append(&[make_event(
            "delta",
            None,
            1_700_000_009_000,
            1_700_000_190_000,
            "after-restart",
        )])
        .unwrap();
    assert_eq!(next_seq.get(), 8);
    reopened.seal_wal().unwrap();

    let narrow_ingested = reopened
        .query(&Query {
            ingested_since: Some(Timestamp::from_millis(1_700_000_059_000)),
            ingested_until: Some(Timestamp::from_millis(1_700_000_061_000)),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(narrow_ingested.len(), 1);
    assert_eq!(
        narrow_ingested[0].event.key.as_ref().unwrap().as_ref(),
        "bk1"
    );

    let greek_binary = reopened
        .query(&Query {
            text: Some("χρηστος".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(greek_binary.len(), 1);
    assert_eq!(greek_binary[0].event.key.as_ref().unwrap().as_ref(), "bk1");

    let mut pos = None;
    let mut seen_seqs = Vec::new();
    loop {
        let batch = reopened
            .read_after(
                pos,
                NonZeroUsize::new(2).unwrap(),
                ReplayOrder::SegmentOrder,
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        for ev in &batch {
            seen_seqs.push(ev.sequence.get());
        }
        pos = Some(batch.last().unwrap().sequence);
    }
    assert_eq!(seen_seqs, vec![1, 2, 3, 4, 5, 6, 8]);

    let live_segs = reopened.manifest().live_segments().unwrap();
    let gamma_stream = StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("gamma").unwrap(),
    };
    let mut saw_overlay = false;
    for seg in &live_segs {
        let reader =
            SegmentReader::open(&reopened.data_dir().join(&seg.rel_path), codecs_with_chat())
                .unwrap();
        if let Some(ov) = reader
            .overlay_for(&gamma_stream, &Key::try_from("ed").unwrap())
            .unwrap()
        {
            assert_eq!(ov.latest_seq.get(), 6);
            saw_overlay = true;
        }
    }
    assert!(saw_overlay);

    let latest_gamma = reopened
        .latest(&gamma_stream, None, NonZeroUsize::new(2).unwrap())
        .unwrap();
    assert_eq!(latest_gamma.len(), 2);
    assert_eq!(latest_gamma[0].sequence.get(), 6);
    assert_eq!(latest_gamma[1].sequence.get(), 5);
}

#[test]
fn query_filters_by_source_and_kind_across_hot_and_sealed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(StoreConfig::new(dir.path()), codecs_with_chat(), Vec::new()).unwrap();

    let src_a = InstanceName::try_from("alpha").unwrap();
    let src_b = InstanceName::try_from("beta").unwrap();
    let kind_msg = Kind::try_from("message").unwrap();
    let kind_log = Kind::try_from("audit").unwrap();

    let mk =
        |src: &InstanceName, kind: &Kind, stream: &str, key: &str, text: &str, at: i64| Event {
            source: src.clone(),
            kind: kind.clone(),
            version: 1,
            stream: Stream::try_from(stream).unwrap(),
            key: Some(Key::try_from(key).unwrap()),
            at: Timestamp::from_millis(at),
            ingested_at: Timestamp::from_millis(at + 10),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(text.as_bytes()),
        };

    store
        .append(&[
            mk(
                &src_a,
                &kind_msg,
                "room1",
                "k1",
                "shared keyword hello",
                100,
            ),
            mk(
                &src_a,
                &kind_log,
                "room1",
                "k2",
                "shared keyword audit",
                200,
            ),
            mk(
                &src_b,
                &kind_msg,
                "room2",
                "k3",
                "shared keyword hello",
                300,
            ),
        ])
        .unwrap();
    store.seal_wal().unwrap();
    store.compact_all().unwrap();

    store
        .append(&[
            mk(&src_a, &kind_msg, "room3", "k4", "shared keyword hot", 400),
            mk(&src_b, &kind_log, "room2", "k5", "shared keyword hot", 500),
        ])
        .unwrap();

    let only_alpha = store
        .query(&Query {
            source: Some(src_a.clone()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(only_alpha.len(), 3);
    assert!(only_alpha.iter().all(|s| s.event.source == src_a));

    let alpha_msgs = store
        .query(&Query {
            source: Some(src_a.clone()),
            kind: Some(kind_msg.clone()),
            text: Some("shared keyword".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(alpha_msgs.len(), 2);
    assert!(
        alpha_msgs
            .iter()
            .all(|s| s.event.source == src_a && s.event.kind == kind_msg)
    );

    let conflict = store
        .query(&Query {
            source: Some(src_a),
            stream: Some(StreamId {
                source: src_b,
                stream: Stream::try_from("room2").unwrap(),
            }),
            ..Query::default()
        })
        .unwrap();
    assert!(conflict.is_empty());
}

#[test]
fn query_kind_prunes_blocks_via_kind_mask_without_missing_mixed_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 16;
    let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();

    let src = InstanceName::try_from("ops").unwrap();
    let kind_post = Kind::try_from("post").unwrap();
    let kind_peer = Kind::try_from("peer_change").unwrap();
    let kind_del = Kind::try_from("deletion").unwrap();
    let kind_missing = Kind::try_from("nonexistent").unwrap();

    let mk = |kind: &Kind, stream: &str, at: i64, body: String| Event {
        source: src.clone(),
        kind: kind.clone(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: None,
        at: Timestamp::from_millis(at),
        ingested_at: Timestamp::from_millis(at + 100),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: Payload::from(body.into_bytes()),
    };

    let mut batch = Vec::new();
    for i in 0..160i64 {
        batch.push(mk(
            &kind_post,
            &format!("feed-{}", i % 4),
            1_700_000_000_000 + i * 10,
            format!("post payload {i} sharedneedle"),
        ));
    }
    for i in 0..12i64 {
        batch.push(mk(
            &kind_peer,
            "peer-audit",
            1_700_000_100_000 + i * 10,
            format!("peer change {i}"),
        ));
    }
    for i in 0..16i64 {
        let is_del = i == 3 || i == 11;
        let kind = if is_del { &kind_del } else { &kind_post };
        let body = if is_del {
            format!("deleted item {i} sharedneedle")
        } else {
            format!("mixed post {i} sharedneedle")
        };
        batch.push(mk(kind, "mixed-room", 1_700_000_200_000 + i * 10, body));
    }
    store.append(&batch).unwrap();
    store.seal_wal().unwrap();

    let l0_segs = store.manifest().live_segments().unwrap();
    assert_eq!(l0_segs.len(), 1);
    let l0_reader =
        SegmentReader::open(&dir.path().join(&l0_segs[0].rel_path), Arc::clone(&codecs)).unwrap();
    assert!(l0_reader.kind_index(&kind_missing).is_none());
    let del_idx = l0_reader.kind_index(&kind_del).unwrap();
    let l0_blocks = l0_reader.all_blocks().unwrap();
    assert!(l0_blocks.len() >= 12);
    assert_eq!(
        l0_blocks
            .iter()
            .filter(|b| b.may_contain_kind(del_idx))
            .count(),
        1
    );

    store.compact_all().unwrap();

    let peers = store
        .query(&Query {
            kind: Some(kind_peer.clone()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(peers.len(), 12);
    assert!(peers.iter().all(|s| s.event.kind == kind_peer));

    let dels = store
        .query(&Query {
            kind: Some(kind_del.clone()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(dels.len(), 2);
    assert!(dels.iter().all(|s| s.event.kind == kind_del));

    let del_fts = store
        .query(&Query {
            kind: Some(kind_del.clone()),
            text: Some("sharedneedle".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(del_fts.len(), 2);
    assert!(del_fts.iter().all(|s| s.event.kind == kind_del));

    let none = store
        .query(&Query {
            kind: Some(kind_missing),
            ..Query::default()
        })
        .unwrap();
    assert!(none.is_empty());
}
