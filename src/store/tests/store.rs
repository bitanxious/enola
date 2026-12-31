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

    let live = store.manifest().unwrap().live_segments().unwrap();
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
    let segs = store.manifest().unwrap().live_segments().unwrap();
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
        .join(&store.manifest().unwrap().live_segments().unwrap()[0].rel_path);
    let lease = store.acquire_lease(seg1).unwrap();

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
    store.manifest().unwrap().set_epoch(l2.epoch).unwrap();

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

    let seg = &store.manifest().unwrap().live_segments().unwrap()[0];
    let path = dir.path().join(&seg.rel_path);
    let first_meta = SegmentReader::open(&path, Arc::clone(&codecs))
        .unwrap()
        .all_blocks()
        .unwrap()[0];
    let mut raw = fs::read(&path).unwrap();
    let target_byte =
        usize::try_from(first_meta.file_offset).unwrap() + (first_meta.block_len as usize) - 1;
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

    let live_segs = reopened.manifest().unwrap().live_segments().unwrap();
    let gamma_stream = StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("gamma").unwrap(),
    };
    let mut saw_overlay = false;
    for seg in &live_segs {
        let reader = SegmentReader::open(
            &reopened.data_dir().unwrap().join(&seg.rel_path),
            codecs_with_chat(),
        )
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

    let l0_segs = store.manifest().unwrap().live_segments().unwrap();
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

#[test]
fn streaming_l1_to_l2_and_rolling_l3_cap_preserve_all_events_and_freeze_full_l3() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 2_048;
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg.l3_target_bytes = 1;
    let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();

    let src = InstanceName::try_from("ops").unwrap();
    let kind = Kind::try_from("post").unwrap();
    let stream_a = Stream::try_from("alpha-room").unwrap();
    let stream_b = Stream::try_from("beta-room").unwrap();

    let mut total = 0usize;
    for wave in 0..16i64 {
        let mut batch = Vec::new();
        for i in 0..24i64 {
            let sid = if i % 2 == 0 { &stream_a } else { &stream_b };
            let idx = wave * 24 + i;
            batch.push(Event {
                source: src.clone(),
                kind: kind.clone(),
                version: 1,
                stream: sid.clone(),
                key: Some(Key::try_from(format!("k-{idx}").as_str()).unwrap()),
                at: Timestamp::from_millis(1_700_000_000_000 + idx * 100),
                ingested_at: Timestamp::from_millis(1_700_000_000_500 + idx * 100),
                origin: None,
                parent: None,
                dedup_key: None,
                payload: Payload::from(
                    format!("rolling l3 payload wave={wave} idx={idx}").into_bytes(),
                ),
            });
        }
        store.append(&batch).unwrap();
        total += batch.len();
        store.seal_wal().unwrap();
        while store.compact_step().unwrap() {}
    }

    let live = store.manifest().unwrap().live_segments().unwrap();
    let l3_segs: Vec<_> = live
        .iter()
        .filter(|s| s.level == SegmentLevel::L3)
        .collect();
    let bucket_a = stream_bucket(&StreamId {
        source: src.clone(),
        stream: stream_a.clone(),
    });
    let l3_in_a = l3_segs
        .iter()
        .filter(|s| s.bucket == Some(bucket_a))
        .count();
    assert!(
        l3_in_a >= 2,
        "expected rolling L3 segments in bucket {bucket_a}, got {l3_in_a}"
    );

    let all = store.query(&Query::default()).unwrap();
    assert_eq!(all.len(), total);
    let found = store
        .find(
            &StreamId {
                source: src.clone(),
                stream: stream_a.clone(),
            },
            &Key::try_from("k-0").unwrap(),
        )
        .unwrap();
    assert_eq!(found.len(), 1);
    let found_last = store
        .find(
            &StreamId {
                source: src,
                stream: stream_a,
            },
            &Key::try_from("k-382").unwrap(),
        )
        .unwrap();
    assert_eq!(found_last.len(), 1);
}

fn assert_strict_payloads_match(
    store: &Store,
    expected_map: &std::collections::HashMap<u64, String>,
) {
    let total = expected_map.len();
    let rows = store
        .read_after(
            None,
            NonZeroUsize::new(total + 16).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(rows.len(), total);
    for stored in &rows {
        let payload = std::str::from_utf8(stored.event.payload.as_ref()).unwrap();
        assert_eq!(
            expected_map.get(&stored.sequence.get()).map(String::as_str),
            Some(payload)
        );
    }
}

#[test]
fn concurrent_32_thread_group_commit_append_and_append_shared_across_wal_rotations() {
    use std::collections::HashMap;
    use std::sync::Barrier;

    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 4_096;
    cfg.block_events = 32;
    let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());

    let threads = 32usize;
    let batches_per_thread = 12usize;
    let events_per_batch = 4usize;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut local_expected = Vec::with_capacity(batches_per_thread * events_per_batch);
            barrier_ref.wait();
            for b in 0..batches_per_thread {
                let mut batch = Vec::with_capacity(events_per_batch);
                for j in 0..events_per_batch {
                    let at = 1_700_000_000_000 + i64::try_from(tid * 10_000 + b * 100 + j).unwrap();
                    let body = format!("t={tid}|b={b}|j={j}|payload-for-wal-rotation");
                    batch.push(make_event(
                        &format!("room-{}", (tid + j) % 6),
                        Some(&format!("k-{tid}-{b}-{j}")),
                        at,
                        at + 10,
                        &body,
                    ));
                }
                let first = if (tid + b) % 2 == 0 {
                    store_ref.append_shared(Arc::new(batch.clone())).unwrap()
                } else {
                    store_ref.append(&batch).unwrap()
                };
                for (offset, ev) in batch.iter().enumerate() {
                    let seq = first.plus(offset as u64).get();
                    let payload = std::str::from_utf8(ev.payload.as_ref()).unwrap().to_owned();
                    local_expected.push((seq, payload));
                }
            }
            local_expected
        }));
    }

    let mut expected_map: HashMap<u64, String> = HashMap::new();
    for handle in handles {
        for (seq, payload) in handle.join().unwrap() {
            assert!(expected_map.insert(seq, payload).is_none());
        }
    }

    let total = threads * batches_per_thread * events_per_batch;
    assert_eq!(expected_map.len(), total);
    for seq in 1..=(total as u64) {
        assert!(expected_map.contains_key(&seq));
    }
    assert_strict_payloads_match(&store, &expected_map);

    let wal_files_before = fs::read_dir(dir.path().join("wal"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("elog"))
        .count();
    assert!(wal_files_before >= 2);
    drop(store);

    let leftover_temps = fs::read_dir(dir.path().join("wal"))
        .unwrap()
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        })
        .count();
    assert_eq!(leftover_temps, 0);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert_eq!(
        JournalReader::last(&reopened).unwrap().unwrap().get(),
        total as u64
    );
    assert_strict_payloads_match(&reopened, &expected_map);
}

#[test]
fn standby_orphan_and_torn_wal_tail_recover_cleanly_on_store_reopen() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let cfg = StoreConfig::new(dir.path());
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

    let batch = vec![
        make_event("alpha", Some("k1"), 1_000, 1_010, "first-committed"),
        make_event("alpha", Some("k2"), 1_001, 1_011, "second-committed"),
    ];
    store.append(&batch).unwrap();
    drop(store);

    let wal_dir = dir.path().join("wal");
    let active_wal = wal_dir.join("00000000000000000001.elog");
    assert!(active_wal.exists());
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(&active_wal)
        .unwrap();
    f.write_all(&[0, 0, 1, 0, 0xde, 0xad, 0xbe]).unwrap();
    drop(f);

    let orphan_standby = wal_dir.join(".standby.00000000000000000002.elog.tmp");
    fs::write(&orphan_standby, b"ENOLOG\0\x02").unwrap();
    assert!(orphan_standby.exists());

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert!(!orphan_standby.exists());

    let rows = reopened
        .read_after(
            None,
            NonZeroUsize::new(16).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].event.payload.as_ref(), b"first-committed");
    assert_eq!(rows[1].event.payload.as_ref(), b"second-committed");
}

#[test]
fn coalesced_l0_batch_seal_with_ten_rotated_wals_and_worker_overrides() {
    for workers in [1usize, 4, 0] {
        let dir = tempfile::tempdir().unwrap();
        let codecs = codecs_with_chat();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.wal_rotate_bytes = 2_048;
        cfg.block_events = 16;
        cfg.compaction_workers = workers;
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

        let mut total = 0usize;
        for round in 0..12i64 {
            let mut batch = Vec::new();
            for j in 0..24i64 {
                let idx = round * 24 + j;
                batch.push(make_event(
                    &format!("stream-{}", idx % 5),
                    Some(&format!("key-{idx}")),
                    1_700_000_000_000 + idx * 10,
                    1_700_000_000_050 + idx * 10,
                    &format!(
                        "coalesced-seal-round-{round}-row-{j}-padding-xxxxxxxxxxxxxxxxxxxxxxxx"
                    ),
                ));
            }
            store.append(&batch).unwrap();
            total += batch.len();
        }

        let sealed_ids = store.seal_wal().unwrap();
        assert!(
            sealed_ids.len() >= 10,
            "expected >= 10 rotated WALs sealed in one batch, got {}",
            sealed_ids.len()
        );
        let live = store.manifest().unwrap().live_segments().unwrap();
        assert_eq!(live.len(), sealed_ids.len());
        for seg in &live {
            assert_eq!(seg.level, SegmentLevel::L0);
            assert!(dir.path().join(&seg.rel_path).exists());
        }
        drop(store);

        let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
        let all = reopened.query(&Query::default()).unwrap();
        assert_eq!(all.len(), total);
        let replay = reopened
            .read_after(
                None,
                NonZeroUsize::new(total + 16).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(replay.len(), total);
        assert_eq!(reopened.health().unsealed_events, 0);
    }
}

struct CountingCodec {
    id: kernel::CodecId,
    name: &'static str,
    tag: u8,
    encodes: Arc<std::sync::atomic::AtomicUsize>,
    decodes: Arc<std::sync::atomic::AtomicUsize>,
}

impl kernel::Codec for CountingCodec {
    fn id(&self) -> kernel::CodecId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, kernel::CodecError> {
        self.encodes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if block.len() < 32 {
            return Err(kernel::CodecError::Unsuitable("too short"));
        }
        let mut out = Vec::with_capacity(block.len());
        out.push(self.tag);
        let mut idx = 0usize;
        while idx < block.len() {
            let b = block[idx];
            let mut run = 1usize;
            while idx + run < block.len() && block[idx + run] == b && run < 255 {
                run += 1;
            }
            if run >= 4 || b == 0xff {
                out.push(0xff);
                out.push(u8::try_from(run).unwrap());
                out.push(b);
            } else {
                for _ in 0..run {
                    out.push(b);
                }
            }
            idx += run;
        }
        Ok(out)
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, kernel::CodecError> {
        self.decodes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (&first, rest) = packed
            .split_first()
            .ok_or(kernel::CodecError::Damaged("empty"))?;
        if first != self.tag {
            return Err(kernel::CodecError::Damaged("tag mismatch"));
        }
        let mut out = Vec::with_capacity(raw_size);
        let mut at = 0usize;
        while at < rest.len() {
            if rest[at] == 0xff {
                if at + 2 >= rest.len() {
                    return Err(kernel::CodecError::Damaged("truncated rle"));
                }
                let count = usize::from(rest[at + 1]);
                let byte = rest[at + 2];
                for _ in 0..count {
                    out.push(byte);
                }
                at += 3;
            } else {
                out.push(rest[at]);
                at += 1;
            }
        }
        Ok(out)
    }
}

fn verify_all_live_segments(data_dir: &std::path::Path, store: &Store, codecs: &Arc<Codecs>) {
    let live = store.manifest().unwrap().live_segments().unwrap();
    assert!(!live.is_empty());
    for seg in &live {
        let abs = data_dir.join(&seg.rel_path);
        let (size, sha) = store::hash_file_path_streaming(&abs).unwrap();
        assert_eq!(size, seg.size_bytes);
        assert_eq!(sha, seg.sha256);
        let reader =
            SegmentReader::open_with_size(&abs, seg.size_bytes, Arc::clone(codecs)).unwrap();
        let mut decoded_events = 0u64;
        for meta in reader.all_blocks().unwrap() {
            let rows = reader.read_block(&meta).unwrap();
            assert_eq!(rows.len(), meta.event_count as usize);
            decoded_events += rows.len() as u64;
        }
        assert_eq!(decoded_events, seg.event_count);
    }
}

fn find_same_bucket_stream(target_bucket: u8) -> String {
    for candidate in 0..4_096usize {
        let name = format!("room-sib-{candidate}");
        let sid = StreamId {
            source: InstanceName::try_from("collector").unwrap(),
            stream: Stream::try_from(name.as_str()).unwrap(),
        };
        if stream_bucket(&sid) == target_bucket {
            return name;
        }
    }
    panic!("no same-bucket stream found");
}

fn assert_l3_queries_intact(store: &Store, parent_origin: Origin) {
    assert_eq!(
        store
            .query(&Query {
                text: Some("привет".to_owned()),
                ..Query::default()
            })
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        store
            .query(&Query {
                text: Some("sibling_wave_2_3".to_owned()),
                ..Query::default()
            })
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .query(&Query {
                sender: Some(555),
                ..Query::default()
            })
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        store
            .query(&Query {
                parent: Some(parent_origin),
                ..Query::default()
            })
            .unwrap()
            .len(),
        1
    );
}

fn seed_two_l2_segments_in_same_bucket(
    store: &Store,
    sibling_stream: &str,
    parent_origin: Origin,
) -> usize {
    let mut total_events = 0usize;
    for batch in 0..4i64 {
        let mut evs = Vec::new();
        for j in 0..8i64 {
            let at = 1_700_000_000_000 + batch * 10_000 + j * 100;
            let body = format!(
                "sender=555|text=alpha_wave_{batch}_{j} Привет 你好 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            );
            let mut ev = make_event(
                "room-a",
                Some(&format!("ka-{batch}-{j}")),
                at,
                at + 25,
                &body,
            );
            if batch == 0 && j == 0 {
                ev.parent = Some(parent_origin);
            }
            evs.push(ev);
        }
        total_events += evs.len();
        store.append(&evs).unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            while store.compact_step().unwrap() {}
        }
    }
    assert_eq!(
        store.manifest().unwrap().live_segments().unwrap()[0].level,
        SegmentLevel::L2
    );

    for batch in 0..4i64 {
        let mut evs = Vec::new();
        for j in 0..8i64 {
            let at = 1_700_000_500_000 + batch * 10_000 + j * 100;
            let body = format!(
                "sender=666|text=sibling_wave_{batch}_{j} bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            );
            evs.push(make_event(
                sibling_stream,
                Some(&format!("ks-{batch}-{j}")),
                at,
                at + 25,
                &body,
            ));
        }
        total_events += evs.len();
        store.append(&evs).unwrap();
        store.seal_wal().unwrap();
        if batch == 1 {
            assert!(store.compact_step().unwrap());
        } else if batch == 3 {
            assert!(store.compact_step().unwrap());
            assert!(store.compact_step().unwrap());
        }
    }
    assert_eq!(store.manifest().unwrap().live_segments().unwrap().len(), 2);
    total_events
}

type CountingCounters = (
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<std::sync::atomic::AtomicUsize>,
);

fn build_counting_codecs() -> (Arc<Codecs>, CountingCounters) {
    use std::sync::atomic::AtomicUsize;

    let enc_v1 = Arc::new(AtomicUsize::new(0));
    let dec_v1 = Arc::new(AtomicUsize::new(0));
    let enc_v2 = Arc::new(AtomicUsize::new(0));
    let dec_v2 = Arc::new(AtomicUsize::new(0));
    let mut codecs_mut = Codecs::default();
    codecs_mut
        .add(CountingCodec {
            id: kernel::CodecId(41),
            name: "count-v1",
            tag: 0xA1,
            encodes: Arc::clone(&enc_v1),
            decodes: Arc::clone(&dec_v1),
        })
        .unwrap();
    codecs_mut
        .add(CountingCodec {
            id: kernel::CodecId(42),
            name: "count-v2",
            tag: 0xA2,
            encodes: Arc::clone(&enc_v2),
            decodes: Arc::clone(&dec_v2),
        })
        .unwrap();
    (Arc::new(codecs_mut), (enc_v1, dec_v1, enc_v2, dec_v2))
}

#[test]
fn multilevel_l0_to_l3_uses_zero_decode_passthrough_and_falls_back_on_codec_upgrade() {
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let (codecs, (enc_v1, dec_v1, enc_v2, dec_v2)) = build_counting_codecs();
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(StructuredPostShape)];

    let mut cfg = compact_config(dir.path());
    cfg.block_events = 8;
    cfg.text_codec = "count-v1".to_owned();
    cfg.compaction_workers = 4;

    let store = Store::open(cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();
    let parent_origin = Origin {
        node: NodeId::from_public_key(b"parent-edge"),
        sequence: Sequence::FIRST,
    };
    let target_bucket = stream_bucket(&StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("room-a").unwrap(),
    });
    let sibling_stream = find_same_bucket_stream(target_bucket);

    let mut total_events =
        seed_two_l2_segments_in_same_bucket(&store, &sibling_stream, parent_origin);
    assert!(enc_v1.load(Ordering::Relaxed) > 0);
    enc_v1.store(0, Ordering::Relaxed);
    dec_v1.store(0, Ordering::Relaxed);

    assert!(store.compact_step().unwrap());
    let live_l3 = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(live_l3.len(), 1);
    assert_eq!(live_l3[0].level, SegmentLevel::L3);
    assert_eq!(dec_v1.load(Ordering::Relaxed), 0);
    assert_eq!(enc_v1.load(Ordering::Relaxed), 0);
    verify_all_live_segments(dir.path(), &store, &codecs);
    assert_l3_queries_intact(&store, parent_origin);
    drop(store);

    let mut cfg_v2 = cfg;
    cfg_v2.text_codec = "count-v2".to_owned();
    let store_v2 = Store::open(cfg_v2, Arc::clone(&codecs), shapes).unwrap();
    for counter in [&enc_v1, &dec_v1, &enc_v2, &dec_v2] {
        counter.store(0, Ordering::Relaxed);
    }
    for batch in 0..8i64 {
        let at = 1_700_002_000_000 + batch * 100;
        let body = format!(
            "sender=777|text=upgrade_wave_{batch} cccccccccccccccccccccccccccccccccccccccc"
        );
        store_v2
            .append(&[make_event("room-a", Some("ka-0-0"), at, at + 50, &body)])
            .unwrap();
        total_events += 1;
        store_v2.seal_wal().unwrap();
        if batch % 2 == 1 {
            while store_v2.compact_step().unwrap() {}
        }
    }
    assert!(dec_v1.load(Ordering::Relaxed) > 0);
    assert!(enc_v2.load(Ordering::Relaxed) > 0);
    verify_all_live_segments(dir.path(), &store_v2, &codecs);

    let all_after = store_v2
        .read_after(
            None,
            NonZeroUsize::new(total_events + 32).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all_after.len(), total_events);
    let room_a = StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("room-a").unwrap(),
    };
    let edited_key = Key::try_from("ka-0-0").unwrap();
    assert_eq!(store_v2.find(&room_a, &edited_key).unwrap().len(), 9);
    let newest = store_v2
        .newest_of(&room_a, &HashSet::from([edited_key.clone()]))
        .unwrap();
    assert!(
        std::str::from_utf8(newest[&edited_key].event.payload.as_ref())
            .unwrap()
            .contains("upgrade_wave_7")
    );
}

#[test]
fn compaction_failure_cleans_up_temp_and_preserves_manifest_on_passthrough_bit_rot() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = codecs_with_chat();
    let mut cfg = compact_config(dir.path());
    cfg.block_events = 8;
    cfg.compaction_workers = 4;
    let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();

    for wave in 0..2i64 {
        for batch in 0..4i64 {
            let mut evs = Vec::new();
            for j in 0..8i64 {
                let at = 1_700_000_000_000 + (wave * 100 + batch) * 1_000 + j * 10;
                evs.push(make_event(
                    "room-rot",
                    Some(&format!("k-{wave}-{batch}-{j}")),
                    at,
                    at + 10,
                    "repetitive text payload for bitrot compaction cleanup test",
                ));
            }
            store.append(&evs).unwrap();
            store.seal_wal().unwrap();
            if batch == 1 {
                assert!(store.compact_step().unwrap());
            } else if batch == 3 {
                assert!(store.compact_step().unwrap());
                assert!(store.compact_step().unwrap());
            }
        }
    }

    let l2_segs = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(l2_segs.len(), 2);
    assert!(l2_segs.iter().all(|s| s.level == SegmentLevel::L2));

    let victim_path = dir.path().join(&l2_segs[0].rel_path);
    let mut raw = fs::read(&victim_path).unwrap();
    raw[8 + 220] ^= 0xff;
    fs::write(&victim_path, raw).unwrap();

    let err = store.compact_step().unwrap_err();
    assert!(matches!(
        err,
        StoreError::Segment(SegmentError::Corrupt { .. })
    ));

    let still_live = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(still_live.len(), 2);
    let l3_dir = dir.path().join("blocks/L3");
    if l3_dir.exists() {
        for sub in fs::read_dir(&l3_dir).unwrap() {
            let sub_path = sub.unwrap().path();
            if sub_path.is_dir() {
                assert_eq!(fs::read_dir(&sub_path).unwrap().count(), 0);
            }
        }
    }
}

struct DualModeCountingChat2 {
    compact_encodes: Arc<std::sync::atomic::AtomicUsize>,
    fast_encodes: Arc<std::sync::atomic::AtomicUsize>,
    decodes: Arc<std::sync::atomic::AtomicUsize>,
}

impl kernel::Codec for DualModeCountingChat2 {
    fn id(&self) -> kernel::CodecId {
        kernel::CodecId(5)
    }

    fn name(&self) -> &'static str {
        "chat-2"
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, kernel::CodecError> {
        self.compact_encodes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut packed = zstd::bulk::compress(block, 3).unwrap();
        packed.insert(0, 0x01);
        Ok(packed)
    }

    fn encode_fast(&self, block: &[u8]) -> Result<Vec<u8>, kernel::CodecError> {
        self.fast_encodes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut packed = zstd::bulk::compress(block, 1).unwrap();
        packed.insert(0, 0x02);
        Ok(packed)
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, kernel::CodecError> {
        self.decodes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (_, body) = packed
            .split_first()
            .ok_or(kernel::CodecError::Damaged("empty counting block"))?;
        zstd::bulk::decompress(body, raw_size).map_err(|_| kernel::CodecError::Damaged("zstd"))
    }
}

fn seed_two_extra_l2_segments_for_stream(store: &Store, stream: &str) -> usize {
    let mut added = 0usize;
    for wave in 0..2i64 {
        for batch in 0..4i64 {
            let mut evs = Vec::new();
            for j in 0..8i64 {
                let at = 1_700_002_000_000 + (wave * 10 + batch) * 10_000 + j * 100;
                let body = format!(
                    "sender=888|text=third_wave_{wave}_{batch}_{j} dddddddddddddddddddddddddddddddd"
                );
                evs.push(make_event(
                    stream,
                    Some(&format!("kt-{wave}-{batch}-{j}")),
                    at,
                    at + 25,
                    &body,
                ));
            }
            added += evs.len();
            store.append(&evs).unwrap();
            store.seal_wal().unwrap();
            if batch == 1 {
                assert!(store.compact_step().unwrap());
            } else if batch == 3 {
                assert!(store.compact_step().unwrap());
                assert!(store.compact_step().unwrap());
            }
        }
    }
    added
}

fn segment_block_count(
    data_dir: &std::path::Path,
    seg: &store::SegmentMeta,
    codecs: &Arc<Codecs>,
) -> usize {
    SegmentReader::open_with_size(
        &data_dir.join(&seg.rel_path),
        seg.size_bytes,
        Arc::clone(codecs),
    )
    .unwrap()
    .all_blocks()
    .unwrap()
    .len()
}

fn find_distinct_same_bucket_stream(target_bucket: u8, exclude: &str) -> String {
    (0..8_192usize)
        .map(|candidate| format!("room-third-{candidate}"))
        .find(|name| {
            name != exclude
                && stream_bucket(&StreamId {
                    source: InstanceName::try_from("collector").unwrap(),
                    stream: Stream::try_from(name.as_str()).unwrap(),
                }) == target_bucket
        })
        .unwrap()
}

fn count_level_blocks(
    data_dir: &std::path::Path,
    live: &[store::SegmentMeta],
    level: SegmentLevel,
    codecs: &Arc<Codecs>,
) -> (usize, usize) {
    let matching: Vec<_> = live.iter().filter(|seg| seg.level == level).collect();
    let blocks = matching
        .iter()
        .map(|seg| segment_block_count(data_dir, seg, codecs))
        .sum();
    (matching.len(), blocks)
}

#[test]
fn l2_uses_encode_fast_and_l2_to_l3_upgrades_chat2_while_l3_passes_through() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let compact_encodes = Arc::new(AtomicUsize::new(0));
    let fast_encodes = Arc::new(AtomicUsize::new(0));
    let decodes = Arc::new(AtomicUsize::new(0));

    let mut codecs_mut = Codecs::default();
    codecs_mut
        .add(DualModeCountingChat2 {
            compact_encodes: Arc::clone(&compact_encodes),
            fast_encodes: Arc::clone(&fast_encodes),
            decodes: Arc::clone(&decodes),
        })
        .unwrap();
    let codecs = Arc::new(codecs_mut);
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(StructuredPostShape)];

    let mut cfg = compact_config(dir.path());
    cfg.block_events = 8;
    cfg.text_codec = "chat-2".to_owned();
    cfg.compaction_workers = 4;

    let store = Store::open(cfg, Arc::clone(&codecs), shapes).unwrap();
    let parent_origin = Origin {
        node: NodeId::from_public_key(b"c1-upgrade-parent"),
        sequence: Sequence::FIRST,
    };
    let target_bucket = stream_bucket(&StreamId {
        source: InstanceName::try_from("collector").unwrap(),
        stream: Stream::try_from("room-a").unwrap(),
    });
    let sibling_stream = find_same_bucket_stream(target_bucket);

    let mut total_events =
        seed_two_l2_segments_in_same_bucket(&store, &sibling_stream, parent_origin);
    assert!(fast_encodes.load(Ordering::Relaxed) > 0);
    assert_eq!(compact_encodes.load(Ordering::Relaxed), 0);

    fast_encodes.store(0, Ordering::Relaxed);
    compact_encodes.store(0, Ordering::Relaxed);
    decodes.store(0, Ordering::Relaxed);

    assert!(store.compact_step().unwrap());
    let live_l3 = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(live_l3.len(), 1);
    assert_eq!(live_l3[0].level, SegmentLevel::L3);
    assert_eq!(fast_encodes.load(Ordering::Relaxed), 0);
    assert!(compact_encodes.load(Ordering::Relaxed) > 0);
    assert!(decodes.load(Ordering::Relaxed) > 0);
    let initial_l3_blocks = segment_block_count(dir.path(), &live_l3[0], &codecs);
    assert_eq!(initial_l3_blocks, 8);
    verify_all_live_segments(dir.path(), &store, &codecs);
    assert_l3_queries_intact(&store, parent_origin);

    let third_stream = find_distinct_same_bucket_stream(target_bucket, &sibling_stream);
    total_events += seed_two_extra_l2_segments_for_stream(&store, &third_stream);

    let before_second_l3 = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(
        count_level_blocks(dir.path(), &before_second_l3, SegmentLevel::L3, &codecs).0,
        1
    );
    let (l2_count, new_l2_blocks) =
        count_level_blocks(dir.path(), &before_second_l3, SegmentLevel::L2, &codecs);
    assert_eq!(l2_count, 2);
    assert_eq!(new_l2_blocks, 8);

    fast_encodes.store(0, Ordering::Relaxed);
    compact_encodes.store(0, Ordering::Relaxed);
    decodes.store(0, Ordering::Relaxed);

    assert!(store.compact_step().unwrap());
    let final_live = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(final_live.len(), 1);
    assert_eq!(final_live[0].level, SegmentLevel::L3);
    let final_l3_blocks = segment_block_count(dir.path(), &final_live[0], &codecs);
    assert_eq!(final_l3_blocks, initial_l3_blocks + new_l2_blocks);
    assert_eq!(fast_encodes.load(Ordering::Relaxed), 0);
    assert_eq!(decodes.load(Ordering::Relaxed), new_l2_blocks);
    assert_eq!(compact_encodes.load(Ordering::Relaxed), new_l2_blocks);
    assert!(decodes.load(Ordering::Relaxed) < final_l3_blocks);

    verify_all_live_segments(dir.path(), &store, &codecs);
    assert_l3_queries_intact(&store, parent_origin);
    assert_eq!(
        store
            .query(&Query {
                text: Some("third_wave_1_3_7".to_owned()),
                ..Query::default()
            })
            .unwrap()
            .len(),
        1
    );

    let all = store
        .read_after(
            None,
            NonZeroUsize::new(total_events + 16).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all.len(), total_events);
}

mod embedded_ergonomics {
    use std::num::NonZeroUsize;

    use store::{
        DedupKey, Event, InstanceName, Key, Kind, NodeId, Origin, Query, Sequence, Store, Stream,
        StreamId, Timestamp,
    };

    #[test]
    fn embedded_quickstart_uses_only_store_imports_and_inherent_methods() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_default(dir.path()).unwrap();
        assert_eq!(store.last().unwrap(), None);

        let origin = Origin {
            node: NodeId::from_public_key(b"embedded-node"),
            sequence: Sequence::FIRST,
        };
        let dedup = DedupKey::of(b"embedded-dedup");
        let first_event = Event::new(
            InstanceName::try_from("app").unwrap(),
            Stream::try_from("chat-1").unwrap(),
            Kind::try_from("message").unwrap(),
            br#"{"body":"hello enola"}"#.as_slice(),
        )
        .with_key(Key::try_from("msg-1").unwrap())
        .with_at(Timestamp::from_millis(1_700_000_000_000))
        .with_origin(origin)
        .with_dedup_key(dedup)
        .with_version(2);
        let child_event = Event::new(
            InstanceName::try_from("app").unwrap(),
            Stream::try_from("chat-1").unwrap(),
            Kind::try_from("reply").unwrap(),
            br#"{"body":"hello reply"}"#.as_slice(),
        )
        .with_at(Timestamp::from_millis(1_700_000_001_000))
        .with_parent(origin);

        let first_seq = store.append(&[first_event, child_event]).unwrap();
        assert_eq!(first_seq, Sequence::FIRST);
        assert_eq!(store.last().unwrap(), Some(Sequence::FIRST.plus(1)));

        let hits = store
            .query(&Query {
                text: Some("hello enola".to_owned()),
                limit: 10,
                ..Query::default()
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].event.version, 2);
        assert_eq!(hits[0].event.dedup_key, Some(dedup));

        let sid = StreamId {
            source: InstanceName::try_from("app").unwrap(),
            stream: Stream::try_from("chat-1").unwrap(),
        };
        let found = store.find(&sid, &Key::try_from("msg-1").unwrap()).unwrap();
        assert_eq!(found.len(), 1);

        let latest = store
            .latest(&sid, None, NonZeroUsize::new(1).unwrap())
            .unwrap();
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].event.parent, Some(origin));

        let streams = store.streams().unwrap();
        assert_eq!(streams, vec![sid]);
    }
}
