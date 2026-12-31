use std::num::NonZeroUsize;

use kernel::{
    Cursor, Event, Extracted, InstanceName, JournalReader, JournalWriter, Key, Kind, Query,
    ReplayOrder, StoredEvent, Stream, Timestamp,
};

use crate::index::stream_bucket_parts;
use crate::segment::LabelFilter;
use crate::wal::{FRAME_BATCH_META_BYTES, MAX_FRAME_BYTES, pre_encode_events};

use super::catalog::{LiveCatalog, SegmentEntry};
use super::compact::{resolve_compaction_workers, split_worker_budget};
use super::query::{IngestedWindowProbes, QueryPlan, SELECTIVE_BYPASS_MAX};
use super::write::MAX_GROUP_COMMIT_BYTES;
use super::*;

#[test]
fn compaction_worker_resolution_and_flat_budget_invariants() {
    let auto = resolve_compaction_workers(0);
    assert!((1..=64).contains(&auto));
    assert_eq!(resolve_compaction_workers(1), 1);
    assert_eq!(resolve_compaction_workers(4), 4);
    assert_eq!(resolve_compaction_workers(256), 128);

    for budget in [0usize, 1, 2, 3, 4, 8, 16, 32, 64] {
        for jobs in [0usize, 1, 2, 3, 4, 7, 8, 16, 64] {
            let (outer, inner) = split_worker_budget(budget, jobs);
            let eff_budget = budget.max(1);
            assert!(outer >= 1);
            assert!(inner >= 1);
            assert!(outer * inner <= eff_budget);
            if jobs >= eff_budget {
                assert_eq!(inner, 1);
            }
        }
    }
}

#[test]
fn hot_state_from_recovered_wal_chunks_splits_gapped_and_large_runs() {
    let mk_ev = |id: u64| Event {
        source: InstanceName::try_from("src").unwrap(),
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from("room").unwrap(),
        key: None,
        at: Timestamp::from_millis(i64::try_from(id).unwrap()),
        ingested_at: Timestamp::from_millis(i64::try_from(id).unwrap()),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: kernel::Payload::from(format!("ev-{id}").into_bytes()),
    };
    let c1 = WalChunk::from_arc(
        Sequence::new(NonZeroU64::new(1).unwrap()),
        Arc::new(vec![mk_ev(1), mk_ev(2), mk_ev(3)]),
    );
    let c2 = WalChunk::from_arc(
        Sequence::new(NonZeroU64::new(10).unwrap()),
        Arc::new(vec![mk_ev(10), mk_ev(11)]),
    );
    let c3 = WalChunk::from_arc(
        Sequence::new(NonZeroU64::new(25).unwrap()),
        Arc::new(vec![mk_ev(25)]),
    );
    let hot = HotState::from_recovered_wal_chunks(vec![(
        1,
        PathBuf::from("00000000000000000001.elog"),
        vec![c1, c2, c3],
        6,
    )]);
    assert_eq!(hot.total_events, 6);
    assert_eq!(hot.pages.len(), 3);
    assert_eq!(hot.pages[0].first_seq.get(), 1);
    assert_eq!(hot.pages[0].len(), 3);
    assert_eq!(hot.pages[1].first_seq.get(), 10);
    assert_eq!(hot.pages[1].len(), 2);
    assert_eq!(hot.pages[2].first_seq.get(), 25);
    assert_eq!(hot.pages[2].len(), 1);
}

#[test]
fn leader_drain_admits_single_waiter_exceeding_max_group_commit_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());

    let mk_ev = |at: i64, payload: Vec<u8>| Event {
        source: InstanceName::try_from("src").unwrap(),
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from("big").unwrap(),
        key: None,
        at: Timestamp::from_millis(at),
        ingested_at: Timestamp::from_millis(at),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: kernel::Payload::from(payload),
    };

    let oversized_batch: Vec<Event> = (0..5i64)
        .map(|i| {
            mk_ev(
                1_000 + i,
                vec![u8::try_from(i + 1).unwrap(); kernel::MAX_PAYLOAD_BYTES],
            )
        })
        .collect();
    let pre = pre_encode_events(&oversized_batch).unwrap();
    assert!(pre.bytes.len() > MAX_GROUP_COMMIT_BYTES);
    assert!(pre.bytes.len() <= MAX_FRAME_BYTES - FRAME_BATCH_META_BYTES);

    let local = store.inner.local().unwrap();
    let wal_guard = local.write.wal.lock();

    let s1 = Arc::clone(&store);
    let leader_event = vec![mk_ev(100, b"leader".to_vec())];
    let h_leader = std::thread::spawn(move || s1.append_shared(Arc::new(leader_event)));
    while !local.write.group_commit.lock().leader_active {
        std::thread::yield_now();
    }

    let s2 = Arc::clone(&store);
    let h_oversized = std::thread::spawn(move || s2.append_shared(Arc::new(oversized_batch)));
    while local.write.group_commit.lock().queued_waiters() == 0 {
        std::thread::yield_now();
    }

    let s3 = Arc::clone(&store);
    let tail_event = vec![mk_ev(2_000, b"tail".to_vec())];
    let h_tail = std::thread::spawn(move || s3.append_shared(Arc::new(tail_event)));
    while local.write.group_commit.lock().queued_waiters() < 2 {
        std::thread::yield_now();
    }

    drop(wal_guard);

    let seq_leader = h_leader.join().unwrap().unwrap();
    let seq_oversized = h_oversized.join().unwrap().unwrap();
    let seq_tail = h_tail.join().unwrap().unwrap();
    assert_eq!(seq_leader.get(), 1);
    assert_eq!(seq_oversized.get(), 2);
    assert_eq!(seq_tail.get(), 7);
    drop(store);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    let rows = reopened
        .read_after(
            None,
            NonZeroUsize::new(16).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[0].event.payload.as_ref(), b"leader");
    for i in 0..5usize {
        assert_eq!(
            rows[1 + i].event.payload.as_ref().len(),
            kernel::MAX_PAYLOAD_BYTES
        );
        assert_eq!(
            rows[1 + i].event.payload.as_ref()[0],
            u8::try_from(i + 1).unwrap()
        );
    }
    assert_eq!(rows[6].event.payload.as_ref(), b"tail");
}

struct EngineTestShape;

impl Shape for EngineTestShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("post", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let Some(rest) = text.strip_prefix("s=") else {
            return;
        };
        let Some(sep) = rest.find("|t=") else {
            return;
        };
        if let Ok(sender) = rest[..sep].parse::<i64>() {
            out.sender = Some(sender);
        }
        let start = "s=".len() + sep + "|t=".len();
        if start < payload.len() {
            out.text_spans.push(start..payload.len());
        }
    }
}

fn mk_store_event(
    source: &str,
    stream: &str,
    kind: &str,
    key: Option<&str>,
    at_ms: i64,
    parent: Option<kernel::Origin>,
    payload: &str,
) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms),
        origin: None,
        parent,
        dedup_key: None,
        payload: kernel::Payload::from(payload.as_bytes().to_vec()),
    }
}

fn select_store_segments(
    store: &Store,
    query: &Query,
) -> (Vec<Arc<SegmentEntry>>, Vec<Arc<SegmentEntry>>) {
    let mut local = Vec::new();
    let mut remote = Vec::new();
    store
        .inner
        .read
        .catalog
        .load()
        .select_segments(
            query,
            &QueryPlan::build(query),
            Some(&store.inner.local().unwrap().manifest),
            &mut local,
            &mut remote,
        )
        .unwrap();
    (local, remote)
}

fn collect_catalog_ids(catalog: &LiveCatalog) -> Vec<SegmentId> {
    let mut ids = Vec::new();
    catalog.for_each_segment(|entry| {
        ids.push(entry.meta.seg_id);
        true
    });
    let raw_len = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), raw_len, "catalog contains duplicate segment ids");
    ids
}

fn assert_catalog_matches_manifest(store: &Store, sample_queries: &[Query]) {
    let live_cat = store.inner.read.catalog.load();
    let raw = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments_with_filters()
        .unwrap();
    let rebuilt_items: Vec<(SegmentMeta, Option<SegmentFilter>)> = raw
        .into_iter()
        .map(|(meta, blob)| {
            let filter = if blob.is_empty() {
                None
            } else {
                SegmentFilter::decode(&blob)
            };
            (meta, filter)
        })
        .collect();
    let fresh_leases = LeaseTable::new();
    let rebuilt = LiveCatalog::from_hydrated_items(rebuilt_items, Some(&fresh_leases));

    assert_eq!(live_cat.total_segments(), rebuilt.total_segments());
    assert_eq!(live_cat.hot.total_segments, rebuilt.hot.total_segments);
    assert_eq!(live_cat.cold.total_segments, rebuilt.cold.total_segments);
    assert_eq!(
        collect_catalog_ids(&live_cat),
        collect_catalog_ids(&rebuilt)
    );

    for query in sample_queries {
        let plan = QueryPlan::build(query);
        let mut a_local = Vec::new();
        let mut a_remote = Vec::new();
        let mut b_local = Vec::new();
        let mut b_remote = Vec::new();
        live_cat
            .select_segments(
                query,
                &plan,
                Some(&store.inner.local().unwrap().manifest),
                &mut a_local,
                &mut a_remote,
            )
            .unwrap();
        rebuilt
            .select_segments(
                query,
                &plan,
                Some(&store.inner.local().unwrap().manifest),
                &mut b_local,
                &mut b_remote,
            )
            .unwrap();
        let mut a_ids: Vec<SegmentId> = a_local
            .iter()
            .chain(a_remote.iter())
            .map(|e| e.meta.seg_id)
            .collect();
        let mut b_ids: Vec<SegmentId> = b_local
            .iter()
            .chain(b_remote.iter())
            .map(|e| e.meta.seg_id)
            .collect();
        a_ids.sort_unstable();
        b_ids.sort_unstable();
        assert_eq!(a_ids, b_ids);
    }
}

#[test]
fn expanded_reader_cache_holds_over_512_segments_without_thrashing() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 1;
    cfg.reader_cache_entries = 1_024;
    cfg.block_cache_entries = 2_048;
    cfg.posting_page_cache_entries = 256;
    cfg.ingested_page_cache_entries = 128;
    cfg.key_filter_cache_entries = 64;
    let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();
    assert_eq!(store.inner.read.readers.capacity(), 1_024);
    assert_eq!(store.inner.read.readers.shard_count(), 128);
    assert_eq!(store.inner.read.blocks.capacity(), 2_048);
    assert_eq!(store.inner.read.posting_pages.capacity(), 256);
    assert_eq!(store.inner.read.ingested_pages.capacity(), 128);
    assert_eq!(store.inner.read.key_filters.capacity(), 64);

    for i in 0..560i64 {
        let ev = mk_store_event("src", "room", "post", None, 1_000 + i, None, "payload");
        store.append(&[ev]).unwrap();
    }
    let sealed = store.seal_wal().unwrap();
    assert_eq!(sealed.len(), 560);

    let catalog = store.inner.read.catalog.load();
    let mut metas = Vec::with_capacity(560);
    catalog.for_each_segment(|entry| {
        metas.push(entry.meta.clone());
        true
    });
    for meta in &metas {
        let _ = store.inner.open_segment(meta).unwrap();
    }
    let resident = metas
        .iter()
        .filter(|m| {
            store
                .inner
                .read
                .readers
                .get(m.seg_id, hash_seg_id(m.seg_id))
                .is_some()
        })
        .count();
    assert!(
        resident > 512,
        "expected expanded reader cache to hold > 512 segments without thrashing, got {resident}/560"
    );

    let dir_zero = tempfile::tempdir().unwrap();
    let mut cfg_zero = StoreConfig::new(dir_zero.path());
    cfg_zero.reader_cache_entries = 0;
    cfg_zero.block_cache_entries = 0;
    let store_zero = Store::open(cfg_zero, codecs, Vec::new()).unwrap();
    assert_eq!(store_zero.inner.read.readers.capacity(), 0);
    assert_eq!(store_zero.inner.read.blocks.capacity(), 0);
    store_zero
        .append(&[mk_store_event("src", "r", "post", None, 1, None, "hi")])
        .unwrap();
    let segs = store_zero.seal_wal().unwrap();
    assert_eq!(segs.len(), 1);
    let live_meta = store_zero
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap()
        .pop()
        .unwrap();
    let _ = store_zero.inner.open_segment(&live_meta).unwrap();
    assert!(
        store_zero
            .inner
            .read
            .readers
            .get(live_meta.seg_id, hash_seg_id(live_meta.seg_id))
            .is_none()
    );
}

#[test]
fn live_catalog_prunes_kind_and_source_precisely_with_zero_false_negatives() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let mut at = 1_000i64;
    for s in 0..5 {
        for k in 0..5 {
            let src = format!("src-{s}");
            let kind = format!("kind-{k}");
            let ev = mk_store_event(&src, &format!("room-{s}-{k}"), &kind, None, at, None, "x");
            at += 10;
            store.append(&[ev]).unwrap();
            let _ = store.seal_wal().unwrap();
        }
    }
    let mixed = vec![
        mk_store_event("src-2", "mixed", "kind-3", None, at, None, "m1"),
        mk_store_event("src-4", "mixed", "kind-0", None, at + 1, None, "m2"),
    ];
    store.append(&mixed).unwrap();
    let _ = store.seal_wal().unwrap();

    let catalog = store.inner.read.catalog.load();
    assert_eq!(catalog.total_segments(), 26);

    let exact_q = Query {
        source: Some(InstanceName::try_from("src-2").unwrap()),
        kind: Some(Kind::try_from("kind-3").unwrap()),
        ..Query::default()
    };
    let (hits, remote) = select_store_segments(&store, &exact_q);
    assert_eq!(hits.len(), 2);
    assert!(remote.is_empty());
    assert_eq!(store.query(&exact_q).unwrap().len(), 2);

    let kind_only = Query {
        kind: Some(Kind::try_from("kind-4").unwrap()),
        ..Query::default()
    };
    let (hits, _) = select_store_segments(&store, &kind_only);
    assert_eq!(hits.len(), 5);
    assert_eq!(store.query(&kind_only).unwrap().len(), 5);

    let src_only = Query {
        source: Some(InstanceName::try_from("src-1").unwrap()),
        ..Query::default()
    };
    let (hits, _) = select_store_segments(&store, &src_only);
    assert_eq!(hits.len(), 5);
    assert_eq!(store.query(&src_only).unwrap().len(), 5);

    let absent_q = Query {
        kind: Some(Kind::try_from("does-not-exist").unwrap()),
        ..Query::default()
    };
    let (hits, _) = select_store_segments(&store, &absent_q);
    assert!(hits.is_empty());

    store.compact_all().unwrap();
    for s in 0..5 {
        for k in 0..5 {
            let q = Query {
                source: Some(InstanceName::try_from(format!("src-{s}")).unwrap()),
                kind: Some(Kind::try_from(format!("kind-{k}")).unwrap()),
                ..Query::default()
            };
            let expected = usize::from((s == 2 && k == 3) || (s == 4 && k == 0)) + 1;
            assert_eq!(store.query(&q).unwrap().len(), expected);
        }
    }
}

fn strip_manifest_segment_filters(
    manifest_path: &Path,
    legacy_seg: SegmentId,
    nofilter_seg: SegmentId,
) {
    let mut legacy_filter = {
        let db = ManifestDb::open(manifest_path, PartitionSpec::default(), 1).unwrap();
        let blobs = db.filter_blobs_for(&[legacy_seg]).unwrap();
        SegmentFilter::decode(blobs.get(&legacy_seg).unwrap()).unwrap()
    };
    let conn = rusqlite::Connection::open(manifest_path).unwrap();
    legacy_filter.kinds = LabelFilter::Unknown;
    legacy_filter.sources = LabelFilter::Unknown;
    legacy_filter.streams = LabelFilter::Unknown;
    legacy_filter.has_short_text = false;
    legacy_filter.ascii_chars = [0, 0];
    legacy_filter.key_range = crate::segment::SegmentKeyRange::Unknown;
    let stripped = legacy_filter.encode();
    assert_eq!(stripped[0] & 0xc0, 0);
    conn.execute(
        "INSERT OR REPLACE INTO segment_filters (seg_id, filter_blob) VALUES (?1, ?2)",
        rusqlite::params![legacy_seg.0.cast_signed(), stripped],
    )
    .unwrap();
    conn.execute(
        "DELETE FROM segment_filters WHERE seg_id = ?1",
        rusqlite::params![nofilter_seg.0.cast_signed()],
    )
    .unwrap();
}

fn build_fuse_store_events(count: u64) -> Vec<Event> {
    let mut events = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for i in 0..count {
        let sender = i64::try_from(20_000 + i).unwrap();
        let parent = kernel::Origin {
            node: NodeId::from_public_key(b"fuse-parent"),
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
        };
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let body = format!("s={sender}|t=fuse{a}{b}idx{i:04}q");
        events.push(mk_store_event(
            "src-fuse",
            "s-fuse",
            "post",
            None,
            1_000 + i64::try_from(i).unwrap(),
            Some(parent),
            &body,
        ));
    }
    events
}

#[test]
fn fuse8_and_legacy_bloom_segments_coexist_and_prune_accurately() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 64;
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();

    store.append(&build_fuse_store_events(600)).unwrap();
    let fuse_seg = store.seal_wal().unwrap()[0];

    let cat = store.inner.read.catalog.load();
    assert_eq!(cat.hot.slabs.len(), 1);
    let slab = &cat.hot.slabs[0];
    assert!(slab.fts_planes.is_none());
    assert!(slab.sender_planes.is_none());
    assert!(slab.parent_planes.is_none());
    assert_ne!(slab.fts_fuse_mask, 0);
    assert_ne!(slab.sender_fuse_mask, 0);
    assert_ne!(slab.parent_fuse_mask, 0);

    let legacy_parent = kernel::Origin {
        node: NodeId::from_public_key(b"legacy-parent"),
        sequence: Sequence::new(NonZeroU64::new(77).unwrap()),
    };
    store
        .append(&[mk_store_event(
            "src-legacy",
            "s-legacy",
            "post",
            None,
            5_000,
            Some(legacy_parent),
            "s=77777|t=legacybloomtoken",
        )])
        .unwrap();
    let legacy_seg = store.seal_wal().unwrap()[0];

    let nofilter_parent = kernel::Origin {
        node: NodeId::from_public_key(b"nofilter-parent"),
        sequence: Sequence::new(NonZeroU64::new(88).unwrap()),
    };
    store
        .append(&[mk_store_event(
            "src-nofilter",
            "s-nofilter",
            "post",
            None,
            6_000,
            Some(nofilter_parent),
            "s=88888|t=nofiltertoken",
        )])
        .unwrap();
    let nofilter_seg = store.seal_wal().unwrap()[0];
    drop(store);

    strip_manifest_segment_filters(&dir.path().join("manifest.db"), legacy_seg, nofilter_seg);

    let reopened = Store::open(cfg, codecs, shapes).unwrap();
    let q_fuse = Query {
        text: Some("fuseaaidx0000q".to_owned()),
        sender: Some(20_000),
        ..Query::default()
    };
    let (hits, _) = select_store_segments(&reopened, &q_fuse);
    assert!(hits.iter().any(|e| e.meta.seg_id == fuse_seg));
    assert_eq!(reopened.query(&q_fuse).unwrap().len(), 1);

    let q_legacy = Query {
        text: Some("legacybloomtoken".to_owned()),
        sender: Some(77_777),
        parent: Some(legacy_parent),
        ..Query::default()
    };
    assert_eq!(reopened.query(&q_legacy).unwrap().len(), 1);

    let q_nofilter = Query {
        text: Some("nofiltertoken".to_owned()),
        sender: Some(88_888),
        parent: Some(nofilter_parent),
        ..Query::default()
    };
    assert_eq!(reopened.query(&q_nofilter).unwrap().len(), 1);

    let q_absent = Query {
        text: Some("zzabsentxyznope".to_owned()),
        ..Query::default()
    };
    let (hits, _) = select_store_segments(&reopened, &q_absent);
    assert!(!hits.iter().any(|e| e.meta.seg_id == fuse_seg));
    assert!(reopened.query(&q_absent).unwrap().is_empty());
}

fn verify_fenced_batch_seal_rollback(store: &Store, data_dir: &Path, sample_queries: &[Query]) {
    let before_fenced_ids = collect_catalog_ids(&store.inner.read.catalog.load());
    store.inner.local().unwrap().manifest.set_epoch(2).unwrap();
    for i in 0..3i64 {
        store
            .append(&[mk_store_event(
                "edge-a",
                "room-0",
                "post",
                None,
                9_000 + i,
                None,
                "fenced wal rollback batch padding 0123456789abcdefghijklmnopqrstuvwxyz",
            )])
            .unwrap();
    }
    let seal_err = store.seal_wal().unwrap_err();
    assert!(matches!(
        seal_err,
        StoreError::Manifest(ManifestError::FencedEpoch {
            writer: 1,
            actual: 2
        })
    ));
    assert_eq!(
        collect_catalog_ids(&store.inner.read.catalog.load()),
        before_fenced_ids
    );
    assert!(store.health().unsealed_events >= 3);
    let l0_files: Vec<_> = fs::read_dir(data_dir.join("blocks/L0"))
        .unwrap()
        .flatten()
        .collect();
    assert!(l0_files.is_empty());

    store.set_writer_epoch(2);
    assert!(!store.seal_wal().unwrap().is_empty());
    assert_catalog_matches_manifest(store, sample_queries);
}

fn verify_l2_to_l3_cow_sharing(store: &Store, sample_queries: &[Query]) {
    let target_bucket = stream_bucket_parts("edge-a", "room-0");
    let mut saw_l2_to_l3 = false;
    loop {
        let before_cat = store.inner.read.catalog.load_full();
        let l2_ready = store
            .inner
            .local()
            .unwrap()
            .manifest
            .live_segments()
            .unwrap()
            .iter()
            .filter(|s| s.level == SegmentLevel::L2 && s.bucket == Some(target_bucket))
            .count();
        let did_step = store.compact_step().unwrap();
        if !did_step {
            break;
        }
        let after_cat = store.inner.read.catalog.load_full();
        if l2_ready
            >= store
                .inner
                .local()
                .unwrap()
                .config
                .l2_bucket_compaction_trigger
        {
            assert!(Arc::ptr_eq(&before_cat.hot, &after_cat.hot));
            let mut untouched_shared = 0usize;
            for b in 0..256usize {
                if Arc::ptr_eq(&before_cat.cold.buckets[b], &after_cat.cold.buckets[b]) {
                    untouched_shared += 1;
                }
            }
            assert!(untouched_shared >= 254);
            saw_l2_to_l3 = true;
        }
        assert_catalog_matches_manifest(store, sample_queries);
    }
    assert!(saw_l2_to_l3);
}

#[test]
fn incremental_live_catalog_matches_manifest_rebuild_across_seals_compactions_eviction_and_reopen()
{
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 256;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

    let sample_queries = vec![
        Query {
            kind: Some(Kind::try_from("post").unwrap()),
            ..Query::default()
        },
        Query {
            source: Some(InstanceName::try_from("edge-b").unwrap()),
            ..Query::default()
        },
        Query {
            text: Some("batch".to_owned()),
            ..Query::default()
        },
    ];

    for round in 0..16i64 {
        let cold_before = Arc::clone(&store.inner.read.catalog.load().cold);
        for w in 0..2i64 {
            let src = if (round + w) % 2 == 0 {
                "edge-a"
            } else {
                "edge-b"
            };
            let ev = mk_store_event(
                src,
                &format!("room-{}", (round + w) % 2),
                if w == 0 { "post" } else { "reply" },
                Some(&format!("k-{round}-{w}")),
                1_000 + round * 100 + w,
                None,
                &format!("batch payload padding {round}-{w} 0123456789abcdefghijklmnopqrstuvwxyz"),
            );
            store.append(&[ev]).unwrap();
        }
        assert!(!store.seal_wal().unwrap().is_empty());
        assert!(Arc::ptr_eq(
            &cold_before,
            &store.inner.read.catalog.load().cold
        ));
        assert_catalog_matches_manifest(&store, &sample_queries);
    }

    verify_l2_to_l3_cow_sharing(&store, &sample_queries);
    assert!(store.inner.read.catalog.load().cold.total_segments > 0);

    let evict_target = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap()
        .into_iter()
        .find(|s| s.bucket.is_some())
        .unwrap();
    store
        .inner
        .local()
        .unwrap()
        .manifest
        .update_segment_replicas_fenced(1, evict_target.seg_id, 0)
        .unwrap();
    assert!(store.evict_local_segment(evict_target.seg_id, &evict_target.rel_path));
    assert!(!dir.path().join(&evict_target.rel_path).exists());
    assert_catalog_matches_manifest(&store, &sample_queries);

    verify_fenced_batch_seal_rollback(&store, dir.path(), &sample_queries);
    drop(store);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert_catalog_matches_manifest(&reopened, &sample_queries);
}

fn run_concurrent_reader_loop(store: &Store, done: &AtomicBool) {
    let sid = StreamId {
        source: InstanceName::try_from("src-0").unwrap(),
        stream: Stream::try_from("st-0").unwrap(),
    };
    let key = Key::try_from("key-0").unwrap();
    let mut key_set = HashSet::new();
    key_set.insert(key.clone());
    while !done.load(Ordering::Acquire) {
        let _ = store
            .query(&Query {
                kind: Some(Kind::try_from("post").unwrap()),
                limit: 20,
                ..Query::default()
            })
            .unwrap();
        let _ = store
            .latest(&sid, None, NonZeroUsize::new(10).unwrap())
            .unwrap();
        let _ = store.find(&sid, &key).unwrap();
        let _ = store.newest_of(&sid, &key_set).unwrap();
        let _ = store.streams().unwrap();
        let _ = store.health();
    }
}

#[test]
fn concurrent_writes_seals_compactions_and_queries_keep_catalog_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 512;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());
    let done = Arc::new(AtomicBool::new(false));

    let total_events = 240i64;
    let s_write = Arc::clone(&store);
    let d_write = Arc::clone(&done);
    let writer = std::thread::spawn(move || {
        for i in 0..total_events {
            let ev = mk_store_event(
                if i % 2 == 0 { "src-0" } else { "src-1" },
                &format!("st-{}", i % 4),
                if i % 3 == 0 { "post" } else { "reply" },
                Some(&format!("key-{}", i % 20)),
                10_000 + i,
                None,
                &format!("concurrent event body {i:04} 0123456789abcdef"),
            );
            s_write.append(&[ev]).unwrap();
        }
        d_write.store(true, Ordering::Release);
    });

    let s_seal = Arc::clone(&store);
    let d_seal = Arc::clone(&done);
    let sealer = std::thread::spawn(move || {
        while !d_seal.load(Ordering::Acquire) {
            let _ = s_seal.seal_wal().unwrap();
            std::thread::yield_now();
        }
    });

    let s_compact = Arc::clone(&store);
    let d_compact = Arc::clone(&done);
    let compactor = std::thread::spawn(move || {
        while !d_compact.load(Ordering::Acquire) {
            let _ = s_compact.compact_step().unwrap();
            std::thread::yield_now();
        }
    });

    let s_read = Arc::clone(&store);
    let d_read = Arc::clone(&done);
    let reader = std::thread::spawn(move || run_concurrent_reader_loop(&s_read, &d_read));

    writer.join().unwrap();
    sealer.join().unwrap();
    compactor.join().unwrap();
    reader.join().unwrap();

    let _ = store.seal_wal().unwrap();
    while store.compact_step().unwrap() {}
    let queries = vec![
        Query {
            kind: Some(Kind::try_from("post").unwrap()),
            ..Query::default()
        },
        Query {
            source: Some(InstanceName::try_from("src-1").unwrap()),
            ..Query::default()
        },
    ];
    assert_catalog_matches_manifest(&store, &queries);

    let all = store
        .read_after(
            None,
            NonZeroUsize::new(1_000).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all.len(), usize::try_from(total_events).unwrap());
    drop(store);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert_catalog_matches_manifest(&reopened, &queries);
    let all_reopened = reopened
        .read_after(
            None,
            NonZeroUsize::new(1_000).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all_reopened.len(), usize::try_from(total_events).unwrap());
}

fn codecs_with_chat_all() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

fn seed_lazy_soa_store_events(store: &Store, target_parent: kernel::Origin) {
    let mut batch = Vec::new();
    for i in 0..80i64 {
        let kind = if i % 15 == 14 { "post.deleted" } else { "post" };
        let key = format!("k-{}", i % 25);
        let sender = if i < 6 { 101 } else { 202 };
        let tag = if i < 6 { "rarealpha" } else { "commonbeta" };
        let parent = (i == 2 || i == 40).then_some(target_parent);
        let mut ev = mk_store_event(
            "src-a",
            "room-1",
            kind,
            Some(&key),
            10_000 + i * 50,
            parent,
            &format!("s={sender}|t={tag} message body number {i:03} padding text"),
        );
        ev.ingested_at = Timestamp::from_millis(20_000 + i * 100);
        batch.push(ev);
    }
    for chunk in batch.chunks(20) {
        store.append(chunk).unwrap();
        let _ = store.seal_wal().unwrap();
    }
    store.compact_all().unwrap();
    let tail = mk_store_event(
        "src-a",
        "room-1",
        "post",
        Some("k-0"),
        19_000,
        None,
        "s=101|t=rarealpha hot overlay update",
    );
    store.append(&[tail]).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn cold_lazy_vs_hot_soa_equivalence_across_codecs_overlays_and_selective_bypass() {
    let target_parent = kernel::Origin {
        node: NodeId::from_public_key(b"lazy-soa-store-parent"),
        sequence: Sequence::new(NonZeroU64::new(7).unwrap()),
    };
    let stream = StreamId {
        source: InstanceName::try_from("src-a").unwrap(),
        stream: Stream::try_from("room-1").unwrap(),
    };
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let codecs = codecs_with_chat_all();

    for text_codec in ["chat-1", "chat-2"] {
        let dir_hot = tempfile::tempdir().unwrap();
        let dir_cold = tempfile::tempdir().unwrap();
        let mut cfg_hot = StoreConfig::new(dir_hot.path());
        cfg_hot.block_events = 32;
        cfg_hot.l0_compaction_trigger = 2;
        cfg_hot.l1_compaction_trigger = 2;
        cfg_hot.l2_bucket_compaction_trigger = 2;
        cfg_hot.text_codec = text_codec.to_owned();
        cfg_hot.block_cache_entries = 1_024;

        let mut cfg_cold = cfg_hot.clone();
        cfg_cold.data_dir = dir_cold.path().to_path_buf();
        cfg_cold.block_cache_entries = 0;

        let hot = Store::open(cfg_hot, Arc::clone(&codecs), shapes.clone()).unwrap();
        let cold = Store::open(cfg_cold, Arc::clone(&codecs), shapes.clone()).unwrap();
        seed_lazy_soa_store_events(&hot, target_parent);
        seed_lazy_soa_store_events(&cold, target_parent);

        let queries = vec![
            Query {
                text: Some("rarealpha".to_owned()),
                ..Query::default()
            },
            Query {
                text: Some("commonbeta".to_owned()),
                ..Query::default()
            },
            Query {
                sender: Some(101),
                text: Some("rarealpha".to_owned()),
                ..Query::default()
            },
            Query {
                parent: Some(target_parent),
                ..Query::default()
            },
            Query {
                kind: Some(Kind::try_from("post.deleted").unwrap()),
                ..Query::default()
            },
            Query {
                since: Some(Timestamp::from_millis(10_500)),
                until: Some(Timestamp::from_millis(12_000)),
                ingested_since: Some(Timestamp::from_millis(21_000)),
                ingested_until: Some(Timestamp::from_millis(24_000)),
                ..Query::default()
            },
        ];

        for q in &queries {
            assert_eq!(hot.query(q).unwrap(), cold.query(q).unwrap());
        }

        let k0 = Key::try_from("k-0").unwrap();
        assert_eq!(
            hot.find(&stream, &k0).unwrap(),
            cold.find(&stream, &k0).unwrap()
        );

        let key_set: HashSet<Key> = ["k-0", "k-14", "k-24", "k-absent"]
            .into_iter()
            .map(|k| Key::try_from(k).unwrap())
            .collect();
        assert_eq!(
            hot.newest_of(&stream, &key_set).unwrap(),
            cold.newest_of(&stream, &key_set).unwrap()
        );

        assert_eq!(
            hot.latest(&stream, None, NonZeroUsize::new(25).unwrap())
                .unwrap(),
            cold.latest(&stream, None, NonZeroUsize::new(25).unwrap())
                .unwrap()
        );

        let _ = hot.seal_wal().unwrap();
        hot.inner.read.blocks.remove_where(|_| true);
        let selective_res = hot
            .query(&Query {
                parent: Some(target_parent),
                ..Query::default()
            })
            .unwrap();
        assert_eq!(selective_res.len(), 2);
        let segs = hot.inner.local().unwrap().manifest.live_segments().unwrap();
        for seg in &segs {
            for bid in 0..8u32 {
                assert!(
                    hot.inner
                        .read
                        .blocks
                        .get((seg.seg_id, bid), hash_seg_u32(seg.seg_id, bid))
                        .is_none()
                );
            }
        }

        let broad_res = hot
            .query(&Query {
                text: Some("commonbeta".to_owned()),
                ..Query::default()
            })
            .unwrap();
        assert!(broad_res.len() > SELECTIVE_BYPASS_MAX);
        let mut cached_any = false;
        for seg in &segs {
            for bid in 0..8u32 {
                if hot
                    .inner
                    .read
                    .blocks
                    .get((seg.seg_id, bid), hash_seg_u32(seg.seg_id, bid))
                    .is_some()
                {
                    cached_any = true;
                }
            }
        }
        assert!(cached_any);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn backfill_latest_and_newest_of_early_stop_without_opening_older_segments() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();
    let stream = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room").unwrap(),
    };

    for round in 0..8i64 {
        let mut batch = Vec::new();
        for j in 0..4i64 {
            let idx = round * 4 + j;
            let key = if idx == 0 {
                "k1".to_owned()
            } else if idx == 1 {
                "k2".to_owned()
            } else {
                format!("old-{idx}")
            };
            batch.push(mk_store_event(
                "src",
                "room",
                "post",
                Some(&key),
                2_000 + idx,
                None,
                &format!("l3-val-{idx}"),
            ));
        }
        store.append(&batch).unwrap();
        let _ = store.seal_wal().unwrap();
    }
    store.compact_all().unwrap();
    let l3_segs: Vec<SegmentId> = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap()
        .into_iter()
        .map(|m| m.seg_id)
        .collect();
    assert_eq!(l3_segs.len(), 1);
    let l3_seg_id = l3_segs[0];

    let mut backfill = Vec::new();
    for i in 0..10i64 {
        let key = if i == 5 {
            "k1".to_owned()
        } else {
            format!("bf-{i}")
        };
        backfill.push(mk_store_event(
            "src",
            "room",
            "post",
            Some(&key),
            500 + i,
            None,
            &format!("backfill-val-{i}"),
        ));
    }
    store.append(&backfill).unwrap();
    let l0_seg_id = store.seal_wal().unwrap()[0];

    store.inner.read.readers.remove_where(|_| true);
    let k1 = Key::try_from("k1").unwrap();
    let k2 = Key::try_from("k2").unwrap();
    let only_k1: HashSet<Key> = [k1.clone()].into_iter().collect();
    let res_k1 = store.newest_of(&stream, &only_k1).unwrap();
    assert_eq!(
        res_k1.get(&k1).unwrap().event.payload.as_ref(),
        b"backfill-val-5"
    );
    assert!(
        store
            .inner
            .read
            .readers
            .get(l3_seg_id, hash_seg_id(l3_seg_id))
            .is_none()
    );

    let both_keys: HashSet<Key> = [k1.clone(), k2.clone()].into_iter().collect();
    let res_both = store.newest_of(&stream, &both_keys).unwrap();
    assert_eq!(
        res_both.get(&k1).unwrap().event.payload.as_ref(),
        b"backfill-val-5"
    );
    assert_eq!(
        res_both.get(&k2).unwrap().event.payload.as_ref(),
        b"l3-val-1"
    );

    store.inner.read.readers.remove_where(|_| true);
    let top5 = store
        .latest(&stream, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    let ats: Vec<i64> = top5.iter().map(|s| s.event.at.as_millis()).collect();
    assert_eq!(ats, vec![2_031, 2_030, 2_029, 2_028, 2_027]);
    assert!(
        store
            .inner
            .read
            .readers
            .get(l0_seg_id, hash_seg_id(l0_seg_id))
            .is_none()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn query_locality_coordinated_early_stop_and_ingested_fine_bloom_tightening() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.reader_cache_entries = 128;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let mut remote_seg_ids = Vec::new();
    for s in 0..45i64 {
        let mut batch = Vec::new();
        for j in 0..3i64 {
            let mut ev = mk_store_event(
                "src",
                "room",
                "post",
                None,
                1_000 + s * 100 + j,
                None,
                &format!("matchtoken seg {s:02} row {j}"),
            );
            ev.ingested_at = Timestamp::from_millis(10_000 + s * 10_000 + j);
            batch.push(ev);
        }
        store.append(&batch).unwrap();
        let seg_id = store.seal_wal().unwrap()[0];
        if s < 5 {
            remote_seg_ids.push(seg_id);
        }
    }

    let conn = rusqlite::Connection::open(dir.path().join("manifest.db")).unwrap();
    for seg_id in &remote_seg_ids {
        let rel: String = conn
            .query_row(
                "SELECT path FROM segments WHERE seg_id = ?1",
                rusqlite::params![seg_id.0.cast_signed()],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE segments SET replicas = 0 WHERE seg_id = ?1",
            rusqlite::params![seg_id.0.cast_signed()],
        )
        .unwrap();
        let _ = fs::remove_file(dir.path().join(rel));
    }
    drop(conn);
    store.inner.rebuild_catalog_from_manifest().unwrap();
    store.inner.read.readers.remove_where(|_| true);

    let q = Query {
        text: Some("matchtoken".to_owned()),
        limit: 5,
        ..Query::default()
    };
    let mut local_hits = Vec::new();
    let mut remote_hits = Vec::new();
    store
        .inner
        .read
        .catalog
        .load()
        .select_segments(
            &q,
            &QueryPlan::build(&q),
            Some(&store.inner.local().unwrap().manifest),
            &mut local_hits,
            &mut remote_hits,
        )
        .unwrap();
    assert_eq!(local_hits.len(), 40);
    assert_eq!(remote_hits.len(), 5);
    for w in local_hits.windows(2) {
        assert!(w[0].meta.max_seq >= w[1].meta.max_seq);
    }

    let got = store.query(&q).unwrap();
    assert_eq!(got.len(), 5);
    for w in got.windows(2) {
        assert!(w[0].sequence < w[1].sequence);
    }
    let opened_local = local_hits
        .iter()
        .filter(|e| {
            store
                .inner
                .read
                .readers
                .get(e.meta.seg_id, hash_seg_id(e.meta.seg_id))
                .is_some()
        })
        .count();
    assert!(
        opened_local < 20,
        "expected early-stop to open far fewer than 40 segments, opened {opened_local}"
    );
    for seg_id in &remote_seg_ids {
        assert!(
            store
                .inner
                .read
                .readers
                .get(*seg_id, hash_seg_id(*seg_id))
                .is_none()
        );
    }

    let mut fine_only_hits_local = Vec::new();
    let mut fine_only_hits_remote = Vec::new();
    let narrow_miss_q = Query {
        ingested_since: Some(Timestamp::from_millis(10_500)),
        ingested_until: Some(Timestamp::from_millis(10_550)),
        ..Query::default()
    };
    store
        .inner
        .read
        .catalog
        .load()
        .select_segments(
            &narrow_miss_q,
            &QueryPlan::build(&narrow_miss_q),
            Some(&store.inner.local().unwrap().manifest),
            &mut fine_only_hits_local,
            &mut fine_only_hits_remote,
        )
        .unwrap();
    assert!(store.query(&narrow_miss_q).unwrap().is_empty());
}

fn linear_query_oracle(
    all_events: &[StoredEvent],
    shapes: &[Arc<dyn Shape>],
    query: &Query,
) -> Vec<StoredEvent> {
    let needle_lower = query
        .text
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let mut extracted = Extracted::default();
    let mut matched = Vec::new();
    for stored in all_events {
        let ev = &stored.event;
        if let Some(src) = &query.source
            && &ev.source != src
        {
            continue;
        }
        if let Some(stream) = &query.stream
            && !stream.holds(ev)
        {
            continue;
        }
        if let Some(kind) = &query.kind
            && &ev.kind != kind
        {
            continue;
        }
        if let Some(since) = query.since
            && ev.at < since
        {
            continue;
        }
        if let Some(until) = query.until
            && ev.at > until
        {
            continue;
        }
        if let Some(since) = query.ingested_since
            && ev.ingested_at < since
        {
            continue;
        }
        if let Some(until) = query.ingested_until
            && ev.ingested_at > until
        {
            continue;
        }
        if let Some(parent) = query.parent
            && ev.parent != Some(parent)
        {
            continue;
        }
        if query.sender.is_some() || needle_lower.is_some() {
            extracted.clear();
            let payload = ev.payload.as_ref();
            let mut matched_shape = false;
            for shape in shapes {
                if shape.kind().matches(&ev.kind, ev.version) {
                    shape.extract(payload, &mut extracted);
                    matched_shape = true;
                    break;
                }
            }
            if let Some(sender) = query.sender
                && extracted.sender != Some(sender)
            {
                continue;
            }
            if let Some(needle) = &needle_lower {
                let text_ok = if matched_shape {
                    extracted.text_spans.iter().any(|span| {
                        payload
                            .get(span.clone())
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .is_some_and(|t| t.to_lowercase().contains(needle))
                    })
                } else {
                    std::str::from_utf8(payload).is_ok_and(|t| t.to_lowercase().contains(needle))
                };
                if !text_ok {
                    continue;
                }
            }
        }
        matched.push(stored.clone());
    }
    matched
}

#[test]
#[allow(clippy::too_many_lines)]
fn cost_ordered_intersection_mixed_heavy_row_sender_and_ingested_gates() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 128;
    let store = Store::open(cfg, codecs, shapes.clone()).unwrap();

    let target_parent = kernel::Origin {
        node: NodeId::from_public_key(b"cost-intersect-parent"),
        sequence: Sequence::new(NonZeroU64::new(33).unwrap()),
    };

    let mut events = Vec::new();
    for i in 0..1_200i64 {
        let stream = format!("room-{}", i % 6);
        let sender = if i % 100 == 0 {
            7_001
        } else if i % 3 == 0 {
            7_002
        } else {
            7_003
        };
        let rare_fts = if i == 100 || i == 101 || i == 200 {
            "ultrascarcekey"
        } else {
            ""
        };
        let medium_fts = if i % 20 == 0 { "midtermword" } else { "" };
        let heavy_fts = if i % 2 == 0 {
            "heavystopword"
        } else {
            "otherword"
        };
        let parent = (i == 100 || i == 600).then_some(target_parent);
        let mut ev = mk_store_event(
            "src",
            &stream,
            "post",
            None,
            10_000 + i * 10,
            parent,
            &format!("s={sender}|t={heavy_fts} {medium_fts} {rare_fts} row{i:04}"),
        );
        ev.ingested_at = Timestamp::from_millis(50_000 + i * 100);
        events.push(ev);
    }
    store.append(&events).unwrap();
    let _ = store.seal_wal().unwrap();

    let all = store
        .read_after(
            None,
            NonZeroUsize::new(2_000).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(all.len(), 1_200);

    let room4 = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room-4").unwrap(),
    };
    let room_absent = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room-999").unwrap(),
    };

    let test_queries = vec![
        Query {
            sender: Some(7_002),
            text: Some("ultrascarcekey".to_owned()),
            ..Query::default()
        },
        Query {
            sender: Some(7_001),
            text: Some("heavystopword midtermword".to_owned()),
            ..Query::default()
        },
        Query {
            stream: Some(room4.clone()),
            text: Some("heavystopword".to_owned()),
            ..Query::default()
        },
        Query {
            stream: Some(room4),
            sender: Some(7_001),
            text: Some("heavystopword".to_owned()),
            ingested_since: Some(Timestamp::from_millis(55_000)),
            ingested_until: Some(Timestamp::from_millis(120_000)),
            ..Query::default()
        },
        Query {
            parent: Some(target_parent),
            text: Some("heavystopword".to_owned()),
            ingested_since: Some(Timestamp::from_millis(55_000)),
            ingested_until: Some(Timestamp::from_millis(65_000)),
            ..Query::default()
        },
        Query {
            ingested_since: Some(Timestamp::from_millis(52_000)),
            ingested_until: Some(Timestamp::from_millis(54_000)),
            ..Query::default()
        },
        Query {
            text: Some("heavystopword".to_owned()),
            ingested_since: Some(Timestamp::from_millis(60_000)),
            ingested_until: Some(Timestamp::from_millis(160_000)),
            ..Query::default()
        },
        Query {
            stream: Some(room_absent),
            text: Some("heavystopword".to_owned()),
            ..Query::default()
        },
        Query {
            text: Some("heavystopword nonexistenttokenxyz".to_owned()),
            ..Query::default()
        },
    ];

    for q in &test_queries {
        let expected = linear_query_oracle(&all, &shapes, q);
        let actual = store.query(q).unwrap();
        assert_eq!(actual, expected);
    }

    let wide_bounded_q = Query {
        ingested_since: Some(Timestamp::from_millis(60_000)),
        ingested_until: Some(Timestamp::from_millis(160_000)),
        limit: 10,
        ..Query::default()
    };
    let wide_got = store.query(&wide_bounded_q).unwrap();
    assert_eq!(wide_got.len(), 10);
    for row in &wide_got {
        assert!(row.event.ingested_at.as_millis() >= 60_000);
        assert!(row.event.ingested_at.as_millis() <= 160_000);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn streaming_visitors_early_exit_and_paginated_segment_order() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();
    let oracle = kernel::MemoryJournal::default();

    for seg_idx in 0..8i64 {
        let mut batch = Vec::new();
        for j in 0..10i64 {
            let stream = if seg_idx == 7 && j < 5 {
                "empty-latest-other".to_owned()
            } else {
                format!("room-{}", j % 3)
            };
            let at = if seg_idx == 5 {
                1_000 + j * 3
            } else if seg_idx == 7 {
                50_000 + j
            } else {
                5_000 + seg_idx * 500 + j * 17
            };
            batch.push(mk_store_event(
                "src",
                &stream,
                "post",
                Some(&format!("k-{seg_idx}-{j}")),
                at,
                None,
                &format!("stream payload {seg_idx}-{j}"),
            ));
        }
        store.append(&batch).unwrap();
        oracle.append(&batch).unwrap();
        let _ = store.seal_wal().unwrap();
    }
    let hot_batch: Vec<Event> = (0..6i64)
        .map(|j| {
            mk_store_event(
                "src",
                "room-0",
                "post",
                Some(&format!("kh-{j}")),
                6_200 + j * 40,
                None,
                &format!("hot stream payload {j}"),
            )
        })
        .collect();
    store.append(&hot_batch).unwrap();
    oracle.append(&hot_batch).unwrap();

    let room0 = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room-0").unwrap(),
    };
    let expected_latest = oracle
        .latest(&room0, None, NonZeroUsize::new(100).unwrap())
        .unwrap();
    let mut got_latest = Vec::new();
    store
        .visit_latest(&room0, None, NonZeroUsize::new(100).unwrap(), &mut |s| {
            got_latest.push(s.to_owned());
            true
        })
        .unwrap();
    assert_eq!(got_latest, expected_latest);

    let mid_cursor = Cursor::of(&expected_latest[5]);
    assert_eq!(
        store
            .latest(&room0, Some(mid_cursor), NonZeroUsize::new(12).unwrap())
            .unwrap(),
        oracle
            .latest(&room0, Some(mid_cursor), NonZeroUsize::new(12).unwrap())
            .unwrap()
    );

    let mut early_latest = Vec::new();
    store
        .visit_latest(&room0, None, NonZeroUsize::new(50).unwrap(), &mut |s| {
            early_latest.push(s.to_owned());
            early_latest.len() < 3
        })
        .unwrap();
    assert_eq!(early_latest, expected_latest[..3].to_vec());

    let q = Query {
        text: Some("payload".to_owned()),
        ..Query::default()
    };
    let mut visited_q = Vec::new();
    store
        .visit_query(&q, &mut |s| {
            visited_q.push(s.to_owned());
            true
        })
        .unwrap();
    visited_q.sort_unstable_by_key(|s| s.sequence);
    assert_eq!(visited_q, store.query(&q).unwrap());

    let mut early_q = 0usize;
    store
        .visit_query(&q, &mut |_| {
            early_q += 1;
            early_q < 4
        })
        .unwrap();
    assert_eq!(early_q, 4);

    let mut full_seg_order = Vec::new();
    store
        .visit_after(
            None,
            NonZeroUsize::MAX,
            ReplayOrder::SegmentOrder,
            &mut |s| {
                full_seg_order.push(s.sequence.get());
                true
            },
        )
        .unwrap();
    assert_eq!(full_seg_order.len(), 86);
    full_seg_order.sort_unstable();
    let expected_seqs: Vec<u64> = (1..=86).collect();
    assert_eq!(full_seg_order, expected_seqs);

    let mut early_seg_order = 0usize;
    store
        .visit_after(
            None,
            NonZeroUsize::MAX,
            ReplayOrder::SegmentOrder,
            &mut |_| {
                early_seg_order += 1;
                early_seg_order < 5
            },
        )
        .unwrap();
    assert_eq!(early_seg_order, 5);

    let mut early_strict = Vec::new();
    store
        .visit_after(
            None,
            NonZeroUsize::new(100).unwrap(),
            ReplayOrder::StrictSequence,
            &mut |s| {
                early_strict.push(s.sequence.get());
                early_strict.len() < 9
            },
        )
        .unwrap();
    assert_eq!(early_strict, (1..=9).collect::<Vec<u64>>());

    let mut pos = None;
    let mut paged_seqs = Vec::new();
    loop {
        let page = store
            .read_after(
                pos,
                NonZeroUsize::new(7).unwrap(),
                ReplayOrder::SegmentOrder,
            )
            .unwrap();
        if page.is_empty() {
            break;
        }
        for ev in &page {
            paged_seqs.push(ev.sequence.get());
        }
        pos = Some(page.last().unwrap().sequence);
    }
    assert_eq!(paged_seqs, expected_seqs);
}

fn verify_concurrent_visitor_snapshot(store: &Store, stream: &StreamId, key: &Key) {
    let floor = JournalReader::last(store).unwrap().map_or(0, Sequence::get);
    let mut strict_seqs = Vec::new();
    store
        .visit_after(
            None,
            NonZeroUsize::MAX,
            ReplayOrder::StrictSequence,
            &mut |s| {
                strict_seqs.push(s.sequence.get());
                true
            },
        )
        .unwrap();
    for w in strict_seqs.windows(2) {
        assert!(w[0] < w[1]);
    }
    if floor > 0 {
        assert!(strict_seqs.len() >= usize::try_from(floor).unwrap());
        for expected in 1..=floor {
            assert_eq!(
                strict_seqs[usize::try_from(expected - 1).unwrap()],
                expected
            );
        }
    }

    let mut seg_seqs = Vec::new();
    store
        .visit_after(
            None,
            NonZeroUsize::MAX,
            ReplayOrder::SegmentOrder,
            &mut |s| {
                seg_seqs.push(s.sequence.get());
                true
            },
        )
        .unwrap();
    let raw_len = seg_seqs.len();
    seg_seqs.sort_unstable();
    seg_seqs.dedup();
    assert_eq!(seg_seqs.len(), raw_len);
    if floor > 0 {
        assert!(seg_seqs.len() >= usize::try_from(floor).unwrap());
        for expected in 1..=floor {
            assert_eq!(seg_seqs[usize::try_from(expected - 1).unwrap()], expected);
        }
    }

    let mut latest_seqs = HashSet::new();
    store
        .visit_latest(stream, None, NonZeroUsize::new(64).unwrap(), &mut |s| {
            assert!(latest_seqs.insert(s.sequence));
            true
        })
        .unwrap();

    let mut q_seqs = HashSet::new();
    store
        .visit_query(
            &Query {
                stream: Some(stream.clone()),
                ..Query::default()
            },
            &mut |s| {
                assert!(q_seqs.insert(s.sequence));
                true
            },
        )
        .unwrap();

    let mut find_seqs = HashSet::new();
    store
        .visit_find(stream, key, &mut |s| {
            assert!(find_seqs.insert(s.sequence));
            true
        })
        .unwrap();
}

#[test]
fn concurrent_seal_visibility_zero_miss_zero_dup() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 256;
    cfg.block_events = 8;
    let store = Arc::new(Store::open(cfg, codecs, Vec::new()).unwrap());
    let done = Arc::new(AtomicBool::new(false));
    let stream = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("hot-stream").unwrap(),
    };
    let key = Key::try_from("shared-k").unwrap();

    let s_write = Arc::clone(&store);
    let d_write = Arc::clone(&done);
    let writer = std::thread::spawn(move || {
        for i in 0..120i64 {
            let ev = mk_store_event(
                "src",
                "hot-stream",
                "post",
                Some("shared-k"),
                1_000 + i,
                None,
                &format!("concurrent seal payload {i:04} 0123456789abcdef"),
            );
            s_write.append(&[ev]).unwrap();
        }
        d_write.store(true, Ordering::Release);
    });

    let s_seal = Arc::clone(&store);
    let d_seal = Arc::clone(&done);
    let sealer = std::thread::spawn(move || {
        while !d_seal.load(Ordering::Acquire) {
            let _ = s_seal.seal_wal();
            std::thread::yield_now();
        }
        let _ = s_seal.seal_wal();
    });

    let s_read = Arc::clone(&store);
    let d_read = Arc::clone(&done);
    let stream_r = stream.clone();
    let key_r = key.clone();
    let reader = std::thread::spawn(move || {
        for _ in 0..24 {
            verify_concurrent_visitor_snapshot(&s_read, &stream_r, &key_r);
            if d_read.load(Ordering::Acquire) {
                break;
            }
            std::thread::yield_now();
        }
    });

    writer.join().unwrap();
    sealer.join().unwrap();
    reader.join().unwrap();
    verify_concurrent_visitor_snapshot(&store, &stream, &key);
}

#[test]
fn probe_ingested_fine_bloom_not_loosened_by_coarse_hit() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let store = Store::open(StoreConfig::new(dir.path()), codecs, Vec::new()).unwrap();

    let mut e1 = mk_store_event("src", "room", "post", None, 10_000, None, "a");
    e1.ingested_at = Timestamp::from_millis(10_000);
    let mut e2 = mk_store_event("src", "room", "post", None, 12_000, None, "b");
    e2.ingested_at = Timestamp::from_millis(12_000);
    store.append(&[e1, e2]).unwrap();
    let _ = store.seal_wal().unwrap();

    let q = Query {
        ingested_since: Some(Timestamp::from_millis(10_500)),
        ingested_until: Some(Timestamp::from_millis(10_550)),
        ..Query::default()
    };
    let plan = QueryPlan::build(&q);
    assert!(matches!(
        plan.ingested_probes,
        IngestedWindowProbes::FineOrCoarse { .. }
    ));
    let mut local_hits = Vec::new();
    let mut remote_hits = Vec::new();
    store
        .inner
        .read
        .catalog
        .load()
        .select_segments(
            &q,
            &plan,
            Some(&store.inner.local().unwrap().manifest),
            &mut local_hits,
            &mut remote_hits,
        )
        .unwrap();
    assert!(local_hits.is_empty());
    assert!(remote_hits.is_empty());
}

fn text_query(needle: &str) -> Query {
    Query {
        text: Some(needle.to_owned()),
        ..Query::default()
    }
}

#[test]
fn short_text_unigram_bigram_and_ascii_mask_prune_without_opening_segments() {
    let dir = tempfile::tempdir().unwrap();
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 32;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

    for seg_idx in 0..8usize {
        let batch: Vec<_> = (0..40usize)
            .map(|row| {
                let body = format!("alpha beta message {seg_idx} row {row} line\\nnext");
                let at = i64::try_from(seg_idx * 100 + row).unwrap();
                mk_store_event(
                    "src",
                    &format!("ch-{seg_idx}"),
                    "post",
                    None,
                    at,
                    None,
                    &body,
                )
            })
            .collect();
        store.append(&batch).unwrap();
        let _ = store.seal_wal().unwrap();
    }

    let specials = [
        mk_store_event(
            "src",
            "ch-special",
            "post",
            None,
            10_000,
            None,
            "hello ㅤ world",
        ),
        mk_store_event(
            "src",
            "ch-special",
            "post",
            None,
            10_001,
            None,
            "pair ㅤㅤ filler",
        ),
    ];
    store.append(&specials).unwrap();
    let _ = store.seal_wal().unwrap();
    store.compact_all().unwrap();
    drop(store);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    let segs = reopened
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap();
    assert!(segs.len() >= 2);

    let nl_q = text_query("\n");
    let (local_hits, _) = select_store_segments(&reopened, &nl_q);
    assert!(local_hits.is_empty());
    assert!(reopened.query(&nl_q).unwrap().is_empty());
    for seg in &segs {
        assert!(
            reopened
                .inner
                .read
                .readers
                .get(seg.seg_id, hash_seg_id(seg.seg_id))
                .is_none()
        );
    }

    let bi_q = text_query("ㅤㅤ");
    let (local_hits, _) = select_store_segments(&reopened, &bi_q);
    assert_eq!(local_hits.len(), 1);
    assert_eq!(reopened.query(&bi_q).unwrap().len(), 1);
    assert_eq!(reopened.query(&text_query("ㅤ")).unwrap().len(), 2);
    assert_eq!(reopened.query(&text_query("\\n")).unwrap().len(), 320);
    let mixed_h = reopened.query(&text_query("h")).unwrap();
    assert!(
        mixed_h
            .iter()
            .any(|r| r.event.payload.as_ref() == b"hello \xe3\x85\xa4 world")
    );
}

#[test]
fn short_text_unicode_folding_and_legacy_segment_coexistence() {
    let dir = tempfile::tempdir().unwrap();
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 16;
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

    let cases = [
        "dotted İ only",
        "greek ς end",
        "cjk 你好 test",
        "score_under bar",
        "unit \u{212a} only",
    ];
    for (idx, body) in cases.iter().enumerate() {
        let at = i64::try_from(idx + 1).unwrap();
        store
            .append(&[mk_store_event(
                "src",
                &format!("ch-{idx}"),
                "post",
                None,
                at,
                None,
                body,
            )])
            .unwrap();
        let _ = store.seal_wal().unwrap();
    }
    let segs = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap();
    assert_eq!(segs.len(), 5);
    drop(store);

    let manifest_path = dir.path().join("manifest.db");
    strip_manifest_segment_filters(&manifest_path, segs[0].seg_id, segs[1].seg_id);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    let ascii_i = reopened.query(&text_query("i")).unwrap();
    assert!(
        !ascii_i
            .iter()
            .any(|r| std::str::from_utf8(r.event.payload.as_ref()).unwrap() == "dotted İ only")
    );
    assert_eq!(reopened.query(&text_query("İ")).unwrap().len(), 1);
    assert_eq!(reopened.query(&text_query("σ")).unwrap().len(), 1);
    assert_eq!(reopened.query(&text_query("你好")).unwrap().len(), 1);
    assert_eq!(reopened.query(&text_query("_")).unwrap().len(), 1);
    assert_eq!(reopened.query(&text_query("k")).unwrap().len(), 2);
    assert_eq!(reopened.query(&text_query("\u{212a}")).unwrap().len(), 3);
}

#[test]
fn cached_block_slab_bmh_handles_row_boundaries_and_json_key_isolation() {
    struct BodyOnlyShape;
    impl Shape for BodyOnlyShape {
        fn kind(&self) -> kernel::KindVersion {
            kernel::KindVersion::static_new("msg", 1)
        }
        fn extract(&self, payload: &[u8], out: &mut kernel::Extracted) {
            let Ok(s) = std::str::from_utf8(payload) else {
                return;
            };
            if let Some(start) = s.find("\"body\":\"") {
                let body_start = start + 8;
                if let Some(rel_end) = s[body_start..].find('"') {
                    out.text_spans.push(body_start..body_start + rel_end);
                }
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 64;
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(BodyOnlyShape)];
    let store = Store::open(cfg, codecs, shapes).unwrap();

    let mut batch = Vec::new();
    for i in 0..30usize {
        let body = match i {
            5 => "ends with so".to_owned(),
            6 => "ld prefix and real SOLD hit".to_owned(),
            12 => "only key test without target".to_owned(),
            18 => "cjk 你好 match".to_owned(),
            _ => format!("plain row {i}"),
        };
        let payload = format!("{{\"sender_id\":{i},\"body\":\"{body}\"}}");
        batch.push(mk_store_event(
            "src",
            "ch-1",
            "msg",
            None,
            i64::try_from(i + 1).unwrap(),
            None,
            &payload,
        ));
    }
    store.append(&batch).unwrap();
    let _ = store.seal_wal().unwrap();

    for _ in 0..3 {
        let sold = store.query(&text_query("SOLD")).unwrap();
        assert_eq!(sold.len(), 1);
        assert!(
            std::str::from_utf8(sold[0].event.payload.as_ref())
                .unwrap()
                .contains("real SOLD hit")
        );
        assert!(store.query(&text_query("sender_id")).unwrap().is_empty());
        assert_eq!(store.query(&text_query("你好")).unwrap().len(), 1);
    }
}

#[test]
fn cached_block_multi_span_shape_does_not_match_across_spans() {
    struct TwoSpanShape;
    impl Shape for TwoSpanShape {
        fn kind(&self) -> kernel::KindVersion {
            kernel::KindVersion::static_new("msg", 1)
        }
        fn extract(&self, payload: &[u8], out: &mut kernel::Extracted) {
            let Ok(s) = std::str::from_utf8(payload) else {
                return;
            };
            for key in ["\"a\":\"", "\"b\":\""] {
                if let Some(start) = s.find(key) {
                    let v_start = start + key.len();
                    if let Some(rel_end) = s[v_start..].find('"') {
                        out.text_spans.push(v_start..v_start + rel_end);
                    }
                }
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 64;
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(TwoSpanShape)];
    let store = Store::open(cfg, codecs, shapes).unwrap();

    let mut batch = Vec::new();
    for i in 0..30usize {
        let (a, b) = match i {
            4 => ("bridge_so", "ld_split"),
            11 => ("real", "SOLD inside b"),
            _ => ("alpha", "beta"),
        };
        let payload = format!("{{\"a\":\"{a}\",\"b\":\"{b}\"}}");
        batch.push(mk_store_event(
            "src",
            "ch-1",
            "msg",
            None,
            i64::try_from(i + 1).unwrap(),
            None,
            &payload,
        ));
    }
    store.append(&batch).unwrap();
    let _ = store.seal_wal().unwrap();

    for _ in 0..3 {
        let sold = store.query(&text_query("sold")).unwrap();
        assert_eq!(sold.len(), 1);
        assert!(
            std::str::from_utf8(sold[0].event.payload.as_ref())
                .unwrap()
                .contains("SOLD inside b")
        );
        assert!(store.query(&text_query("so_ld")).unwrap().is_empty());
    }
}

#[test]
fn false_positive_text_block_uses_ghost_admission_before_caching() {
    let dir = tempfile::tempdir().unwrap();
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let codecs = Arc::new(codecs);
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 64;
    cfg.block_cache_entries = 64;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let mut batch = Vec::new();
    for i in 0..32usize {
        let body = if i == 0 {
            "solution with cold wind"
        } else if i == 1 {
            "cold wind blowing"
        } else {
            "filler payload text"
        };
        batch.push(mk_store_event(
            "src",
            "ch-1",
            "msg",
            None,
            i64::try_from(i + 1).unwrap(),
            None,
            body,
        ));
    }
    store.append(&batch).unwrap();
    let _ = store.seal_wal().unwrap();
    let seg_id = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap()[0]
        .seg_id;
    let bhash = hash_seg_u32(seg_id, 0);

    assert!(store.query(&text_query("sold")).unwrap().is_empty());
    assert!(
        store
            .inner
            .read
            .blocks
            .get_borrowed((seg_id, 0), bhash)
            .is_none()
    );

    assert!(store.query(&text_query("sold")).unwrap().is_empty());
    let text_only_bytes = {
        let hit = store
            .inner
            .read
            .blocks
            .get_borrowed((seg_id, 0), bhash)
            .expect("second false-positive query should admit TextOnly entry");
        let entry = hit.get().expect("entry present");
        assert!(matches!(entry, CachedBlockEntry::TextOnly { .. }));
        entry.approx_bytes()
    };
    assert_eq!(store.inner.read.blocks.approx_bytes(), text_only_bytes);

    assert!(store.query(&text_query("sold")).unwrap().is_empty());
    {
        let hit = store
            .inner
            .read
            .blocks
            .get_borrowed((seg_id, 0), bhash)
            .expect("TextOnly entry stays cached on repeat FP");
        assert!(matches!(hit.get(), Some(CachedBlockEntry::TextOnly { .. })));
    }

    let matched = store.query(&text_query("solution")).unwrap();
    assert_eq!(matched.len(), 1);
    let promoted_bytes = {
        let hit = store
            .inner
            .read
            .blocks
            .get_borrowed((seg_id, 0), bhash)
            .expect("matching query promotes TextOnly entry to full Block");
        let entry = hit.get().expect("promoted entry present");
        assert!(matches!(entry, CachedBlockEntry::Block(_)));
        entry.approx_bytes()
    };
    assert!(promoted_bytes > text_only_bytes);
    assert_eq!(store.inner.read.blocks.approx_bytes(), promoted_bytes);
}

#[test]
fn store_caches_track_approx_bytes_and_respect_byte_budgets() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    cfg.block_cache_entries = 64;
    cfg.block_cache_max_bytes = 64 * 1024;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let payload = "alpha beta gamma ".repeat(8);
    let mut batch = Vec::new();
    for i in 0..80usize {
        let key = format!("k-{i}");
        batch.push(mk_store_event(
            "src",
            "room",
            "msg",
            Some(key.as_str()),
            i64::try_from(i + 1).unwrap(),
            None,
            &payload,
        ));
    }
    store.append(&batch).unwrap();
    let _ = store.seal_wal().unwrap();

    let stream = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room").unwrap(),
    };
    let latest = store
        .latest(&stream, None, NonZeroUsize::new(80).unwrap())
        .unwrap();
    assert_eq!(latest.len(), 80);
    assert!(store.inner.read.readers.approx_bytes() > 0);
    // First cold `latest` bypasses full CachedBlock allocation via ghost admission.
    assert_eq!(store.inner.read.blocks.approx_bytes(), 0);
    let latest_warm = store
        .latest(&stream, None, NonZeroUsize::new(80).unwrap())
        .unwrap();
    assert_eq!(latest_warm, latest);
    assert!(store.inner.read.blocks.approx_bytes() > 0);
    assert!(store.inner.read.blocks.approx_bytes() <= 64 * 1024);

    let text_hits = store.query(&text_query("alpha")).unwrap();
    assert_eq!(text_hits.len(), 80);
    assert!(store.inner.read.posting_pages.approx_bytes() > 0);

    let key = Key::try_from("k-5").unwrap();
    let found = store.find(&stream, &key).unwrap();
    assert_eq!(found.len(), 1);
    assert!(store.inner.read.key_filters.approx_bytes() > 0);

    let seg_id = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap()[0]
        .seg_id;
    store.inner.evict_segment_id_caches(seg_id);
    assert_eq!(store.inner.read.readers.approx_bytes(), 0);
    assert_eq!(store.inner.read.blocks.approx_bytes(), 0);
    assert_eq!(store.inner.read.key_filters.approx_bytes(), 0);
    assert_eq!(store.inner.read.posting_pages.approx_bytes(), 0);
    assert_eq!(store.inner.read.ingested_pages.approx_bytes(), 0);
}

fn pseudo_random_binary(mut seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    if len > 0 {
        out.push(0xFF);
    }
    while out.len() < len {
        seed = splitmix64(seed.wrapping_add(0x9e37_79b9_7f4a_7c15));
        let bytes = seed.to_le_bytes();
        let take = (len - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn seed_two_l2_wave(
    store: &Store,
    wave_idx: usize,
    events_per_seal: usize,
    payload_len: usize,
    ts: &mut i64,
    seed: &mut u64,
) -> usize {
    let mut added = 0usize;
    for l2_idx in 0..2usize {
        for l1_idx in 0..2usize {
            for l0_idx in 0..2usize {
                let mut batch = Vec::with_capacity(events_per_seal);
                for ev_idx in 0..events_per_seal {
                    *seed = seed.wrapping_add(1);
                    *ts += 1;
                    let key = format!("w{wave_idx}-{l2_idx}-{l1_idx}-{l0_idx}-{ev_idx}");
                    batch.push(Event {
                        source: InstanceName::try_from("src").unwrap(),
                        kind: Kind::try_from("post").unwrap(),
                        version: 1,
                        stream: Stream::try_from("room").unwrap(),
                        key: Some(Key::try_from(key.as_str()).unwrap()),
                        at: Timestamp::from_millis(*ts),
                        ingested_at: Timestamp::from_millis(*ts),
                        origin: None,
                        parent: None,
                        dedup_key: None,
                        payload: kernel::Payload::from(pseudo_random_binary(*seed, payload_len)),
                    });
                }
                added += batch.len();
                store.append(&batch).unwrap();
                let _ = store.seal_wal().unwrap();
            }
            assert!(store.compact_step().unwrap());
        }
        assert!(store.compact_step().unwrap());
    }
    added
}

#[test]
fn geometric_l3_compaction_skips_large_l3_on_small_l2_and_merges_four_same_tier_l3s() {
    use super::compact::l3_size_tier;

    assert_eq!(l3_size_tier(0), 0);
    assert_eq!(l3_size_tier((4 << 20) - 1), 0);
    assert_eq!(l3_size_tier(4 << 20), 1);
    assert_eq!(l3_size_tier((16 << 20) - 1), 1);
    assert_eq!(l3_size_tier(16 << 20), 2);
    assert_eq!(l3_size_tier((64 << 20) - 1), 2);
    assert_eq!(l3_size_tier(64 << 20), 3);
    assert_eq!(l3_size_tier(u64::MAX), 3);

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg.l3_target_bytes = 256 << 20;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let wave_specs: [(usize, usize); 4] = [(8, 4_000), (4, 2_000), (2, 1_000), (1, 128)];
    let mut preserved_l3_ids: Vec<SegmentId> = Vec::new();
    let mut total_events = 0usize;
    let mut ts = 1_000i64;
    let mut seed = 1u64;

    let manifest = store.manifest().unwrap();
    for (wave_idx, (events_per_seal, payload_len)) in wave_specs.into_iter().enumerate() {
        total_events += seed_two_l2_wave(
            &store,
            wave_idx,
            events_per_seal,
            payload_len,
            &mut ts,
            &mut seed,
        );

        let before_l2_to_l3 = manifest.live_segments().unwrap();
        let l2_batch_bytes: u64 = before_l2_to_l3
            .iter()
            .filter(|s| s.level == SegmentLevel::L2)
            .map(|s| s.size_bytes)
            .sum();
        assert_eq!(
            before_l2_to_l3
                .iter()
                .filter(|s| s.level == SegmentLevel::L2)
                .count(),
            2
        );
        for seg in before_l2_to_l3
            .iter()
            .filter(|s| s.level == SegmentLevel::L3)
        {
            assert!(
                seg.size_bytes > l2_batch_bytes.saturating_mul(2),
                "wave {wave_idx}: expected existing L3 ({} B) > 2 * l2_batch ({} B)",
                seg.size_bytes,
                l2_batch_bytes.saturating_mul(2)
            );
        }

        assert!(store.compact_step().unwrap());
        let after_l2_to_l3 = manifest.live_segments().unwrap();
        let live_l3s: Vec<&SegmentMeta> = after_l2_to_l3
            .iter()
            .filter(|s| s.level == SegmentLevel::L3)
            .collect();
        assert_eq!(live_l3s.len(), wave_idx + 1);
        for old_id in &preserved_l3_ids {
            assert!(
                live_l3s.iter().any(|s| s.seg_id == *old_id),
                "wave {wave_idx}: existing large L3 {old_id:?} was unexpectedly rewritten"
            );
        }
        for seg in &live_l3s {
            assert_eq!(l3_size_tier(seg.size_bytes), 0);
            if !preserved_l3_ids.contains(&seg.seg_id) {
                preserved_l3_ids.push(seg.seg_id);
            }
        }
    }

    assert_eq!(preserved_l3_ids.len(), 4);
    assert!(store.compact_step().unwrap());
    let after_tier_merge = manifest.live_segments().unwrap();
    assert_eq!(after_tier_merge.len(), 1);
    assert_eq!(after_tier_merge[0].level, SegmentLevel::L3);
    assert!(!preserved_l3_ids.contains(&after_tier_merge[0].seg_id));

    assert!(!store.compact_step().unwrap());
    store.compact_all().unwrap();
    assert_eq!(store.query(&Query::default()).unwrap().len(), total_events);
}

fn seed_four_distinct_cold_buckets(
    cfg: &StoreConfig,
    codecs: &Arc<Codecs>,
) -> (Vec<(StreamId, u8)>, usize) {
    let mut chosen: Vec<(String, StreamId, u8)> = Vec::new();
    let mut used_buckets: HashSet<u8> = HashSet::new();
    for idx in 0..1024usize {
        let name = format!("lazy-room-{idx}");
        let bucket = stream_bucket_parts("edge-lazy", &name);
        if used_buckets.insert(bucket) {
            let sid = StreamId {
                source: InstanceName::try_from("edge-lazy").unwrap(),
                stream: Stream::try_from(name.as_str()).unwrap(),
            };
            chosen.push((name, sid, bucket));
            if chosen.len() == 4 {
                break;
            }
        }
    }
    assert_eq!(chosen.len(), 4);

    let store = Store::open(cfg.clone(), Arc::clone(codecs), Vec::new()).unwrap();
    let mut ts = 1_000i64;
    let mut total_events = 0usize;
    for l2_round in 0..2usize {
        for l1_round in 0..2usize {
            for l0_round in 0..2usize {
                let mut batch = Vec::with_capacity(chosen.len());
                for (s_idx, (stream_name, _, _)) in chosen.iter().enumerate() {
                    let key = format!("k-{s_idx}-{l2_round}-{l1_round}-{l0_round}");
                    batch.push(mk_store_event(
                        "edge-lazy",
                        stream_name,
                        "post",
                        Some(&key),
                        ts,
                        None,
                        &format!("lazy payload {s_idx} {l2_round} {l1_round} {l0_round}"),
                    ));
                    ts += 1;
                }
                total_events += batch.len();
                store.append(&batch).unwrap();
                let _ = store.seal_wal().unwrap();
            }
            assert!(store.compact_step().unwrap());
        }
        assert!(store.compact_step().unwrap());
    }
    drop(store);
    (
        chosen.into_iter().map(|(_, sid, b)| (sid, b)).collect(),
        total_events,
    )
}

#[test]
fn lazy_cold_buckets_stay_unhydrated_on_boot_and_hydrate_only_queried_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;

    let (chosen_streams, total_events) = seed_four_distinct_cold_buckets(&cfg, &codecs);
    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    let hydrated = || {
        reopened
            .inner
            .read
            .catalog
            .load()
            .hydrated_cold_bucket_count()
    };
    let boot_cat = reopened.inner.read.catalog.load();
    assert!(boot_cat.cold.total_segments >= 8);
    assert_eq!(hydrated(), 0);

    let health = reopened.health();
    assert_eq!(health.sealed_segments, boot_cat.total_segments());
    assert_eq!(hydrated(), 0);

    assert_eq!(reopened.streams().unwrap().len(), 4);
    assert_eq!(hydrated(), 0);

    for order in [ReplayOrder::StrictSequence, ReplayOrder::SegmentOrder] {
        let rows = reopened
            .read_after(None, NonZeroUsize::new(128).unwrap(), order)
            .unwrap();
        assert_eq!(rows.len(), total_events);
    }
    assert_eq!(hydrated(), 0);

    assert!(reopened.compact_step().unwrap());
    assert_eq!(hydrated(), 0);

    let (ref s0, b0) = chosen_streams[0];
    let (ref s1, b1) = chosen_streams[1];
    let k0 = Key::try_from("k-0-0-0-0").unwrap();
    assert_eq!(reopened.find(s0, &k0).unwrap().len(), 1);
    assert_eq!(hydrated(), 1);
    assert!(reopened.inner.read.catalog.load().cold.buckets[usize::from(b0)].is_hydrated());
    assert!(!reopened.inner.read.catalog.load().cold.buckets[usize::from(b1)].is_hydrated());

    assert_eq!(
        reopened
            .latest(s0, None, NonZeroUsize::new(4).unwrap())
            .unwrap()
            .len(),
        4
    );
    assert_eq!(hydrated(), 1);

    let mut key_set = HashSet::new();
    key_set.insert(k0);
    assert_eq!(reopened.newest_of(s0, &key_set).unwrap().len(), 1);
    assert_eq!(hydrated(), 1);

    let single_stream_q = Query {
        stream: Some(s0.clone()),
        ..Query::default()
    };
    assert_eq!(reopened.query(&single_stream_q).unwrap().len(), 8);
    assert_eq!(hydrated(), 1);

    assert_eq!(
        reopened
            .latest(s1, None, NonZeroUsize::new(4).unwrap())
            .unwrap()
            .len(),
        4
    );
    assert_eq!(hydrated(), 2);

    assert_eq!(
        reopened.query(&Query::default()).unwrap().len(),
        total_events
    );
    let final_cat = reopened.inner.read.catalog.load();
    let non_empty_buckets = final_cat
        .cold
        .buckets
        .iter()
        .filter(|b| !b.entries.is_empty())
        .count();
    assert_eq!(non_empty_buckets, 4);
    assert_eq!(final_cat.hydrated_cold_bucket_count(), non_empty_buckets);
}

fn read_manifest_meta(path: &Path, key: &str) -> String {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row(
        "SELECT value FROM meta WHERE key = ?1",
        rusqlite::params![key],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn clean_shutdown_skips_segment_sweep_and_crash_boot_sweeps_old_orphans_safely() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    let manifest_path = dir.path().join("manifest.db");

    let store1 = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();
    assert_eq!(store1.inner.local().unwrap().boot_gen, 1);
    store1
        .append(&[
            mk_store_event("src", "room", "post", None, 1_000, None, "live-one"),
            mk_store_event("src", "room", "post", None, 1_001, None, "live-two"),
        ])
        .unwrap();
    let sealed_ids = store1.seal_wal().unwrap();
    assert_eq!(sealed_ids.len(), 1);
    let live_meta = store1
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap()
        .pop()
        .unwrap();
    let live_abs = dir.path().join(&live_meta.rel_path);
    assert!(live_abs.exists());
    assert_eq!(read_manifest_meta(&manifest_path, "clean_shutdown"), "0");
    drop(store1);

    assert_eq!(read_manifest_meta(&manifest_path, "clean_shutdown"), "1");
    assert_eq!(read_manifest_meta(&manifest_path, "boot_gen"), "1");

    let l0_dir = dir.path().join("blocks/L0");
    let clean_boot_canary = l0_dir.join("00000999.eblk");
    let legacy_tmp = l0_dir.join("00000998.eblk.tmp");
    fs::write(&clean_boot_canary, b"orphan-eblk").unwrap();
    fs::write(&legacy_tmp, b"legacy-tmp").unwrap();

    let store2 = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();
    assert_eq!(store2.inner.local().unwrap().boot_gen, 2);
    assert!(store2.inner.local().unwrap().orphan_sweep.lock().is_none());
    assert!(clean_boot_canary.exists());
    assert!(legacy_tmp.exists());
    assert_eq!(read_manifest_meta(&manifest_path, "clean_shutdown"), "0");
    drop(store2);
    assert_eq!(read_manifest_meta(&manifest_path, "clean_shutdown"), "1");

    {
        let conn = rusqlite::Connection::open(&manifest_path).unwrap();
        conn.execute(
            "UPDATE meta SET value = '0' WHERE key = 'clean_shutdown'",
            [],
        )
        .unwrap();
    }
    let expected_floor: u64 = read_manifest_meta(&manifest_path, "next_segment_id")
        .parse()
        .unwrap();
    assert!(expected_floor > 1_000);

    let orphan_below_floor = l0_dir.join(format!("{:08}.eblk", expected_floor - 1));
    let old_gen_tmp = l0_dir.join("00000997.eblk.g2.tmp");
    let future_eblk = l0_dir.join(format!("{expected_floor:08}.eblk"));
    let current_gen_tmp = l0_dir.join(format!("{expected_floor:08}.eblk.g3.tmp"));
    fs::write(&orphan_below_floor, b"crash-orphan").unwrap();
    fs::write(&old_gen_tmp, b"old-gen-tmp").unwrap();
    fs::write(&future_eblk, b"in-flight-current-boot-seg").unwrap();
    fs::write(&current_gen_tmp, b"in-flight-current-boot-tmp").unwrap();

    let store3 = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert_eq!(store3.inner.local().unwrap().boot_gen, 3);
    let sweep_clean = store3
        .inner
        .local()
        .unwrap()
        .orphan_sweep
        .lock()
        .as_ref()
        .is_some_and(PoolHandle::join);
    assert!(sweep_clean);

    assert!(!clean_boot_canary.exists());
    assert!(!orphan_below_floor.exists());
    assert!(!legacy_tmp.exists());
    assert!(!old_gen_tmp.exists());
    assert!(live_abs.exists());
    assert!(future_eblk.exists());
    assert!(current_gen_tmp.exists());
    assert_eq!(store3.query(&Query::default()).unwrap().len(), 2);

    drop(store3);
    assert_eq!(read_manifest_meta(&manifest_path, "clean_shutdown"), "1");
}

#[test]
fn zero_compaction_triggers_terminate_cleanly_in_compact_all() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.l0_compaction_trigger = 0;
    cfg.l1_compaction_trigger = 0;
    cfg.l2_bucket_compaction_trigger = 0;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    // Empty store must not loop infinitely when triggers are zero.
    store.compact_all().unwrap();

    for idx in 0..6i64 {
        let ev = mk_store_event(
            "src",
            &format!("room-{}", idx % 2),
            "post",
            Some(&format!("k-{idx}")),
            1_000 + idx,
            None,
            &format!("zero-trigger-{idx}"),
        );
        store.append(&[ev]).unwrap();
        let _ = store.seal_wal().unwrap();
    }
    store.compact_all().unwrap();
    let rows = store.query(&Query::default()).unwrap();
    assert_eq!(rows.len(), 6);
}

#[test]
fn cache_usage_reports_live_bytes_and_saturating_total() {
    let saturated = CacheUsage {
        readers_bytes: usize::MAX,
        blocks_bytes: 128,
        posting_pages_bytes: 64,
        ingested_pages_bytes: 32,
        key_filters_bytes: 16,
    };
    assert_eq!(saturated.total_bytes(), usize::MAX);

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    let store = Store::open(cfg, codecs, shapes).unwrap();
    assert_eq!(store.cache_usage(), CacheUsage::default());
    assert_eq!(store.cache_usage().total_bytes(), 0);

    let events: Vec<Event> = (0..32i64)
        .map(|i| {
            mk_store_event(
                "src",
                "room-0",
                "post",
                Some(&format!("k-{i}")),
                10_000 + i * 10,
                None,
                &format!("s=7|t=telemetry quorum event {i}"),
            )
        })
        .collect();
    store.append(&events).unwrap();
    let _ = store.seal_wal().unwrap();

    let stream = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room-0").unwrap(),
    };
    let found = store.find(&stream, &Key::try_from("k-5").unwrap()).unwrap();
    assert_eq!(found.len(), 1);
    let text_hits = store
        .query(&Query {
            text: Some("quorum".to_owned()),
            limit: 64,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(text_hits.len(), 32);

    let usage = store.cache_usage();
    assert!(usage.readers_bytes > 0);
    assert!(usage.blocks_bytes > 0);
    assert!(usage.total_bytes() >= usage.readers_bytes + usage.blocks_bytes);
}

#[test]
fn unicode_dual_slab_straddle_reentrant_scratch_and_many_trigrams() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 16;
    let store = Store::open(cfg, codecs, shapes).unwrap();

    let rows = vec![
        mk_store_event(
            "src",
            "room-ru",
            "post",
            Some("r0"),
            10_000,
            None,
            "s=1|t=конец строки при",
        ),
        mk_store_event(
            "src",
            "room-ru",
            "post",
            Some("r1"),
            10_010,
            None,
            "s=1|t=вет старт тут",
        ),
        mk_store_event(
            "src",
            "room-ru",
            "post",
            Some("r2"),
            10_020,
            None,
            "s=1|t=мир ПрИвЕт и Я",
        ),
        mk_store_event(
            "src",
            "room-ru",
            "post",
            Some("r3"),
            10_030,
            None,
            "s=1|t=ловушка \u{046f} без буквы",
        ),
        mk_store_event(
            "src",
            "room-ru",
            "post",
            Some("r4"),
            10_040,
            None,
            "s=1|t=abcdefghijklmnopqrstuvwxyz0123456789 unique long trigram needle",
        ),
    ];
    store.append(&rows).unwrap();
    let _ = store.seal_wal().unwrap();

    // Warm the block cache and verify UnicodeDual skips straddled row boundary and rejects `\u{046f}`.
    let ru_q = Query {
        text: Some("привет".to_owned()),
        limit: 16,
        ..Query::default()
    };
    for _ in 0..2 {
        let mut keys = Vec::new();
        store
            .visit_query(&ru_q, &mut |ev| {
                keys.push(ev.key.map(str::to_owned));
                true
            })
            .unwrap();
        assert_eq!(keys, vec![Some("r2".to_owned())]);
    }

    let ya_q = Query {
        text: Some("я".to_owned()),
        limit: 16,
        ..Query::default()
    };
    let ya_hits = store.query(&ya_q).unwrap();
    assert_eq!(ya_hits.len(), 1);
    assert_eq!(ya_hits[0].event.key.as_ref().map(AsRef::as_ref), Some("r2"));

    // Long needle with >16 unique trigrams exercises QueryTerms overflow AND >6 borrowed posting cap.
    let long_q = Query {
        text: Some("abcdefghijklmnopqrstuvwxyz0123456789".to_owned()),
        limit: 16,
        ..Query::default()
    };
    let mut nested_counts = Vec::new();
    store
        .visit_query(&long_q, &mut |outer| {
            // Re-entrant query inside visitor must not panic on TLS scratch and must not leak matcher.
            let mut inner_keys = Vec::new();
            store
                .visit_query(&ru_q, &mut |inner| {
                    inner_keys.push(inner.key.map(str::to_owned));
                    true
                })
                .unwrap();
            assert_eq!(inner_keys, vec![Some("r2".to_owned())]);
            nested_counts.push(outer.key.map(str::to_owned));
            true
        })
        .unwrap();
    assert_eq!(nested_counts, vec![Some("r4".to_owned())]);
}

#[test]
fn multi_segment_cold_waves_preserve_order_and_limit_stop() {
    use std::cell::Cell;

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    cfg.l0_compaction_trigger = 100;
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();

    for seg_i in 0..12i64 {
        let mut batch = Vec::new();
        for row in 0..16i64 {
            let stream = format!("s-{}", (seg_i * 3 + row) % 12);
            batch.push(mk_store_event(
                "src",
                &stream,
                "post",
                Some(&format!("k-{seg_i}-{row}")),
                100_000 + seg_i * 1_000 + row * 10,
                None,
                &format!("s=42|t=coldwavemarker seg {seg_i} row {row}"),
            ));
        }
        store.append(&batch).unwrap();
        let _ = store.seal_wal().unwrap();
    }
    drop(store);

    let cold_visit = Store::open(cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();
    let q_limited = Query {
        text: Some("coldwavemarker".to_owned()),
        sender: Some(42),
        limit: 25,
        ..Query::default()
    };
    let non_send_count = Cell::new(0usize);
    let mut visited_seqs = Vec::new();
    cold_visit
        .visit_query(&q_limited, &mut |ev| {
            non_send_count.set(non_send_count.get() + 1);
            visited_seqs.push(ev.sequence);
            true
        })
        .unwrap();
    assert_eq!(non_send_count.get(), 25);

    let mut warm_seqs = Vec::new();
    cold_visit
        .visit_query(&q_limited, &mut |ev| {
            warm_seqs.push(ev.sequence);
            true
        })
        .unwrap();
    assert_eq!(visited_seqs, warm_seqs);

    let cold_stop = Store::open(cfg, codecs, shapes).unwrap();
    let mut stopped_at = Vec::new();
    cold_stop
        .visit_query(
            &Query {
                text: Some("coldwavemarker".to_owned()),
                limit: 100,
                ..Query::default()
            },
            &mut |ev| {
                stopped_at.push(ev.sequence);
                stopped_at.len() < 7
            },
        )
        .unwrap();
    assert_eq!(stopped_at.len(), 7);
    assert_eq!(&stopped_at[..], &warm_seqs[..7]);
}

#[test]
fn single_segment_cold_block_waves_match_warm() {
    let single_dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut single_cfg = StoreConfig::new(single_dir.path());
    single_cfg.block_events = 8;
    let single_store =
        Store::open(single_cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();
    let mut single_batch = Vec::new();
    for i in 0..320i64 {
        single_batch.push(mk_store_event(
            "src",
            &format!("room-{:02}", i % 40),
            "post",
            None,
            50_000 + i * 10,
            None,
            &format!(
                "s={}|t=singlewave token {i}",
                if i % 4 == 0 { 99 } else { 1 }
            ),
        ));
    }
    single_store.append(&single_batch).unwrap();
    let _ = single_store.seal_wal().unwrap();
    drop(single_store);

    let cold_single = Store::open(single_cfg, codecs, shapes).unwrap();
    let single_q = Query {
        text: Some("singlewave".to_owned()),
        sender: Some(99),
        limit: 50,
        ..Query::default()
    };
    let cold_rows = cold_single.query(&single_q).unwrap();
    let warm_rows = cold_single.query(&single_q).unwrap();
    assert_eq!(cold_rows.len(), 50);
    assert_eq!(cold_rows, warm_rows);
}

#[test]
#[allow(clippy::too_many_lines)]
fn warm_fast_path_cold_miss_warm_hit_and_caps() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;

    let store = Store::open(cfg.clone(), Arc::clone(&codecs), shapes.clone()).unwrap();
    let mut batch = Vec::new();
    for i in 0..24i64 {
        let key = format!("k-{}", i % 6);
        batch.push(mk_store_event(
            "src",
            if i < 12 { "room-a" } else { "room-b" },
            "post",
            Some(&key),
            10_000 + i * 100,
            None,
            &format!("s={}|t=warmalpha item-{i}", if i % 2 == 0 { 7 } else { 9 }),
        ));
    }
    store.append(&batch).unwrap();
    let _ = store.seal_wal().unwrap();
    drop(store);

    // Cold reopen: readers and blocks are not resident -> all warm probes must bail cleanly.
    let reopened = Store::open(cfg, codecs, shapes).unwrap();
    let sid_a = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room-a").unwrap(),
    };
    let key_1 = Key::try_from("k-1").unwrap();
    let q = Query {
        stream: Some(sid_a.clone()),
        text: Some("warmalpha".to_owned()),
        sender: Some(7),
        limit: 16,
        ..Query::default()
    };

    assert_eq!(reopened.try_streams_warm().unwrap(), None);
    let mut dummy = Vec::new();
    assert_eq!(
        reopened
            .try_visit_query_warm(&q, &mut |ev| {
                dummy.push(ev.sequence);
                true
            })
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );
    assert_eq!(
        reopened
            .try_visit_latest_warm(&sid_a, None, NonZeroUsize::new(5).unwrap(), &mut |ev| {
                dummy.push(ev.sequence);
                true
            })
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );
    assert_eq!(
        reopened
            .try_visit_find_warm(&sid_a, &key_1, &mut |ev| {
                dummy.push(ev.sequence);
                true
            })
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );

    // Warm via blocking reads, then verify inline warm calls complete identically.
    let blocking_streams = reopened.streams().unwrap();
    assert_eq!(reopened.try_streams_warm().unwrap(), Some(blocking_streams));

    // Run blocking query, latest, and find twice so ghost-admitted blocks promote into Full cache.
    let blocking_q = reopened.query(&q).unwrap();
    let _ = reopened.query(&q).unwrap();
    let blocking_latest = reopened
        .latest(&sid_a, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    let _ = reopened
        .latest(&sid_a, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    let blocking_find = reopened.find(&sid_a, &key_1).unwrap();
    let _ = reopened.find(&sid_a, &key_1).unwrap();

    let mut warm_q = Vec::new();
    assert_eq!(
        reopened
            .try_visit_query_warm(&q, &mut |ev| {
                warm_q.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_q, blocking_q);

    let mut warm_latest = Vec::new();
    assert_eq!(
        reopened
            .try_visit_latest_warm(&sid_a, None, NonZeroUsize::new(5).unwrap(), &mut |ev| {
                warm_latest.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_latest, blocking_latest);

    let mut warm_find = Vec::new();
    assert_eq!(
        reopened
            .try_visit_find_warm(&sid_a, &key_1, &mut |ev| {
                warm_find.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_find, blocking_find);

    // Append an unsealed hot event and verify mixed sealed + hot WAL warm parity.
    reopened
        .append(&[mk_store_event(
            "src",
            "room-a",
            "post",
            Some("k-1"),
            99_999,
            None,
            "s=7|t=warmalpha hot-tail",
        )])
        .unwrap();
    let mut hot_warm_q = Vec::new();
    assert_eq!(
        reopened
            .try_visit_query_warm(&q, &mut |ev| {
                hot_warm_q.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(hot_warm_q, reopened.query(&q).unwrap());

    let mut hot_warm_latest = Vec::new();
    assert_eq!(
        reopened
            .try_visit_latest_warm(&sid_a, None, NonZeroUsize::new(5).unwrap(), &mut |ev| {
                hot_warm_latest.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(
        hot_warm_latest,
        reopened
            .latest(&sid_a, None, NonZeroUsize::new(5).unwrap())
            .unwrap()
    );

    // Limit caps (> 256 or 0) must bail to blocking.
    let over_q = Query {
        limit: 257,
        ..q.clone()
    };
    assert_eq!(
        reopened
            .try_visit_query_warm(&over_q, &mut |_| true)
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );
    let zero_q = Query { limit: 0, ..q };
    assert_eq!(
        reopened
            .try_visit_query_warm(&zero_q, &mut |_| true)
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );
    assert_eq!(
        reopened
            .try_visit_latest_warm(&sid_a, None, NonZeroUsize::new(257).unwrap(), &mut |_| true)
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );
}

#[test]
fn warm_fast_path_text_only_rejects_mismatch_and_bails_on_match() {
    let sid_a = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("room-a").unwrap(),
    };
    let no_fts_dir = tempfile::tempdir().unwrap();
    let mut no_fts_cfg = StoreConfig::new(no_fts_dir.path());
    no_fts_cfg.index.fts_enabled = false;
    no_fts_cfg.block_events = 8;
    let no_fts_store = Store::open(no_fts_cfg, Arc::new(Codecs::default()), Vec::new()).unwrap();
    no_fts_store
        .append(&[mk_store_event(
            "src",
            "room-a",
            "post",
            None,
            10_000,
            None,
            "only-needle-here",
        )])
        .unwrap();
    let _ = no_fts_store.seal_wal().unwrap();
    // Warm reader and block page metadata via a blocking query.
    let _ = no_fts_store
        .query(&Query {
            stream: Some(sid_a.clone()),
            limit: 10,
            ..Query::default()
        })
        .unwrap();
    let seg_id = no_fts_store
        .inner
        .read
        .catalog
        .load()
        .hot
        .slabs
        .first()
        .unwrap()
        .entries
        .first()
        .unwrap()
        .meta
        .seg_id;
    let bhash0 = super::hash_seg_u32(seg_id, 0);
    let text_only = Arc::new(super::CachedBlockEntry::TextOnly {
        text: b"only-needle-here".to_vec().into_boxed_slice(),
    });
    let bytes = text_only.approx_bytes();
    no_fts_store
        .inner
        .read
        .blocks
        .insert_sized((seg_id, 0), bhash0, text_only, bytes);

    // Non-matching raw_text rejects TextOnly inline without disk I/O.
    let q_miss = Query {
        stream: Some(sid_a.clone()),
        text: Some("absent-token".to_owned()),
        limit: 10,
        ..Query::default()
    };
    let mut miss_rows = Vec::new();
    assert_eq!(
        no_fts_store
            .try_visit_query_warm(&q_miss, &mut |ev| {
                miss_rows.push(ev.sequence);
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert!(miss_rows.is_empty());

    // Matching raw_text on TextOnly must bail cleanly to NeedsBlocking (zero inline disk I/O).
    let q_match = Query {
        stream: Some(sid_a.clone()),
        text: Some("needle".to_owned()),
        limit: 10,
        ..Query::default()
    };
    assert_eq!(
        no_fts_store
            .try_visit_query_warm(&q_match, &mut |_| true)
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );

    // Text-free query hitting TextOnly must also bail to NeedsBlocking.
    let q_no_text = Query {
        stream: Some(sid_a),
        limit: 10,
        ..Query::default()
    };
    assert_eq!(
        no_fts_store
            .try_visit_query_warm(&q_no_text, &mut |_| true)
            .unwrap(),
        kernel::WarmVisit::NeedsBlocking
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn wait_free_paged_hot_buffer_rolls_prunes_and_rejects_text_straddles() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 10;
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(EngineTestShape)];
    let store = Store::open(cfg, codecs, shapes).unwrap();

    // 1. 16 small appends trigger ActiveHotTail -> immutable HotPage roll.
    for i in 0..16i64 {
        store
            .append(&[mk_store_event(
                "alpha",
                "tail-room",
                "note",
                Some(&format!("tk-{i}")),
                1_000 + i * 10,
                None,
                &format!("s=1|t=small-append-{i}"),
            )])
            .unwrap();
    }
    {
        let state = store.inner.local().unwrap().write.hot.load();
        assert_eq!(state.pages.len(), 1);
        assert_eq!(state.tail.chunks.len(), 0);
        assert_eq!(state.total_events, 16);
    }

    // 2. Large >=512 batch creates zero-copy Slice HotPages, including cross-row straddle trap.
    let parent_origin = kernel::Origin {
        node: NodeId::from_public_key(b"hot-parent-node"),
        sequence: Sequence::new(NonZeroU64::new(99).unwrap()),
    };
    let mut big_batch = Vec::with_capacity(600);
    for i in 0..600i64 {
        let body = match i {
            10 => "s=5|t=prefix-ends-with-foo".to_owned(),
            11 => "s=5|t=bar-starts-next-row".to_owned(),
            12 => "s=5|t=bar-and-real-foobar-match".to_owned(),
            13 => "s=7|t=Привет мир unicode match".to_owned(),
            _ => format!("s=2|t=bulk-row-{i}"),
        };
        let mut ev = mk_store_event(
            "beta",
            "big-room",
            if i == 12 { "alert" } else { "post" },
            (i == 12).then_some("needle-key"),
            10_000 + i * 10,
            None,
            &body,
        );
        if i == 12 {
            ev.parent = Some(parent_origin);
        }
        big_batch.push(ev);
    }
    store.append(&big_batch).unwrap();

    // 3. One trailing event remains in ActiveHotTail.
    store
        .append(&[mk_store_event(
            "gamma",
            "live-tail",
            "ping",
            Some("tail-live-key"),
            50_000,
            None,
            "s=9|t=foobar-in-live-tail",
        )])
        .unwrap();

    let state = store.inner.local().unwrap().write.hot.load();
    assert_eq!(state.pages.len(), 3);
    assert_eq!(state.tail.event_count, 1);
    assert_eq!(state.total_events, 617);

    let health = store.health();
    assert_eq!(health.unsealed_events, 617);

    // Cross-row slab boundary straddle: "foobar" must match ONLY row 12 (in HotPage) and the live tail row,
    // NEVER row 10 ("...foo") + row 11 ("bar...")!
    let q_straddle = Query {
        text: Some("foobar".to_owned()),
        limit: 32,
        ..Query::default()
    };
    let hits = store.query(&q_straddle).unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(
        hits[0].event.key.as_ref().map(AsRef::as_ref),
        Some("needle-key")
    );
    assert_eq!(
        hits[1].event.key.as_ref().map(AsRef::as_ref),
        Some("tail-live-key")
    );

    // Wait-free warm query matches blocking query identically (including straddle & unicode).
    let mut warm_hits = Vec::new();
    assert_eq!(
        store
            .try_visit_query_warm(&q_straddle, &mut |ev| {
                warm_hits.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_hits, hits);

    let q_uni = Query {
        text: Some("привет".to_owned()),
        sender: Some(7),
        limit: 16,
        ..Query::default()
    };
    let uni_hits = store.query(&q_uni).unwrap();
    assert_eq!(uni_hits.len(), 1);
    let mut warm_uni = Vec::new();
    assert_eq!(
        store
            .try_visit_query_warm(&q_uni, &mut |ev| {
                warm_uni.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_uni, uni_hits);

    // Parent, kind, source, stream, time, and key pruning across HotPages.
    let q_parent = Query {
        parent: Some(parent_origin),
        kind: Some(Kind::try_from("alert").unwrap()),
        source: Some(InstanceName::try_from("beta").unwrap()),
        limit: 16,
        ..Query::default()
    };
    assert_eq!(store.query(&q_parent).unwrap().len(), 1);

    let big_sid = StreamId {
        source: InstanceName::try_from("beta").unwrap(),
        stream: Stream::try_from("big-room").unwrap(),
    };
    let needle_key = Key::try_from("needle-key").unwrap();
    let found = store.find(&big_sid, &needle_key).unwrap();
    assert_eq!(found.len(), 1);
    let mut warm_found = Vec::new();
    assert_eq!(
        store
            .try_visit_find_warm(&big_sid, &needle_key, &mut |ev| {
                warm_found.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_found, found);

    let latest_hot = store
        .latest(&big_sid, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    assert_eq!(latest_hot.len(), 5);
    let mut warm_latest = Vec::new();
    assert_eq!(
        store
            .try_visit_latest_warm(&big_sid, None, NonZeroUsize::new(5).unwrap(), &mut |ev| {
                warm_latest.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(warm_latest, latest_hot);

    // Seal all hot pages and confirm sealed results match hot results 100%.
    let sealed_ids = store.seal_wal().unwrap();
    assert!(!sealed_ids.is_empty());
    assert_eq!(store.health().unsealed_events, 0);
    assert_eq!(store.query(&q_straddle).unwrap(), hits);
    assert_eq!(store.query(&q_uni).unwrap(), uni_hits);
    assert_eq!(store.find(&big_sid, &needle_key).unwrap(), found);
    assert_eq!(
        store
            .latest(&big_sid, None, NonZeroUsize::new(5).unwrap())
            .unwrap(),
        latest_hot
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn segment_key_pruning_and_overlay_gated_find_early_stop() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 4;
    cfg.l0_compaction_trigger = 100;
    cfg.l1_compaction_trigger = 100;

    let store = Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap();
    let sid = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("chat").unwrap(),
    };
    let make_ev = |key: Option<&str>, at_ms: i64, body: &str| Event {
        source: InstanceName::try_from("src").unwrap(),
        kind: Kind::try_from("msg").unwrap(),
        version: 1,
        stream: Stream::try_from("chat").unwrap(),
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: kernel::Payload::from(body.as_bytes()),
    };

    // Segment 1: keyless (SegmentKeyRange::Empty) -> must be pruned without opening!
    let mut seg1_events = Vec::new();
    for i in 0..8i64 {
        seg1_events.push(make_ev(None, 1_000 + i * 1_000, &format!("keyless {i}")));
    }
    store.append(&seg1_events).unwrap();
    let seg1_id = store.seal_wal().unwrap()[0];

    // Segment 2: 16 unique sorted keys "m-00".."m-15" across 4 blocks, NO overlays!
    let mut seg2_events = Vec::new();
    for i in 0..16i64 {
        seg2_events.push(make_ev(
            Some(&format!("m-{i:02}")),
            20_000 + i * 1_000,
            &format!("seg2 item {i}"),
        ));
    }
    store.append(&seg2_events).unwrap();
    let seg2_id = store.seal_wal().unwrap()[0];

    // Segment 3: 16 keys across 4 blocks WITH overlays (duplicate "m-01" in block 0 and block 3!).
    let mut seg3_events = Vec::new();
    for i in 0..16i64 {
        let k = if i == 0 || i == 15 {
            "m-01".to_owned()
        } else {
            format!("n-{i:02}")
        };
        seg3_events.push(make_ev(
            Some(&k),
            40_000 + i * 1_000,
            &format!("seg3 item {i}"),
        ));
    }
    store.append(&seg3_events).unwrap();
    let seg3_id = store.seal_wal().unwrap()[0];

    // Hot buffer: another match for "m-01"!
    store
        .append(&[make_ev(Some("m-01"), 90_000, "hot m-01")])
        .unwrap();

    // Clear reader cache to observe exact segment opens during find & newest_of.
    store.inner.read.readers.remove_where(|_| true);
    store.inner.read.blocks.remove_where(|_| true);
    store.inner.read.key_filters.remove_where(|_| true);

    // 1. Disjoint key "a-00" is outside seg2 ("m-00".."m-15") & seg3 ("m-01".."n-14") and seg1 is Empty!
    // ZERO segments should be opened!
    let missing = Key::try_from("a-00").unwrap();
    assert!(store.find(&sid, &missing).unwrap().is_empty());
    assert_eq!(store.cache_usage().readers_bytes, 0);
    let mut missing_set = HashSet::new();
    missing_set.insert(missing.clone());
    assert!(store.newest_of(&sid, &missing_set).unwrap().is_empty());
    assert_eq!(store.cache_usage().readers_bytes, 0);

    // Warm fast path also prunes all 3 segments and completes inline without opening any reader!
    let mut warm_miss = Vec::new();
    assert_eq!(
        store
            .try_visit_find_warm(&sid, &missing, &mut |ev| {
                warm_miss.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert!(warm_miss.is_empty());
    assert_eq!(store.cache_usage().readers_bytes, 0);

    // 2. Find "m-01": must return 4 events total (1 in seg2, 2 in seg3 with overlays, 1 in HotState),
    // and must NOT open keyless seg1!
    let target = Key::try_from("m-01").unwrap();
    let found = store.find(&sid, &target).unwrap();
    assert_eq!(found.len(), 4);
    assert!(
        store
            .inner
            .read
            .readers
            .get(seg1_id, super::hash_seg_id(seg1_id))
            .is_none(),
        "keyless segment should be pruned by SegmentKeyRange::Empty"
    );
    let r2 = store
        .inner
        .read
        .readers
        .get(seg2_id, super::hash_seg_id(seg2_id))
        .unwrap();
    assert!(!r2.has_overlays());
    let r3 = store
        .inner
        .read
        .readers
        .get(seg3_id, super::hash_seg_id(seg3_id))
        .unwrap();
    assert!(r3.has_overlays());

    // 3. Warm find for "m-01" after warming blocks matches cold find 100% AND respects early stop!
    for seg_id in [seg2_id, seg3_id] {
        let reader = store
            .inner
            .read
            .readers
            .get(seg_id, super::hash_seg_id(seg_id))
            .unwrap();
        let _ = store
            .inner
            .load_key_filter_page(seg_id, &reader, 0)
            .unwrap();
        for b in reader.all_blocks().unwrap() {
            let _ = store.inner.read_block_cached(seg_id, &reader, &b).unwrap();
        }
    }
    let mut warm_hits = Vec::new();
    assert_eq!(
        store
            .try_visit_find_warm(&sid, &target, &mut |ev| {
                warm_hits.push(ev.to_owned());
                true
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    warm_hits.sort_by_key(|e| e.sequence);
    assert_eq!(warm_hits, found);

    // Caller early stop (returning false on first match) stops immediately across segments & hot!
    let mut first_only = Vec::new();
    assert_eq!(
        store
            .try_visit_find_warm(&sid, &target, &mut |ev| {
                first_only.push(ev.to_owned());
                false
            })
            .unwrap(),
        kernel::WarmVisit::Complete
    );
    assert_eq!(first_only.len(), 1);

    // 4. newest_of("m-01") returns the HotState entry without needing older blocks,
    // and newest_of("m-02") returns seg2's entry while skipping keyless seg1!
    store.inner.read.readers.remove_where(|_| true);
    let k_m02 = Key::try_from("m-02").unwrap();
    let mut set_m02 = HashSet::new();
    set_m02.insert(k_m02.clone());
    let newest = store.newest_of(&sid, &set_m02).unwrap();
    assert_eq!(newest.len(), 1);
    assert_eq!(newest[&k_m02].event.payload.as_ref(), b"seg2 item 2");
    assert!(
        store
            .inner
            .read
            .readers
            .get(seg1_id, super::hash_seg_id(seg1_id))
            .is_none()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn ascii_query_matches_unshaped_binary_rows_before_and_after_seal_cold_and_warm() {
    let sid = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("bin-room").unwrap(),
    };
    let mk_bin = |at_ms: i64, bytes: &[u8]| Event {
        source: sid.source.clone(),
        kind: Kind::try_from("blob").unwrap(),
        version: 1,
        stream: sid.stream.clone(),
        key: None,
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: kernel::Payload::from(bytes),
    };
    let q_needle = Query {
        stream: Some(sid.clone()),
        text: Some("needle".to_owned()),
        limit: 128,
        ..Query::default()
    };

    // (a) IndexConfig { fts_enabled: false, .. } with b"\xffneedle\xfe" before seal_wal,
    // after seal_wal cold, and after seal_wal warm/cached (plus try_visit_query_warm).
    {
        let dir = tempfile::tempdir().unwrap();
        let make_cfg = || {
            let mut cfg = StoreConfig::new(dir.path());
            cfg.index.fts_enabled = false;
            cfg.block_events = 8;
            cfg
        };
        let store = Store::open(make_cfg(), Arc::new(Codecs::default()), Vec::new()).unwrap();
        let target_seq = store.append(&[mk_bin(10_000, b"\xffneedle\xfe")]).unwrap();
        let _ = store
            .append(&[mk_bin(10_001, b"\xffunrelated\xfe")])
            .unwrap();

        // Before seal_wal (hot WAL).
        let hot_hits = store.query(&q_needle).unwrap();
        assert_eq!(hot_hits.len(), 1);
        assert_eq!(hot_hits[0].sequence, target_seq);
        assert_eq!(hot_hits[0].event.payload.as_ref(), b"\xffneedle\xfe");

        let _ = store.seal_wal().unwrap();
        drop(store);

        // Reopen for guaranteed cold read.
        let cold_store = Store::open(make_cfg(), Arc::new(Codecs::default()), Vec::new()).unwrap();

        // Repeated non-ASCII misses must NOT admit CachedBlockEntry::TextOnly for unshaped binary blocks.
        let q_unicode_miss = Query {
            stream: Some(sid.clone()),
            text: Some("caf\u{00e9}".to_owned()),
            limit: 16,
            ..Query::default()
        };
        for _ in 0..3 {
            assert!(cold_store.query(&q_unicode_miss).unwrap().is_empty());
        }
        let seg_id = cold_store
            .inner
            .read
            .catalog
            .load()
            .hot
            .slabs
            .first()
            .unwrap()
            .entries
            .first()
            .unwrap()
            .meta
            .seg_id;
        let bhash0 = super::hash_seg_u32(seg_id, 0);
        assert!(
            !matches!(
                cold_store
                    .inner
                    .read
                    .blocks
                    .get((seg_id, 0), bhash0)
                    .as_deref(),
                Some(super::CachedBlockEntry::TextOnly { .. })
            ),
            "unshaped binary block must never be admitted as TextOnly"
        );
        // Clear any full-block promotion from the repeated miss probes so the next query tests a fresh cold read.
        cold_store.inner.read.blocks.remove((seg_id, 0), bhash0);

        // Cold query after seal_wal.
        let cold_hits = cold_store.query(&q_needle).unwrap();
        assert_eq!(cold_hits.len(), 1);
        assert_eq!(cold_hits[0].sequence, target_seq);
        assert_eq!(cold_hits[0].event.payload.as_ref(), b"\xffneedle\xfe");

        // Promote block to cache (second hit after ghost touch) and verify cached warm queries.
        let warm_hits_1 = cold_store.query(&q_needle).unwrap();
        assert_eq!(warm_hits_1.len(), 1);
        assert_eq!(warm_hits_1[0].sequence, target_seq);
        let cached_entry = cold_store
            .inner
            .read
            .blocks
            .get((seg_id, 0), bhash0)
            .expect("block should be cached as full CachedBlock");
        let cached_block = cached_entry
            .as_block()
            .expect("entry must be CachedBlockEntry::Block");
        assert!(cached_block.has_unshaped_rest_rows());
        assert!(!cached_block.has_single_span_rows());

        let warm_hits_2 = cold_store.query(&q_needle).unwrap();
        assert_eq!(warm_hits_2.len(), 1);
        assert_eq!(warm_hits_2[0].sequence, target_seq);

        let mut warm_inline = Vec::new();
        assert_eq!(
            cold_store
                .try_visit_query_warm(&q_needle, &mut |ev| {
                    warm_inline.push(ev.to_owned());
                    true
                })
                .unwrap(),
            kernel::WarmVisit::Complete
        );
        assert_eq!(warm_inline.len(), 1);
        assert_eq!(warm_inline[0].sequence, target_seq);
        assert_eq!(warm_inline[0].event.payload.as_ref(), b"\xffneedle\xfe");
    }

    // (b) Default fts_enabled: true with >64 UTF-8 rows matching "needle" plus an unshaped
    // binary row b"\xffneedle\xfe" in the same block -> returned in BOTH cold and warm queries.
    {
        let dir = tempfile::tempdir().unwrap();
        let make_cfg = || {
            let mut cfg = StoreConfig::new(dir.path());
            cfg.block_events = 128;
            cfg
        };
        let store = Store::open(make_cfg(), Arc::new(Codecs::default()), Vec::new()).unwrap();
        let mut batch = Vec::with_capacity(65);
        for i in 0..65usize {
            let text = format!("utf8 row {i} needle payload");
            batch.push(mk_bin(20_000 + i64::try_from(i).unwrap(), text.as_bytes()));
        }
        let _ = store.append(&batch).unwrap();
        let binary_seq = store.append(&[mk_bin(20_100, b"\xffneedle\xfe")]).unwrap();

        let hot_hits = store.query(&q_needle).unwrap();
        assert_eq!(hot_hits.len(), 66);
        assert!(hot_hits.iter().any(|e| e.sequence == binary_seq));

        let _ = store.seal_wal().unwrap();
        drop(store);

        let cold_store = Store::open(make_cfg(), Arc::new(Codecs::default()), Vec::new()).unwrap();

        // Cold query (first read after reopen).
        let cold_hits = cold_store.query(&q_needle).unwrap();
        assert_eq!(cold_hits.len(), 66);
        let cold_bin = cold_hits
            .iter()
            .find(|e| e.sequence == binary_seq)
            .expect("cold query must include unshaped binary row");
        assert_eq!(cold_bin.event.payload.as_ref(), b"\xffneedle\xfe");

        // Warm blocking query (hits CachedBlock).
        let warm_hits = cold_store.query(&q_needle).unwrap();
        assert_eq!(warm_hits.len(), 66);
        let warm_bin = warm_hits
            .iter()
            .find(|e| e.sequence == binary_seq)
            .expect("warm query must include unshaped binary row");
        assert_eq!(warm_bin.event.payload.as_ref(), b"\xffneedle\xfe");

        // Warm inline query.
        let mut warm_inline = Vec::new();
        assert_eq!(
            cold_store
                .try_visit_query_warm(&q_needle, &mut |ev| {
                    warm_inline.push(ev.to_owned());
                    true
                })
                .unwrap(),
            kernel::WarmVisit::Complete
        );
        assert_eq!(warm_inline.len(), 66);
        assert!(warm_inline.iter().any(|e| e.sequence == binary_seq));
    }
}

#[test]
fn try_streams_warm_snapshot_order_includes_streams_across_seal() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    let store = Arc::new(Store::open(cfg, Arc::new(Codecs::default()), Vec::new()).unwrap());

    let mk_sid = |name: &str| StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from(name).unwrap(),
    };
    let sid_a = mk_sid("stream-a");
    let sid_b = mk_sid("stream-b");

    // Sealed stream A + hot WAL stream B.
    store
        .append(&[mk_store_event(
            "src", "stream-a", "post", None, 1_000, None, "a",
        )])
        .unwrap();
    let _ = store.seal_wal().unwrap();
    assert_eq!(store.streams().unwrap(), vec![sid_a.clone()]);
    assert_eq!(store.try_streams_warm().unwrap(), Some(vec![sid_a.clone()]));

    store
        .append(&[mk_store_event(
            "src", "stream-b", "post", None, 2_000, None, "b",
        )])
        .unwrap();
    let expected_ab = store.streams().unwrap();
    assert_eq!(expected_ab, vec![sid_a.clone(), sid_b.clone()]);
    assert_eq!(store.try_streams_warm().unwrap(), Some(expected_ab));

    // Concurrent seal_wal loop: once a stream is appended, try_streams_warm must never return
    // Some(list) with that stream missing across the hot -> sealed transition.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let committed_max = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader_store = Arc::clone(&store);
    let reader_done = Arc::clone(&done);
    let reader_committed = Arc::clone(&committed_max);
    let reader = std::thread::spawn(move || {
        while !reader_done.load(std::sync::atomic::Ordering::Acquire) {
            let floor = reader_committed.load(std::sync::atomic::Ordering::Acquire);
            if let Some(list) = reader_store.try_streams_warm().unwrap() {
                assert!(list.contains(&mk_sid("stream-a")));
                assert!(list.contains(&mk_sid("stream-b")));
                for idx in 0..floor {
                    let expected = mk_sid(&format!("stream-c-{idx:02}"));
                    assert!(
                        list.contains(&expected),
                        "try_streams_warm dropped committed stream {expected:?} during seal_wal"
                    );
                }
            }
        }
    });

    for idx in 0..12usize {
        let name = format!("stream-c-{idx:02}");
        store
            .append(&[mk_store_event(
                "src",
                &name,
                "post",
                None,
                3_000 + i64::try_from(idx).unwrap(),
                None,
                "c",
            )])
            .unwrap();
        committed_max.store(idx + 1, std::sync::atomic::Ordering::Release);
        let _ = store.seal_wal().unwrap();
        // Warm the newly sealed segment reader and confirm exact parity with streams().
        let blocking = store.streams().unwrap();
        assert_eq!(store.try_streams_warm().unwrap(), Some(blocking));
    }

    done.store(true, std::sync::atomic::Ordering::Release);
    reader.join().unwrap();
}

#[test]
fn slab_planes_threshold_stream_pruning_and_simd_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.l0_compaction_trigger = 16;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    // Seal 4 distinct small bloom-only segments (< SLAB_PLANE_MIN_BLOOMS = 5):
    // bit-planes must stay unallocated (None) while pruning remains exact.
    let extreme_times = [i64::MIN / 2, -1_000, 1_000, i64::MAX / 2];
    for (idx, &ts_ms) in extreme_times.iter().enumerate() {
        let stream = format!("stream-plane-{idx}");
        let mut ev = mk_store_event(
            "src",
            &stream,
            "post",
            Some(&format!("k-{idx}")),
            ts_ms,
            None,
            &format!("uniquetok{idx:02} body"),
        );
        ev.ingested_at = Timestamp::from_millis(ts_ms);
        store.append(&[ev]).unwrap();
        let _ = store.seal_wal().unwrap();
    }

    let cat4 = store.inner.read.catalog.load();
    assert_eq!(cat4.hot.slabs.len(), 1);
    assert!(cat4.hot.slabs[0].fts_planes.is_none());
    assert!(cat4.hot.slabs[0].ingested_planes.is_none());
    assert_eq!(cat4.hot.slabs[0].stream_planes.len(), 4);

    // Stream pruning across query, latest, find, newest_of without opening non-matching segments.
    store.inner.read.readers.remove_where(|_| true);
    let sid2 = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("stream-plane-2").unwrap(),
    };
    let q_stream = Query {
        stream: Some(sid2),
        text: Some("uniquetok02".to_owned()),
        ..Query::default()
    };
    assert_eq!(store.query(&q_stream).unwrap().len(), 1);
    assert!(store.inner.read.readers.approx_bytes() > 0);
    let miss_sid = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("nonexistent-stream").unwrap(),
    };
    let q_miss_stream = Query {
        stream: Some(miss_sid.clone()),
        ..Query::default()
    };
    store.inner.read.readers.remove_where(|_| true);
    assert!(store.query(&q_miss_stream).unwrap().is_empty());
    assert!(
        store
            .latest(&miss_sid, None, NonZeroUsize::new(4).unwrap())
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .find(&miss_sid, &Key::try_from("k-0").unwrap())
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.inner.read.readers.approx_bytes(), 0);

    // SIMD bounds pruning across extreme i64::MIN/2..i64::MAX/2 timestamps.
    let q_extreme_hi = Query {
        since: Some(Timestamp::from_millis(i64::MAX / 2)),
        ..Query::default()
    };
    let hi_rows = store.query(&q_extreme_hi).unwrap();
    assert_eq!(hi_rows.len(), 1);
    assert_eq!(hi_rows[0].event.at.as_millis(), i64::MAX / 2);

    let q_extreme_lo = Query {
        until: Some(Timestamp::from_millis(i64::MIN / 2)),
        ..Query::default()
    };
    let lo_rows = store.query(&q_extreme_lo).unwrap();
    assert_eq!(lo_rows.len(), 1);
    assert_eq!(lo_rows[0].event.at.as_millis(), i64::MIN / 2);

    // Seal a 5th bloom segment -> hits SLAB_PLANE_MIN_BLOOMS = 5 and allocates bit-planes!
    store
        .append(&[mk_store_event(
            "src",
            "stream-plane-4",
            "post",
            Some("k-4"),
            2_000,
            None,
            "uniquetok04 fifth",
        )])
        .unwrap();
    let _ = store.seal_wal().unwrap();
    let cat5 = store.inner.read.catalog.load();
    assert!(cat5.hot.slabs[0].fts_planes.is_some());
    let q_tok4 = Query {
        text: Some("uniquetok04".to_owned()),
        ..Query::default()
    };
    assert_eq!(store.query(&q_tok4).unwrap().len(), 1);
}

#[test]
fn lazy_segment_iter_skips_older_cold_bucket_hydration_on_bounded_limit() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;

    let (_chosen_streams, _total_events) = seed_four_distinct_cold_buckets(&cfg, &codecs);
    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    let hydrated = || {
        reopened
            .inner
            .read
            .catalog
            .load()
            .hydrated_cold_bucket_count()
    };
    assert_eq!(hydrated(), 0);

    // Bounded global query (limit = 1) should hydrate ONLY the newest cold bucket(s) needed
    // to produce the top event, leaving older cold buckets unhydrated!
    let top1 = reopened
        .query(&Query {
            limit: 1,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(top1.len(), 1);
    assert_eq!(
        hydrated(),
        1,
        "expected LazySegmentIter to hydrate only the newest cold bucket on limit=1"
    );
}

#[test]
fn oneshot_cold_lookup_and_ghost_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_events = 32;
    let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();

    // Generate enough unique trigrams (> 1,500) so the segment exceeds 64 KiB (posting pages
    // are on disk rather than inlined in the small-L0 tail).
    let mut batch = Vec::with_capacity(900);
    for i in 0..900usize {
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let c = char::from(b'a' + u8::try_from((i * 7 + 3) % 26).unwrap());
        let extra = if i == 450 {
            "oneshotneedle450"
        } else {
            "fillerword"
        };
        batch.push(mk_store_event(
            "src",
            "room-oneshot",
            "post",
            Some(&format!("k-{i:04}")),
            1_700_000_000_000 + i64::try_from(i * 10).unwrap(),
            None,
            &format!("{extra} {a}{b}{c}{i:04} z{c}{b}{a}q payload_padding_{i:04}_abcdefghij"),
        ));
    }
    store.append(&batch).unwrap();
    let sealed = store.seal_wal().unwrap();
    assert_eq!(sealed.len(), 1);
    drop(store);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert_eq!(reopened.inner.read.posting_pages.approx_bytes(), 0);

    // 1st cold query on a single-trigram term ("zxx" / 3-char needle -> 1 uncached term on 1 page):
    // ghost ring has not seen this page -> runs OneShot lookup -> 0 posting_pages cached!
    let q_hit = Query {
        text: Some("450".to_owned()),
        ..Query::default()
    };
    let first_hits = reopened.query(&q_hit).unwrap();
    assert!(!first_hits.is_empty());
    assert_eq!(
        reopened.inner.read.posting_pages.approx_bytes(),
        0,
        "first cold single-term touch must use OneShot lookup without admitting full page"
    );

    // 2nd query on the same posting page -> ghost hit -> promotes full page into posting_pages!
    let second_hits = reopened.query(&q_hit).unwrap();
    assert_eq!(second_hits.len(), first_hits.len());
    assert!(
        reopened.inner.read.posting_pages.approx_bytes() > 0,
        "second touch on ghost-recorded page must admit full DecodedPostingPage"
    );
}

struct EngineCountingCodec {
    full_decodes: Arc<std::sync::atomic::AtomicUsize>,
    prefix_decodes: Arc<std::sync::atomic::AtomicUsize>,
}

impl kernel::Codec for EngineCountingCodec {
    fn id(&self) -> kernel::CodecId {
        kernel::CodecId(44)
    }

    fn name(&self) -> &'static str {
        "engine-count"
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, kernel::CodecError> {
        let mut out = Vec::with_capacity(block.len());
        let z = crate::postings::zstd_compress_tl(block, 3).unwrap_or_else(|| block.to_vec());
        if z.len() < block.len() {
            out.push(1);
            out.extend_from_slice(&z);
        } else {
            out.push(0);
            out.extend_from_slice(block);
        }
        Ok(out)
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, kernel::CodecError> {
        self.full_decodes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (&tag, body) = packed
            .split_first()
            .ok_or(kernel::CodecError::Damaged("empty"))?;
        if tag == 0 {
            return Ok(body.to_vec());
        }
        crate::postings::zstd_decompress_tl(body, raw_size)
            .ok_or(kernel::CodecError::Damaged("zstd"))
    }

    fn decode_prefix_into(
        &self,
        packed: &[u8],
        raw_size: usize,
        prefix_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), kernel::CodecError> {
        let want = prefix_size.min(raw_size);
        if want >= raw_size {
            *out = self.decode(packed, raw_size)?;
            return Ok(());
        }
        self.prefix_decodes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (&tag, body) = packed
            .split_first()
            .ok_or(kernel::CodecError::Damaged("empty"))?;
        if tag == 0 {
            if body.len() != raw_size {
                return Err(kernel::CodecError::Damaged("len"));
            }
            out.clear();
            out.extend_from_slice(&body[..want]);
            return Ok(());
        }
        if crate::postings::zstd_decompress_prefix_tl_into(body, raw_size, want, out) {
            Ok(())
        } else {
            Err(kernel::CodecError::Damaged("zstd prefix"))
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn multigran_query_parity_universal_minigroup_rare_bigram_cold_and_warm() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 256;
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_cache_entries = 128;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    // 20 blocks (5,120 events): triggers Universal, MiniGroup16, promoted Row, and rare bigram.
    let mut batch = Vec::with_capacity(20 * 256);
    for blk in 0..20usize {
        for row in 0..256usize {
            let idx = blk * 256 + row;
            let mut body = format!(
                "universalalpha commonphrase filler_row_{idx:04} block_{blk:02} padding text"
            );
            if blk == 3 && row == 5 {
                body.push_str(" universalalpha qx");
            }
            if blk < 10 && row < 10 {
                body.push_str(" promorowterm");
            }
            if blk < 4 && row < 70 {
                body.push_str(" mgclustered");
            }
            let mut ev = mk_store_event(
                "src",
                "room-multigran",
                "post",
                None,
                1_700_000_000_000 + i64::try_from(idx * 10).unwrap(),
                None,
                &body,
            );
            ev.ingested_at =
                Timestamp::from_millis(1_800_000_000_000 + i64::try_from(idx).unwrap());
            batch.push(ev);
        }
    }
    store.append(&batch).unwrap();
    let _ = store.seal_wal().unwrap();

    // Verify all 4 posting granularities return exact results on cold AND warm paths.
    let cases: [(&str, usize); 7] = [
        ("universalalpha", 20 * 256),
        ("universalalpha zzzabsent", 0),
        ("universalalpha qx", 1),
        ("qx", 1),
        ("promorowterm", 100),
        ("mgclustered", 4 * 70),
        ("promorowterm mgclustered", 4 * 10),
    ];

    for (needle, expected_len) in cases {
        // Cold scan (clear block cache first).
        store.inner.read.blocks.remove_where(|_| true);
        let q = Query {
            text: Some(needle.to_owned()),
            ..Query::default()
        };
        let cold = store.query(&q).unwrap();
        assert_eq!(
            cold.len(),
            expected_len,
            "cold mismatch for needle={needle}"
        );

        // Warm scan with limit <= INLINE_MAX_LIMIT after warming caches.
        let lim_q = Query {
            text: Some(needle.to_owned()),
            limit: expected_len.clamp(1, 32),
            ..Query::default()
        };
        let _ = store.query(&lim_q).unwrap();
        let _ = store.query(&lim_q).unwrap();
        let mut warm_seqs = Vec::new();
        let warm_status = store
            .try_visit_query_warm(&lim_q, &mut |stored| {
                warm_seqs.push(stored.sequence);
                true
            })
            .unwrap();
        if warm_status == kernel::WarmVisit::Complete {
            assert_eq!(
                warm_seqs.len(),
                expected_len.min(lim_q.limit),
                "warm mismatch for needle={needle}"
            );
        }
    }

    // MiniGroup16 + IngestedIndex intersection check.
    let ing_q = Query {
        text: Some("mgclustered".to_owned()),
        ingested_since: Some(Timestamp::from_millis(1_800_000_000_000)),
        ingested_until: Some(Timestamp::from_millis(1_800_000_000_050)),
        ..Query::default()
    };
    let ing_hits = store.query(&ing_q).unwrap();
    assert_eq!(ing_hits.len(), 51);
}

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_multi_seg_latest_and_empty_hot_fast_path() {
    let dir = tempfile::tempdir().unwrap();
    let full_decodes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prefix_decodes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut codecs = Codecs::default();
    codecs
        .add(EngineCountingCodec {
            full_decodes: Arc::clone(&full_decodes),
            prefix_decodes: Arc::clone(&prefix_decodes),
        })
        .unwrap();
    let codecs = Arc::new(codecs);

    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    cfg.text_codec = "engine-count".to_owned();
    cfg.l0_compaction_trigger = 1;
    cfg.l1_compaction_trigger = 1;
    cfg.l2_bucket_compaction_trigger = 4;
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_cache_entries = 256;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let stream = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("chat-latest").unwrap(),
    };

    // Segment A (older, compacted to L2 so EngineCountingCodec encodes Text!):
    // 140 blocks * 8 = 1,120 events (spans 2 BlockMeta pages since PAGE_BLOCKS=128!),
    // timestamps 1_000..=3_238 (step 2).
    let mut older_events = Vec::with_capacity(140 * 8);
    for i in 0..(140 * 8usize) {
        older_events.push(mk_store_event(
            "src",
            "chat-latest",
            "post",
            None,
            1_000 + i64::try_from(i * 2).unwrap(),
            None,
            &format!("segment A old message {i:04} padding payload text for compression "),
        ));
    }
    store.append(&older_events).unwrap();
    store.compact_all().unwrap();
    let seg_a_list = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap();
    assert_eq!(seg_a_list.len(), 1);
    assert_eq!(seg_a_list[0].level, SegmentLevel::L2);
    let seg_a_id = seg_a_list[0].seg_id;

    // Segment B (newer L0): 32 events with timestamps 2_800..=4_040 plus an exact winner at 3_237.
    let mut newer_events = Vec::with_capacity(33);
    for i in 0..32usize {
        newer_events.push(mk_store_event(
            "src",
            "chat-latest",
            "post",
            None,
            2_800 + i64::try_from(i * 40).unwrap(),
            None,
            &format!("segment B newer message {i:04} padding payload text for compression "),
        ));
    }
    newer_events.push(mk_store_event(
        "src",
        "chat-latest",
        "post",
        None,
        3_237,
        None,
        "segment B exact winner at 3237",
    ));
    store.append(&newer_events).unwrap();
    let sealed_b = store.seal_wal().unwrap();
    assert_eq!(sealed_b.len(), 1);

    // before=(3_238, FIRST) excludes Seg A's 3_238 (seq > FIRST) while Seg A still has
    // meta.latest_at=3_238 >= Seg B's 3_237 -> visit_latest MUST open Seg A, yet Seg B (3_237)
    // beats Seg A (3_236)!
    let before_overlap = Cursor {
        at: Timestamp::from_millis(3_238),
        sequence: Sequence::FIRST,
    };

    store.inner.read.blocks.remove_where(|_| true);
    store.inner.read.readers.remove_where(|_| true);
    full_decodes.store(0, std::sync::atomic::Ordering::SeqCst);
    prefix_decodes.store(0, std::sync::atomic::Ordering::SeqCst);

    let overlap_top1 = store
        .latest(&stream, Some(before_overlap), NonZeroUsize::new(1).unwrap())
        .unwrap();
    assert_eq!(overlap_top1.len(), 1);
    assert_eq!(overlap_top1[0].event.at.as_millis(), 3_237);

    // Segment A WAS opened by the heap (latest_at=3_238 >= 3_237), loaded ONLY 1 of its 2
    // BlockMeta pages, and decoded ZERO Text bytes (only Times+Sequences)!
    let reader_a = store
        .inner
        .read
        .readers
        .get(seg_a_id, hash_seg_id(seg_a_id))
        .expect("Segment A should have been opened by heap");
    assert_eq!(
        reader_a.loaded_page_count(),
        1,
        "lazy reverse BlockMeta cursor must load only the tail page of Segment A"
    );
    assert_eq!(
        full_decodes.load(std::sync::atomic::Ordering::SeqCst)
            + prefix_decodes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "lazy multi-segment latest must NOT decode Text/Rest on losing Segment A (only Times+Sequences)"
    );

    // Now query limit=10 spanning into Segment A: Segment A now WINS rows and decodes via prefix/lazy!
    let mixed = store
        .latest(
            &stream,
            Some(before_overlap),
            NonZeroUsize::new(10).unwrap(),
        )
        .unwrap();
    assert_eq!(mixed.len(), 10);
    assert_eq!(mixed[0].event.at.as_millis(), 3_237);
    assert_eq!(mixed[1].event.at.as_millis(), 3_236);
    for pair in mixed.windows(2) {
        assert!(Cursor::of(&pair[0]) > Cursor::of(&pair[1]));
    }
    assert!(
        full_decodes.load(std::sync::atomic::Ordering::SeqCst)
            + prefix_decodes.load(std::sync::atomic::Ordering::SeqCst)
            >= 1,
        "Segment A must decode Text when it actually wins rows"
    );

    // Per-stream empty-hot fast path even when WAL has unsealed events for another stream!
    let stream_c = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("only-seg-c").unwrap(),
    };
    let isolated_events: Vec<Event> = (0..16i64)
        .map(|i| {
            mk_store_event(
                "src",
                "only-seg-c",
                "post",
                None,
                5_000 + i * 10,
                None,
                &format!("stream c payload {i:02} repeated padding "),
            )
        })
        .collect();
    store.append(&isolated_events).unwrap();
    let _ = store.seal_wal().unwrap();

    // Append unsealed hot WAL events to a DIFFERENT stream!
    store
        .append(&[mk_store_event(
            "src",
            "unrelated-hot-stream",
            "post",
            None,
            9_000,
            None,
            "hot wal event for another stream",
        )])
        .unwrap();

    store.inner.read.blocks.remove_where(|_| true);
    let c_cold = store
        .latest(&stream_c, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    assert_eq!(c_cold.len(), 5);
    assert_eq!(c_cold[0].event.at.as_millis(), 5_150);
    // 1st cold single-segment latest bypassed CachedBlock admission via visit_latest_single_segment!
    assert_eq!(store.inner.read.blocks.approx_bytes(), 0);

    // 2nd call warms stream_c's block; then try_visit_latest_warm completes inline despite hot WAL!
    let c_warm_prep = store
        .latest(&stream_c, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    assert_eq!(c_warm_prep, c_cold);
    let mut warm_seen = Vec::new();
    let warm_status = store
        .try_visit_latest_warm(&stream_c, None, NonZeroUsize::new(5).unwrap(), &mut |ev| {
            warm_seen.push(ev.at.as_millis());
            true
        })
        .unwrap();
    assert_eq!(warm_status, kernel::WarmVisit::Complete);
    assert_eq!(warm_seen, vec![5_150, 5_140, 5_130, 5_120, 5_110]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn block_scheduler_prefers_warm_and_dense_cold_blocks_on_limit() {
    let dir = tempfile::tempdir().unwrap();
    let full_decodes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prefix_decodes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut codecs = Codecs::default();
    codecs
        .add(EngineCountingCodec {
            full_decodes: Arc::clone(&full_decodes),
            prefix_decodes: Arc::clone(&prefix_decodes),
        })
        .unwrap();
    let codecs = Arc::new(codecs);

    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 32;
    cfg.text_codec = "engine-count".to_owned();
    cfg.l0_compaction_trigger = 1;
    cfg.l1_compaction_trigger = 1;
    cfg.l2_bucket_compaction_trigger = 4;
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_cache_entries = 128;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    // 12 blocks * 32 rows = 384 rows, compacted to L2 so EngineCountingCodec encodes Text!
    // - Blocks 0..11: 1 match each for "knapsackhit" (row 0); block 3 will be pre-warmed.
    // - Block 11: 20 matches (rows 0..20) — dense cold block!
    let mut batch = Vec::with_capacity(12 * 32);
    for blk in 0..12usize {
        for row in 0..32usize {
            let idx = blk * 32 + row;
            let hit = (blk < 11 && row == 0) || (blk == 11 && row < 20);
            let tag = if hit { "knapsackhit" } else { "ordinarymsg" };
            let warm_marker = if blk == 3 && row == 0 {
                " warmblockthreeonly"
            } else {
                ""
            };
            batch.push(mk_store_event(
                "src",
                "room-sched",
                "post",
                None,
                1_700_000_000_000 + i64::try_from(idx * 10).unwrap(),
                None,
                &format!("{tag}{warm_marker} payload row {idx:04} repeated padding words "),
            ));
        }
    }
    store.append(&batch).unwrap();
    store.compact_all().unwrap();
    let live = store
        .inner
        .local()
        .unwrap()
        .manifest
        .live_segments()
        .unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].level, SegmentLevel::L2);
    let seg_meta = &live[0];

    // 1. Pre-warm ONLY block 3 into read.blocks (within limit=1 window of remaining*4 = 4 hits!).
    store.inner.read.blocks.remove_where(|_| true);
    let reader = store.inner.open_segment(seg_meta).unwrap();
    let blk3_meta = reader.block_meta_by_id(3).unwrap().unwrap();
    let _ = store
        .inner
        .read_block_cached(seg_meta.seg_id, &reader, &blk3_meta)
        .unwrap();

    // Query with limit=1 must visit warm block 3 FIRST -> 0 cold text decodes!
    full_decodes.store(0, std::sync::atomic::Ordering::SeqCst);
    prefix_decodes.store(0, std::sync::atomic::Ordering::SeqCst);
    let hit1 = store
        .query(&Query {
            text: Some("knapsackhit".to_owned()),
            limit: 1,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(hit1.len(), 1);
    assert!(
        std::str::from_utf8(hit1[0].event.payload.as_ref())
            .unwrap()
            .contains("warmblockthreeonly")
    );
    assert_eq!(
        full_decodes.load(std::sync::atomic::Ordering::SeqCst)
            + prefix_decodes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "block scheduler must serve warm block 3 before decoding any cold block"
    );

    // 2. Evict all blocks; query with limit=10 (window target = 40 -> pulls all 12 blocks!)
    // must prioritize dense block 11 (20 hits) BEFORE sparse blocks 0..10, completing in
    // strictly fewer than 10 cold block decodes (and >= 1 proving counting codec is active)!
    store.inner.read.blocks.remove_where(|_| true);
    full_decodes.store(0, std::sync::atomic::Ordering::SeqCst);
    prefix_decodes.store(0, std::sync::atomic::Ordering::SeqCst);
    let hit10 = store
        .query(&Query {
            text: Some("knapsackhit".to_owned()),
            limit: 10,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(hit10.len(), 10);
    let cold_decodes = full_decodes.load(std::sync::atomic::Ordering::SeqCst)
        + prefix_decodes.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        (1..10).contains(&cold_decodes),
        "dense-first block scheduling must decode 1..10 blocks for limit=10, got {cold_decodes}"
    );

    // 3. Unlimited query (limit=0) returns all 31 matching rows in ascending sequence order.
    let all_hits = store
        .query(&Query {
            text: Some("knapsackhit".to_owned()),
            limit: 0,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(all_hits.len(), 31);
    assert!(all_hits.windows(2).all(|w| w[0].sequence < w[1].sequence));
}

#[test]
fn concurrent_group_commit_with_wal_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 4 << 10; // Force frequent rotations during active group-commit rounds.
    let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());

    let threads = 12usize;
    let per_thread = 25usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            let mut assigned = Vec::with_capacity(per_thread);
            for i in 0..per_thread {
                let ev = Event {
                    source: InstanceName::try_from("gc").unwrap(),
                    kind: Kind::try_from("post").unwrap(),
                    version: 1,
                    stream: Stream::try_from(format!("s-{}", t % 4).as_str()).unwrap(),
                    key: None,
                    at: Timestamp::from_millis(10_000 + i64::try_from(t * 1_000 + i).unwrap()),
                    ingested_at: Timestamp::from_millis(
                        10_000 + i64::try_from(t * 1_000 + i).unwrap(),
                    ),
                    origin: None,
                    parent: None,
                    dedup_key: None,
                    payload: kernel::Payload::from(
                        format!("thread-{t:02}-iter-{i:02}-{}", "x".repeat(128)).into_bytes(),
                    ),
                };
                let first = s.append_shared(Arc::new(vec![ev])).unwrap();
                assigned.push(first.get());
            }
            assigned
        }));
    }

    let mut all_seqs = Vec::with_capacity(threads * per_thread);
    for h in handles {
        all_seqs.extend(h.join().unwrap());
    }
    all_seqs.sort_unstable();
    let expected: Vec<u64> = (1..=(threads * per_thread) as u64).collect();
    assert_eq!(all_seqs, expected);
    assert_eq!(
        store.last().unwrap().map(Sequence::get),
        Some((threads * per_thread) as u64)
    );
    // Multiple WAL files must have been rotated during the test.
    let wal_count = fs::read_dir(dir.path().join("wal"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("elog"))
        .count();
    assert!(wal_count >= 2, "expected WAL rotations, found {wal_count}");

    drop(store);
    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert_eq!(
        reopened.last().unwrap().map(Sequence::get),
        Some((threads * per_thread) as u64)
    );
    let rows = reopened
        .read_after(
            None,
            NonZeroUsize::new(500).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(rows.len(), threads * per_thread);
    assert!(
        rows.iter()
            .enumerate()
            .all(|(i, s)| s.sequence.get() == i as u64 + 1)
    );
}

#[test]
fn flattened_l2_and_legacy_bxx_reopen_compat() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.l0_compaction_trigger = 1;
    cfg.l1_compaction_trigger = 1;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg.block_events = 32;

    let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();
    let mk_batch = |round: u64| -> Vec<Event> {
        (0..6u64)
            .map(|s| Event {
                source: InstanceName::try_from("flatl2").unwrap(),
                kind: Kind::try_from("post").unwrap(),
                version: 1,
                stream: Stream::try_from(format!("room-{s}").as_str()).unwrap(),
                key: None,
                at: Timestamp::from_millis(i64::try_from(round * 100 + s).unwrap()),
                ingested_at: Timestamp::from_millis(i64::try_from(round * 100 + s).unwrap()),
                origin: None,
                parent: None,
                dedup_key: None,
                payload: kernel::Payload::from(format!("flatl2-r{round}-s{s}").into_bytes()),
            })
            .collect()
    };

    // Round 1: L0 -> L1 -> L2 produces flattened blocks/L2/{seg_id:08}.eblk files.
    store.append(&mk_batch(1)).unwrap();
    store.compact_all().unwrap();

    let snap1 = store.snapshot().unwrap();
    let l2_segs: Vec<SegmentMeta> = snap1
        .segments
        .iter()
        .filter(|m| m.level == SegmentLevel::L2)
        .cloned()
        .collect();
    assert!(!l2_segs.is_empty());
    for seg in &l2_segs {
        let expected_rel = format!("blocks/L2/{:08}.eblk", seg.seg_id.0);
        assert_eq!(seg.rel_path, expected_rel);
        assert!(dir.path().join(&seg.rel_path).exists());
    }

    // Relocate one L2 segment into a legacy `blocks/L2/bXX/{seg_id:08}.eblk` path in manifest.db
    // to verify 100% reopen + query + L2->L3 compaction compatibility with legacy bucketed directories.
    let orig = l2_segs[0].clone();
    let bucket = orig.bucket.unwrap();
    let new_id = store.manifest().unwrap().alloc_segment_id();
    let legacy_rel = format!("blocks/L2/b{bucket:02x}/{:08}.eblk", new_id.0);
    let legacy_abs = dir.path().join(&legacy_rel);
    fs::create_dir_all(legacy_abs.parent().unwrap()).unwrap();
    fs::copy(dir.path().join(&orig.rel_path), &legacy_abs).unwrap();
    let filter_blob = store
        .manifest()
        .unwrap()
        .filter_blobs_for(&[orig.seg_id])
        .unwrap()
        .remove(&orig.seg_id)
        .unwrap();
    let mut legacy_meta = orig.clone();
    legacy_meta.seg_id = new_id;
    legacy_meta.rel_path = legacy_rel.clone();
    store
        .manifest()
        .unwrap()
        .commit_compaction(
            store.writer_epoch(),
            &[orig.seg_id],
            &[(&legacy_meta, filter_blob.as_slice())],
        )
        .unwrap();
    drop(store);

    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    let before_l3 = reopened.query(&Query::default()).unwrap();
    assert_eq!(before_l3.len(), 6);

    // Round 2: new L2 segment joins legacy bucket -> triggers L2 -> L3 compaction!
    reopened.append(&mk_batch(2)).unwrap();
    reopened.compact_all().unwrap();

    let snap2 = reopened.snapshot().unwrap();
    let l3_segs: Vec<&SegmentMeta> = snap2
        .segments
        .iter()
        .filter(|m| m.level == SegmentLevel::L3)
        .collect();
    assert!(!l3_segs.is_empty());
    for seg in &l3_segs {
        let b = seg.bucket.unwrap();
        assert_eq!(
            seg.rel_path,
            format!("blocks/L3/b{b:02x}/{:08}.eblk", seg.seg_id.0)
        );
        assert!(dir.path().join(&seg.rel_path).exists());
    }
    let after_l3 = reopened.query(&Query::default()).unwrap();
    assert_eq!(after_l3.len(), 12);
}

#[test]
fn cold_segment_wave_with_overlap_dedup_does_not_short_read_under_limit() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.l0_compaction_trigger = 100;
    cfg.block_events = 32;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    // Segment 1 (oldest): 2 matching events (seq 1..=2).
    let seg1: Vec<Event> = (0..2i64)
        .map(|i| {
            mk_store_event(
                "src",
                "room-wave",
                "post",
                None,
                1_000 + i * 10,
                None,
                &format!("coldwavehit seg1 row {i}"),
            )
        })
        .collect();
    store.append(&seg1).unwrap();
    let _ = store.seal_wal().unwrap();

    // Segment 2 (middle): 0 matching events (forces wave across multiple cold segments).
    let seg2: Vec<Event> = (0..2i64)
        .map(|i| {
            mk_store_event(
                "src",
                "room-wave",
                "post",
                None,
                2_000 + i * 10,
                None,
                &format!("coldwavehit seg2 row {i}"),
            )
        })
        .collect();
    store.append(&seg2).unwrap();
    let _ = store.seal_wal().unwrap();

    // Segment 3 (newest): 6 matching events (seq 5..=10).
    let seg3: Vec<Event> = (0..6i64)
        .map(|i| {
            mk_store_event(
                "src",
                "room-wave",
                "post",
                None,
                3_000 + i * 10,
                None,
                &format!("coldwavehit seg3 row {i}"),
            )
        })
        .collect();
    store.append(&seg3).unwrap();
    let _ = store.seal_wal().unwrap();

    // Evict all cached segment readers so `has_cold_segment_wave` triggers a parallel cold wave.
    store.inner.read.readers.remove_where(|_| true);

    // Mark the first 3 rows of segment 3 (seq 5, 6, 7) and all of segment 2 (seq 3, 4) as
    // already emitted via overlap_seen, and request limit = 4.
    // Without expanding wave_limit by overlap_seen.len(), segment 3 would stop after 4 rows
    // (seq 5, 6, 7, 8 -> only 1 non-overlapping) and segment 2 would return only overlapped rows,
    // causing a short read (3 instead of 4)!
    let mut overlap: HashSet<Sequence, crate::index::FastBuildHasher> =
        HashSet::with_hasher(crate::index::FastBuildHasher);
    for raw in [3u64, 4, 5, 6, 7] {
        overlap.insert(Sequence::new(NonZeroU64::new(raw).unwrap()));
    }

    let query = Query {
        text: Some("coldwavehit".to_owned()),
        limit: 4,
        ..Query::default()
    };
    let (used_cold_wave, got) = store
        .inner
        .visit_cold_wave_with_overlap_for_test(&query, 4, &mut overlap)
        .unwrap();
    if crate::pool::effective_threads(12) > 1 {
        assert!(used_cold_wave, "expected multi-segment parallel cold wave");
    }
    assert_eq!(
        got.len(),
        4,
        "cold wave with overlap_seen must not short-read: got {got:?}"
    );
    let raw_seqs: Vec<u64> = got.iter().map(|s| s.get()).collect();
    assert_eq!(raw_seqs, vec![8, 9, 10, 1]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn aggregate_deduplicates_exact_hot_and_segment_sequence_overlap() {
    use kernel::{
        AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, DistinctField, Extracted,
        GroupField, GroupKey, KindVersion, QueryBudget, Shape,
    };

    struct OverlapShape;
    impl Shape for OverlapShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new("post", 1)
        }
        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            if let Ok(s) = std::str::from_utf8(payload)
                && let Some(rest) = s.strip_prefix("s=")
                && let Some(sep) = rest.find("|t=")
                && let Ok(sender) = rest[..sep].parse::<i64>()
            {
                out.sender = Some(sender);
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let store = Store::open(
        StoreConfig::new(dir.path()),
        codecs,
        vec![Arc::new(OverlapShape)],
    )
    .unwrap();

    // Append 10 events across two sources/streams/kinds/senders.
    let mut batch = Vec::new();
    for i in 0..10i64 {
        let src = if i % 2 == 0 { "alpha" } else { "beta" };
        let stm = if i < 5 { "room-1" } else { "room-2" };
        let kind = if i % 3 == 0 { "post" } else { "note" };
        let sender = if i % 2 == 0 { 100 } else { -7 };
        batch.push(mk_store_event(
            src,
            stm,
            kind,
            None,
            1_000 + i * 250,
            None,
            &format!("s={sender}|t=overlap row {i}"),
        ));
    }
    store.append(&batch).unwrap();

    // Capture the HotState containing seqs 1..=10 BEFORE seal_wal trims it.
    let overlapping_hot = store.inner.local().unwrap().write.hot.load_full();
    assert_eq!(overlapping_hot.total_events, 10);

    // Seal into an L0 segment containing seqs 1..=10, then re-publish `overlapping_hot`
    // to simulate a concurrent reader observing both the sealed segment and pre-trim WAL!
    store.seal_wal().unwrap();
    store
        .inner
        .local()
        .unwrap()
        .write
        .hot
        .store(overlapping_hot);

    // Every aggregate spec MUST return exact counts over 10 rows (ZERO double-counting!).
    let count_res = store
        .aggregate(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::Count,
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .unwrap();
    assert_eq!(count_res, AggregateResult::Count { count: 10 });

    let by_source = store
        .aggregate(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::GroupBy {
                field: GroupField::Source,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .unwrap();
    let AggregateResult::GroupBy { groups, truncated } = by_source else {
        panic!("expected GroupBy");
    };
    assert!(!truncated);
    let total_grouped: u64 = groups.iter().map(|g| g.count).sum();
    assert_eq!(total_grouped, 10);

    let by_kind = store
        .aggregate(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::GroupBy {
                field: GroupField::Kind,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .unwrap();
    let AggregateResult::GroupBy { groups, .. } = by_kind else {
        panic!("expected GroupBy");
    };
    assert_eq!(groups.iter().map(|g| g.count).sum::<u64>(), 10);

    let by_sender = store
        .aggregate(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::GroupBy {
                field: GroupField::Sender,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .unwrap();
    let AggregateResult::GroupBy { groups, .. } = by_sender else {
        panic!("expected GroupBy");
    };
    // Only `post` matches TestShape (4 events: i=0,3,6,9 -> senders 100,-7,100,-7 -> 2 each).
    let sender_map: HashMap<GroupKey, u64> = groups.into_iter().map(|g| (g.key, g.count)).collect();
    assert_eq!(sender_map.get(&GroupKey::Sender(100)), Some(&2));
    assert_eq!(sender_map.get(&GroupKey::Sender(-7)), Some(&2));

    let hist = store
        .aggregate(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .unwrap();
    let AggregateResult::TimeHistogram { buckets, .. } = hist else {
        panic!("expected TimeHistogram");
    };
    assert_eq!(buckets.iter().map(|b| b.count).sum::<u64>(), 10);

    let distinct = store
        .aggregate(&AggregateQuery {
            filter: None,
            view: BiTemporalView::default(),
            spec: AggregateSpec::CountDistinct {
                field: DistinctField::Stream,
            },
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .unwrap();
    assert_eq!(
        distinct,
        AggregateResult::CountDistinct {
            count: 4,
            approximate: false
        }
    );
}

#[test]
fn regex_non_ascii_fold_omits_ascii_chars_mask_and_writer_sets_folded_bits() {
    use super::filter::{CompiledFilter, PruneNode};

    // Case-insensitive "kilo" folds U+212A (Kelvin Sign) -> 'k', so ascii_chars_mask MUST be None
    // for backward compatibility with legacy segments while retaining fts_terms.
    let kilo = CompiledFilter::compile(&kernel::FilterExpr::TextRegex {
        pattern: "kilo".to_owned(),
        case_insensitive: true,
    })
    .unwrap();
    match kilo.prune_node() {
        PruneNode::TextTerms {
            fts_terms,
            ascii_chars_mask,
            ..
        } => {
            assert!(!fts_terms.is_empty());
            assert_eq!(*ascii_chars_mask, None);
        }
        other => panic!("expected TextTerms prune node, got {other:?}"),
    }

    // Pure ASCII-only case-insensitive "hello" (no non-ASCII code point folds to h/e/l/o) keeps ascii_chars_mask.
    let hello = CompiledFilter::compile(&kernel::FilterExpr::TextRegex {
        pattern: "hello".to_owned(),
        case_insensitive: true,
    })
    .unwrap();
    match hello.prune_node() {
        PruneNode::TextTerms {
            ascii_chars_mask, ..
        } => {
            assert!(ascii_chars_mask.is_some());
        }
        other => panic!("expected TextTerms prune node, got {other:?}"),
    }

    // Newly written segment containing "\u{212a}ilo" sets the 'k' bit in SegmentMeta.ascii_chars.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_default(dir.path()).unwrap();
    store
        .append(&[Event {
            source: InstanceName::try_from("alpha").unwrap(),
            stream: Stream::try_from("s").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            key: None,
            at: Timestamp::from_millis(1_000),
            ingested_at: Timestamp::from_millis(1_000),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: kernel::Payload::from("\u{212a}ilo".as_bytes()),
        }])
        .unwrap();
    store.seal_wal().unwrap();

    let catalog = store.inner.read.catalog.load_full();
    let mut k_bit_set = false;
    catalog.for_each_segment(|entry| {
        let reader = store.inner.open_segment(&entry.meta).unwrap();
        let mask = reader.ascii_chars();
        let b = b'k' as usize;
        if (mask[b >> 6] & (1u64 << (b & 63))) != 0 {
            k_bit_set = true;
        }
        true
    });
    assert!(
        k_bit_set,
        "new segment must index folded 'k' into ascii_chars"
    );
}

fn mk_fanout_event(
    stream: &str,
    kind: &Kind,
    key: &str,
    ts: i64,
    dedup_key: Option<kernel::DedupKey>,
    payload: String,
) -> Event {
    Event {
        source: InstanceName::try_from("edge").unwrap(),
        kind: kind.clone(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: Some(Key::try_from(key).unwrap()),
        at: Timestamp::from_millis(ts),
        ingested_at: Timestamp::from_millis(ts),
        origin: None,
        parent: None,
        dedup_key,
        payload: kernel::Payload::from(payload.into_bytes()),
    }
}

fn sorted_events_by_seq(mut rows: Vec<StoredEvent>) -> Vec<StoredEvent> {
    rows.sort_by_key(|ev| ev.sequence);
    rows
}

fn assert_segments_epoch_isolated(segs: &[&SegmentMeta], epoch_ms: i64) {
    assert!(!segs.is_empty());
    for seg in segs {
        assert_eq!(
            seg.earliest_at.as_millis().div_euclid(epoch_ms),
            seg.latest_at.as_millis().div_euclid(epoch_ms),
            "fanout output segment must isolate a single retention epoch"
        );
    }
}

fn open_epoch_fanout_test_store(dir: &Path, l2_trigger: usize, day_ms: i64) -> Store {
    use crate::retention::RetentionTimeBasis;

    let mut cfg = StoreConfig::new(dir);
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = l2_trigger;
    cfg.retention = RetentionPolicy {
        ttl_ms: Some(8 * day_ms),
        time_basis: RetentionTimeBasis::EventAt,
        orphan_pack_grace_ms: day_ms,
        respect_subscriber_watermarks: true,
        remote_delete_grace_ms: 600_000,
    };
    assert_eq!(cfg.retention.epoch_ms(), Some(day_ms));
    Store::open(cfg, Arc::new(Codecs::default()), Vec::new()).unwrap()
}

fn final_view_filter() -> FilterQuery {
    use kernel::{BiTemporalView, QueryBudget};

    FilterQuery {
        filter: None,
        view: BiTemporalView {
            as_of_ingested: None,
            final_view: true,
        },
        limit: 1_000,
        budget: QueryBudget::default(),
        allowed_sources: None,
    }
}

fn seed_medium_backlog_events(store: &Store, base_day: i64, day_ms: i64) {
    use kernel::DedupKey;

    let kind_post = Kind::try_from("post").unwrap();
    let kind_del = Kind::try_from("post.deleted").unwrap();
    assert!(kind_del.is_tombstone());
    let shared_dedup = DedupKey::of(b"medium-backlog-shared-dedup");

    for round in 0..12i64 {
        let ep_day = i64::from(round % 2 != 0);
        let ts = base_day + ep_day * day_ms + 1_000 + round * 10;
        let stream_name = if round % 3 == 0 { "alpha" } else { "beta" };
        let key_name = if round < 4 {
            "dedup-target".to_owned()
        } else {
            format!("uniq-{round}")
        };
        let mut batch = vec![
            mk_fanout_event(
                stream_name,
                &kind_post,
                "shared-k",
                ts,
                None,
                format!("rev-{round}"),
            ),
            mk_fanout_event(
                "alpha",
                &kind_post,
                &key_name,
                base_day + 2_000 + round * 10,
                (round < 4).then_some(shared_dedup),
                format!("body-{round}"),
            ),
        ];
        if round == 2 {
            batch.push(mk_fanout_event(
                "beta",
                &kind_post,
                "tomb-k",
                base_day + 500,
                None,
                "alive".to_owned(),
            ));
        }
        if round == 3 {
            batch.push(mk_fanout_event(
                "beta",
                &kind_del,
                "tomb-k",
                base_day + 600,
                None,
                "gone".to_owned(),
            ));
        }
        store.append(&batch).unwrap();
        let _ = store.seal_wal().unwrap();
    }
}

fn seed_large_backlog_events(store: &Store, base_day: i64, day_ms: i64, l0_seals: i64) {
    use kernel::DedupKey;

    let kind_post = Kind::try_from("post").unwrap();
    let kind_del = Kind::try_from("post.deleted").unwrap();
    let shared_dedup = DedupKey::of(b"large-backlog-shared-dedup");

    for round in 0..2i64 {
        let ev = mk_fanout_event(
            "room-0",
            &kind_post,
            "hot-key",
            base_day + 100 + round,
            None,
            format!("older-l1-{round}"),
        );
        store.append(&[ev]).unwrap();
        let _ = store.seal_wal().unwrap();
    }
    assert!(store.compact_step().unwrap());

    for round in 0..l0_seals {
        let ep_day = i64::from(round % 2 != 0);
        let ts = base_day + ep_day * day_ms + 1_000 + round * 10;
        let stream_name = format!("room-{}", round % 4);
        let is_dedup_pair = round == 8 || round == 12;
        let is_tomb = round == 50;
        let key_name = if is_dedup_pair {
            "dedup-pair".to_owned()
        } else if is_tomb || round == 49 {
            "tomb-key".to_owned()
        } else if round % 5 == 0 {
            "hot-key".to_owned()
        } else {
            format!("k-{round}")
        };
        let kind = if is_tomb { &kind_del } else { &kind_post };
        let ev = mk_fanout_event(
            &stream_name,
            kind,
            &key_name,
            ts,
            is_dedup_pair.then_some(shared_dedup),
            format!("payload-{round}"),
        );
        store.append(&[ev]).unwrap();
        let _ = store.seal_wal().unwrap();
    }
}

#[test]
fn direct_l0_to_l2_fanout_drains_medium_backlog_with_overlays_dedups_and_epochs() {
    const DAY_MS: i64 = 86_400_000;
    let dir = tempfile::tempdir().unwrap();
    let store = open_epoch_fanout_test_store(dir.path(), 4, DAY_MS);
    seed_medium_backlog_events(&store, 200 * DAY_MS, DAY_MS);

    let alpha = StreamId {
        source: InstanceName::try_from("edge").unwrap(),
        stream: Stream::try_from("alpha").unwrap(),
    };
    let beta = StreamId {
        source: InstanceName::try_from("edge").unwrap(),
        stream: Stream::try_from("beta").unwrap(),
    };
    let final_filter = final_view_filter();
    let oracle_all_raw = store.query(&Query::default()).unwrap();
    let oracle_all = sorted_events_by_seq(super::query::fold_duplicates(oracle_all_raw.clone()));
    assert_eq!(oracle_all_raw.len() - oracle_all.len(), 3);
    let oracle_final = sorted_events_by_seq(store.query_filter(&final_filter).unwrap());
    let oracle_alpha_shared = store
        .find(&alpha, &Key::try_from("shared-k").unwrap())
        .unwrap();
    let oracle_beta_tomb = store
        .find(&beta, &Key::try_from("tomb-k").unwrap())
        .unwrap();
    assert_eq!(oracle_beta_tomb.len(), 2);
    assert!(!oracle_final.iter().any(|ev| {
        ev.event
            .key
            .as_ref()
            .is_some_and(|k| k.as_ref() == "tomb-k")
    }));

    assert!(store.compact_step().unwrap());
    let segs_after = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(
        segs_after
            .iter()
            .filter(|s| s.level == SegmentLevel::L1)
            .count(),
        0
    );
    assert_eq!(
        segs_after
            .iter()
            .filter(|s| s.level == SegmentLevel::L0)
            .count(),
        4
    );
    let l2_after: Vec<&SegmentMeta> = segs_after
        .iter()
        .filter(|s| s.level == SegmentLevel::L2)
        .collect();
    assert_segments_epoch_isolated(&l2_after, DAY_MS);

    assert_eq!(store.query(&Query::default()).unwrap(), oracle_all);
    assert_eq!(
        store
            .find(&alpha, &Key::try_from("dedup-target").unwrap())
            .unwrap()
            .len(),
        1
    );
    let oracle_final_post_dedup = sorted_events_by_seq(store.query_filter(&final_filter).unwrap());
    store.compact_all().unwrap();
    assert_eq!(store.query(&Query::default()).unwrap(), oracle_all);
    assert_eq!(
        sorted_events_by_seq(store.query_filter(&final_filter).unwrap()),
        oracle_final_post_dedup
    );
    assert_eq!(
        store
            .find(&alpha, &Key::try_from("shared-k").unwrap())
            .unwrap(),
        oracle_alpha_shared
    );
    assert_eq!(
        store
            .find(&beta, &Key::try_from("tomb-k").unwrap())
            .unwrap(),
        oracle_beta_tomb
    );
}

#[test]
fn direct_l0_to_l3_windowed_fanout_drains_large_backlog_within_fd_bound() {
    use super::compact::MAX_FANOUT_INPUT_SEGMENTS;

    const DAY_MS: i64 = 86_400_000;
    const L0_SEALS: i64 = 100;
    let dir = tempfile::tempdir().unwrap();
    let store = open_epoch_fanout_test_store(dir.path(), 2, DAY_MS);
    seed_large_backlog_events(&store, 300 * DAY_MS, DAY_MS, L0_SEALS);

    let final_filter = final_view_filter();
    let room0 = StreamId {
        source: InstanceName::try_from("edge").unwrap(),
        stream: Stream::try_from("room-0").unwrap(),
    };
    let oracle_all_raw = store.query(&Query::default()).unwrap();
    let oracle_all = sorted_events_by_seq(super::query::fold_duplicates(oracle_all_raw.clone()));
    assert_eq!(oracle_all_raw.len() - oracle_all.len(), 1);
    let oracle_hot = store
        .find(&room0, &Key::try_from("hot-key").unwrap())
        .unwrap();

    // Step 1 drains 1 older L1 + 95 oldest L0s (= 96 == MAX_FANOUT_INPUT_SEGMENTS) directly to L3.
    assert!(store.compact_step().unwrap());
    let segs_after = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(
        segs_after
            .iter()
            .filter(|s| s.level == SegmentLevel::L1)
            .count(),
        0
    );
    assert_eq!(
        segs_after
            .iter()
            .filter(|s| s.level == SegmentLevel::L2)
            .count(),
        0
    );
    assert_eq!(
        segs_after
            .iter()
            .filter(|s| s.level == SegmentLevel::L0)
            .count(),
        usize::try_from(L0_SEALS).unwrap() - (MAX_FANOUT_INPUT_SEGMENTS - 1)
    );
    let l3_created: Vec<&SegmentMeta> = segs_after
        .iter()
        .filter(|s| s.level == SegmentLevel::L3)
        .collect();
    assert_segments_epoch_isolated(&l3_created, DAY_MS);

    assert_eq!(store.query(&Query::default()).unwrap(), oracle_all);
    assert_eq!(
        store
            .find(&room0, &Key::try_from("dedup-pair").unwrap())
            .unwrap()
            .len(),
        1
    );
    let final_after_step = sorted_events_by_seq(store.query_filter(&final_filter).unwrap());
    store.compact_all().unwrap();
    assert_eq!(store.query(&Query::default()).unwrap(), oracle_all);
    assert_eq!(
        sorted_events_by_seq(store.query_filter(&final_filter).unwrap()),
        final_after_step
    );
    assert_eq!(
        store
            .find(&room0, &Key::try_from("hot-key").unwrap())
            .unwrap(),
        oracle_hot
    );
}

#[test]
fn l2_to_l3_byte_cap_and_tightened_fold_limit_avoid_oversized_rewrites() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg.l3_target_bytes = 256 << 20;

    let mut ts = 1_000i64;
    let mut seed = 10u64;
    let mut total_events = 0usize;

    // Seed 1 existing L3 segment of moderate size (~30 KiB) in ("src", "room").
    let existing_l3 = {
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();
        total_events += seed_two_l2_wave(&store, 0, 8, 2_000, &mut ts, &mut seed);
        assert!(store.compact_step().unwrap());
        let l3s: Vec<SegmentMeta> = store
            .manifest()
            .unwrap()
            .live_segments()
            .unwrap()
            .into_iter()
            .filter(|s| s.level == SegmentLevel::L3)
            .collect();
        assert_eq!(l3s.len(), 1);
        l3s[0].clone()
    };

    // Reopen with a high l2_trigger so we can accumulate 4 L2 segments without triggering L2->L3 yet.
    // Each L2 segment is roughly ~0.35x of existing_l3.size_bytes, so:
    // - 2 L2s ≈ 0.7x existing_l3 (existing_l3 is between 1x and 2x of l2_batch_bytes)
    // - 4 L2s ≈ 1.4x existing_l3 (exceeds l3_target_bytes = existing_l3 + 1).
    let mut seed_cfg = cfg.clone();
    seed_cfg.l2_bucket_compaction_trigger = 16;
    {
        let store = Store::open(seed_cfg, Arc::clone(&codecs), Vec::new()).unwrap();
        for batch_idx in 1..=2usize {
            total_events += seed_two_l2_wave(&store, batch_idx, 5, 1_800, &mut ts, &mut seed);
        }
        let l2s: Vec<SegmentMeta> = store
            .manifest()
            .unwrap()
            .live_segments()
            .unwrap()
            .into_iter()
            .filter(|s| s.level == SegmentLevel::L2)
            .collect();
        assert_eq!(l2s.len(), 4);
        let first_two_bytes = l2s[0].size_bytes + l2s[1].size_bytes;
        let all_four_bytes: u64 = l2s.iter().map(|s| s.size_bytes).sum();
        assert!(
            existing_l3.size_bytes > first_two_bytes
                && existing_l3.size_bytes < first_two_bytes.saturating_mul(2),
            "expected existing L3 ({} B) to fall in (1x, 2x) of two-L2 batch ({} B)",
            existing_l3.size_bytes,
            first_two_bytes
        );
        assert!(
            all_four_bytes > existing_l3.size_bytes,
            "expected all four L2s ({} B) to exceed cap ({} B)",
            all_four_bytes,
            existing_l3.size_bytes
        );
    }

    // Reopen with l2_trigger = 2 and l3_target_bytes = existing_l3.size_bytes + 1 so:
    // 1. existing_l3.size_bytes < l3_target_bytes (eligible by size cap),
    // 2. tightened l3_fold_limit (= l2_batch_bytes) must skip existing_l3 instead of rewriting it,
    // 3. byte-capped L2 batching must stop before consuming all 4 L2s in one oversized L3.
    cfg.l3_target_bytes = existing_l3.size_bytes.saturating_add(1);
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();
    assert!(store.compact_step().unwrap());

    let after_step = store.manifest().unwrap().live_segments().unwrap();
    let remaining_l2s = after_step
        .iter()
        .filter(|s| s.level == SegmentLevel::L2)
        .count();
    let live_l3s: Vec<&SegmentMeta> = after_step
        .iter()
        .filter(|s| s.level == SegmentLevel::L3)
        .collect();
    assert!(
        live_l3s.iter().any(|s| s.seg_id == existing_l3.seg_id),
        "existing L3 between 1x and 2x of l2_batch_bytes must not be rewritten"
    );
    assert_eq!(live_l3s.len(), 2);
    assert!(
        remaining_l2s > 0 && remaining_l2s < 4,
        "byte-capped L2->L3 batch must leave excess L2 segments (remaining={remaining_l2s})"
    );

    store.compact_all().unwrap();
    assert_eq!(store.query(&Query::default()).unwrap().len(), total_events);
    assert_tier1_l3_fold_limit_and_byte_cap();
}

fn assert_tier1_l3_fold_limit_and_byte_cap() {
    use super::compact::select_l2_to_l3_groups;
    use std::collections::BTreeMap;

    let mk_meta = |id: u64, level: SegmentLevel, size_bytes: u64| SegmentMeta {
        seg_id: SegmentId(id),
        level,
        bucket: Some(7),
        rel_path: format!("blocks/test/s{id:016x}.eblk"),
        epoch: 1,
        size_bytes,
        sha256: [0u8; 32],
        event_count: 100,
        min_seq: Sequence::FIRST,
        max_seq: Sequence::FIRST,
        earliest_at: Timestamp::from_millis(1_000),
        latest_at: Timestamp::from_millis(2_000),
        earliest_ingested_at: Timestamp::from_millis(1_000),
        latest_ingested_at: Timestamp::from_millis(2_000),
        replicas: 1,
    };
    let mut l2_map = BTreeMap::new();
    l2_map.insert(
        (7u8, None),
        vec![
            mk_meta(10, SegmentLevel::L2, 8 << 20),
            mk_meta(11, SegmentLevel::L2, 8 << 20),
            mk_meta(12, SegmentLevel::L2, 200 << 20),
        ],
    );
    let mut l3_map = BTreeMap::new();
    l3_map.insert(
        (7u8, None),
        vec![
            // 24 MiB is in (1x, 2x) of the 16 MiB L2 batch and >= 4 MiB, so must NOT fold.
            mk_meta(1, SegmentLevel::L3, 24 << 20),
            // 12 MiB is <= 1x of the 16 MiB L2 batch and fits under 128 MiB cap, so DOES fold.
            mk_meta(2, SegmentLevel::L3, 12 << 20),
        ],
    );
    let selected = select_l2_to_l3_groups(l2_map, &l3_map, 2, 128 << 20);
    assert_eq!(selected.len(), 1);
    let picked_ids: Vec<SegmentId> = selected[0].1.iter().map(|s| s.seg_id).collect();
    assert_eq!(picked_ids, vec![SegmentId(10), SegmentId(11), SegmentId(2)]);
}

#[test]
fn compaction_does_not_pollute_read_caches_or_block_headers() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 20;
    cfg.block_events = 8;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    // Seal batches and compact step-by-step through L0 -> L1 -> L2 -> L3
    // without issuing any read queries.
    let mut ts = 1_000i64;
    let mut seed = 1u64;
    let _ = seed_two_l2_wave(&store, 0, 8, 256, &mut ts, &mut seed);
    store.compact_all().unwrap();

    let live = store.manifest().unwrap().live_segments().unwrap();
    let l3 = live
        .iter()
        .find(|seg| seg.level == SegmentLevel::L3)
        .expect("expected L3 segment after full compaction");
    assert_eq!(
        store.cache_usage(),
        CacheUsage::default(),
        "compaction must leave all read caches empty"
    );

    // Direct compaction reader open streams BlockMeta pages without populating page or reader caches.
    let reader = store.inner.open_segment_for_compaction(l3).unwrap();
    let _ = reader.all_blocks().unwrap();
    assert_eq!(reader.loaded_page_count(), 0);
    assert_eq!(store.cache_usage().readers_bytes, 0);
}

#[test]
fn compaction_worker_budget_adapts_outer_and_inner_to_memory_and_fd_caps() {
    use super::compact::{
        BACKGROUND_COMPACTION_MAX_WORKERS, BACKGROUND_COMPACTION_MEM_BUDGET_BYTES,
        COMPACTION_MEM_BUDGET_BYTES, MAX_COMPACTION_OPEN_FDS, background_compaction_workers,
        split_compaction_worker_budget,
    };

    for budget in [0usize, 1, 2, 4, 8, 16, 32] {
        for jobs in [0usize, 1, 4, 16, 64] {
            for job_bytes in [0u64, 8 << 20, 64 << 20, 256 << 20, 1 << 30] {
                for max_inputs in [0usize, 2, 8, 32, 64] {
                    let (outer, inner) = split_compaction_worker_budget(
                        budget,
                        jobs,
                        job_bytes,
                        max_inputs,
                        COMPACTION_MEM_BUDGET_BYTES,
                    );
                    let eff_budget = budget.max(1);
                    assert!(outer >= 1);
                    assert!(inner >= 1);
                    assert!(outer * inner <= eff_budget);
                    if max_inputs > 0 && max_inputs < MAX_COMPACTION_OPEN_FDS {
                        assert!(
                            outer * (max_inputs + 1) <= MAX_COMPACTION_OPEN_FDS,
                            "outer={outer}, max_inputs={max_inputs} exceeded FD cap"
                        );
                    }
                }
            }
        }
    }

    // As estimated job size grows under a 2 GiB budget, outer concurrency drops and inner grows.
    let (o_small, i_small) =
        split_compaction_worker_budget(16, 16, 1 << 20, 1, COMPACTION_MEM_BUDGET_BYTES);
    let (o_med, i_med) =
        split_compaction_worker_budget(16, 16, 256 << 20, 1, COMPACTION_MEM_BUDGET_BYTES);
    let (o_large, i_large) =
        split_compaction_worker_budget(16, 16, 512 << 20, 1, COMPACTION_MEM_BUDGET_BYTES);
    let (o_huge, i_huge) =
        split_compaction_worker_budget(16, 16, 2 << 30, 1, COMPACTION_MEM_BUDGET_BYTES);
    assert_eq!((o_small, i_small), (16, 1));
    assert_eq!((o_med, i_med), (4, 4));
    assert_eq!((o_large, i_large), (2, 8));
    assert_eq!((o_huge, i_huge), (1, 16));

    // As per-job input count grows, FD cap reduces outer concurrency and reallocates threads to inner.
    let (o_low_fd, i_low_fd) =
        split_compaction_worker_budget(16, 16, 1 << 20, 1, COMPACTION_MEM_BUDGET_BYTES);
    let (o_mid_fd, i_mid_fd) =
        split_compaction_worker_budget(16, 16, 1 << 20, 14, COMPACTION_MEM_BUDGET_BYTES);
    let (o_high_fd, i_high_fd) =
        split_compaction_worker_budget(16, 16, 1 << 20, 64, COMPACTION_MEM_BUDGET_BYTES);
    let expected_mid_outer = ((MAX_COMPACTION_OPEN_FDS - 2) / 15).clamp(1, 16);
    let expected_mid_inner = (16 / expected_mid_outer).max(1);
    assert_eq!((o_low_fd, i_low_fd), (16, 1));
    assert_eq!(
        (o_mid_fd, i_mid_fd),
        (expected_mid_outer, expected_mid_inner)
    );
    assert_eq!((o_high_fd, i_high_fd), (1, 16));
    assert!(o_low_fd > o_mid_fd && o_mid_fd > o_high_fd);
    assert!(i_low_fd < i_mid_fd && i_mid_fd < i_high_fd);

    // Background compaction stays strictly throttled to 2..=6 workers and 512 MiB RAM.
    assert_eq!(BACKGROUND_COMPACTION_MEM_BUDGET_BYTES, 512 << 20);
    for configured in [0usize, 1, 2, 4, 8, 16, 64] {
        let bg_workers = background_compaction_workers(configured);
        assert!(
            (2..=BACKGROUND_COMPACTION_MAX_WORKERS).contains(&bg_workers),
            "background workers out of bounds for configured={configured}: {bg_workers}"
        );
    }
}

#[test]
fn hot_wal_auto_seals_and_bounds_memory_under_sustained_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.wal_rotate_bytes = 64 << 10;
    cfg.max_hot_bytes = 256 << 10;
    let codecs = Arc::new(Codecs::default());
    let store = Store::open(cfg, codecs, Vec::new()).unwrap();

    let payload = "x".repeat(2_048);
    let mut total_appended = 0usize;
    for batch_idx in 0..48usize {
        let mut batch = Vec::with_capacity(32);
        for row in 0..32usize {
            let seq = i64::try_from(batch_idx * 32 + row).unwrap();
            batch.push(mk_store_event(
                "src",
                &format!("stream-{}", seq % 16),
                "post",
                Some(&format!("k-{seq}")),
                1_700_000_000_000 + seq * 1_000,
                None,
                &payload,
            ));
        }
        store.append(&batch).unwrap();
        total_appended += batch.len();
    }

    // Background sealing must have already created live segments without an explicit seal_wal call.
    let mut live = store.manifest().unwrap().live_segments().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while live.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        live = store.manifest().unwrap().live_segments().unwrap();
    }
    assert!(
        !live.is_empty(),
        "background hot maintenance should auto-seal WAL segments once max_hot_bytes is exceeded"
    );

    let got = store.query(&Query::default()).unwrap();
    assert_eq!(got.len(), total_appended);
}

#[test]
#[allow(clippy::too_many_lines)]
fn parallel_segment_aggregate_matches_exact_kind_hour_stream_and_sender_counts() {
    use kernel::{
        AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, Extracted, GroupField,
        GroupKey, KindVersion, QueryBudget, Shape,
    };

    struct AggSenderShape(&'static str);
    impl Shape for AggSenderShape {
        fn kind(&self) -> KindVersion {
            KindVersion::static_new(self.0, 1)
        }
        fn extract(&self, payload: &[u8], out: &mut Extracted) {
            if let Ok(s) = std::str::from_utf8(payload)
                && let Some(rest) = s.strip_prefix("s=")
                && let Some(sep) = rest.find('|')
                && let Ok(sender) = rest[..sep].parse::<i64>()
            {
                out.sender = Some(sender);
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![
        Arc::new(AggSenderShape("push")),
        Arc::new(AggSenderShape("issue")),
        Arc::new(AggSenderShape("pr")),
    ];
    let store = Store::open(StoreConfig::new(dir.path()), codecs, shapes).unwrap();

    let kinds = ["push", "issue", "pr"];
    let base_hour_ms = 1_736_899_200_000i64; // exact UTC hour boundary
    let mut expected_total = 0u64;
    let mut expected_kinds: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut expected_hours: std::collections::BTreeMap<i64, u64> =
        std::collections::BTreeMap::new();
    let mut expected_streams: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut expected_senders: std::collections::BTreeMap<i64, u64> =
        std::collections::BTreeMap::new();

    // Write 6 separate segments so parallel aggregate fan-out (>= 4 segments) engages.
    for seg_idx in 0..6i64 {
        let mut batch = Vec::new();
        for row in 0..40i64 {
            let global = seg_idx * 40 + row;
            let kind = kinds[usize::try_from(global).unwrap() % kinds.len()];
            let hour_offset = global % 4;
            let at_ms = base_hour_ms + hour_offset * 3_600_000 + row * 1_000;
            let stream = format!("repo-{}", global % 10);
            let sender = 100 + (global % 7);
            batch.push(mk_store_event(
                "gh",
                &stream,
                kind,
                None,
                at_ms,
                None,
                &format!("s={sender}|payload-{global}"),
            ));
            expected_total += 1;
            *expected_kinds.entry(kind.to_owned()).or_insert(0) += 1;
            *expected_hours
                .entry(base_hour_ms + hour_offset * 3_600_000)
                .or_insert(0) += 1;
            *expected_streams.entry(stream).or_insert(0) += 1;
            *expected_senders.entry(sender).or_insert(0) += 1;
        }
        store.append(&batch).unwrap();
        store.seal_wal().unwrap();
    }

    assert!(
        store.manifest().unwrap().live_segments().unwrap().len() >= 6,
        "expected >= 6 live segments to exercise parallel aggregate"
    );

    let run_agg = |spec: AggregateSpec| {
        store
            .aggregate(&AggregateQuery {
                filter: None,
                view: BiTemporalView::default(),
                spec,
                budget: QueryBudget::default(),
                allowed_sources: None,
            })
            .unwrap()
    };

    assert_eq!(
        run_agg(AggregateSpec::Count),
        AggregateResult::Count {
            count: expected_total
        }
    );

    let AggregateResult::GroupBy { groups, .. } = run_agg(AggregateSpec::GroupBy {
        field: GroupField::Kind,
    }) else {
        panic!("expected GroupBy Kind");
    };
    let got_kinds: std::collections::BTreeMap<String, u64> = groups
        .into_iter()
        .map(|g| match g.key {
            GroupKey::Kind(k) => (k.to_string(), g.count),
            other => panic!("unexpected key {other:?}"),
        })
        .collect();
    assert_eq!(got_kinds, expected_kinds);

    let AggregateResult::TimeHistogram { buckets, .. } = run_agg(AggregateSpec::TimeHistogram {
        bucket_ms: 3_600_000,
    }) else {
        panic!("expected TimeHistogram");
    };
    let got_hours: std::collections::BTreeMap<i64, u64> = buckets
        .into_iter()
        .map(|b| (b.bucket_start.as_millis(), b.count))
        .collect();
    assert_eq!(got_hours, expected_hours);

    let AggregateResult::TopK { items, .. } = run_agg(AggregateSpec::TopK {
        field: GroupField::Stream,
        k: 20,
    }) else {
        panic!("expected TopK Stream");
    };
    let got_streams: std::collections::BTreeMap<String, u64> = items
        .into_iter()
        .map(|g| match g.key {
            GroupKey::Stream(s) => (s.stream.to_string(), g.count),
            other => panic!("unexpected key {other:?}"),
        })
        .collect();
    assert_eq!(got_streams, expected_streams);

    let AggregateResult::TopK { items, .. } = run_agg(AggregateSpec::TopK {
        field: GroupField::Sender,
        k: 20,
    }) else {
        panic!("expected TopK Sender");
    };
    let got_senders: std::collections::BTreeMap<i64, u64> = items
        .into_iter()
        .map(|g| match g.key {
            GroupKey::Sender(s) => (s, g.count),
            other => panic!("unexpected key {other:?}"),
        })
        .collect();
    assert_eq!(got_senders, expected_senders);
}

fn collect_eblk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_eblk_files(&path, out);
        } else if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("eblk"))
        {
            out.push(path);
        }
    }
}

fn spawn_bounded_fd_readers(
    store: &Arc<Store>,
    done: &Arc<AtomicBool>,
    completed_queries: &Arc<AtomicUsize>,
    total_events: usize,
    max_open_fds: usize,
) -> Vec<std::thread::JoinHandle<()>> {
    (0..4usize)
        .map(|t| {
            let store_ref = Arc::clone(store);
            let done_ref = Arc::clone(done);
            let count_ref = Arc::clone(completed_queries);
            std::thread::spawn(move || {
                let sid = StreamId {
                    source: InstanceName::try_from("src").unwrap(),
                    stream: Stream::try_from(format!("stream-{}", t % 8)).unwrap(),
                };
                while !done_ref.load(Ordering::Acquire) {
                    let got = store_ref.query(&Query::default()).unwrap();
                    assert_eq!(got.len(), total_events);
                    let _ = store_ref
                        .latest(&sid, None, NonZeroUsize::new(16).unwrap())
                        .unwrap();
                    assert!(store_ref.inner.read.open_files.open_count() <= max_open_fds);
                    count_ref.fetch_add(1, Ordering::Release);
                }
            })
        })
        .collect()
}

#[test]
fn pooled_segment_file_cache_bounds_open_fds_across_compaction_and_reads() {
    const SEGMENT_COUNT: usize = 48;
    const EVENTS_PER_SEGMENT: usize = 8;
    const MAX_OPEN_FDS: usize = 16;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.max_open_segment_files = MAX_OPEN_FDS;
    cfg.max_hot_bytes = 0;
    let store = Arc::new(Store::open_with_config(cfg).unwrap());

    let mut total_events = 0usize;
    for seg_idx in 0..SEGMENT_COUNT {
        let mut batch = Vec::with_capacity(EVENTS_PER_SEGMENT);
        for row in 0..EVENTS_PER_SEGMENT {
            let global = seg_idx * EVENTS_PER_SEGMENT + row;
            batch.push(mk_store_event(
                "src",
                &format!("stream-{}", global % 8),
                "post",
                Some(&format!("k-{global}")),
                1_700_000_000_000 + i64::try_from(global).unwrap() * 1_000,
                None,
                &format!("payload-{seg_idx}-{row}"),
            ));
        }
        store.append(&batch).unwrap();
        store.seal_wal().unwrap();
        total_events += batch.len();
    }

    let initial_live = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(initial_live.len(), SEGMENT_COUNT);
    let initial_paths: HashSet<PathBuf> = initial_live
        .iter()
        .map(|seg| dir.path().join(&seg.rel_path))
        .collect();

    // Query across all 48 live segments concurrently from multiple threads before compaction.
    let pre_readers: Vec<_> = (0..4usize)
        .map(|_| {
            let store_ref = Arc::clone(&store);
            std::thread::spawn(move || {
                for _ in 0..3usize {
                    assert_eq!(
                        store_ref.query(&Query::default()).unwrap().len(),
                        total_events
                    );
                    assert!(store_ref.inner.read.open_files.open_count() <= MAX_OPEN_FDS);
                }
            })
        })
        .collect();
    for handle in pre_readers {
        handle.join().unwrap();
    }

    assert!(store.inner.read.readers.entry_count() >= SEGMENT_COUNT);
    let open_before_compact = store.inner.read.open_files.open_count();
    assert!(open_before_compact > 0 && open_before_compact <= MAX_OPEN_FDS);

    // Run full compaction while concurrent reader threads query continuously.
    let done = Arc::new(AtomicBool::new(false));
    let completed_queries = Arc::new(AtomicUsize::new(0));
    let concurrent_readers = spawn_bounded_fd_readers(
        &store,
        &done,
        &completed_queries,
        total_events,
        MAX_OPEN_FDS,
    );

    let spin_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while completed_queries.load(Ordering::Acquire) < 4 && std::time::Instant::now() < spin_deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }

    store.compact_all().unwrap();
    done.store(true, Ordering::Release);
    for handle in concurrent_readers {
        handle.join().unwrap();
    }

    assert!(completed_queries.load(Ordering::Acquire) >= 4);
    assert_eq!(store.query(&Query::default()).unwrap().len(), total_events);
    assert!(store.inner.read.open_files.open_count() <= MAX_OPEN_FDS);

    let live_after = store.manifest().unwrap().live_segments().unwrap();
    assert!(live_after.len() < SEGMENT_COUNT);
    let live_paths: HashSet<PathBuf> = live_after
        .iter()
        .map(|seg| dir.path().join(&seg.rel_path))
        .collect();
    let mut disk_paths = Vec::new();
    collect_eblk_files(&dir.path().join("blocks"), &mut disk_paths);
    let disk_set: HashSet<PathBuf> = disk_paths.into_iter().collect();

    assert_eq!(disk_set, live_paths);
    for orig in &initial_paths {
        assert!(
            !orig.exists(),
            "retired L0 file still exists: {}",
            orig.display()
        );
    }
}

#[test]
fn hot_maintenance_backpressure_persists_across_transient_seal_failures() {
    let maint = Arc::new(HotMaintenanceControl::new());
    let hot_bytes = Arc::new(AtomicU64::new(1_024));

    // Single transient failure must NOT disable writer backpressure.
    maint.consecutive_seal_failures.store(1, Ordering::Release);
    let maint_ref = Arc::clone(&maint);
    let hot_ref = Arc::clone(&hot_bytes);
    let waiter = std::thread::spawn(move || {
        maint_ref.wait_for_hot_space(&hot_ref, 512);
    });

    std::thread::sleep(Duration::from_millis(60));
    assert!(
        !waiter.is_finished(),
        "writer backpressure must remain active after a single transient seal failure"
    );

    // Clearing hot bytes + notifying space resets failure count and unblocks the writer.
    hot_bytes.store(0, Ordering::Release);
    maint.notify_space();
    waiter.join().unwrap();
    assert_eq!(maint.consecutive_seal_failures.load(Ordering::Acquire), 0);

    // Reaching the consecutive failure limit releases writers so permanent ENOSPC/ROFS cannot hang.
    hot_bytes.store(1_024, Ordering::Release);
    maint
        .consecutive_seal_failures
        .store(MAX_CONSECUTIVE_SEAL_FAILURES, Ordering::Release);
    let start = std::time::Instant::now();
    maint.wait_for_hot_space(&hot_bytes, 512);
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "writer backpressure should release once consecutive seal failures reach limit"
    );
}

#[test]
fn wait_for_hot_space_returns_immediately_when_seal_worker_not_alive() {
    let maint = Arc::new(HotMaintenanceControl::new());
    let hot_bytes = Arc::new(AtomicU64::new(2_048));

    // When seal worker thread failed to spawn, wait_for_hot_space must never hang.
    maint.seal_worker_alive.store(false, Ordering::Release);
    let start = std::time::Instant::now();
    maint.wait_for_hot_space(&hot_bytes, 512);
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "wait_for_hot_space must return immediately when seal_worker_alive is false"
    );

    // A writer already blocked on hot space must wake promptly if the seal worker exits.
    maint.seal_worker_alive.store(true, Ordering::Release);
    let maint_ref = Arc::clone(&maint);
    let hot_ref = Arc::clone(&hot_bytes);
    let waiter = std::thread::spawn(move || {
        maint_ref.wait_for_hot_space(&hot_ref, 512);
    });
    std::thread::sleep(Duration::from_millis(40));
    assert!(!waiter.is_finished());

    maint.mark_seal_worker_dead();
    waiter.join().unwrap();

    // Repeated notify_work calls coalesce via seal_notified without hanging.
    maint.notify_work();
    maint.notify_work();
    assert!(maint.seal_notified.load(Ordering::Acquire));
    assert!(maint.state.lock().seal_pending);
}

fn seed_pooled_fd_segments(
    store: &Store,
    segment_count: usize,
    events_per_segment: usize,
) -> usize {
    let mut total_events = 0usize;
    for seg_idx in 0..segment_count {
        let mut batch = Vec::with_capacity(events_per_segment);
        for row in 0..events_per_segment {
            let global = seg_idx * events_per_segment + row;
            batch.push(mk_store_event(
                "src",
                &format!("stream-{}", global % 12),
                "post",
                Some(&format!("k-{global}")),
                1_700_000_000_000 + i64::try_from(global).unwrap() * 1_000,
                None,
                &format!("payload-{seg_idx}-{row}"),
            ));
        }
        store.append(&batch).unwrap();
        store.seal_wal().unwrap();
        total_events += batch.len();
    }
    total_events
}

fn assert_disk_matches_live_segments(
    store: &Store,
    data_dir: &Path,
    retired_paths: &HashSet<PathBuf>,
) {
    let live_after = store.manifest().unwrap().live_segments().unwrap();
    let live_paths: HashSet<PathBuf> = live_after
        .iter()
        .map(|seg| data_dir.join(&seg.rel_path))
        .collect();
    let mut disk_paths = Vec::new();
    collect_eblk_files(&data_dir.join("blocks"), &mut disk_paths);
    let disk_set: HashSet<PathBuf> = disk_paths.into_iter().collect();
    assert_eq!(disk_set, live_paths);
    for orig in retired_paths {
        assert!(
            !orig.exists(),
            "retired L0 file still exists: {}",
            orig.display()
        );
    }
}

#[test]
fn pooled_segment_file_cache_enforces_exact_non_power_of_two_cap() {
    const SEGMENT_COUNT: usize = 60;
    const EVENTS_PER_SEGMENT: usize = 6;
    const MAX_OPEN_FDS: usize = 24;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.max_open_segment_files = MAX_OPEN_FDS;
    cfg.max_hot_bytes = 0;
    let store = Arc::new(Store::open_with_config(cfg).unwrap());
    assert_eq!(store.inner.read.open_files.capacity(), MAX_OPEN_FDS);

    let total_events = seed_pooled_fd_segments(&store, SEGMENT_COUNT, EVENTS_PER_SEGMENT);
    let initial_live = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(initial_live.len(), SEGMENT_COUNT);
    let initial_paths: HashSet<PathBuf> = initial_live
        .iter()
        .map(|seg| dir.path().join(&seg.rel_path))
        .collect();

    // Concurrent reads across all 60 segments never overshoot exact cap 24.
    let pre_readers: Vec<_> = (0..4usize)
        .map(|_| {
            let store_ref = Arc::clone(&store);
            std::thread::spawn(move || {
                for _ in 0..3usize {
                    assert_eq!(
                        store_ref.query(&Query::default()).unwrap().len(),
                        total_events
                    );
                    assert!(store_ref.inner.read.open_files.open_count() <= MAX_OPEN_FDS);
                }
            })
        })
        .collect();
    for handle in pre_readers {
        handle.join().unwrap();
    }
    assert_eq!(store.inner.read.open_files.open_count(), MAX_OPEN_FDS);

    // Zero ghost thrash: reopening any segment immediately caches and reuses the same Arc<File>.
    let probe = &initial_live[0];
    let probe_path = dir.path().join(&probe.rel_path);
    let h1 = store
        .inner
        .read
        .open_files
        .get_or_open(probe.seg_id.0, &probe_path)
        .unwrap();
    let h2 = store
        .inner
        .read
        .open_files
        .get_or_open(probe.seg_id.0, &probe_path)
        .unwrap();
    assert!(Arc::ptr_eq(&h1, &h2));
    assert!(store.inner.read.open_files.open_count() <= MAX_OPEN_FDS);
    drop(h1);
    drop(h2);

    // Full compaction under concurrent readers keeps FDs <= 24 and leaves zero retired files.
    let done = Arc::new(AtomicBool::new(false));
    let completed_queries = Arc::new(AtomicUsize::new(0));
    let concurrent_readers = spawn_bounded_fd_readers(
        &store,
        &done,
        &completed_queries,
        total_events,
        MAX_OPEN_FDS,
    );
    let spin_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while completed_queries.load(Ordering::Acquire) < 4 && std::time::Instant::now() < spin_deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }

    store.compact_all().unwrap();
    done.store(true, Ordering::Release);
    for handle in concurrent_readers {
        handle.join().unwrap();
    }

    assert!(store.inner.read.open_files.open_count() <= MAX_OPEN_FDS);
    assert_eq!(store.query(&Query::default()).unwrap().len(), total_events);
    assert_disk_matches_live_segments(&store, dir.path(), &initial_paths);
}

#[test]
fn evict_local_segments_reports_accurate_unlink_status_with_and_without_leases() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.max_hot_bytes = 0;
    let store = Store::open_with_config(cfg).unwrap();

    for i in 0..2i64 {
        store
            .append(&[mk_store_event(
                "src",
                "room",
                "post",
                None,
                1_000 + i,
                None,
                "payload",
            )])
            .unwrap();
        store.seal_wal().unwrap();
    }
    let segs = store.manifest().unwrap().live_segments().unwrap();
    assert_eq!(segs.len(), 2);
    let seg_a = &segs[0];
    let seg_b = &segs[1];

    // Populate reader + FD caches for both segments.
    assert_eq!(store.query(&Query::default()).unwrap().len(), 2);

    let manifest = store.manifest().unwrap();
    manifest
        .update_segment_replicas_fenced(1, seg_a.seg_id, 0)
        .unwrap();
    manifest
        .update_segment_replicas_fenced(1, seg_b.seg_id, 0)
        .unwrap();

    // Hold an active lease on seg_a so it cannot be unlinked immediately; seg_b has no external lease.
    let held_lease = store.acquire_lease(seg_a.seg_id).unwrap();
    let unlinked_count = store.evict_local_segments(&[
        (seg_a.seg_id, seg_a.rel_path.clone()),
        (seg_b.seg_id, seg_b.rel_path.clone()),
    ]);
    assert_eq!(unlinked_count, 1);
    assert!(dir.path().join(&seg_a.rel_path).exists());
    assert!(!dir.path().join(&seg_b.rel_path).exists());

    // Dropping the external lease unlinks seg_a; a subsequent eviction reports false (already absent).
    drop(held_lease);
    assert!(!dir.path().join(&seg_a.rel_path).exists());
    assert!(!store.evict_local_segment(seg_a.seg_id, &seg_a.rel_path));
}
