#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::{NonZeroU64, NonZeroUsize};
#[cfg(feature = "files")]
use std::sync::Arc;

use kernel::{
    Change, Event, InstanceName, JournalReader, Kind, Payload, Query, ReplayOrder, Sequence, State,
    StorageError, Stream, Timestamp,
};
#[cfg(feature = "files")]
use kernel::{Codecs, Extracted, FileHash, KindVersion, Shape};
use store::{
    REPLICA_BIT_LOCAL, REPLICA_BIT_R2, RetentionPolicy, RetentionTimeBasis, SegmentLevel, Store,
    StoreConfig,
};

const DAY_MS: i64 = 86_400_000;

#[cfg(feature = "files")]
struct FileHashShape;

#[cfg(feature = "files")]
impl Shape for FileHashShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("media", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if let Ok(text) = std::str::from_utf8(payload) {
            for token in text.split_whitespace() {
                if let Some(hex) = token.strip_prefix("file:")
                    && hex.len() == 64
                    && let Some(bytes) = decode_hex_32(hex)
                {
                    out.file_hashes.push(FileHash::from(bytes));
                }
            }
            out.text_spans.push(0..payload.len());
        }
    }
}

#[cfg(feature = "files")]
fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(feature = "files")]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn make_event(
    source: &str,
    stream: &str,
    kind: &str,
    at_ms: i64,
    ingested_ms: i64,
    payload: &str,
) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: None,
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(ingested_ms),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: Payload::from(payload.as_bytes()),
    }
}

fn retention_config(
    dir: &std::path::Path,
    ttl_days: i64,
    basis: RetentionTimeBasis,
) -> StoreConfig {
    let mut cfg = StoreConfig::new(dir);
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg.retention = RetentionPolicy {
        ttl_ms: Some(ttl_days * DAY_MS),
        time_basis: basis,
        orphan_pack_grace_ms: DAY_MS,
        respect_subscriber_watermarks: true,
        remote_delete_grace_ms: 600_000,
    };
    cfg
}

#[test]
fn epoch_compaction_isolates_l3_epochs_and_caps_live_epochs_per_bucket() {
    let dir = tempfile::tempdir().unwrap();
    // ttl = 8 days => epoch_ms = 1 day.
    let cfg = retention_config(dir.path(), 8, RetentionTimeBasis::IngestedAt);
    assert_eq!(cfg.retention.epoch_ms(), Some(DAY_MS));
    let store = Store::open_with_config(cfg).unwrap();

    // Write 8 sealed batches per day (triggering compaction every 2 L0 seals) across 8 distinct
    // days into the same stream (same bucket) so each day promotes cleanly through L0->L1->L2->L3.
    let base_day = 100 * DAY_MS;
    for day in 0..8i64 {
        let ts = base_day + day * DAY_MS + 1_000;
        for batch in 0..8u32 {
            let ev = make_event(
                "svc",
                "hot-stream",
                "log",
                ts + i64::from(batch),
                ts + i64::from(batch),
                &format!("day-{day}-batch-{batch}"),
            );
            store.append(&[ev]).unwrap();
            store.seal_wal().unwrap();
            if batch % 2 == 1 {
                while store.compact_step().unwrap() {}
            }
        }
    }

    let segs = store.manifest().unwrap().live_segments().unwrap();
    let l3_segs: Vec<_> = segs
        .iter()
        .filter(|s| s.level == SegmentLevel::L3)
        .collect();
    assert_eq!(
        l3_segs.len(),
        8,
        "expected exactly 8 isolated L3 epoch segments (<= 8/bucket), got {}",
        l3_segs.len()
    );
    // Every L3 segment must stay strictly within a single 1-day epoch.
    for seg in &l3_segs {
        let e_lo = seg.earliest_ingested_at.as_millis().div_euclid(DAY_MS);
        let e_hi = seg.latest_ingested_at.as_millis().div_euclid(DAY_MS);
        assert_eq!(
            e_lo, e_hi,
            "L3 segment {} merged across retention epochs ({e_lo} != {e_hi})",
            seg.seg_id.0
        );
    }

    // Now advance clock past day 3 + 8d TTL => days 0..=3 expire in O(1), days 4..=7 survive.
    let now_ms = base_day + 11 * DAY_MS + 5_000;
    let report = store.run_retention(now_ms).unwrap();
    assert_eq!(report.dropped_segments, 4);
    assert!(report.advanced_floor_seq.is_some());

    let remaining = store.query(&Query::default()).unwrap();
    assert_eq!(remaining.len(), 32);
    for ev in &remaining {
        assert!(ev.event.ingested_at.as_millis() >= base_day + 4 * DAY_MS);
    }
}

#[test]
fn event_at_l1_to_l2_split_separates_mixed_age_backfill_within_single_block() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = retention_config(dir.path(), 8, RetentionTimeBasis::EventAt);
    let store = Store::open_with_config(cfg).unwrap();

    let base_day = 200 * DAY_MS;
    let old_at = base_day + DAY_MS + 500;
    let fresh_at = base_day + 12 * DAY_MS + 500;
    let ingested_now = base_day + 12 * DAY_MS + 900;

    // Interleave old backfilled EventAt and fresh EventAt inside the SAME batch & SAME stream
    // across 4 seals so L0 -> L1 -> L2 splitting runs.
    for round in 0..4u32 {
        let events = vec![
            make_event(
                "backfill",
                "chat-1",
                "msg",
                old_at + i64::from(round),
                ingested_now,
                &format!("old-{round}"),
            ),
            make_event(
                "backfill",
                "chat-1",
                "msg",
                fresh_at + i64::from(round),
                ingested_now,
                &format!("fresh-{round}"),
            ),
        ];
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        if round % 2 == 1 {
            while store.compact_step().unwrap() {}
        }
    }

    // All bucketed segments must be strictly single-epoch by EventAt.
    let segs = store.manifest().unwrap().live_segments().unwrap();
    let bucketed: Vec<_> = segs.iter().filter(|s| s.bucket.is_some()).collect();
    assert_eq!(
        bucketed.len(),
        2,
        "expected 2 distinct single-epoch segments (old + fresh)"
    );
    for seg in &bucketed {
        let e_lo = seg.earliest_at.as_millis().div_euclid(DAY_MS);
        let e_hi = seg.latest_at.as_millis().div_euclid(DAY_MS);
        assert_eq!(e_lo, e_hi, "segment merged mixed-age EventAt epochs");
    }

    // Expire old backfill while retaining fresh events from the exact same stream.
    let now_ms = base_day + 13 * DAY_MS;
    let report = store.run_retention(now_ms).unwrap();
    assert_eq!(report.dropped_segments, 1);

    let survivors = store.query(&Query::default()).unwrap();
    assert_eq!(survivors.len(), 4);
    for ev in &survivors {
        let body = std::str::from_utf8(ev.event.payload.as_ref()).unwrap();
        assert!(body.starts_with("fresh-"), "unexpected survivor: {body}");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn retention_floor_truncated_error_and_subscriber_watermark_hold() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = retention_config(dir.path(), 8, RetentionTimeBasis::IngestedAt);
    let store = Store::open_with_config(cfg).unwrap();
    let state = store.state().unwrap();

    let base_day = 300 * DAY_MS;
    // Segment 1: seqs 1..=5 (old, day 0)
    let batch1: Vec<Event> = (0..5)
        .map(|i| make_event("svc", "s1", "ev", base_day + i, base_day + i, "day0"))
        .collect();
    store.append(&batch1).unwrap();
    store.seal_wal().unwrap();

    // Segment 2: seqs 6..=10 (fresh, day 15)
    let day15 = base_day + 15 * DAY_MS;
    let batch2: Vec<Event> = (0..5)
        .map(|i| make_event("svc", "s1", "ev", day15 + i, day15 + i, "day15"))
        .collect();
    store.append(&batch2).unwrap();
    store.seal_wal().unwrap();

    // Register two durable subscribers: slow at seq 3, fast at seq 8.
    state
        .write_many(&[
            (
                "position/slow_sub",
                &[Change {
                    key: "sequence".to_owned(),
                    value: Some(3u64.to_be_bytes().to_vec()),
                }],
            ),
            (
                "position/fast_sub",
                &[Change {
                    key: "sequence".to_owned(),
                    value: Some(8u64.to_be_bytes().to_vec()),
                }],
            ),
        ])
        .unwrap();
    assert_eq!(state.min_subscriber_position().unwrap().unwrap().get(), 3);

    // Run retention at day 15: segment 1 (max_seq = 5) MUST be held by slow_sub (pos = 3).
    let held_report = store.run_retention(day15).unwrap();
    assert_eq!(held_report.dropped_segments, 0);
    assert_eq!(held_report.advanced_floor_seq, None);

    // Advance slow_sub to seq 5 => segment 1 (max_seq = 5 <= 5) is now eligible to drop!
    state
        .write_many(&[(
            "position/slow_sub",
            &[Change {
                key: "sequence".to_owned(),
                value: Some(5u64.to_be_bytes().to_vec()),
            }],
        )])
        .unwrap();
    assert_eq!(state.min_subscriber_position().unwrap().unwrap().get(), 5);

    let drop_report = store.run_retention(day15).unwrap();
    assert_eq!(drop_report.dropped_segments, 1);
    assert_eq!(drop_report.advanced_floor_seq.unwrap().get(), 5);

    let limit = NonZeroUsize::new(10).unwrap();
    // Stale position (None -> min_wanted=1 <= 5) returns Truncated { floor: 5 }.
    let err_none = store
        .read_after(None, limit, ReplayOrder::StrictSequence)
        .unwrap_err();
    assert!(matches!(
        err_none,
        StorageError::Truncated {
            requested: None,
            floor
        } if floor.get() == 5
    ));

    // Boundary position (Some(4) -> min_wanted=5 <= 5) returns Truncated.
    let seq4 = Sequence::new(NonZeroU64::new(4).unwrap());
    let err_4 = store
        .read_after(Some(seq4), limit, ReplayOrder::StrictSequence)
        .unwrap_err();
    assert!(matches!(
        err_4,
        StorageError::Truncated {
            requested: Some(req),
            floor
        } if req.get() == 4 && floor.get() == 5
    ));

    // visit_after enforces the exact same Truncated boundary.
    let mut visited = 0usize;
    let err_visit = store
        .visit_after(Some(seq4), limit, ReplayOrder::StrictSequence, &mut |_| {
            visited += 1;
            true
        })
        .unwrap_err();
    assert!(matches!(err_visit, StorageError::Truncated { .. }));
    assert_eq!(visited, 0);

    // Resuming at floor (Some(5) -> min_wanted=6 > 5) succeeds cleanly!
    let seq5 = Sequence::new(NonZeroU64::new(5).unwrap());
    let rows = store
        .read_after(Some(seq5), limit, ReplayOrder::StrictSequence)
        .unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0].sequence.get(), 6);
    assert_eq!(rows[4].sequence.get(), 10);

    let mut visit_seqs = Vec::new();
    store
        .visit_after(
            Some(seq5),
            limit,
            ReplayOrder::StrictSequence,
            &mut |stored| {
                visit_seqs.push(stored.sequence.get());
                true
            },
        )
        .unwrap();
    assert_eq!(visit_seqs, vec![6, 7, 8, 9, 10]);
}

#[test]
fn retention_remote_delete_queue_respects_delete_remote_flag() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = retention_config(dir.path(), 8, RetentionTimeBasis::IngestedAt);
    let store = Store::open_with_config(cfg).unwrap();
    let manifest = store.manifest_arc().unwrap();

    let base_day = 400 * DAY_MS;
    let seg1 = {
        store
            .append(&[make_event("svc", "s1", "ev", base_day, base_day, "old-1")])
            .unwrap();
        store.seal_wal().unwrap()[0]
    };
    let seg2 = {
        store
            .append(&[make_event(
                "svc",
                "s1",
                "ev",
                base_day + 100,
                base_day + 100,
                "old-2",
            )])
            .unwrap();
        store.seal_wal().unwrap()[0]
    };
    manifest
        .update_segment_replicas(seg1, REPLICA_BIT_LOCAL | REPLICA_BIT_R2)
        .unwrap();
    manifest
        .update_segment_replicas(seg2, REPLICA_BIT_LOCAL | REPLICA_BIT_R2)
        .unwrap();

    // Disable remote deletions (hybrid CoW branch invariant).
    manifest.set_delete_remote_allowed(false).unwrap();
    let report = store.run_retention(base_day + 20 * DAY_MS).unwrap();
    assert_eq!(report.dropped_segments, 2);
    assert_eq!(report.queued_remote_deletes, 0);
    assert!(
        manifest
            .due_remote_deletes(base_day + 100 * DAY_MS, 100)
            .unwrap()
            .is_empty()
    );

    // Re-enable remote deletions and verify remote segment is queued with grace delay.
    manifest.set_delete_remote_allowed(true).unwrap();
    let seg3 = {
        store
            .append(&[make_event("svc", "s1", "ev", base_day, base_day, "old-3")])
            .unwrap();
        store.seal_wal().unwrap()[0]
    };
    manifest
        .update_segment_replicas(seg3, REPLICA_BIT_LOCAL | REPLICA_BIT_R2)
        .unwrap();
    let now_ms = base_day + 20 * DAY_MS;
    let report2 = store.run_retention(now_ms).unwrap();
    assert_eq!(report2.dropped_segments, 1);
    assert_eq!(report2.queued_remote_deletes, 1);
    // Not due yet before 600_000 ms grace elapses.
    assert!(
        manifest
            .due_remote_deletes(now_ms + 599_999, 10)
            .unwrap()
            .is_empty()
    );
    // Due once grace elapses.
    let due = manifest.due_remote_deletes(now_ms + 600_000, 10).unwrap();
    assert_eq!(due.len(), 1);
}

#[cfg(feature = "files")]
#[test]
#[allow(clippy::too_many_lines)]
fn chunked_pack_refs_survive_compaction_and_gc_in_o1_with_shard_filter() {
    use kernel::{Files, MediaHint};
    use store::{FileStore, FileStoreConfig};

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = retention_config(dir.path(), 8, RetentionTimeBasis::IngestedAt);
    cfg.retention.orphan_pack_grace_ms = DAY_MS;
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(FileHashShape)];
    let store = Store::open(cfg, Arc::clone(&codecs), shapes).unwrap();
    let manifest = store.manifest_arc().unwrap();

    // Configure FileStore with small chunking threshold (8 KiB) + small pack target so
    // a chunked file spans multiple sealed packs and triggers shard compaction cleanly.
    let mut fcfg = FileStoreConfig::new(dir.path());
    fcfg.large_blob_threshold = 8_192;
    fcfg.chunk_size = 4_096;
    fcfg.pack_target_bytes = 6_000;
    fcfg.shard_compaction_trigger = 2;
    fcfg.pack_epoch_ms = Some(DAY_MS);
    let files = FileStore::open_with_manifest(fcfg, codecs, Arc::clone(&manifest)).unwrap();
    store.attach_file_store(files.clone());

    // 1. Store a 16 KiB chunked blob of unique chunks (4 chunks + 1 FLAG_CHUNKED manifest across multiple packs).
    let mut state_rng = 0x9e37_79b9_7f4a_7c15_u64;
    let old_blob: Vec<u8> = (0..16_384usize)
        .map(|_| {
            state_rng = state_rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u8::try_from((state_rng >> 56) & 0xff).unwrap()
        })
        .collect();
    let saved_old = files
        .put_stream(&mut std::io::Cursor::new(&old_blob), MediaHint::Raw)
        .unwrap();
    let _ = files.seal_active_pack().unwrap();
    let old_packs = files
        .resolve_pack_ids_for_hashes(&[saved_old.hash])
        .unwrap();
    assert!(
        old_packs.len() >= 2,
        "expected chunked blob to span >= 2 packs, got {old_packs:?}"
    );
    let base_day = 500 * DAY_MS;
    for &pid in &old_packs {
        manifest.set_pack_created_at_ms(pid, base_day).unwrap();
    }

    // 2. Store a fresh blob in a later pack that must survive GC.
    let fresh_blob = b"fresh survivor payload bytes for epoch 15";
    let saved_fresh = files
        .put_stream(&mut std::io::Cursor::new(fresh_blob), MediaHint::Raw)
        .unwrap();
    let _ = files.seal_active_pack().unwrap();
    let fresh_packs = files
        .resolve_pack_ids_for_hashes(&[saved_fresh.hash])
        .unwrap();
    assert_eq!(fresh_packs.len(), 1);
    assert!(!old_packs.contains(&fresh_packs[0]));
    manifest
        .set_pack_created_at_ms(fresh_packs[0], base_day + 15 * DAY_MS)
        .unwrap();

    // 3. Emit events referencing old_blob (day 0) and fresh_blob (day 15), compacting through L3.
    let old_payload = format!("media file:{}", saved_old.hash);
    let fresh_payload = format!("media file:{}", saved_fresh.hash);
    for batch in 0..8i64 {
        store
            .append(&[make_event(
                "cam",
                "feed-1",
                "media",
                base_day + batch,
                base_day + batch,
                &old_payload,
            )])
            .unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            while store.compact_step().unwrap() {}
        }
    }
    for batch in 0..8i64 {
        let ts = base_day + 15 * DAY_MS + batch;
        store
            .append(&[make_event("cam", "feed-1", "media", ts, ts, &fresh_payload)])
            .unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            while store.compact_step().unwrap() {}
        }
    }

    // Verify segment_pack_refs survived L0 -> L1 -> L2 -> L3 accurately without leaking across epochs!
    let live_segs = manifest.live_segments().unwrap();
    assert!(
        live_segs.iter().all(|s| s.level == SegmentLevel::L3),
        "expected both epochs compacted all the way to L3, got {:?}",
        live_segs.iter().map(|s| s.level).collect::<Vec<_>>()
    );
    let mut old_epoch_refs = Vec::new();
    let mut fresh_epoch_refs = Vec::new();
    for seg in &live_segs {
        let refs = manifest.segment_pack_refs_for(seg.seg_id).unwrap();
        if seg.latest_ingested_at.as_millis() < base_day + 5 * DAY_MS {
            old_epoch_refs.extend(refs);
        } else {
            fresh_epoch_refs.extend(refs);
        }
    }
    old_epoch_refs.sort_unstable();
    old_epoch_refs.dedup();
    fresh_epoch_refs.sort_unstable();
    fresh_epoch_refs.dedup();
    assert_eq!(old_epoch_refs, old_packs);
    assert_eq!(fresh_epoch_refs, fresh_packs);

    // Warm hot_cache for old_blob so we verify hot_cache eviction via remove_where_value.
    assert!(files.lookup_location(&saved_old.hash).unwrap().is_some());

    // 4. Before orphan_pack_grace_ms elapses (say at base_day + 15d, wait: packs were created at base_day,
    // so test grace by setting created_at_ms = now_ms - 1_000 on one pack first).
    let now_ms = base_day + 15 * DAY_MS;
    manifest
        .set_pack_created_at_ms(old_packs[0], now_ms - 1_000)
        .unwrap();

    // Expire old segments + run pack GC: old_packs[1..] retire immediately, old_packs[0] waits for 24h grace.
    let rep1 = store.run_retention_with_files(now_ms, &files).unwrap();
    assert!(rep1.dropped_segments >= 1);
    assert_eq!(rep1.retired_packs, old_packs.len() - 1);

    // Advance past 24h grace => remaining old pack retires cleanly!
    let rep2 = store
        .run_retention_with_files(now_ms + DAY_MS, &files)
        .unwrap();
    assert_eq!(rep2.retired_packs, 1);

    // Retired chunked file is IMMEDIATELY invisible in O(1) (both hot_cache evicted & ShardIndex skipped).
    assert!(files.lookup_location(&saved_old.hash).unwrap().is_none());
    assert!(files.exists(&saved_old.hash).unwrap().is_none());

    // Fresh survivor remains 100% readable!
    assert!(files.lookup_location(&saved_fresh.hash).unwrap().is_some());
    let mut reader = files.open(&saved_fresh.hash).unwrap().unwrap();
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut buf).unwrap();
    assert_eq!(buf, fresh_blob);

    // Trigger shard compaction: retired pack entries are lazily stripped from `.idx` files.
    files.compact_shards_sync().unwrap();
    assert!(files.lookup_location(&saved_old.hash).unwrap().is_none());
    assert!(files.lookup_location(&saved_fresh.hash).unwrap().is_some());

    // Epoch pack rotation: writing an active blob and advancing epoch seals the active pack.
    let active_saved = files
        .put_stream(
            &mut std::io::Cursor::new(b"active-epoch-blob"),
            MediaHint::Raw,
        )
        .unwrap();
    assert!(files.active_pack_id().is_some());
    let far_future = now_ms + 100 * DAY_MS;
    let sealed = files.seal_active_pack_if_epoch_changed(far_future).unwrap();
    assert!(sealed.is_some());
    assert!(files.active_pack_id().is_none());
    assert!(files.lookup_location(&active_saved.hash).unwrap().is_some());
}

#[test]
fn epoch_splitting_preserves_i64_max_timestamp_events() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = retention_config(dir.path(), 8, RetentionTimeBasis::EventAt);
    let store = Store::open_with_config(cfg).unwrap();

    // Two L0 seals with mixed epochs including ts == i64::MAX trigger L1 -> L2 epoch splitting.
    for batch in 0..4 {
        let normal_ts = 1_700_000_000_000 + batch * DAY_MS;
        store
            .append(&[
                make_event(
                    "app",
                    "s1",
                    "msg",
                    normal_ts,
                    normal_ts,
                    &format!("norm-{batch}"),
                ),
                make_event(
                    "app",
                    "s1",
                    "msg",
                    i64::MAX,
                    i64::MAX,
                    &format!("max-ts-{batch}"),
                ),
            ])
            .unwrap();
        store.seal_wal().unwrap();
    }
    store.compact_all().unwrap();

    let rows = store.query(&Query::default()).unwrap();
    assert_eq!(rows.len(), 8);
    let max_ts_rows: Vec<_> = rows
        .iter()
        .filter(|r| r.event.at.as_millis() == i64::MAX)
        .collect();
    assert_eq!(
        max_ts_rows.len(),
        4,
        "all ts == i64::MAX events must survive epoch-partitioned compaction"
    );
}
