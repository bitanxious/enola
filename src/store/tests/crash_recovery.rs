#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kernel::{
    Codecs, DedupKey, Event, Extracted, InstanceName, JournalReader, Key, Kind, KindVersion,
    NodeId, Origin, Payload, Query, ReplayOrder, Sequence, Shape, StorageError, StoredEvent,
    Stream, StreamId, Timestamp,
};
#[cfg(feature = "files")]
use kernel::{FileHash, Files, MediaHint};
use rusqlite::{Connection, params};
#[cfg(feature = "files")]
use store::{
    ActivePackWriter, FileStore, FileStoreConfig, PackError, PackId, ShardTableReader,
    read_sealed_pack_footer, write_shard_table,
};
use store::{
    ActiveWal, ColumnKind, SegmentError, SegmentReader, Store, StoreConfig, WAL_MAGIC, WalError,
};

struct CrashTestShape;

impl Shape for CrashTestShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("post", 1)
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

#[derive(Clone, Copy)]
struct EventSeed<'a> {
    stream: &'a str,
    kind: &'a str,
    key: Option<&'a str>,
    at_ms: i64,
    origin_seq: u64,
    parent: Option<Origin>,
    dedup: Option<&'a [u8]>,
    payload: &'a str,
}

fn make_event(seed: EventSeed<'_>) -> Event {
    Event {
        source: InstanceName::try_from("crash-src").unwrap(),
        kind: Kind::try_from(seed.kind).unwrap(),
        version: 1,
        stream: Stream::try_from(seed.stream).unwrap(),
        key: seed.key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(seed.at_ms),
        ingested_at: Timestamp::from_millis(seed.at_ms + 40),
        origin: Some(Origin {
            node: NodeId::from_public_key(b"crash-origin"),
            sequence: Sequence::new(NonZeroU64::new(seed.origin_seq).unwrap()),
        }),
        parent: seed.parent,
        dedup_key: seed.dedup.map(DedupKey::of),
        payload: Payload::from(seed.payload.as_bytes()),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

fn verify_wal_prefix_recovery(
    damaged_bytes: &[u8],
    expected_prefix: &[StoredEvent],
    expected_truncated_len: u64,
    followup_event: &Event,
) {
    let dir = tempfile::tempdir().unwrap();
    let wal_dir = dir.path().join("wal");
    fs::create_dir_all(&wal_dir).unwrap();
    let wal_file = wal_dir.join("00000000000000000001.elog");
    fs::write(&wal_file, damaged_bytes).unwrap();

    let (entries, mut active) = ActiveWal::open_all(&wal_dir, 1).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].events, expected_prefix);
    assert_eq!(active.size(), expected_truncated_len);
    assert_eq!(
        fs::metadata(&wal_file).unwrap().len(),
        expected_truncated_len
    );

    let next_seq = Sequence::new(
        NonZeroU64::new(
            expected_prefix
                .last()
                .map_or(1, |ev| ev.sequence.get().saturating_add(1)),
        )
        .unwrap(),
    );
    active
        .append(next_seq, std::slice::from_ref(followup_event))
        .unwrap();
    drop(active);

    let (reopened, _) = ActiveWal::open_all(&wal_dir, 1).unwrap();
    assert_eq!(reopened.len(), 1);
    assert_eq!(reopened[0].events.len(), expected_prefix.len() + 1);
    assert_eq!(
        &reopened[0].events[..expected_prefix.len()],
        expected_prefix
    );
    let last = reopened[0].events.last().unwrap();
    assert_eq!(last.sequence, next_seq);
    assert_eq!(last.event, *followup_event);
}

#[test]
#[allow(clippy::too_many_lines)]
fn wal_torn_tail_matrix_recovers_committed_prefixes_without_silent_loss() {
    let base_dir = tempfile::tempdir().unwrap();
    let base_wal = base_dir.path().join("wal");
    let parent_origin = Origin {
        node: NodeId::from_public_key(b"parent-origin"),
        sequence: Sequence::FIRST,
    };

    let frame1 = vec![
        make_event(EventSeed {
            stream: "alpha",
            kind: "post",
            key: Some("k-1"),
            at_ms: 1_700_000_001_000,
            origin_seq: 1,
            parent: None,
            dedup: Some(b"d-1"),
            payload: "frame-1-event-1",
        }),
        make_event(EventSeed {
            stream: "alpha",
            kind: "post",
            key: Some("k-2"),
            at_ms: 1_700_000_002_000,
            origin_seq: 2,
            parent: Some(parent_origin),
            dedup: None,
            payload: "frame-1-event-2",
        }),
    ];
    let frame2 = vec![
        make_event(EventSeed {
            stream: "beta",
            kind: "post",
            key: Some("k-3"),
            at_ms: 1_700_000_003_000,
            origin_seq: 3,
            parent: Some(parent_origin),
            dedup: Some(b"d-3"),
            payload: "frame-2-event-3",
        }),
        make_event(EventSeed {
            stream: "beta",
            kind: "post",
            key: None,
            at_ms: 1_700_000_004_000,
            origin_seq: 4,
            parent: None,
            dedup: None,
            payload: "frame-2-event-4",
        }),
    ];
    let frame3 = vec![
        make_event(EventSeed {
            stream: "gamma",
            kind: "post",
            key: Some("k-5"),
            at_ms: 1_700_000_005_000,
            origin_seq: 5,
            parent: Some(parent_origin),
            dedup: Some(b"d-5"),
            payload: "frame-3-event-5-longer-payload-for-offset-coverage",
        }),
        make_event(EventSeed {
            stream: "gamma",
            kind: "post",
            key: Some("k-6"),
            at_ms: 1_700_000_006_000,
            origin_seq: 6,
            parent: None,
            dedup: None,
            payload: "frame-3-event-6",
        }),
    ];
    let followup = make_event(EventSeed {
        stream: "delta",
        kind: "post",
        key: Some("k-followup"),
        at_ms: 1_700_000_009_000,
        origin_seq: 9,
        parent: Some(parent_origin),
        dedup: Some(b"d-followup"),
        payload: "post-recovery-append",
    });

    let (_, mut active) = ActiveWal::open_all(&base_wal, 1).unwrap();
    let f1_end = active.append(Sequence::FIRST, &frame1).unwrap();
    let f2_end = active
        .append(Sequence::new(NonZeroU64::new(3).unwrap()), &frame2)
        .unwrap();
    let f3_end = active
        .append(Sequence::new(NonZeroU64::new(5).unwrap()), &frame3)
        .unwrap();
    let full_bytes = fs::read(active.path()).unwrap();
    drop(active);

    assert_eq!(full_bytes.len() as u64, f3_end);
    assert!(f1_end > WAL_MAGIC.len() as u64);
    assert!(f2_end > f1_end);
    assert!(f3_end > f2_end + 32);

    let (clean_entries, _) = ActiveWal::open_all(&base_wal, 1).unwrap();
    assert_eq!(clean_entries[0].events.len(), 6);
    let prefix_f1_f2 = &clean_entries[0].events[..4];

    // Active WAL mid-header truncations: f2_end + 1..=7
    for delta in 1..=7u64 {
        let cut = usize::try_from(f2_end + delta).unwrap();
        verify_wal_prefix_recovery(&full_bytes[..cut], prefix_f1_f2, f2_end, &followup);
    }

    // Active WAL mid-body truncations: f2_end + 8, f2_end + 19, f3_end - 1
    for cut_u64 in [f2_end + 8, f2_end + 19, f3_end - 1] {
        let cut = usize::try_from(cut_u64).unwrap();
        verify_wal_prefix_recovery(&full_bytes[..cut], prefix_f1_f2, f2_end, &followup);
    }

    // Active WAL trailing zero-fill after f2_end
    let mut zero_filled = full_bytes[..usize::try_from(f2_end).unwrap()].to_vec();
    zero_filled.extend_from_slice(&[0u8; 64]);
    verify_wal_prefix_recovery(&zero_filled, prefix_f1_f2, f2_end, &followup);

    // 0-byte active WAL recovers 0 events and reinitializes magic header
    verify_wal_prefix_recovery(&[], &[], WAL_MAGIC.len() as u64, &followup);

    // Corrupt complete frame (middle frame 2 & last frame 3 CRC and payload bit-flips)
    let corrupt_positions = [
        ("frame2-crc", usize::try_from(f1_end + 4).unwrap()),
        ("frame2-body", usize::try_from(f1_end + 24).unwrap()),
        ("frame3-crc", usize::try_from(f2_end + 4).unwrap()),
        ("frame3-body", usize::try_from(f3_end - 2).unwrap()),
    ];
    for (label, flip_pos) in corrupt_positions {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        fs::create_dir_all(&wal_dir).unwrap();
        let mut damaged = full_bytes.clone();
        damaged[flip_pos] ^= 0x55;
        fs::write(wal_dir.join("00000000000000000001.elog"), damaged).unwrap();
        let err = ActiveWal::open_all(&wal_dir, 1).err();
        assert!(
            matches!(err, Some(WalError::Corrupt { .. })),
            "expected WalError::Corrupt for {label}, got {err:?}"
        );
    }

    // Truncated rotated (non-last) .elog must return Corrupt rather than silently truncating
    for (label, cut_u64) in [
        ("rotated-mid-header", f2_end + 3),
        ("rotated-mid-body", f2_end + 19),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        fs::create_dir_all(&wal_dir).unwrap();
        let cut = usize::try_from(cut_u64).unwrap();
        fs::write(
            wal_dir.join("00000000000000000001.elog"),
            &full_bytes[..cut],
        )
        .unwrap();
        fs::write(wal_dir.join("00000000000000000002.elog"), WAL_MAGIC).unwrap();
        let err = ActiveWal::open_all(&wal_dir, 1).err();
        assert!(
            matches!(err, Some(WalError::Corrupt { .. })),
            "expected WalError::Corrupt for {label}, got {err:?}"
        );
    }
}

fn exercise_corrupt_eblk_reader(path: &Path, codecs: &Arc<Codecs>) -> bool {
    let reader = match SegmentReader::open(path, Arc::clone(codecs)) {
        Ok(reader) => reader,
        Err(SegmentError::Corrupt { .. } | SegmentError::Io(_) | SegmentError::Codec(_)) => {
            return true;
        }
        Err(_) => return true,
    };
    let Ok(blocks) = reader.all_blocks() else {
        return true;
    };
    for meta in &blocks {
        if reader.read_block(meta).is_err() {
            return true;
        }
        for col in [
            ColumnKind::Sequences,
            ColumnKind::Kinds,
            ColumnKind::Times,
            ColumnKind::IngestedTimes,
            ColumnKind::Keys,
            ColumnKind::Origins,
            ColumnKind::Parents,
            ColumnKind::DedupKeys,
            ColumnKind::Cuts,
            ColumnKind::Text,
            ColumnKind::Rest,
        ] {
            if reader.read_column(meta, col).is_err() {
                return true;
            }
        }
    }
    false
}

fn exercise_corrupt_store_queries(
    base_dir: &Path,
    seg_rel: &str,
    corrupt_bytes: &[u8],
    parent_origin: Origin,
) -> bool {
    let work = tempfile::tempdir().unwrap();
    copy_dir_recursive(base_dir, work.path());
    fs::write(work.path().join(seg_rel), corrupt_bytes).unwrap();

    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(CrashTestShape)];
    let Ok(store) = Store::open(StoreConfig::new(work.path()), codecs, shapes) else {
        return true;
    };

    let stream = StreamId {
        source: InstanceName::try_from("crash-src").unwrap(),
        stream: Stream::try_from("room-a").unwrap(),
    };
    let key = Key::try_from("edited-key").unwrap();
    let queries = [
        Query {
            text: Some("corruptmatrix".to_owned()),
            ..Query::default()
        },
        Query {
            sender: Some(101),
            ..Query::default()
        },
        Query {
            parent: Some(parent_origin),
            ..Query::default()
        },
        Query {
            ingested_since: Some(Timestamp::from_millis(1_700_000_000_000)),
            ..Query::default()
        },
    ];

    let mut saw_error = false;
    for q in &queries {
        if let Err(err) = store.query(q) {
            assert!(matches!(err, StorageError::Failed { .. }));
            saw_error = true;
        }
    }
    if let Err(err) = store.find(&stream, &key) {
        assert!(matches!(err, StorageError::Failed { .. }));
        saw_error = true;
    }
    if let Err(err) = store.latest(&stream, None, NonZeroUsize::new(8).unwrap()) {
        assert!(matches!(err, StorageError::Failed { .. }));
        saw_error = true;
    }
    saw_error
}

#[test]
#[allow(clippy::too_many_lines)]
fn eblk_corruption_and_truncation_matrix_returns_corrupt_without_panicking() {
    let base_dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let parent_origin = Origin {
        node: NodeId::from_public_key(b"eblk-parent"),
        sequence: Sequence::FIRST,
    };

    let seg_rel = {
        let mut cfg = StoreConfig::new(base_dir.path());
        cfg.block_events = 4;
        let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(CrashTestShape)];
        let store = Store::open(cfg, Arc::clone(&codecs), shapes).unwrap();
        let mut batch = Vec::new();
        for i in 0..16u64 {
            let stream = if i < 8 { "room-a" } else { "room-b" };
            let (kind, key) = match i {
                0 | 1 => ("post", Some("edited-key".to_owned())),
                2 => ("post", Some("tomb-key".to_owned())),
                3 => ("post.deleted", Some("tomb-key".to_owned())),
                _ => ("post", Some(format!("k-{i}"))),
            };
            let sender = 101 + i64::try_from(i % 2).unwrap();
            let payload = format!("s={sender}|t=corruptmatrix{i:02} alpha beta gamma delta");
            batch.push(make_event(EventSeed {
                stream,
                kind,
                key: key.as_deref(),
                at_ms: 1_700_000_000_000 + i64::try_from(i * 100).unwrap(),
                origin_seq: i + 1,
                parent: (i % 2 == 0).then_some(parent_origin),
                dedup: (i % 3 == 0).then_some(b"dedup-tag".as_slice()),
                payload: &payload,
            }));
        }
        store.append(&batch).unwrap();
        store.seal_wal().unwrap();
        let live = store.manifest().unwrap().live_segments().unwrap();
        assert_eq!(live.len(), 1);
        live[0].rel_path.clone()
    };

    let clean_path = base_dir.path().join(&seg_rel);
    let clean = fs::read(&clean_path).unwrap();
    let len = clean.len();
    assert!(len > 512);

    let reader = SegmentReader::open(&clean_path, Arc::clone(&codecs)).unwrap();
    let blocks = reader.all_blocks().unwrap();
    assert!(blocks.len() >= 4);
    let b0 = blocks[0];
    let b0_off = usize::try_from(b0.file_offset).unwrap();
    let b0_len = usize::try_from(b0.block_len).unwrap();

    let trailer = &clean[len - 32..];
    let dir_offset =
        usize::try_from(u64::from_be_bytes(trailer[0..8].try_into().unwrap())).unwrap();
    let dir_len = u32::from_be_bytes(trailer[8..12].try_into().unwrap()) as usize;
    assert!(dir_offset + dir_len <= len - 32);

    let scratch = tempfile::tempdir().unwrap();

    // Truncation matrix
    let trunc_sizes = [
        ("zero", 0usize),
        ("four", 4),
        ("mid-block", b0_off + 64),
        ("mid-directory", dir_offset + (dir_len / 2).max(1)),
        ("len-33", len - 33),
        ("len-16", len - 16),
        ("len-1", len - 1),
    ];
    for (label, cut) in trunc_sizes {
        let out = scratch.path().join(format!("trunc-{label}.eblk"));
        fs::write(&out, &clean[..cut]).unwrap();
        assert!(
            exercise_corrupt_eblk_reader(&out, &codecs),
            "expected reader error on truncation {label} ({cut}B)"
        );
        assert!(
            exercise_corrupt_store_queries(base_dir.path(), &seg_rel, &clean[..cut], parent_origin),
            "expected Store query error on truncation {label} ({cut}B)"
        );
    }

    // Byte-flip matrix covering magic, trailer, directory, block headers, and column payloads
    let flip_targets = [
        ("magic-0", 0usize),
        ("magic-7", 7),
        ("trailer-dir-offset", len - 32),
        ("trailer-dir-len", len - 24),
        ("trailer-dir-crc", len - 20),
        ("trailer-magic", len - 1),
        ("directory-start", dir_offset),
        ("directory-mid", dir_offset + dir_len / 2),
        ("block-header-rel-offset", b0_off + 3),
        ("block-header-packed-len", b0_off + 7),
        ("block-header-crc", b0_off + 19),
        ("block-header-text-col", b0_off + 9 * 20 + 18),
        ("block-col-payload-start", b0_off + 220),
        ("block-col-payload-mid", b0_off + 220 + (b0_len - 220) / 2),
        ("block-col-payload-end", b0_off + b0_len - 1),
    ];
    for (label, pos) in flip_targets {
        let mut damaged = clean.clone();
        damaged[pos] ^= 0x5a;
        let out = scratch.path().join(format!("flip-{label}.eblk"));
        fs::write(&out, &damaged).unwrap();
        assert!(
            exercise_corrupt_eblk_reader(&out, &codecs),
            "expected reader error on bit-flip {label} at offset {pos}"
        );
        assert!(
            exercise_corrupt_store_queries(base_dir.path(), &seg_rel, &damaged, parent_origin),
            "expected Store query error on bit-flip {label} at offset {pos}"
        );
    }

    // Flipping tail_len in the trailer (len - 16) falls back cleanly without panicking.
    let mut tail_len_damaged = clean;
    tail_len_damaged[len - 16] ^= 0xff;
    let tail_path = scratch.path().join("flip-tail-len.eblk");
    fs::write(&tail_path, &tail_len_damaged).unwrap();
    let _ = SegmentReader::open(&tail_path, codecs);
}

#[test]
#[allow(clippy::too_many_lines)]
fn mid_compaction_crash_recovers_with_zero_loss_or_duplication() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 4;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 16;

    let (expected_replay, live_paths) = {
        let store = Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap();
        let mut next_ts = 1_700_000_000_000i64;
        let mut origin_seq = 1u64;

        // Seed two pairs of L0 batches -> two L1 segments -> compact_all() produces L2.
        for pair in 0..2u64 {
            for round in 0..2u64 {
                let batch: Vec<Event> = (0..4u64)
                    .map(|j| {
                        let ts = next_ts;
                        next_ts += 10;
                        let oseq = origin_seq;
                        origin_seq += 1;
                        make_event(EventSeed {
                            stream: if j % 2 == 0 { "s-even" } else { "s-odd" },
                            kind: "post",
                            key: Some(&format!("l2-{pair}-{round}-{j}")),
                            at_ms: ts,
                            origin_seq: oseq,
                            parent: None,
                            dedup: None,
                            payload: &format!("l2-pair-{pair}-round-{round}-item-{j}"),
                        })
                    })
                    .collect();
                store.append(&batch).unwrap();
                store.seal_wal().unwrap();
            }
            assert!(store.compact_step().unwrap());
        }
        store.compact_all().unwrap();

        // Seed 2 more L0 batches -> compact_step() merges L0 -> L1.
        for round in 0..2u64 {
            let batch = vec![make_event(EventSeed {
                stream: "s-even",
                kind: "post",
                key: Some(&format!("l1-{round}")),
                at_ms: next_ts,
                origin_seq,
                parent: None,
                dedup: None,
                payload: &format!("l1-round-{round}"),
            })];
            next_ts += 10;
            origin_seq += 1;
            store.append(&batch).unwrap();
            store.seal_wal().unwrap();
        }
        assert!(store.compact_step().unwrap());

        // Seed 1 L0 segment + 1 unsealed hot WAL batch.
        store
            .append(&[make_event(EventSeed {
                stream: "s-odd",
                kind: "post",
                key: Some("l0-tail"),
                at_ms: next_ts,
                origin_seq,
                parent: None,
                dedup: None,
                payload: "l0-sealed-tail",
            })])
            .unwrap();
        next_ts += 10;
        origin_seq += 1;
        store.seal_wal().unwrap();

        store
            .append(&[
                make_event(EventSeed {
                    stream: "s-even",
                    kind: "post",
                    key: Some("wal-hot-1"),
                    at_ms: next_ts,
                    origin_seq,
                    parent: None,
                    dedup: None,
                    payload: "hot-wal-event-1",
                }),
                make_event(EventSeed {
                    stream: "s-odd",
                    kind: "post",
                    key: Some("wal-hot-2"),
                    at_ms: next_ts + 10,
                    origin_seq: origin_seq + 1,
                    parent: None,
                    dedup: None,
                    payload: "hot-wal-event-2",
                }),
            ])
            .unwrap();

        let live = store.manifest().unwrap().live_segments().unwrap();
        assert!(live.iter().any(|s| s.level == store::SegmentLevel::L0));
        assert!(live.iter().any(|s| s.level == store::SegmentLevel::L1));
        assert!(live.iter().any(|s| s.level == store::SegmentLevel::L2));

        let replay = store
            .read_after(
                None,
                NonZeroUsize::new(100).unwrap(),
                ReplayOrder::StrictSequence,
            )
            .unwrap();
        assert_eq!(replay.len(), 21);
        let paths: Vec<PathBuf> = live.iter().map(|s| dir.path().join(&s.rel_path)).collect();
        (replay, paths)
    };

    // Inject hard-crash state on disk and in manifest.db.
    let manifest_path = dir.path().join("manifest.db");
    let retired_rel = "blocks/L0/00000900.eblk";
    let retired_abs = dir.path().join(retired_rel);
    let seg_id_floor: u64 = {
        let conn = Connection::open(&manifest_path).unwrap();
        conn.execute(
            "UPDATE meta SET value = '0' WHERE key = 'clean_shutdown'",
            [],
        )
        .unwrap();
        let next_id: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'next_segment_id'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let floor: u64 = next_id.parse().unwrap();
        assert!(floor > 950);

        conn.execute(
            "INSERT INTO segments (
                seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
                min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
                latest_ingested_at, replicas, live
             ) VALUES (?1, 0, NULL, ?2, 1, 64, ?3, 1, 1, 1, 1, 1, 1, 1, 1, 0)",
            params![900i64, retired_rel, [0xabu8; 32].as_slice()],
        )
        .unwrap();
        floor
    };

    fs::create_dir_all(dir.path().join("blocks/L0")).unwrap();
    fs::create_dir_all(dir.path().join("blocks/L1")).unwrap();
    fs::write(&retired_abs, b"retired-live-0-segment").unwrap();

    let orphan_eblk = dir
        .path()
        .join(format!("blocks/L0/{:08}.eblk", seg_id_floor - 1));
    let tmp_g1 = dir.path().join("blocks/L0/00000951.eblk.g1.tmp");
    let legacy_tmp = dir.path().join("blocks/L1/00000952.eblk.tmp");
    let standby_tmp = dir
        .path()
        .join("wal/.standby.00000000000000000099.elog.tmp");
    fs::write(&orphan_eblk, b"uncommitted-orphan").unwrap();
    fs::write(&tmp_g1, b"compaction-g1-tmp").unwrap();
    fs::write(&legacy_tmp, b"legacy-eblk-tmp").unwrap();
    fs::write(&standby_tmp, b"standby-wal-tmp").unwrap();

    // Append a torn tail frame to the active .elog file.
    let active_wal_path = {
        let mut wals: Vec<PathBuf> = fs::read_dir(dir.path().join("wal"))
            .unwrap()
            .filter_map(|e| {
                let p = e.ok()?.path();
                (p.extension().and_then(|x| x.to_str()) == Some("elog")).then_some(p)
            })
            .collect();
        wals.sort();
        wals.pop().expect("active wal present")
    };
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&active_wal_path)
            .unwrap();
        f.write_all(&[
            0x00, 0x00, 0x00, 0x80, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5,
        ])
        .unwrap();
        f.sync_all().unwrap();
    }

    // Reopen Store after simulated crash.
    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();

    // Retired live = 0 segment and standby WAL tmp are swept synchronously during open.
    assert!(
        !retired_abs.exists(),
        "retired live=0 file must be unlinked synchronously"
    );
    assert!(
        !standby_tmp.exists(),
        "standby wal tmp must be unlinked synchronously"
    );

    // Exact replay parity: zero loss, zero duplication.
    let recovered = reopened
        .read_after(
            None,
            NonZeroUsize::new(100).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(recovered.len(), expected_replay.len());
    assert_eq!(recovered, expected_replay);

    // Wait for background crash-boot orphan sweep to finish.
    let deadline = Instant::now() + Duration::from_secs(5);
    while (orphan_eblk.exists() || tmp_g1.exists() || legacy_tmp.exists())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !orphan_eblk.exists(),
        "uncommitted orphan .eblk must be swept"
    );
    assert!(!tmp_g1.exists(), "stale .eblk.g1.tmp must be swept");
    assert!(!legacy_tmp.exists(), "legacy .eblk.tmp must be swept");

    // All live segments must remain intact on disk.
    for live in &live_paths {
        assert!(
            live.exists(),
            "live segment {} must remain untouched",
            live.display()
        );
    }

    drop(reopened);

    let clean_flag: String = Connection::open(&manifest_path)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE key = 'clean_shutdown'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(clean_flag, "1");
}

#[cfg(feature = "files")]
fn find_single_file_matching(dir: &Path, predicate: impl Fn(&str) -> bool) -> PathBuf {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && predicate(name)
        {
            found.push(path);
        }
    }
    assert_eq!(
        found.len(),
        1,
        "expected 1 matching file in {}",
        dir.display()
    );
    found.pop().unwrap()
}

#[cfg(feature = "files")]
#[test]
#[allow(clippy::too_many_lines)]
fn files_pack_and_shard_corruption_and_active_pack_recovery() {
    let codecs = Arc::new(Codecs::default());
    let blob_a = b"active-pack-blob-alpha-0123456789".to_vec();
    let blob_b = b"active-pack-blob-beta-repeated-content-".repeat(12);

    // 1. Active pack torn-tail recovery and CRC corruption rejection.
    let active_base = tempfile::tempdir().unwrap();
    let (hash_a, hash_b, active_name, active_clean) = {
        let fs_store = FileStore::open(
            FileStoreConfig::new(active_base.path()),
            Arc::clone(&codecs),
        )
        .unwrap();
        let saved_a = fs_store.put_bytes(&blob_a, MediaHint::Raw).unwrap();
        let saved_b = fs_store.put_bytes(&blob_b, MediaHint::Auto).unwrap();
        drop(fs_store);
        let active_path = find_single_file_matching(&active_base.path().join("files/packs"), |n| {
            n.starts_with('p') && n.ends_with(".pack.active")
        });
        let name = active_path.file_name().unwrap().to_os_string();
        let bytes = fs::read(&active_path).unwrap();
        (saved_a.hash, saved_b.hash, name, bytes)
    };

    // Torn header (+17B), torn body (+valid 60B record header claiming 100B, +25B body), trailing zeros (+64B).
    let mut torn_header = active_clean.clone();
    torn_header.extend_from_slice(&[0xaa; 17]);

    let mut torn_body = active_clean.clone();
    {
        let mut fake_hdr = [0u8; 60];
        let fake_hash = FileHash::of(b"uncommitted-torn-blob");
        fake_hdr[0..32].copy_from_slice(fake_hash.as_bytes());
        fake_hdr[32..40].copy_from_slice(&100u64.to_be_bytes());
        fake_hdr[40..44].copy_from_slice(&100u32.to_be_bytes());
        let hdr_crc = crc32c::crc32c(&fake_hdr[..52]);
        fake_hdr[52..56].copy_from_slice(&hdr_crc.to_be_bytes());
        torn_body.extend_from_slice(&fake_hdr);
        torn_body.extend_from_slice(&[0xbb; 25]);
    }

    let mut trailing_zeros = active_clean.clone();
    trailing_zeros.extend_from_slice(&[0u8; 64]);

    for (label, bytes) in [
        ("torn-header-17B", torn_header),
        ("torn-body", torn_body),
        ("trailing-zeros", trailing_zeros),
    ] {
        let dir = tempfile::tempdir().unwrap();
        copy_dir_recursive(active_base.path(), dir.path());
        fs::write(dir.path().join("files/packs").join(&active_name), bytes).unwrap();
        let recovered =
            FileStore::open(FileStoreConfig::new(dir.path()), Arc::clone(&codecs)).unwrap();
        assert_eq!(
            recovered.get_bytes(&hash_a).unwrap().unwrap().bytes,
            blob_a,
            "failed active pack recovery for {label} (blob_a)"
        );
        assert_eq!(
            recovered.get_bytes(&hash_b).unwrap().unwrap().bytes,
            blob_b,
            "failed active pack recovery for {label} (blob_b)"
        );
    }

    // Active pack bit-flipped record header CRC and record body CRC -> PackError::Corrupt.
    for (label, flip_pos) in [
        ("active-header-crc", 20usize + 52),
        ("active-body-crc", 20 + 60 + 2),
    ] {
        let dir = tempfile::tempdir().unwrap();
        copy_dir_recursive(active_base.path(), dir.path());
        let mut damaged = active_clean.clone();
        damaged[flip_pos] ^= 0x55;
        fs::write(dir.path().join("files/packs").join(&active_name), damaged).unwrap();
        let err = FileStore::open(FileStoreConfig::new(dir.path()), Arc::clone(&codecs)).err();
        assert!(
            matches!(err, Some(PackError::Corrupt { .. })),
            "expected PackError::Corrupt for {label}, got {err:?}"
        );
    }

    // 2. Sealed .pack corruption: truncated trailer, bit-flipped footer entry, bit-flipped blob payload.
    let sealed_base = tempfile::tempdir().unwrap();
    let (s_hash_a, s_hash_b, sealed_name, sealed_clean) = {
        let fs_store = FileStore::open(
            FileStoreConfig::new(sealed_base.path()),
            Arc::clone(&codecs),
        )
        .unwrap();
        let saved_a = fs_store.put_bytes(&blob_a, MediaHint::Raw).unwrap();
        let saved_b = fs_store.put_bytes(&blob_b, MediaHint::Auto).unwrap();
        fs_store.seal_active_pack().unwrap();
        drop(fs_store);
        let sealed_path = find_single_file_matching(&sealed_base.path().join("files/packs"), |n| {
            n.starts_with('p')
                && Path::new(n)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pack"))
        });
        let name = sealed_path.file_name().unwrap().to_os_string();
        let bytes = fs::read(&sealed_path).unwrap();
        (saved_a.hash, saved_b.hash, name, bytes)
    };

    let scratch = tempfile::tempdir().unwrap();
    let slen = sealed_clean.len();
    for (label, cut) in [
        ("short-10B", 10usize),
        ("trunc-trailer-16", slen - 16),
        ("trunc-trailer-1", slen - 1),
    ] {
        let p = scratch.path().join(format!("sealed-{label}.pack"));
        fs::write(&p, &sealed_clean[..cut]).unwrap();
        let err = read_sealed_pack_footer(&p).err();
        assert!(
            matches!(err, Some(PackError::Corrupt { .. })),
            "expected PackError::Corrupt on sealed {label}, got {err:?}"
        );
    }

    {
        let mut flipped_footer = sealed_clean.clone();
        flipped_footer[slen - 32 - 8] ^= 0xff;
        let p = scratch.path().join("sealed-flipped-footer.pack");
        fs::write(&p, flipped_footer).unwrap();
        assert!(matches!(
            read_sealed_pack_footer(&p),
            Err(PackError::Corrupt { .. })
        ));
    }

    {
        let dir = tempfile::tempdir().unwrap();
        copy_dir_recursive(sealed_base.path(), dir.path());
        let mut flipped_blob = sealed_clean;
        flipped_blob[20 + 60 + 2] ^= 0xff;
        fs::write(
            dir.path().join("files/packs").join(&sealed_name),
            flipped_blob,
        )
        .unwrap();
        let fs_store =
            FileStore::open(FileStoreConfig::new(dir.path()), Arc::clone(&codecs)).unwrap();
        assert!(
            fs_store.get_bytes(&s_hash_a).is_err(),
            "corrupted sealed blob payload must fail deterministically"
        );
        // Uncorrupted sibling blob remains readable.
        assert_eq!(
            fs_store.get_bytes(&s_hash_b).unwrap().unwrap().bytes,
            blob_b
        );
    }

    // 3. .idx shard corruption: truncated header, bad magic, bit-flipped Bloom/entry.
    let pack_tmp = scratch.path().join("idx-src.pack");
    let mut pw = ActivePackWriter::create(&pack_tmp, PackId(1), false).unwrap();
    pw.append(
        s_hash_a,
        blob_a.len() as u64,
        kernel::CodecId(0),
        0,
        &blob_a,
    )
    .unwrap();
    pw.append(
        s_hash_b,
        blob_b.len() as u64,
        kernel::CodecId(0),
        0,
        &blob_b,
    )
    .unwrap();
    let (_, mut entries) = pw.seal().unwrap();
    let idx_path = scratch.path().join("clean.idx");
    write_shard_table(&idx_path, &mut entries).unwrap();
    let idx_clean = fs::read(&idx_path).unwrap();

    for (label, cut) in [
        ("zero", 0usize),
        ("hdr-10", 10),
        ("hdr-19", 19),
        ("trunc-body", idx_clean.len() - 5),
    ] {
        let p = scratch.path().join(format!("idx-{label}.idx"));
        fs::write(&p, &idx_clean[..cut]).unwrap();
        assert!(
            matches!(
                ShardTableReader::open(&p, 1),
                Err(PackError::Corrupt { .. } | PackError::Io(_))
            ),
            "expected Corrupt/Io on truncated idx {label}"
        );
    }

    for (label, flip_pos) in [
        ("bad-magic-0", 0usize),
        ("bad-magic-7", 7),
        ("bad-bloom-words", 15),
    ] {
        let mut damaged = idx_clean.clone();
        damaged[flip_pos] ^= 0x55;
        let p = scratch.path().join(format!("idx-{label}.idx"));
        fs::write(&p, damaged).unwrap();
        assert!(
            matches!(
                ShardTableReader::open(&p, 1),
                Err(PackError::Corrupt { .. } | PackError::Io(_))
            ),
            "expected Corrupt/Io on idx {label}"
        );
    }

    // Bit-flipped Bloom bitarray does not panic on open/lookup/verify_crc.
    {
        let mut bloom_flipped = idx_clean.clone();
        bloom_flipped[20] ^= 0xff;
        let p = scratch.path().join("idx-bloom-bitflip.idx");
        fs::write(&p, bloom_flipped).unwrap();
        let reader = ShardTableReader::open(&p, 1).unwrap();
        let _ = reader.lookup(&s_hash_a);
        let _ = reader.verify_crc();
    }

    // Bit-flipped entry byte -> verify_crc() and read_all_entries() return PackError::Corrupt.
    for (label, flip_pos) in [
        ("entry-crc-hdr", 18usize),
        ("entry-payload-last", idx_clean.len() - 1),
    ] {
        let mut damaged = idx_clean.clone();
        damaged[flip_pos] ^= 0x55;
        let p = scratch.path().join(format!("idx-{label}.idx"));
        fs::write(&p, damaged).unwrap();
        let reader = ShardTableReader::open(&p, 1).unwrap();
        assert!(
            matches!(reader.verify_crc(), Err(PackError::Corrupt { .. })),
            "expected PackError::Corrupt from verify_crc for {label}"
        );
        assert!(
            matches!(reader.read_all_entries(), Err(PackError::Corrupt { .. })),
            "expected PackError::Corrupt from read_all_entries for {label}"
        );
    }
}
