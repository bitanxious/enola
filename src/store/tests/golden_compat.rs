#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(feature = "files")]
use kernel::{CodecId, FileHash, Files};
use kernel::{
    Codecs, DedupKey, Event, Extracted, InstanceName, Key, Kind, KindVersion, NodeId, Origin,
    Payload, Query, Sequence, Shape, StoredEvent, Stream, StreamId, Timestamp,
};
use rusqlite::Connection;
#[cfg(feature = "files")]
use rusqlite::params;
#[cfg(feature = "files")]
use store::{
    ActivePackWriter, DictMeta, FileStore, IDX_MAGIC, IndexConfig, PACK_MAGIC, PackMeta,
    REPLICA_BIT_LOCAL, SegmentMeta, SegmentWriteOptions, ShardTableReader, read_sealed_pack_footer,
    write_segment, write_shard_table,
};
use store::{
    ActiveWal, ManifestDb, OverlayEntry, PackId, PartitionSpec, SEGMENT_MAGIC, SegmentId,
    SegmentLevel, SegmentReader, Store, StoreConfig, WAL_MAGIC,
};

const GOLDEN_DICT_ID: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
const GOLDEN_DICT_SHA256: [u8; 32] = [0x42; 32];
const GOLDEN_PACK_CREATED_MS: i64 = 1_700_000_010_000;
const GOLDEN_DICT_CREATED_MS: i64 = 1_700_000_020_000;

struct GoldenShape;

impl Shape for GoldenShape {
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

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden_v2")
}

fn node_a() -> NodeId {
    NodeId::from_public_key(b"golden-v2-node-alpha")
}

fn node_b() -> NodeId {
    NodeId::from_public_key(b"golden-v2-node-beta")
}

fn origin(node: NodeId, seq: u64) -> Origin {
    Origin {
        node,
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
    }
}

#[derive(Clone, Copy)]
struct GoldenEventSpec<'a> {
    seq: u64,
    stream: &'a str,
    kind: &'a str,
    key: Option<&'a str>,
    at_ms: i64,
    origin: Option<Origin>,
    parent: Option<Origin>,
    dedup: Option<&'a [u8]>,
    payload: &'a str,
}

fn build_stored(spec: GoldenEventSpec<'_>) -> StoredEvent {
    StoredEvent {
        sequence: Sequence::new(NonZeroU64::new(spec.seq).unwrap()),
        event: Event {
            source: InstanceName::try_from("chat").unwrap(),
            kind: Kind::try_from(spec.kind).unwrap(),
            version: 1,
            stream: Stream::try_from(spec.stream).unwrap(),
            key: spec.key.map(|k| Key::try_from(k).unwrap()),
            at: Timestamp::from_millis(spec.at_ms),
            ingested_at: Timestamp::from_millis(spec.at_ms + 50),
            origin: spec.origin,
            parent: spec.parent,
            dedup_key: spec.dedup.map(DedupKey::of),
            payload: Payload::from(spec.payload.as_bytes()),
        },
    }
}

/// 8 deterministic events across 2 streams, 2 kinds, EN/RU/CJK text, sender, parent,
/// overlay edit + tombstone, and dedup keys.
fn golden_segment_events() -> Vec<StoredEvent> {
    let na = node_a();
    let nb = node_b();
    vec![
        build_stored(GoldenEventSpec {
            seq: 1,
            stream: "general",
            kind: "post",
            key: Some("m-1"),
            at_ms: 1_700_000_001_000,
            origin: Some(origin(na, 1)),
            parent: None,
            dedup: Some(b"golden-dedup-1"),
            payload: "s=101|t=hello golden world alpha",
        }),
        build_stored(GoldenEventSpec {
            seq: 2,
            stream: "general",
            kind: "post",
            key: Some("m-1"),
            at_ms: 1_700_000_002_000,
            origin: Some(origin(na, 2)),
            parent: Some(origin(na, 1)),
            dedup: None,
            payload: "s=102|t=привет золотой мир beta",
        }),
        build_stored(GoldenEventSpec {
            seq: 3,
            stream: "general",
            kind: "post",
            key: Some("m-2"),
            at_ms: 1_700_000_003_000,
            origin: Some(origin(na, 3)),
            parent: Some(origin(na, 1)),
            dedup: None,
            payload: "s=101|t=你好黄金世界 gamma",
        }),
        build_stored(GoldenEventSpec {
            seq: 4,
            stream: "general",
            kind: "post.deleted",
            key: Some("m-2"),
            at_ms: 1_700_000_004_000,
            origin: Some(origin(na, 4)),
            parent: None,
            dedup: None,
            payload: "deleted m-2",
        }),
        build_stored(GoldenEventSpec {
            seq: 5,
            stream: "ops",
            kind: "post",
            key: Some("o-1"),
            at_ms: 1_700_000_005_000,
            origin: Some(origin(nb, 1)),
            parent: None,
            dedup: Some(b"golden-dedup-5"),
            payload: "s=201|t=deploy release релиз delta",
        }),
        build_stored(GoldenEventSpec {
            seq: 6,
            stream: "ops",
            kind: "post",
            key: None,
            at_ms: 1_700_000_006_000,
            origin: Some(origin(nb, 2)),
            parent: Some(origin(nb, 1)),
            dedup: None,
            payload: "s=202|t=系统状态正常 epsilon",
        }),
        build_stored(GoldenEventSpec {
            seq: 7,
            stream: "ops",
            kind: "post",
            key: Some("o-2"),
            at_ms: 1_700_000_007_000,
            origin: Some(origin(nb, 3)),
            parent: None,
            dedup: None,
            payload: "s=201|t=checksum verified zeta",
        }),
        build_stored(GoldenEventSpec {
            seq: 8,
            stream: "ops",
            kind: "post",
            key: Some("o-3"),
            at_ms: 1_700_000_008_000,
            origin: Some(origin(nb, 4)),
            parent: Some(origin(nb, 3)),
            dedup: None,
            payload: "s=202|t=golden compatibility omega",
        }),
    ]
}

/// 3 deterministic events across 2 WAL frames.
fn golden_wal_events() -> Vec<StoredEvent> {
    let na = node_a();
    let nb = node_b();
    vec![
        build_stored(GoldenEventSpec {
            seq: 9,
            stream: "general",
            kind: "post",
            key: Some("w-1"),
            at_ms: 1_700_000_009_000,
            origin: Some(origin(na, 5)),
            parent: Some(origin(na, 1)),
            dedup: Some(b"golden-wal-d9"),
            payload: "s=101|t=wal frame one alpha",
        }),
        build_stored(GoldenEventSpec {
            seq: 10,
            stream: "ops",
            kind: "post",
            key: Some("w-2"),
            at_ms: 1_700_000_010_000,
            origin: Some(origin(nb, 5)),
            parent: None,
            dedup: None,
            payload: "s=201|t=журнал проверка 日志",
        }),
        build_stored(GoldenEventSpec {
            seq: 11,
            stream: "ops",
            kind: "post",
            key: None,
            at_ms: 1_700_000_011_000,
            origin: Some(origin(nb, 6)),
            parent: Some(origin(nb, 5)),
            dedup: Some(b"golden-wal-d11"),
            payload: "s=202|t=wal frame two final",
        }),
    ]
}

#[cfg(feature = "files")]
fn golden_pack_blobs() -> (Vec<u8>, Vec<u8>) {
    let raw_blob = b"golden-raw-blob-v2-payload".to_vec();
    let zstd_blob = b"golden-zstd-blob-v2-compressible-line!\n".repeat(16);
    (raw_blob, zstd_blob)
}

fn assert_store_matches_golden_segment(store: &Store) {
    let expected = golden_segment_events();
    let all = store.query(&Query::default()).unwrap();
    assert_eq!(all.len(), expected.len());
    let mut all_by_seq = all;
    all_by_seq.sort_by_key(|e| e.sequence);
    assert_eq!(all_by_seq, expected);

    // EN, RU, and CJK text queries
    let en = store
        .query(&Query {
            text: Some("golden".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(en.len(), 2);

    let ru = store
        .query(&Query {
            text: Some("золотой".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(ru.len(), 1);
    assert_eq!(ru[0].sequence.get(), 2);

    let cjk = store
        .query(&Query {
            text: Some("黄金世界".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(cjk.len(), 1);
    assert_eq!(cjk[0].sequence.get(), 3);

    // Sender query
    let sender_201 = store
        .query(&Query {
            sender: Some(201),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(sender_201.len(), 2);

    // Parent query
    let replies = store
        .query(&Query {
            parent: Some(origin(node_a(), 1)),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(replies.len(), 2);

    // Key overlay edit + tombstone
    let general = StreamId {
        source: InstanceName::try_from("chat").unwrap(),
        stream: Stream::try_from("general").unwrap(),
    };
    let edited = store
        .find(&general, &Key::try_from("m-1").unwrap())
        .unwrap();
    assert_eq!(edited.len(), 2);
    assert_eq!(edited.last().unwrap().sequence.get(), 2);

    let tomb = store
        .find(&general, &Key::try_from("m-2").unwrap())
        .unwrap();
    assert_eq!(tomb.len(), 2);
    assert_eq!(tomb.last().unwrap().event.kind.as_ref(), "post.deleted");

    // Latest query
    let latest = store
        .latest(&general, None, NonZeroUsize::new(2).unwrap())
        .unwrap();
    assert_eq!(latest.len(), 2);
}

#[test]
fn golden_enoblk_v2_segment_decodes_and_queries_identically() {
    let seg_path = fixture_dir().join("segment_v2.eblk");
    let raw = fs::read(&seg_path).unwrap();
    assert!(raw.starts_with(SEGMENT_MAGIC));
    assert!(raw.ends_with(SEGMENT_MAGIC));

    let codecs = Arc::new(Codecs::default());
    let reader = SegmentReader::open(&seg_path, codecs).unwrap();
    assert_eq!(reader.event_count(), 8);
    assert_eq!(reader.min_seq().get(), 1);
    assert_eq!(reader.max_seq().get(), 8);
    assert_eq!(reader.streams().len(), 2);

    let mut decoded = Vec::new();
    for meta in reader.all_blocks().unwrap() {
        decoded.extend(reader.read_block(&meta).unwrap());
    }
    decoded.sort_by_key(|e| e.sequence);
    assert_eq!(decoded, golden_segment_events());

    let general = StreamId {
        source: InstanceName::try_from("chat").unwrap(),
        stream: Stream::try_from("general").unwrap(),
    };
    assert_eq!(
        reader
            .overlay_for(&general, &Key::try_from("m-1").unwrap())
            .unwrap(),
        Some(OverlayEntry {
            latest_seq: Sequence::new(NonZeroU64::new(2).unwrap()),
            latest_at: Timestamp::from_millis(1_700_000_002_000),
            deleted: false,
        })
    );
    assert_eq!(
        reader
            .overlay_for(&general, &Key::try_from("m-2").unwrap())
            .unwrap(),
        Some(OverlayEntry {
            latest_seq: Sequence::new(NonZeroU64::new(4).unwrap()),
            latest_at: Timestamp::from_millis(1_700_000_004_000),
            deleted: true,
        })
    );
}

#[test]
fn golden_enolog_v2_wal_recovers_exact_events() {
    let fixture = fixture_dir().join("wal_v2.elog");
    let raw = fs::read(&fixture).unwrap();
    assert!(raw.starts_with(WAL_MAGIC));

    let temp = tempfile::tempdir().unwrap();
    let wal_dir = temp.path().join("wal");
    fs::create_dir_all(&wal_dir).unwrap();
    fs::copy(&fixture, wal_dir.join("00000000000000000001.elog")).unwrap();

    let (entries, active) = ActiveWal::open_all(&wal_dir, 1).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].wal_id, 1);
    assert_eq!(entries[0].events, golden_wal_events());
    assert_eq!(active.size(), raw.len() as u64);
}

#[test]
fn golden_manifest_v4_migrates_to_v5_preserving_filters_and_queries() {
    let temp = tempfile::tempdir().unwrap();
    let manifest_dst = temp.path().join("manifest.db");
    fs::copy(fixture_dir().join("manifest_v4.db"), &manifest_dst).unwrap();

    let seg_dst = temp.path().join("blocks/L0/00000001.eblk");
    fs::create_dir_all(seg_dst.parent().unwrap()).unwrap();
    fs::copy(fixture_dir().join("segment_v2.eblk"), &seg_dst).unwrap();

    // Verify fixture starts at user_version = 4 with inline segments.filter_blob.
    let pre_blob: Vec<u8> = {
        let conn = Connection::open(&manifest_dst).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(ver, 4);
        conn.query_row(
            "SELECT filter_blob FROM segments WHERE seg_id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert!(!pre_blob.is_empty());

    // Open with ManifestDb -> migrates v4 -> v5 in place on the temp copy.
    {
        let db = ManifestDb::open(&manifest_dst, PartitionSpec::default(), 1).unwrap();
        let with_filters = db.live_segments_with_filters().unwrap();
        assert_eq!(with_filters.len(), 1);
        assert_eq!(with_filters[0].0.seg_id, SegmentId(1));
        assert_eq!(with_filters[0].1, pre_blob);
    }

    // Confirm SQLite schema is now v5 without inline filter_blob column.
    {
        let conn = Connection::open(&manifest_dst).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(ver, 5);
        let mut stmt = conn.prepare("PRAGMA table_info(segments)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(!cols.iter().any(|c| c == "filter_blob"));
    }

    // Open full Store on migrated manifest + golden segment and run all queries.
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(GoldenShape)];
    let store = Store::open(StoreConfig::new(temp.path()), codecs, shapes).unwrap();
    assert_store_matches_golden_segment(&store);
}

#[test]
fn golden_manifest_v5_opens_with_exact_segments_packs_and_dicts() {
    let temp = tempfile::tempdir().unwrap();
    let manifest_dst = temp.path().join("manifest.db");
    fs::copy(fixture_dir().join("manifest_v5.db"), &manifest_dst).unwrap();

    let db = ManifestDb::open(&manifest_dst, PartitionSpec::default(), 1).unwrap();
    assert_eq!(db.epoch().unwrap(), 1);
    assert_eq!(db.max_assigned_sequence().unwrap().unwrap().get(), 8);

    let segs = db.live_segments_with_filters().unwrap();
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].0.seg_id, SegmentId(1));
    assert_eq!(segs[0].0.level, SegmentLevel::L0);
    assert_eq!(segs[0].0.rel_path, "blocks/L0/00000001.eblk");
    assert_eq!(segs[0].0.event_count, 8);
    assert!(!segs[0].1.is_empty());

    let packs = db.live_packs().unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].pack_id, PackId(1));
    assert_eq!(packs[0].rel_path, "files/packs/p0000000000000001.pack");
    assert_eq!(packs[0].entry_count, 2);
    assert_eq!(packs[0].created_at_ms, GOLDEN_PACK_CREATED_MS);

    let dicts = db.live_dicts().unwrap();
    assert_eq!(dicts.len(), 1);
    assert_eq!(dicts[0].dict_id, GOLDEN_DICT_ID);
    assert_eq!(dicts[0].rel_path, "dicts/0102030405060708.dict");
    assert_eq!(dicts[0].sha256, GOLDEN_DICT_SHA256);
    assert_eq!(dicts[0].created_at_ms, GOLDEN_DICT_CREATED_MS);
}

#[cfg(feature = "files")]
#[test]
fn golden_enofil_v2_pack_and_enoidx_v2_shard_decode_exact_blobs() {
    let pack_fixture = fixture_dir().join("pack_v2.pack");
    let shard_fixture = fixture_dir().join("shard_v2.idx");

    let pack_raw = fs::read(&pack_fixture).unwrap();
    assert!(pack_raw.starts_with(PACK_MAGIC));
    assert!(pack_raw.ends_with(PACK_MAGIC));

    let shard_raw = fs::read(&shard_fixture).unwrap();
    assert!(shard_raw.starts_with(IDX_MAGIC));

    let (raw_blob, zstd_blob) = golden_pack_blobs();
    let hash_raw = FileHash::of(&raw_blob);
    let hash_zstd = FileHash::of(&zstd_blob);

    let (pack_id, footer_entries) = read_sealed_pack_footer(&pack_fixture).unwrap();
    assert_eq!(pack_id, PackId(1));
    assert_eq!(footer_entries.len(), 2);

    let shard_reader = ShardTableReader::open(&shard_fixture, 1).unwrap();
    shard_reader.verify_crc().unwrap();
    assert_eq!(shard_reader.entry_count(), 2);
    let loc_raw = shard_reader.lookup(&hash_raw).unwrap().unwrap();
    let loc_zstd = shard_reader.lookup(&hash_zstd).unwrap().unwrap();
    assert_eq!(loc_raw.codec, CodecId(0));
    assert_eq!(loc_zstd.codec, CodecId(1));
    assert_eq!(loc_raw.raw_size, raw_blob.len() as u64);
    assert_eq!(loc_zstd.raw_size, zstd_blob.len() as u64);

    // Mount copies into a tempdir FileStore and decode both blobs end-to-end.
    let temp = tempfile::tempdir().unwrap();
    let packs_dir = temp.path().join("files/packs");
    fs::create_dir_all(&packs_dir).unwrap();
    fs::copy(&pack_fixture, packs_dir.join("p0000000000000001.pack")).unwrap();

    for hash in [hash_raw, hash_zstd] {
        let shard_byte = hash.as_bytes()[0];
        let sdir = temp.path().join(format!("files/index/s{shard_byte:02x}"));
        fs::create_dir_all(&sdir).unwrap();
        fs::copy(&shard_fixture, sdir.join("t0000000000000001.idx")).unwrap();
    }

    let file_store = FileStore::open_default(temp.path()).unwrap();
    assert_eq!(
        file_store.get_bytes(&hash_raw).unwrap().unwrap().bytes,
        raw_blob
    );
    assert_eq!(
        file_store.get_bytes(&hash_zstd).unwrap().unwrap().bytes,
        zstd_blob
    );
}

#[cfg(feature = "files")]
fn compact_sqlite_fixture(db_path: &Path) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA page_size = 1024;
         VACUUM;",
    )
    .unwrap();
    drop(conn);
    let _ = fs::remove_file(db_path.with_extension("db-wal"));
    let _ = fs::remove_file(db_path.with_extension("db-shm"));
}

#[cfg(feature = "files")]
const V4_MANIFEST_SCHEMA: &str = "
    PRAGMA page_size = 1024;
    PRAGMA journal_mode = DELETE;
    CREATE TABLE meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE segments (
        seg_id INTEGER PRIMARY KEY,
        level INTEGER NOT NULL,
        bucket INTEGER,
        path TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        event_count INTEGER NOT NULL,
        min_seq INTEGER NOT NULL,
        max_seq INTEGER NOT NULL,
        earliest_at INTEGER NOT NULL,
        latest_at INTEGER NOT NULL,
        earliest_ingested_at INTEGER NOT NULL,
        latest_ingested_at INTEGER NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        filter_blob BLOB NOT NULL DEFAULT X'',
        live INTEGER NOT NULL DEFAULT 1
    );
    CREATE INDEX idx_segments_live_level_bucket
        ON segments(live, level, bucket, seg_id);
    CREATE INDEX idx_segments_live_seq
        ON segments(live, min_seq, max_seq);
    CREATE INDEX idx_segments_live_time
        ON segments(live, earliest_at, latest_at);
    CREATE TABLE wal_sealed (
        wal_id INTEGER PRIMARY KEY,
        seg_id INTEGER NOT NULL
    );
    CREATE TABLE packs (
        pack_id INTEGER PRIMARY KEY,
        path TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        entry_count INTEGER NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        live INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE dicts (
        dict_id BLOB PRIMARY KEY,
        path TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL DEFAULT 0
    );
    PRAGMA user_version = 4;
";

#[cfg(feature = "files")]
fn write_golden_manifest_v4(v4_path: &Path, seg_summary: &store::SegmentSummary) {
    let _ = fs::remove_file(v4_path);
    let conn = Connection::open(v4_path).unwrap();
    conn.execute_batch(V4_MANIFEST_SCHEMA).unwrap();
    for (k, v) in [
        ("partition_id", "0"),
        ("bucket_start", "0"),
        ("bucket_end", "255"),
        ("epoch", "1"),
        ("manifest_gen", "1"),
        ("next_segment_id", "2"),
        ("next_pack_id", "1"),
        ("max_assigned_seq", "8"),
        ("clean_shutdown", "1"),
        ("boot_gen", "1"),
    ] {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params![k, v],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO segments (
            seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
            min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
            latest_ingested_at, replicas, filter_blob, live
         ) VALUES (?1, 0, NULL, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, 1)",
        params![
            1i64,
            "blocks/L0/00000001.eblk",
            seg_summary.size_bytes.cast_signed(),
            seg_summary.sha256.as_slice(),
            seg_summary.event_count.cast_signed(),
            seg_summary.min_seq.get().cast_signed(),
            seg_summary.max_seq.get().cast_signed(),
            seg_summary.earliest_at.as_millis(),
            seg_summary.latest_at.as_millis(),
            seg_summary.earliest_ingested_at.as_millis(),
            seg_summary.latest_ingested_at.as_millis(),
            seg_summary.filter_blob.as_slice(),
        ],
    )
    .unwrap();
    conn.execute_batch("VACUUM;").unwrap();
}

#[cfg(feature = "files")]
fn write_golden_manifest_v5(
    v5_path: &Path,
    seg_summary: &store::SegmentSummary,
    pack_summary: &store::SealedPackSummary,
) {
    let _ = fs::remove_file(v5_path);
    {
        let db = ManifestDb::open(v5_path, PartitionSpec::default(), 1).unwrap();
        let seg_meta = SegmentMeta {
            seg_id: SegmentId(1),
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: "blocks/L0/00000001.eblk".to_owned(),
            epoch: 1,
            size_bytes: seg_summary.size_bytes,
            sha256: seg_summary.sha256,
            event_count: seg_summary.event_count,
            min_seq: seg_summary.min_seq,
            max_seq: seg_summary.max_seq,
            earliest_at: seg_summary.earliest_at,
            latest_at: seg_summary.latest_at,
            earliest_ingested_at: seg_summary.earliest_ingested_at,
            latest_ingested_at: seg_summary.latest_ingested_at,
            replicas: REPLICA_BIT_LOCAL,
        };
        db.commit_sealed_wal(1, 1, &seg_meta, &seg_summary.filter_blob)
            .unwrap();
        let pack_meta = PackMeta {
            pack_id: PackId(1),
            rel_path: "files/packs/p0000000000000001.pack".to_owned(),
            epoch: 1,
            size_bytes: pack_summary.size_bytes,
            sha256: pack_summary.sha256,
            entry_count: pack_summary.entry_count,
            replicas: REPLICA_BIT_LOCAL,
            created_at_ms: GOLDEN_PACK_CREATED_MS,
        };
        db.commit_sealed_pack(1, &pack_meta).unwrap();
        let dict_meta = DictMeta {
            dict_id: GOLDEN_DICT_ID,
            rel_path: "dicts/0102030405060708.dict".to_owned(),
            size_bytes: 2_048,
            sha256: GOLDEN_DICT_SHA256,
            replicas: REPLICA_BIT_LOCAL,
            created_at_ms: GOLDEN_DICT_CREATED_MS,
        };
        db.commit_dict(1, &dict_meta).unwrap();
        db.mark_clean_shutdown().unwrap();
    }
    compact_sqlite_fixture(v5_path);
}

#[cfg(feature = "files")]
#[test]
#[ignore = "manual fixture generator for golden_v2"]
fn regenerate_golden_fixtures() {
    let out_dir = fixture_dir();
    fs::create_dir_all(&out_dir).unwrap();

    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(GoldenShape)];

    let seg_path = out_dir.join("segment_v2.eblk");
    let seg_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 3,
        shapes: &shapes,
        block_events: 4,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    let seg_summary = write_segment(&seg_path, golden_segment_events(), &seg_opts).unwrap();

    let wal_tmp = tempfile::tempdir().unwrap();
    let wal_events = golden_wal_events();
    let frame1: Vec<Event> = wal_events[..2].iter().map(|s| s.event.clone()).collect();
    let frame2: Vec<Event> = wal_events[2..].iter().map(|s| s.event.clone()).collect();
    {
        let (_, mut active) = ActiveWal::open_all(wal_tmp.path(), 1).unwrap();
        active
            .append(Sequence::new(NonZeroU64::new(9).unwrap()), &frame1)
            .unwrap();
        active
            .append(Sequence::new(NonZeroU64::new(11).unwrap()), &frame2)
            .unwrap();
        fs::copy(active.path(), out_dir.join("wal_v2.elog")).unwrap();
    }

    let (raw_blob, zstd_blob) = golden_pack_blobs();
    let zstd_packed = zstd::bulk::compress(&zstd_blob, 3).unwrap();
    let pack_path = out_dir.join("pack_v2.pack");
    let mut pw = ActivePackWriter::create(&pack_path, PackId(1), false).unwrap();
    pw.append(
        FileHash::of(&raw_blob),
        raw_blob.len() as u64,
        CodecId(0),
        0,
        &raw_blob,
    )
    .unwrap();
    pw.append(
        FileHash::of(&zstd_blob),
        zstd_blob.len() as u64,
        CodecId(1),
        0,
        &zstd_packed,
    )
    .unwrap();
    let (pack_summary, mut pack_entries) = pw.seal().unwrap();
    write_shard_table(&out_dir.join("shard_v2.idx"), &mut pack_entries).unwrap();

    write_golden_manifest_v4(&out_dir.join("manifest_v4.db"), &seg_summary);
    write_golden_manifest_v5(&out_dir.join("manifest_v5.db"), &seg_summary, &pack_summary);
}
