#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;
use std::num::NonZeroU64;

use arrow_array::{
    Array, BinaryArray, FixedSizeBinaryArray, StringArray, TimestampMillisecondArray, UInt16Array,
    UInt64Array,
};
use kernel::{
    BiTemporalView, DedupKey, Event, FilterExpr, InstanceName, Key, Kind, NodeId, Origin, Payload,
    Sequence, Stream, Timestamp,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use store::{ExportOptions, Store, StoreConfig};

#[allow(clippy::too_many_arguments)]
fn make_event(
    source: &str,
    stream: &str,
    kind: &str,
    version: u16,
    key: Option<&str>,
    at_ms: i64,
    ingested_ms: i64,
    origin: Option<Origin>,
    parent: Option<Origin>,
    dedup: Option<DedupKey>,
    payload: &[u8],
) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version,
        stream: Stream::try_from(stream).unwrap(),
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(ingested_ms),
        origin,
        parent,
        dedup_key: dedup,
        payload: Payload::from(payload),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn parquet_export_round_trips_blocks_hot_wal_nulls_binary_final_and_multi_row_groups() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with_config(StoreConfig::new(dir.path())).unwrap();

    let node_a = NodeId::from_public_key(b"export-node-a");
    let node_b = NodeId::from_public_key(b"export-node-b");
    let origin_1 = Origin {
        node: node_a,
        sequence: Sequence::new(NonZeroU64::new(11).unwrap()),
    };
    let parent_1 = Origin {
        node: node_b,
        sequence: Sequence::new(NonZeroU64::new(7).unwrap()),
    };
    let dedup_1 = DedupKey::of(b"dedup-export-1");

    // 1. Sealed segment events (50 rows: UTF-8 + non-UTF-8 binary + key updates + tombstone).
    let mut sealed_batch = Vec::new();
    for i in 0..48i64 {
        let is_binary = i % 7 == 0;
        let payload: Vec<u8> = if is_binary {
            vec![0xff, 0xfe, 0x00, u8::try_from(i & 0xff).unwrap()]
        } else {
            format!("sealed-msg-{i}").into_bytes()
        };
        let key = if i % 3 == 0 {
            Some(format!("k-{}", i % 6))
        } else {
            None
        };
        sealed_batch.push(make_event(
            "svc-a",
            "room-1",
            "msg",
            2,
            key.as_deref(),
            1_700_000_000_000 + i * 1_000,
            1_700_000_000_500 + i * 1_000,
            (i % 2 == 0).then_some(origin_1),
            (i % 4 == 0).then_some(parent_1),
            (i % 5 == 0).then_some(dedup_1),
            &payload,
        ));
    }
    // Add a tombstone for k-0 in sealed segment (`kind` ending in `deleted`).
    sealed_batch.push(make_event(
        "svc-a",
        "room-1",
        "msg.deleted",
        2,
        Some("k-0"),
        1_700_000_060_000,
        1_700_000_060_500,
        Some(origin_1),
        None,
        None,
        b"",
    ));
    // Add a second source event to verify filter pushdown.
    sealed_batch.push(make_event(
        "svc-b",
        "room-2",
        "audit",
        1,
        None,
        1_700_000_061_000,
        1_700_000_061_500,
        None,
        None,
        None,
        b"other-source-event",
    ));
    store.append(&sealed_batch).unwrap();
    store.seal_wal().unwrap();

    // 2. Append 15 hot unsealed WAL events (including an update to k-3!).
    let mut hot_batch = Vec::new();
    for i in 0..15i64 {
        let key = if i == 5 { Some("k-3") } else { None };
        hot_batch.push(make_event(
            "svc-a",
            "room-1",
            "msg",
            2,
            key,
            1_700_000_100_000 + i * 1_000,
            1_700_000_100_500 + i * 1_000,
            None,
            None,
            None,
            format!("hot-msg-{i}").as_bytes(),
        ));
    }
    store.append(&hot_batch).unwrap();

    // 3. Full export with include_payload_text = true and small batch_rows = 20 => 4 row groups (65 rows).
    let out_path = dir.path().join("full.parquet");
    let opts = ExportOptions {
        filter: None,
        view: BiTemporalView::default(),
        include_payload_text: true,
        zstd_level: 3,
        batch_rows: 20,
    };
    let report = {
        let mut out_file = File::create(&out_path).unwrap();
        let rep = store.export_parquet(&opts, &mut out_file).unwrap();
        out_file.sync_all().unwrap();
        rep
    };
    assert_eq!(report.rows_exported, 65);
    assert_eq!(report.row_groups, 4);

    let read_file = File::open(&out_path).unwrap();
    let builder = ParquetRecordBatchReaderBuilder::try_new(read_file).unwrap();
    assert_eq!(builder.metadata().num_row_groups(), 4);
    assert_eq!(builder.schema().fields().len(), 15);
    let reader = builder.build().unwrap();

    let mut total_rows = 0usize;
    let mut saw_binary_null_text = false;
    let mut saw_utf8_text = false;
    let mut saw_origin = false;
    let mut saw_null_origin = false;
    let mut saw_parent = false;
    let mut saw_dedup = false;
    let mut saw_hot_row = false;
    let mut saw_svc_b = false;

    for batch_res in reader {
        let batch = batch_res.unwrap();
        let seqs = batch
            .column(0)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap();
        let sources = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let versions = batch
            .column(4)
            .as_any()
            .downcast_ref::<UInt16Array>()
            .unwrap();
        let ats = batch
            .column(6)
            .as_any()
            .downcast_ref::<TimestampMillisecondArray>()
            .unwrap();
        let orig_nodes = batch
            .column(8)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let orig_seqs = batch
            .column(9)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap();
        let parent_nodes = batch
            .column(10)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let dedups = batch
            .column(12)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let payloads = batch
            .column(13)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .unwrap();
        let payload_texts = batch
            .column(14)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();

        for row in 0..batch.num_rows() {
            total_rows += 1;
            assert!(seqs.value(row) >= 1);
            assert!(ats.value(row) >= 1_700_000_000_000);
            if sources.value(row) == "svc-b" {
                saw_svc_b = true;
                assert_eq!(versions.value(row), 1);
            }
            if orig_nodes.is_null(row) {
                saw_null_origin = true;
                assert!(orig_seqs.is_null(row));
            } else {
                saw_origin = true;
                assert_eq!(orig_nodes.value(row), node_a.as_bytes());
                assert_eq!(orig_seqs.value(row), 11);
            }
            if !parent_nodes.is_null(row) {
                saw_parent = true;
                assert_eq!(parent_nodes.value(row), node_b.as_bytes());
            }
            if !dedups.is_null(row) {
                saw_dedup = true;
                assert_eq!(dedups.value(row), dedup_1.as_bytes());
            }
            let raw = payloads.value(row);
            if raw.starts_with(&[0xff, 0xfe]) {
                saw_binary_null_text = true;
                assert!(payload_texts.is_null(row));
            } else if !payload_texts.is_null(row) {
                saw_utf8_text = true;
                let txt = payload_texts.value(row);
                assert_eq!(txt.as_bytes(), raw);
                if txt == "hot-msg-5" {
                    saw_hot_row = true;
                }
            }
        }
    }

    assert_eq!(total_rows, 65);
    assert!(saw_binary_null_text);
    assert!(saw_utf8_text);
    assert!(saw_origin);
    assert!(saw_null_origin);
    assert!(saw_parent);
    assert!(saw_dedup);
    assert!(saw_hot_row);
    assert!(saw_svc_b);

    // 4. Export with FilterExpr + final_view = true (14 columns, k-0 tombstoned, k-3 collapsed to latest hot row).
    let final_path = dir.path().join("final.parquet");
    let final_opts = ExportOptions {
        filter: Some(FilterExpr::Source {
            source: InstanceName::try_from("svc-a").unwrap(),
        }),
        view: BiTemporalView {
            as_of_ingested: None,
            final_view: true,
        },
        include_payload_text: false,
        zstd_level: 3,
        batch_rows: 100,
    };
    let final_report = {
        let mut out_file = File::create(&final_path).unwrap();
        let rep = store.export_parquet(&final_opts, &mut out_file).unwrap();
        out_file.sync_all().unwrap();
        rep
    };
    let final_file = File::open(&final_path).unwrap();
    let final_builder = ParquetRecordBatchReaderBuilder::try_new(final_file).unwrap();
    assert_eq!(final_builder.schema().fields().len(), 14);
    let mut final_k3_payloads = Vec::new();
    let mut saw_k0 = false;
    let mut final_count = 0u64;
    for batch_res in final_builder.build().unwrap() {
        let batch = batch_res.unwrap();
        let keys = batch
            .column(5)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let payloads = batch
            .column(13)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .unwrap();
        for row in 0..batch.num_rows() {
            final_count += 1;
            if !keys.is_null(row) {
                match keys.value(row) {
                    "k-0" => saw_k0 = true,
                    "k-3" => final_k3_payloads.push(payloads.value(row).to_vec()),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(final_count, final_report.rows_exported);
    assert!(!saw_k0, "tombstoned k-0 must be excluded in final_view");
    assert_eq!(final_k3_payloads, vec![b"hot-msg-5".to_vec()]);
}
