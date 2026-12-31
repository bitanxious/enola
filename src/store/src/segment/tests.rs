use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;

use kernel::{
    CodecError, CodecId, Codecs, Cursor, DedupKey, Event, Extracted, InstanceName, Key, Kind,
    NodeId, Origin, Payload, Sequence, Shape, StoredEvent, Stream, StreamId, Timestamp,
};

use crate::engine::{WalChunk, WalFrozen};
use crate::index::{
    BlockBloomProbe, Bloom4096, Fuse8, TextMatcher, canonical_fts_to_filter_hash,
    canonical_sender_to_filter_hash, encode_uvarint, fts_posting_key, hash_bytes_u64, hash_i64_u64,
    hash_origin, zigzag_encode,
};
use crate::postings::{DeltaIds, PostingGranularity, zstd_compress_tl, zstd_decompress_tl};
use crate::retention::RetentionTimeBasis;

use super::compact::{
    CompactInput, CompactionStats, PassthroughMode, compact_segments_inner,
    compact_segments_streaming_staged, compact_segments_streaming_staged_with_dict,
    decode_passthrough_hour_counts, decode_passthrough_kind_counts, train_shared_compaction_dict,
};
use super::format::{
    BLOCK_HEADER_BYTES, BlockKeyFilter, BlockMeta, COALESCE_GAP_BYTES, COALESCE_MAX_SPAN_BYTES,
    COLUMN_COUNT, ColumnDesc, ColumnKind, FLAG_CONSTANT_KIND, FLAG_CUTS_NO_UNSHAPED_REST,
    FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, FLAG_DELTA_ORIGINS, FLAG_FUSE8_EXT, FLAG_KIND_SOURCE_FILTER,
    FLAG_SPARSE_EMPTY, FLAG_TIMES_GCD1000, FLAG_TIMES_UNSIGNED_DELTA, FLAG_UNIT_STRIDE_SEQ,
    FLAG_ZSTD_SEG_DICT, FUSE8_SUB_KEY_RANGE, IndexConfig, KEY_FILTER_TAG_BLOOM,
    KEY_FILTER_TAG_RANGE, KEY_FILTER_TAG_SINGLE, KEY_RANGE_MODE_EMPTY, KEY_RANGE_MODE_SHORTLEX,
    LAZY_METADATA_PREFIX_BYTES, LAZY_SINGLE_READ_MAX_BYTES, LabelFilter,
    MAX_COMPACT_BLOCK_HEADER_BYTES, OverlayEntry, PAGE_BLOCKS, PostingSectionKind, RAW_CODEC,
    RAW_FLAG_KIND_CONSTANT, RAW_FLAG_ORIGINS_DELTA, SEGMENT_FILTER_V2_TAG, SEGMENT_MAGIC,
    SLAB_PAYLOAD_MAX, SectionRef, SegmentError, SegmentFilter, SegmentKeyRange, SegmentSummary,
    StreamTable, TAIL_READ_BYTES, TOPK_SUMMARY_SENDERS, TOPK_SUMMARY_STREAMS, TRAILER_BYTES,
    TRAILER_FLAG_ADAPTIVE_KEY_FILTERS, TRAILER_FLAG_BLOCKED_BLOOM2,
    TRAILER_FLAG_CANONICAL_POSTING_KEYS, TRAILER_FLAG_COLUMNAR_META, TRAILER_FLAG_COMPACT_BLOCKS,
    TRAILER_FLAG_COMPRESSED_META, TRAILER_FLAG_DETACHED_FILTER, TRAILER_FLAG_TOPK_SUMMARY,
    TermFilter2048, TermFilter4096, ZSTD_CODEC, ZSTD_MIN_BYTES, compress_section,
    decode_block_page_columnar, decode_dicts, decode_dicts_compact, decode_directory,
    encode_adaptive_key_filter_page, encode_block_page, encode_block_page_columnar, encode_dicts,
    encode_dicts_compact, encode_directory, finalize_compact_block_in_place,
    parse_and_validate_block_header, parse_block_header, temp_path_for, write_str,
};
use super::reader::{
    BlockReadHint, CachedBlock, CoalescedSpan, KeyFilterPage, LazyBlock, LazyScratch,
    SegmentReader, SeqCol, TimeCol, plan_coalesced_spans,
};
use super::writer::{
    BlockEncoderScratch, OwnedWriteOptions, RawBlockColumns, SegmentWriteOptions,
    extract_span_terms_epoch, frame_block_columns_into, write_segment,
    write_segment_from_arc_slice, write_segment_from_wal_chunks,
};

#[derive(Clone, Copy)]
struct EventSpec<'a> {
    source: &'a str,
    stream: &'a str,
    kind: &'a str,
    key: Option<&'a str>,
    at_ms: i64,
    node_tag: &'a [u8],
    origin_seq: u64,
    parent: Option<Origin>,
    body: &'a str,
}

fn mk_event(spec: EventSpec<'_>) -> Event {
    Event {
        source: InstanceName::try_from(spec.source).unwrap(),
        kind: Kind::try_from(spec.kind).unwrap(),
        version: 1,
        stream: Stream::try_from(spec.stream).unwrap(),
        key: spec.key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(spec.at_ms),
        ingested_at: Timestamp::from_millis(spec.at_ms + 50),
        origin: Some(Origin {
            node: NodeId::from_public_key(spec.node_tag),
            sequence: Sequence::new(NonZeroU64::new(spec.origin_seq.max(1)).unwrap()),
        }),
        parent: spec.parent,
        dedup_key: None,
        payload: Payload::from(spec.body.as_bytes()),
    }
}

fn sort_stored_events(events: &mut [StoredEvent]) {
    events.sort_by(|a, b| {
        a.event
            .source
            .cmp(&b.event.source)
            .then_with(|| a.event.stream.cmp(&b.event.stream))
            .then_with(|| a.event.at.cmp(&b.event.at))
            .then_with(|| a.sequence.cmp(&b.sequence))
    });
}

fn assert_readers_match(r_chunks: &SegmentReader, r_ref: &SegmentReader) {
    assert_eq!(r_chunks.streams(), r_ref.streams());
    let b_chunks = r_chunks.all_blocks().unwrap();
    let b_ref = r_ref.all_blocks().unwrap();
    assert_eq!(b_chunks.len(), b_ref.len());
    for (mc, mr) in b_chunks.iter().zip(b_ref.iter()) {
        assert_eq!(mc.stream_idx, mr.stream_idx);
        assert_eq!(mc.event_count, mr.event_count);
        assert_eq!(mc.min_seq, mr.min_seq);
        assert_eq!(mc.max_seq, mr.max_seq);
        assert_eq!(mc.earliest_at, mr.earliest_at);
        assert_eq!(mc.latest_at, mr.latest_at);
        assert_eq!(mc.seq_sorted, mr.seq_sorted);
        assert_eq!(mc.has_parents, mr.has_parents);
        assert_eq!(
            r_chunks.read_block(mc).unwrap(),
            r_ref.read_block(mr).unwrap()
        );
    }
}

fn build_reference_overlays_section(
    reader: &SegmentReader,
    events: &[StoredEvent],
    zstd_level: i32,
) -> Vec<u8> {
    let mut ref_counts: BTreeMap<(u32, String), (u32, OverlayEntry)> = BTreeMap::new();
    for stored in events {
        let sid = StreamId::of(&stored.event);
        let sidx = reader.stream_index(&sid).unwrap();
        let Some(key) = &stored.event.key else {
            continue;
        };
        let deleted = stored.event.kind.as_ref().ends_with("deleted");
        ref_counts
            .entry((sidx, key.as_ref().to_owned()))
            .and_modify(|(c, e)| {
                *c = c.saturating_add(1);
                if stored.sequence >= e.latest_seq {
                    e.latest_seq = stored.sequence;
                    e.latest_at = stored.event.at;
                    e.deleted = deleted;
                }
            })
            .or_insert((
                1,
                OverlayEntry {
                    latest_seq: stored.sequence,
                    latest_at: stored.event.at,
                    deleted,
                },
            ));
    }
    let ref_filtered: BTreeMap<(u32, String), OverlayEntry> = ref_counts
        .into_iter()
        .filter(|(_, (c, e))| *c > 1 || e.deleted)
        .map(|(k, (_, e))| (k, e))
        .collect();
    compress_section(&legacy_encode_overlays_btreemap(&ref_filtered), zstd_level)
}

fn legacy_encode_overlays_btreemap(map: &BTreeMap<(u32, String), OverlayEntry>) -> Vec<u8> {
    if map.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    encode_uvarint(map.len() as u64, &mut out);
    for ((stream_idx, key), entry) in map {
        out.extend_from_slice(&stream_idx.to_be_bytes());
        write_str(&mut out, key);
        out.extend_from_slice(&entry.latest_seq.get().to_be_bytes());
        out.extend_from_slice(&entry.latest_at.as_millis().to_be_bytes());
        out.push(u8::from(entry.deleted));
    }
    out
}

#[test]
fn write_segment_from_wal_chunks_matches_write_segment_bit_for_bit_on_canonical_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    let streams = ["zebra", "alpha", "middle", "beta", "gamma"];
    let mut chunks = Vec::with_capacity(15);
    let mut flat_stored = Vec::new();
    let mut next_seq = 1u64;

    for c in 0..15usize {
        let first_seq = Sequence::new(NonZeroU64::new(next_seq).unwrap());
        let mut batch = Vec::new();
        for j in 0..12usize {
            let s = streams[(c * 3 + j) % streams.len()];
            let at_ms = if j % 4 == 0 {
                1_700_000_005_000
            } else {
                1_700_000_000_000 + i64::try_from((14 - c) * 1000 + (11 - j) * 7).unwrap()
            };
            let key = match j % 5 {
                0 => Some("dup-key".to_owned()),
                1 => Some(format!("u-{c}-{j}")),
                2 => Some("long_heap_key_over_22_bytes_for_test".to_owned()),
                _ => None,
            };
            let body = format!("payload chunk={c} row={j} stream={s}");
            let ev = mk_event(EventSpec {
                source: "src",
                stream: s,
                kind: "post",
                key: key.as_deref(),
                at_ms,
                node_tag: b"node-a",
                origin_seq: next_seq,
                parent: None,
                body: &body,
            });
            flat_stored.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(next_seq).unwrap()),
                event: ev.clone(),
            });
            batch.push(ev);
            next_seq += 1;
        }
        chunks.push(WalChunk::from_arc(first_seq, Arc::new(batch)));
    }

    let frozen = Arc::new(WalFrozen {
        total_events: flat_stored.len(),
        chunks,
    });
    let mut sorted_stored = flat_stored;
    sort_stored_events(&mut sorted_stored);

    let path_chunks = dir.path().join("chunks.eblk");
    let path_ref = dir.path().join("ref.eblk");
    let owned_opts = Arc::new(OwnedWriteOptions::from_borrowed(&opts));
    let sum_chunks = write_segment_from_wal_chunks(&path_chunks, frozen, &owned_opts, 4).unwrap();
    let sum_ref = write_segment(&path_ref, sorted_stored, &opts).unwrap();

    assert_eq!(sum_chunks.sha256, sum_ref.sha256);
    assert_eq!(sum_chunks.size_bytes, sum_ref.size_bytes);
    assert_eq!(
        fs::read(&path_chunks).unwrap(),
        fs::read(&path_ref).unwrap()
    );
}

#[test]
fn write_segment_from_wal_chunks_matches_write_segment_on_multi_kind_multi_node() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    let streams = ["s3", "s1", "s4", "s2"];
    let kinds = ["post", "edit", "post.deleted"];
    let nodes: [&[u8]; 3] = [b"n0", b"n1", b"n2"];
    let mut chunks = Vec::with_capacity(15);
    let mut flat_stored = Vec::new();

    for c in 0..15usize {
        let chunk_seq_base = u64::try_from((14 - c) * 20 + 1).unwrap();
        let first_seq = Sequence::new(NonZeroU64::new(chunk_seq_base).unwrap());
        let mut batch = Vec::new();
        for j in 0..9usize {
            let s = streams[(c + j * 2) % streams.len()];
            let k = kinds[(c * 5 + j) % kinds.len()];
            let node = nodes[(c + j) % nodes.len()];
            let seq_num = chunk_seq_base + u64::try_from(j).unwrap();
            let at_ms = 1_700_000_000_000 + i64::try_from((j % 3) * 100).unwrap();
            let parent = if j % 4 == 0 {
                Some(Origin {
                    node: NodeId::from_public_key(nodes[(j + 1) % nodes.len()]),
                    sequence: Sequence::FIRST,
                })
            } else {
                None
            };
            let key = match j % 4 {
                0 => Some("shared-k".to_owned()),
                1 => Some(format!("del-{c}")),
                2 => Some(format!("uniq-{c}-{j}")),
                _ => None,
            };
            let body = format!("multi kind={k} c={c} j={j}");
            let ev = mk_event(EventSpec {
                source: if c % 2 == 0 { "src_a" } else { "src_b" },
                stream: s,
                kind: k,
                key: key.as_deref(),
                at_ms,
                node_tag: node,
                origin_seq: seq_num,
                parent,
                body: &body,
            });
            flat_stored.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq_num).unwrap()),
                event: ev.clone(),
            });
            batch.push(ev);
        }
        chunks.push(WalChunk::from_arc(first_seq, Arc::new(batch)));
    }

    let frozen = Arc::new(WalFrozen {
        total_events: flat_stored.len(),
        chunks,
    });
    let mut sorted_stored = flat_stored;
    sort_stored_events(&mut sorted_stored);

    let path_chunks = dir.path().join("multi_chunks.eblk");
    let path_ref = dir.path().join("multi_ref.eblk");
    let owned_opts = Arc::new(OwnedWriteOptions::from_borrowed(&opts));
    let sum_chunks = write_segment_from_wal_chunks(&path_chunks, frozen, &owned_opts, 4).unwrap();
    let sum_ref = write_segment(&path_ref, sorted_stored, &opts).unwrap();
    assert_eq!(sum_chunks.event_count, sum_ref.event_count);
    assert_eq!(sum_chunks.block_count, sum_ref.block_count);
    assert_eq!(sum_chunks.min_seq, sum_ref.min_seq);
    assert_eq!(sum_chunks.max_seq, sum_ref.max_seq);

    let r_chunks = SegmentReader::open(&path_chunks, Arc::clone(&codecs)).unwrap();
    let r_ref = SegmentReader::open(&path_ref, Arc::clone(&codecs)).unwrap();
    assert_readers_match(&r_chunks, &r_ref);

    for sid in r_ref.streams() {
        for k in ["shared-k", "del-0", "del-1", "uniq-0-2"] {
            let key = Key::try_from(k).unwrap();
            assert_eq!(
                r_chunks.overlay_for(&sid, &key).unwrap(),
                r_ref.overlay_for(&sid, &key).unwrap()
            );
        }
    }
}

fn assert_overlay_eq(
    reader: &SegmentReader,
    sid: &StreamId,
    key: &str,
    expected_at_ms: i64,
    expected_deleted: bool,
) {
    let entry = reader
        .overlay_for(sid, &Key::try_from(key).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(entry.latest_at, Timestamp::from_millis(expected_at_ms));
    assert_eq!(entry.deleted, expected_deleted);
}

#[test]
fn stream_scoped_overlay_accumulator_matches_btreemap_reference_bit_for_bit() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 256,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    let mut events = Vec::new();
    let mut seq = 1u64;
    let mut push_ev = |stream: &str, kind: &str, key: Option<&str>, at_ms: i64| {
        let s = Sequence::new(NonZeroU64::new(seq).unwrap());
        events.push(StoredEvent {
            sequence: s,
            event: mk_event(EventSpec {
                source: "src",
                stream,
                kind,
                key,
                at_ms,
                node_tag: b"n",
                origin_seq: seq,
                parent: None,
                body: "body",
            }),
        });
        seq += 1;
    };

    push_ev("a_single", "post", Some("k_unique"), 1_000);
    push_ev("a_single", "post", Some("k_dup"), 1_100);
    push_ev("a_single", "post", Some("k_dup"), 1_200);
    push_ev("a_single", "post.deleted", Some("k_del_once"), 1_300);

    let long_key = "long_heap_allocated_overlay_key_0123456789";
    for i in 0..700i64 {
        let (kind, key): (&str, Option<String>) = match i {
            5 | 550 => ("post", Some("k_cross_block".to_owned())),
            12 => ("post.deleted", Some("k_block0_deleted".to_owned())),
            20 | 650 => ("post", Some(long_key.to_owned())),
            300 => ("post", Some("k_unique_mid".to_owned())),
            _ => ("post", Some(format!("row-{i}"))),
        };
        push_ev("b_multi", kind, key.as_deref(), 2_000 + i);
    }

    let path = dir.path().join("overlays.eblk");
    write_segment(&path, events.clone(), &opts).unwrap();
    let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();

    let single_sid = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("a_single").unwrap(),
    };
    let multi_sid = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("b_multi").unwrap(),
    };

    assert!(
        reader
            .overlay_for(&single_sid, &Key::try_from("k_unique").unwrap())
            .unwrap()
            .is_none()
    );
    assert_overlay_eq(&reader, &single_sid, "k_dup", 1_200, false);
    assert_overlay_eq(&reader, &single_sid, "k_del_once", 1_300, true);
    assert_overlay_eq(&reader, &multi_sid, "k_cross_block", 2_550, false);
    assert_overlay_eq(&reader, &multi_sid, "k_block0_deleted", 2_012, true);
    assert!(
        reader
            .overlay_for(&multi_sid, &Key::try_from("k_unique_mid").unwrap())
            .unwrap()
            .is_none()
    );
    assert_overlay_eq(&reader, &multi_sid, long_key, 2_650, false);

    let ref_section = build_reference_overlays_section(&reader, &events, opts.zstd_level);
    let actual_section = reader.read_raw_overlays_section().unwrap();
    assert_eq!(actual_section, ref_section);
}

struct SenderTextShape;

impl Shape for SenderTextShape {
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

struct TagCodec {
    id: CodecId,
    name: &'static str,
    tag: u8,
}

impl kernel::Codec for TagCodec {
    fn id(&self) -> CodecId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn encode(&self, block: &[u8]) -> Result<Vec<u8>, CodecError> {
        let Some(z) = zstd_compress_tl(block, 1) else {
            return Err(CodecError::Unsuitable("zstd"));
        };
        let mut out = Vec::with_capacity(1 + z.len());
        out.push(self.tag);
        out.extend_from_slice(&z);
        Ok(out)
    }

    fn decode(&self, packed: &[u8], raw_size: usize) -> Result<Vec<u8>, CodecError> {
        let (&first, rest) = packed
            .split_first()
            .ok_or(CodecError::Damaged("empty tag"))?;
        if first != self.tag {
            return Err(CodecError::Damaged("wrong tag"));
        }
        zstd_decompress_tl(rest, raw_size).ok_or(CodecError::Damaged("tag zstd"))
    }
}

fn legacy_frame_block_columns(cols: &RawBlockColumns, opts: &OwnedWriteOptions) -> Vec<u8> {
    let raw_columns: [&[u8]; COLUMN_COUNT] = [
        &cols.seq,
        &cols.kinds,
        &cols.times,
        &cols.ingested,
        &cols.keys,
        &cols.origins,
        &cols.parents,
        &cols.dedups,
        &cols.cuts,
        &cols.text,
        &cols.rest,
    ];
    let mut body = Vec::new();
    let mut descriptors = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: 0,
        crc32c: 0,
    }; COLUMN_COUNT];
    let kind_constant = cols.col_flags & RAW_FLAG_KIND_CONSTANT != 0;
    let origins_delta = cols.col_flags & RAW_FLAG_ORIGINS_DELTA != 0;
    for (idx, &raw) in raw_columns.iter().enumerate() {
        let is_text = idx == ColumnKind::Text as usize;
        let skip = (idx == ColumnKind::Kinds as usize && kind_constant) || raw.is_empty();
        let mut best_id = RAW_CODEC;
        let mut best: Option<Vec<u8>> = None;
        let mut best_len = raw.len();
        if !skip {
            if is_text
                && let Some(name) = opts.text_codec.as_deref()
                && let Some(codec) = opts.codecs.named(name)
                && let Ok(packed) = codec.encode(raw)
                && packed.len() < best_len
            {
                best_id = codec.id();
                best_len = packed.len();
                best = Some(packed);
            }
            let skip_zstd = is_text && opts.text_codec.is_some() && best_id != RAW_CODEC;
            if !skip_zstd
                && raw.len() >= ZSTD_MIN_BYTES
                && let Some(packed) = zstd_compress_tl(raw, opts.zstd_level)
                && packed.len() < best_len
            {
                best_id = ZSTD_CODEC;
                best = Some(packed);
            }
        }
        let packed = best.as_deref().unwrap_or(raw);
        let mut flags = if raw.is_empty() { FLAG_SPARSE_EMPTY } else { 0 };
        if idx == ColumnKind::Kinds as usize && kind_constant {
            flags |= FLAG_CONSTANT_KIND;
        }
        if idx == ColumnKind::Origins as usize && origins_delta {
            flags |= FLAG_DELTA_ORIGINS;
        }
        descriptors[idx] = ColumnDesc {
            rel_offset: u32::try_from(body.len()).unwrap(),
            packed_len: u32::try_from(packed.len()).unwrap(),
            raw_len: u32::try_from(raw.len()).unwrap(),
            codec: best_id,
            flags,
            crc32c: crc32c::crc32c(packed),
        };
        body.extend_from_slice(packed);
    }
    let mut bytes = Vec::with_capacity(BLOCK_HEADER_BYTES + body.len());
    for d in descriptors {
        bytes.extend_from_slice(&d.rel_offset.to_be_bytes());
        bytes.extend_from_slice(&d.packed_len.to_be_bytes());
        bytes.extend_from_slice(&d.raw_len.to_be_bytes());
        bytes.extend_from_slice(&d.codec.0.to_be_bytes());
        bytes.extend_from_slice(&d.flags.to_be_bytes());
        bytes.extend_from_slice(&d.crc32c.to_be_bytes());
    }
    bytes.extend_from_slice(&body);
    bytes
}

#[test]
fn epoch_table_trigram_extractor_matches_reference_across_ascii_unicode_and_overflow() {
    let mut long_overflow = String::with_capacity(10_500);
    long_overflow.push_str("alpha beta gamma alpha ");
    for i in 0..1_200usize {
        let _ = write!(long_overflow, "tok{i:04} ");
    }
    long_overflow.push_str("alpha beta gamma tok0001 tok0002");

    let cases: [&str; 9] = [
        "",
        "a",
        "ab",
        "Hello WORLD 123 hello world",
        "ΟΔΥΣΣΕΥΣ οδυσσευς σίγμα",
        "Привет Мир привет Тысяча 你好世界你好",
        "aaa aaa aaaa bbb",
        "mixed ASCII + Кириллица + 日本語 + ςσ",
        long_overflow.as_str(),
    ];

    let mut scratch = BlockEncoderScratch::new();
    let mut expected = Vec::new();

    for text in cases {
        scratch.clear_for_block();
        expected.clear();
        scratch.trigram_epoch = scratch.trigram_epoch.wrapping_add(1);
        if scratch.trigram_epoch == 0 {
            scratch.trigram_epochs.fill(0);
            scratch.trigram_epoch = 1;
        }
        let epoch = scratch.trigram_epoch;
        let mut overflowed = false;
        extract_span_terms_epoch(
            text.as_bytes(),
            text.is_ascii(),
            0,
            &mut scratch,
            epoch,
            &mut overflowed,
        );
        if overflowed {
            scratch.row_trigrams.sort_unstable();
            scratch.row_trigrams.dedup();
        }
        crate::index::index_trigrams_into(text, &mut expected);
        expected.sort_unstable();
        expected.dedup();

        let mut got_sorted: Vec<u64> = scratch
            .row_trigrams
            .iter()
            .copied()
            .map(crate::index::splitmix64)
            .collect();
        got_sorted.sort_unstable();
        got_sorted.dedup();
        assert_eq!(scratch.row_trigrams.len(), got_sorted.len());
        assert_eq!(got_sorted, expected, "mismatch on len={}", text.len());
    }
}

#[test]
fn inplace_block_framing_matches_two_buffer_reference_bit_for_bit() {
    let mut codecs = Codecs::default();
    codecs
        .add(TagCodec {
            id: CodecId(51),
            name: "tag-a",
            tag: 0xAA,
        })
        .unwrap();
    let opts = OwnedWriteOptions {
        codecs: Arc::new(codecs),
        text_codec: Some(Arc::from("tag-a")),
        fast_text_codec: false,
        zstd_level: 3,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    };
    let cols = RawBlockColumns {
        col_flags: RAW_FLAG_KIND_CONSTANT | RAW_FLAG_ORIGINS_DELTA,
        seq: vec![1, 2, 3, 4, 5, 6, 7, 8],
        kinds: vec![0, 0, 0, 1],
        times: b"times-repeated-column-bytes-".repeat(8),
        ingested: b"ingested-repeated-column-bytes-".repeat(8),
        keys: b"k1k2k3k4".repeat(16),
        origins: vec![0, 0, 2, 2, 2, 2],
        cuts: b"cuts-repeated-".repeat(10),
        text: b"repetitive chat text payload for tag codec compression ".repeat(12),
        rest: b"json-rest-".repeat(20),
        ..RawBlockColumns::default()
    };

    let expected = legacy_frame_block_columns(&cols, &opts);
    let expected_descs = parse_block_header(&expected[..BLOCK_HEADER_BYTES]);
    let expected_body = &expected[BLOCK_HEADER_BYTES..];

    let mut zstd_scratch = Vec::new();
    let mut frame_buf = Vec::new();
    let start = frame_block_columns_into(&cols, &opts, None, &mut zstd_scratch, &mut frame_buf);
    let compact_slice = &frame_buf[start..];
    let parsed =
        parse_and_validate_block_header(compact_slice, compact_slice.len() as u64, true).unwrap();
    assert_eq!(&compact_slice[parsed.header_len..], expected_body);
    assert!(parsed.header_len < BLOCK_HEADER_BYTES);
    for (got, exp) in parsed.descs.iter().zip(expected_descs.iter()) {
        assert_eq!(got.rel_offset, exp.rel_offset);
        assert_eq!(got.packed_len, exp.packed_len);
        assert_eq!(got.raw_len, exp.raw_len);
        assert_eq!(got.codec, exp.codec);
        assert_eq!(got.flags, exp.flags);
    }
    if let Some(whole_crc) = parsed.whole_block_crc {
        assert_eq!(crc32c::crc32c(expected_body), whole_crc);
    } else {
        for (got, exp) in parsed.descs.iter().zip(expected_descs.iter()) {
            assert_eq!(got.crc32c, exp.crc32c);
        }
    }
}

fn all_posting_entries(
    reader: &SegmentReader,
    kind: PostingSectionKind,
) -> Vec<(u64, bool, Vec<u32>)> {
    let Some(dir) = reader.posting_dir(kind).unwrap() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &page_ref in &dir.pages {
        let page = reader.read_posting_page(kind, page_ref).unwrap();
        for idx in 0..page.len() {
            let entry = page.entry(idx).unwrap();
            let ids: Vec<u32> = DeltaIds::new(entry.bytes).collect();
            out.push((
                entry.key,
                entry.granularity == crate::postings::PostingGranularity::Row,
                ids,
            ));
        }
    }
    out
}

fn all_ingested_entries(reader: &SegmentReader) -> Vec<(i64, u32)> {
    let Some(dir) = reader.ingested_dir().unwrap() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &page_ref in &dir.pages {
        let page = reader.read_ingested_page(page_ref).unwrap();
        for idx in 0..page.len() {
            out.push(page.entry(idx).unwrap());
        }
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn parallel_radix_postings_match_single_worker_bit_for_bit_across_heavy_terms_unicode_and_extremes()
{
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes,
        block_events: 128,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let mut events = Vec::new();
    let mut seq = 1u64;
    let extreme_ingested = [
        i64::MIN / 2,
        -10_000_000,
        -1,
        0,
        1,
        1_700_000_000_000,
        i64::MAX / 2,
    ];
    let parent_a = Origin {
        node: NodeId::from_public_key(b"parent-node"),
        sequence: Sequence::FIRST,
    };
    for i in 0..4_500usize {
        let stream = if i < 200 { "heavy_s" } else { "mixed_s" };
        let heavy_word = if i < 90 || (210..220).contains(&i) {
            "the_common_stopword"
        } else {
            "rare_term"
        };
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let c = char::from(b'a' + u8::try_from((i * 7 + 3) % 26).unwrap());
        let payload = format!(
            "s={}|t={heavy_word} uniq{i:04} {a}{b}{c}{i:03} q{c}{a}{b}x Привет{i:03} 你好{i:03}",
            i64::try_from(i % 25).unwrap() - 12,
        );
        let mut ev = mk_event(EventSpec {
            source: "src",
            stream,
            kind: "post",
            key: Some(&format!("k-{i:04}")),
            at_ms: 1_700_000_000_000 + i64::try_from(i * 10).unwrap(),
            node_tag: b"edge-1",
            origin_seq: seq,
            parent: (i % 7 == 0).then_some(parent_a),
            body: &payload,
        });
        ev.ingested_at = Timestamp::from_millis(
            extreme_ingested[i % extreme_ingested.len()] + i64::try_from(i).unwrap(),
        );
        events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: ev,
        });
        seq += 1;
    }
    let shared: Arc<[StoredEvent]> = Arc::from(events);
    let path_1 = dir.path().join("workers-1.eblk");
    let path_8 = dir.path().join("workers-8.eblk");
    let sum_1 = write_segment_from_arc_slice(&path_1, Arc::clone(&shared), &opts, 1).unwrap();
    let sum_8 = write_segment_from_arc_slice(&path_8, shared, &opts, 8).unwrap();

    assert_eq!(sum_1.sha256, sum_8.sha256);
    assert_eq!(sum_1.size_bytes, sum_8.size_bytes);
    assert_eq!(sum_1.filter_blob, sum_8.filter_blob);
    assert_eq!(fs::read(&path_1).unwrap(), fs::read(&path_8).unwrap());

    let reader = SegmentReader::open(&path_8, codecs).unwrap();
    let fts_dir = reader
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();
    assert!(fts_dir.pages.len() >= 5);
    let ing_dir = reader.ingested_dir().unwrap().unwrap();
    assert!(ing_dir.pages.len() >= 9);
    let stop_terms = crate::index::query_trigrams("the_common_stopword");
    let stop_term = fts_posting_key(stop_terms[0], reader.has_canonical_posting_keys());
    let p_idx = fts_dir.find_page(stop_term).unwrap();
    let page = reader
        .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[p_idx])
        .unwrap();
    let lookup = page.lookup_entry(stop_term).unwrap();
    assert_eq!(lookup.granularity, PostingGranularity::MiniGroup16);
    let mgs: Vec<u32> = DeltaIds::new(page.slice(lookup)).collect();
    assert_eq!(mgs.len(), 14);
    let mut bids: Vec<u32> = mgs.iter().map(|&m| m >> 4).collect();
    bids.dedup();
    assert_eq!(bids, vec![0, 2]);

    let univ_term = fts_posting_key(
        crate::index::query_trigrams("uniq")[0],
        reader.has_canonical_posting_keys(),
    );
    let up_idx = fts_dir.find_page(univ_term).unwrap();
    let upage = reader
        .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[up_idx])
        .unwrap();
    let ulookup = upage.lookup_entry(univ_term).unwrap();
    assert_eq!(ulookup.granularity, PostingGranularity::Universal);
    assert_eq!(ulookup.byte_len(), 0);

    let rare_terms = crate::index::query_trigrams("350");
    let rare_term = fts_posting_key(rare_terms[0], reader.has_canonical_posting_keys());
    let rp_idx = fts_dir.find_page(rare_term).unwrap();
    let rpage = reader
        .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[rp_idx])
        .unwrap();
    let rlookup = rpage.lookup_entry(rare_term).unwrap();
    assert_eq!(rlookup.granularity, PostingGranularity::Row);
}

fn fold_dedup_test(events: Vec<StoredEvent>) -> Vec<StoredEvent> {
    let mut kept = Vec::new();
    let mut seen: HashMap<DedupKey, StoredEvent> = HashMap::new();
    for stored in events {
        let Some(dk) = stored.event.dedup_key else {
            kept.push(stored);
            continue;
        };
        seen.entry(dk)
            .and_modify(|cur| {
                if stored.event.at < cur.event.at {
                    *cur = stored.clone();
                }
            })
            .or_insert(stored);
    }
    kept.extend(seen.into_values());
    kept
}

#[test]
fn wave_fused_compaction_matches_single_worker_across_overlaps_and_dedups() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes,
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let mut seg_readers = Vec::new();
    let mut seq = 1u64;
    for seg_idx in 0..4usize {
        let mut batch = Vec::new();
        for j in 0..40usize {
            let stream = match j % 4 {
                0 => "s_disjoint",
                1 => "s_overlap",
                2 => "s_dedup",
                _ => "s_multi",
            };
            let at_ms = if stream == "s_overlap" {
                1_700_000_000_000 + i64::try_from((3 - seg_idx) * 100 + j * 10).unwrap()
            } else {
                1_700_000_000_000 + i64::try_from(seg_idx * 10_000 + j * 10).unwrap()
            };
            let body = format!("s={}|t=wave item seg={seg_idx} j={j}", seg_idx * 10 + j % 5);
            let mut ev = mk_event(EventSpec {
                source: "src",
                stream,
                kind: "post",
                key: Some(&format!("k-{}", j % 15)),
                at_ms,
                node_tag: if seg_idx % 2 == 0 { b"n0" } else { b"n1" },
                origin_seq: seq,
                parent: None,
                body: &body,
            });
            if stream == "s_dedup" {
                ev.dedup_key = Some(DedupKey::of(format!("dk-{}", j % 5).as_bytes()));
            }
            batch.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: ev,
            });
            seq += 1;
        }
        let seg_path = dir.path().join(format!("in_{seg_idx}.eblk"));
        write_segment_from_arc_slice(&seg_path, Arc::from(batch), &opts, 2).unwrap();
        seg_readers.push(Arc::new(
            SegmentReader::open(&seg_path, Arc::clone(&codecs)).unwrap(),
        ));
    }

    let inputs: Arc<[CompactInput]> = Arc::from(
        seg_readers
            .into_iter()
            .map(|reader| CompactInput {
                reader,
                stream_indices: None,
                passthrough: PassthroughMode::Disabled,
                time_epoch_filter: None,
            })
            .collect::<Vec<_>>(),
    );

    let out_1 = dir.path().join("out_1.eblk");
    let out_8 = dir.path().join("out_8.eblk");
    let (sum_1, _) = compact_segments_inner(&out_1, &inputs, &opts, 1, fold_dedup_test)
        .unwrap()
        .unwrap();
    let (sum_8, _) = compact_segments_inner(&out_8, &inputs, &opts, 8, fold_dedup_test)
        .unwrap()
        .unwrap();

    assert_eq!(sum_1.event_count, sum_8.event_count);
    assert_eq!(sum_1.block_count, sum_8.block_count);
    let r1 = SegmentReader::open(&out_1, Arc::clone(&codecs)).unwrap();
    let r8 = SegmentReader::open(&out_8, codecs).unwrap();
    assert_readers_match(&r1, &r8);
    assert_eq!(
        all_posting_entries(&r1, PostingSectionKind::Fts),
        all_posting_entries(&r8, PostingSectionKind::Fts)
    );
    assert_eq!(
        all_posting_entries(&r1, PostingSectionKind::Senders),
        all_posting_entries(&r8, PostingSectionKind::Senders)
    );
    assert_eq!(all_ingested_entries(&r1), all_ingested_entries(&r8));
}

fn build_passthrough_fixture_events(parent_a: Origin) -> (Vec<StoredEvent>, Vec<StoredEvent>) {
    let mut seg0_events = Vec::new();
    let mut seq = 10u64;
    for i in 0..40usize {
        let body = format!(
            "s=701|t=untouched_stream common_bridge привет{i} 你好{i} pad_repeat_pad_repeat"
        );
        let key_str = if i == 10 || i == 25 {
            "dup-untouched".to_owned()
        } else {
            format!("u-{i}")
        };
        let ev = mk_event(EventSpec {
            source: "src",
            stream: "a_untouched",
            kind: if i == 35 { "post.deleted" } else { "post" },
            key: Some(&key_str),
            at_ms: 1_700_000_000_000 + i64::try_from(i * 100).unwrap(),
            node_tag: b"edge-a",
            origin_seq: seq,
            parent: (i == 3).then_some(parent_a),
            body: &body,
        });
        seg0_events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: ev,
        });
        seq += 1;
    }
    for i in 0..32usize {
        let body =
            format!("s=702|t=mixed_prefix common_bridge row={i} pad_repeat_pad_repeat_pad_repeat");
        let key_str = match i {
            2 => "k_cross_edit".to_owned(),
            5 => "k_backfill_check".to_owned(),
            10 | 20 => "k_already_overlay".to_owned(),
            _ => format!("mp-{i}"),
        };
        let ev_seq = if i == 5 { 5_000 } else { seq };
        let ev = mk_event(EventSpec {
            source: "src",
            stream: "b_mixed",
            kind: "post",
            key: Some(&key_str),
            at_ms: 1_700_001_000_000 + i64::try_from(i * 100).unwrap(),
            node_tag: b"edge-a",
            origin_seq: ev_seq,
            parent: (i == 1).then_some(parent_a),
            body: &body,
        });
        seg0_events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(ev_seq).unwrap()),
            event: ev,
        });
        seq += 1;
    }

    let mut seg1_events = Vec::new();
    let mut seq2 = 6_000u64;
    for i in 0..35usize {
        let body =
            format!("s=703|t=mixed_suffix common_bridge row={i} pad_repeat_pad_repeat_pad_repeat");
        let (key_str, ev_seq, kind) = match i {
            0 => ("k_cross_edit".to_owned(), seq2, "post"),
            1 => ("k_backfill_check".to_owned(), 4_500, "post"),
            2 => ("k_already_overlay".to_owned(), seq2, "post.deleted"),
            _ => (format!("ms-{i}"), seq2, "post"),
        };
        let ev = mk_event(EventSpec {
            source: "src",
            stream: "b_mixed",
            kind,
            key: Some(&key_str),
            at_ms: 1_700_002_000_000 + i64::try_from(i * 100).unwrap(),
            node_tag: b"edge-a",
            origin_seq: ev_seq,
            parent: (i == 4).then_some(parent_a),
            body: &body,
        });
        seg1_events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(ev_seq).unwrap()),
            event: ev,
        });
        seq2 += 1;
    }
    (seg0_events, seg1_events)
}

fn assert_passthrough_postings_and_overlays_match(rpt: &SegmentReader, rdec: &SegmentReader) {
    assert_readers_match(rpt, rdec);
    for kind in [
        PostingSectionKind::Fts,
        PostingSectionKind::Senders,
        PostingSectionKind::Parents,
        PostingSectionKind::SeqMap,
    ] {
        assert_eq!(
            all_posting_entries(rpt, kind),
            all_posting_entries(rdec, kind),
            "posting mismatch for {kind:?}"
        );
    }
    assert_eq!(all_ingested_entries(rpt), all_ingested_entries(rdec));

    let sid_a = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("a_untouched").unwrap(),
    };
    let sid_b = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("b_mixed").unwrap(),
    };
    for (sid, k) in [
        (&sid_a, "dup-untouched"),
        (&sid_a, "u-35"),
        (&sid_a, "u-0"),
        (&sid_b, "k_cross_edit"),
        (&sid_b, "k_backfill_check"),
        (&sid_b, "k_already_overlay"),
        (&sid_b, "mp-0"),
        (&sid_b, "ms-5"),
    ] {
        let key = Key::try_from(k).unwrap();
        assert_eq!(
            rpt.overlay_for(sid, &key).unwrap(),
            rdec.overlay_for(sid, &key).unwrap(),
            "overlay mismatch for {k}"
        );
    }
    let bf_ov = rpt
        .overlay_for(&sid_b, &Key::try_from("k_backfill_check").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(bf_ov.latest_seq.get(), 5_000);

    let bridge_term = fts_posting_key(
        crate::index::query_trigrams("common_bridge")[0],
        rpt.has_canonical_posting_keys(),
    );
    let fts_dir = rpt.posting_dir(PostingSectionKind::Fts).unwrap().unwrap();
    let bp_idx = fts_dir.find_page(bridge_term).unwrap();
    let bpage = rpt
        .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[bp_idx])
        .unwrap();
    assert_eq!(
        bpage.lookup_entry(bridge_term).unwrap().granularity,
        crate::postings::PostingGranularity::Block
    );
}

fn assert_passthrough_bitrot_rejected(
    dir: &Path,
    p0: &Path,
    r0: &SegmentReader,
    codecs: Arc<Codecs>,
    opts_v1: &Arc<OwnedWriteOptions>,
) {
    let mut corrupt_bytes = fs::read(p0).unwrap();
    let first_block = r0.all_blocks().unwrap()[0];
    let hdr = r0.read_block_header_parsed(&first_block).unwrap();
    let text_desc = hdr.descs[ColumnKind::Text as usize];
    let flip_pos = usize::try_from(
        first_block.file_offset + hdr.header_len as u64 + u64::from(text_desc.rel_offset),
    )
    .unwrap();
    corrupt_bytes[flip_pos] ^= 0xff;
    let corrupt_path = dir.join("corrupt.eblk");
    fs::write(&corrupt_path, corrupt_bytes).unwrap();
    let corrupt_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::new(SegmentReader::open(&corrupt_path, codecs).unwrap()),
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let out_corrupt = dir.join("out_corrupt.eblk");
    let err = compact_segments_inner(&out_corrupt, &corrupt_inputs, opts_v1, 4, fold_dedup_test)
        .unwrap_err();
    assert!(matches!(
        err,
        SegmentError::Corrupt {
            reason: "column checksum mismatch",
            ..
        }
    ));
    assert!(!out_corrupt.exists());
    assert!(!temp_path_for(&out_corrupt).exists());
}

fn tag_codec_options(
    codecs: &Arc<Codecs>,
    shapes: &Arc<[Arc<dyn Shape>]>,
    name: &str,
) -> Arc<OwnedWriteOptions> {
    Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(codecs),
        text_codec: Some(Arc::from(name)),
        fast_text_codec: false,
        zstd_level: 3,
        shapes: Arc::clone(shapes),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    })
}

#[test]
fn passthrough_compaction_matches_full_decode_across_untouched_mixed_heavy_overlays_and_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let mut codecs_mut = Codecs::default();
    codecs_mut
        .add(TagCodec {
            id: CodecId(61),
            name: "tag-v1",
            tag: 0x11,
        })
        .unwrap();
    codecs_mut
        .add(TagCodec {
            id: CodecId(62),
            name: "tag-v2",
            tag: 0x22,
        })
        .unwrap();
    let codecs = Arc::new(codecs_mut);
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts_v1 = tag_codec_options(&codecs, &shapes, "tag-v1");

    let parent_a = Origin {
        node: NodeId::from_public_key(b"pnode"),
        sequence: Sequence::FIRST,
    };
    let (seg0_events, seg1_events) = build_passthrough_fixture_events(parent_a);
    let p0 = dir.path().join("s0.eblk");
    let p1 = dir.path().join("s1.eblk");
    write_segment_from_arc_slice(&p0, Arc::from(seg0_events), &opts_v1, 2).unwrap();
    write_segment_from_arc_slice(&p1, Arc::from(seg1_events), &opts_v1, 2).unwrap();
    let r0 = Arc::new(SegmentReader::open(&p0, Arc::clone(&codecs)).unwrap());
    let r1 = Arc::new(SegmentReader::open(&p1, Arc::clone(&codecs)).unwrap());

    let mk_inputs = |m0: PassthroughMode, m1: PassthroughMode| -> Arc<[CompactInput]> {
        Arc::from([
            CompactInput {
                reader: Arc::clone(&r0),
                stream_indices: None,
                passthrough: m0,
                time_epoch_filter: None,
            },
            CompactInput {
                reader: Arc::clone(&r1),
                stream_indices: None,
                passthrough: m1,
                time_epoch_filter: None,
            },
        ])
    };
    let inputs_pt = mk_inputs(PassthroughMode::Full, PassthroughMode::Full);
    let inputs_mixed = mk_inputs(PassthroughMode::Full, PassthroughMode::Disabled);
    let inputs_dec = mk_inputs(PassthroughMode::Disabled, PassthroughMode::Disabled);

    let out_pt = dir.path().join("out_pt.eblk");
    let out_mixed = dir.path().join("out_mixed.eblk");
    let out_dec = dir.path().join("out_dec.eblk");
    let (sum_pt, stats_pt) =
        compact_segments_inner(&out_pt, &inputs_pt, &opts_v1, 4, fold_dedup_test)
            .unwrap()
            .unwrap();
    let (sum_mixed, stats_mixed) =
        compact_segments_inner(&out_mixed, &inputs_mixed, &opts_v1, 4, fold_dedup_test)
            .unwrap()
            .unwrap();
    let (sum_dec, stats_dec) =
        compact_segments_inner(&out_dec, &inputs_dec, &opts_v1, 4, fold_dedup_test)
            .unwrap()
            .unwrap();

    assert_eq!(stats_pt.passthrough_blocks, sum_pt.block_count);
    assert_eq!(stats_pt.decoded_blocks, 0);
    assert!(stats_mixed.passthrough_blocks >= 5);
    assert!(stats_mixed.decoded_blocks >= 2);
    assert_eq!(stats_dec.passthrough_blocks, 0);
    assert_eq!(sum_pt.event_count, sum_dec.event_count);
    assert_eq!(sum_pt.block_count, sum_dec.block_count);
    assert_eq!(sum_pt.filter_blob, sum_dec.filter_blob);
    assert_eq!(sum_mixed.filter_blob, sum_dec.filter_blob);

    let rpt = SegmentReader::open(&out_pt, Arc::clone(&codecs)).unwrap();
    let rmixed = SegmentReader::open(&out_mixed, Arc::clone(&codecs)).unwrap();
    let rdec = SegmentReader::open(&out_dec, Arc::clone(&codecs)).unwrap();
    assert_passthrough_postings_and_overlays_match(&rpt, &rdec);
    assert_passthrough_postings_and_overlays_match(&rmixed, &rdec);

    let opts_v2 = tag_codec_options(&codecs, &shapes, "tag-v2");
    let out_v2 = dir.path().join("out_v2.eblk");
    let (_, stats_v2) = compact_segments_inner(&out_v2, &inputs_pt, &opts_v2, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    assert_eq!(stats_v2.passthrough_blocks, 0);
    assert_eq!(stats_v2.decoded_blocks, sum_pt.block_count);
    assert_readers_match(
        &SegmentReader::open(&out_v2, Arc::clone(&codecs)).unwrap(),
        &rdec,
    );

    assert_passthrough_bitrot_rejected(dir.path(), &p0, &r0, codecs, &opts_v1);
}

fn build_overlap_fallback_events() -> (Vec<StoredEvent>, Vec<StoredEvent>) {
    let mut evs_a = Vec::new();
    let mut evs_b = Vec::new();
    for i in 0..8usize {
        let seq_a = u64::try_from(i + 1).unwrap();
        evs_a.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq_a).unwrap()),
            event: mk_event(EventSpec {
                source: "src",
                stream: "s1",
                kind: "post",
                key: Some(&format!("a-{i}")),
                at_ms: 1_000 + i64::try_from(i * 100).unwrap(),
                node_tag: b"n",
                origin_seq: seq_a,
                parent: None,
                body: "hello searchable phrase",
            }),
        });
        let seq_b = u64::try_from(i + 100).unwrap();
        evs_b.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq_b).unwrap()),
            event: mk_event(EventSpec {
                source: "src",
                stream: "s1",
                kind: "post",
                key: Some(&format!("b-{i}")),
                at_ms: 1_050 + i64::try_from(i * 100).unwrap(),
                node_tag: b"n",
                origin_seq: seq_b,
                parent: None,
                body: "overlapping phrase",
            }),
        });
    }
    (evs_a, evs_b)
}

#[test]
fn passthrough_falls_back_on_overlap_trailer_flags_row_bits_and_dedups() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let mk_opts = |block_events: usize, fts_enabled: bool| {
        Arc::new(OwnedWriteOptions {
            codecs: Arc::clone(&codecs),
            text_codec: None,
            fast_text_codec: false,
            zstd_level: 1,
            shapes: Arc::from([]),
            block_events,
            index: IndexConfig {
                fts_enabled,
                sender_enabled: true,
            },
            sync_file: false,
            sync_parent_dir: false,
            boot_gen: 0,
        })
    };
    let (evs_a, evs_b) = build_overlap_fallback_events();
    let pa = dir.path().join("a.eblk");
    let pb = dir.path().join("b.eblk");
    write_segment_from_arc_slice(&pa, Arc::from(evs_a), &mk_opts(8, false), 2).unwrap();
    write_segment_from_arc_slice(&pb, Arc::from(evs_b), &mk_opts(8, true), 2).unwrap();
    let ra = Arc::new(SegmentReader::open(&pa, Arc::clone(&codecs)).unwrap());
    let rb = Arc::new(SegmentReader::open(&pb, Arc::clone(&codecs)).unwrap());
    let opts_fts = mk_opts(8, true);

    let inputs_flags: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: ra,
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let out_flags = dir.path().join("out_flags.eblk");
    let (sum_flags, stats_flags) =
        compact_segments_inner(&out_flags, &inputs_flags, &opts_fts, 2, fold_dedup_test)
            .unwrap()
            .unwrap();
    assert_eq!(stats_flags.passthrough_blocks, 0);
    assert!(sum_flags.filter.has_fts);

    let inputs_overlap: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&rb),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::new(SegmentReader::open(&out_flags, Arc::clone(&codecs)).unwrap()),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);
    let out_overlap = dir.path().join("out_overlap.eblk");
    let (_, stats_overlap) =
        compact_segments_inner(&out_overlap, &inputs_overlap, &opts_fts, 2, fold_dedup_test)
            .unwrap()
            .unwrap();
    assert_eq!(stats_overlap.passthrough_blocks, 0);

    let inputs_rowbits: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: rb,
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let out_rb = dir.path().join("out_rb.eblk");
    let (_, stats_rb) = compact_segments_inner(
        &out_rb,
        &inputs_rowbits,
        &mk_opts(64, true),
        2,
        fold_dedup_test,
    )
    .unwrap()
    .unwrap();
    assert_eq!(stats_rb.passthrough_blocks, 0);
}

#[test]
fn bucket_filtered_compaction_isolates_nodes_when_unique_nodes_exceed_cap() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let mut events = Vec::with_capacity(4_200);
    for i in 0..4_200u64 {
        let stream = if i < 20 {
            "keep_stream"
        } else {
            "other_stream"
        };
        let mut raw_node = [0u8; 16];
        raw_node[..8].copy_from_slice(&(i + 1).to_le_bytes());
        let mut ev = mk_event(EventSpec {
            source: "src",
            stream,
            kind: "post",
            key: Some(&format!("k-{i}")),
            at_ms: 1_700_000_000_000 + i64::try_from(i).unwrap(),
            node_tag: b"unused",
            origin_seq: i + 1,
            parent: None,
            body: "node isolation payload",
        });
        ev.origin = Some(Origin {
            node: NodeId::from(raw_node),
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
        });
        events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            event: ev,
        });
    }
    let in_path = dir.path().join("many_nodes.eblk");
    write_segment_from_arc_slice(&in_path, Arc::from(events), &opts, 4).unwrap();
    let reader = Arc::new(SegmentReader::open(&in_path, Arc::clone(&codecs)).unwrap());
    assert_eq!(reader.nodes().len(), 4_200);

    let keep_idx = reader
        .stream_index(&StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("keep_stream").unwrap(),
        })
        .unwrap();
    let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader,
        stream_indices: Some(Arc::from([keep_idx])),
        passthrough: PassthroughMode::Disabled,
        time_epoch_filter: None,
    }]);
    let out_path = dir.path().join("filtered_nodes.eblk");
    let (summary, stats) = compact_segments_inner(&out_path, &inputs, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    assert_eq!(summary.event_count, 20);
    assert_eq!(stats.passthrough_blocks, 0);
    let out_reader = SegmentReader::open(&out_path, codecs).unwrap();
    assert_eq!(out_reader.nodes().len(), 20);
    assert_eq!(out_reader.streams().len(), 1);
}

#[test]
fn lazy_block_headers_cold_open_and_concurrent_reads() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 1,
        index: IndexConfig {
            fts_enabled: false,
            sender_enabled: false,
        },
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let events: Vec<StoredEvent> = (0..5_000u64)
        .map(|i| StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            event: mk_event(EventSpec {
                source: "src",
                stream: "many-blocks",
                kind: "post",
                key: None,
                at_ms: 1_700_000_000_000 + i64::try_from(i).unwrap(),
                node_tag: b"n0",
                origin_seq: i + 1,
                parent: None,
                body: "x",
            }),
        })
        .collect();
    let path = dir.path().join("blocks5000.eblk");
    write_segment_from_arc_slice(&path, Arc::from(events), &opts, 4).unwrap();

    let reader = Arc::new(SegmentReader::open(&path, codecs).unwrap());
    assert_eq!(reader.block_count(), 5_000);
    assert_eq!(reader.loaded_page_count(), 0);

    let targets = [0u32, 255, 4_999];
    let metas: Vec<BlockMeta> = targets
        .iter()
        .map(|&bid| reader.block_meta_by_id(bid).unwrap().unwrap())
        .collect();
    let expected: Vec<[ColumnDesc; COLUMN_COUNT]> = metas
        .iter()
        .map(|m| reader.read_block_header(m).unwrap())
        .collect();

    let reader2 = Arc::new(SegmentReader::open(&path, Arc::new(Codecs::default())).unwrap());
    assert_eq!(reader2.loaded_page_count(), 0);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            let r = Arc::clone(&reader2);
            let ms = metas.clone();
            let exp = expected.clone();
            handles.push(scope.spawn(move || {
                for (m, e) in ms.iter().zip(exp.iter()) {
                    let got = r.read_block_header(m).unwrap();
                    assert_eq!(&got, e);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    });
    assert_eq!(reader2.loaded_page_count(), 0);
}

#[test]
fn segment_filter_backward_forward_round_trip_and_corruption() {
    let mut fts_bloom = Bloom4096::default();
    fts_bloom.insert_bit_u64(12345);
    let legacy = SegmentFilter {
        has_parents: true,
        has_fts: true,
        has_senders: true,
        has_ingested_fine: false,
        has_ingested_coarse: false,
        fts: TermFilter4096::Bloom(Box::new(fts_bloom)),
        senders: TermFilter2048::Bloom(Box::default()),
        parents: TermFilter2048::Bloom(Box::default()),
        ingested_bloom: None,
        kinds: LabelFilter::Unknown,
        sources: LabelFilter::Unknown,
        streams: LabelFilter::Unknown,
        has_short_text: false,
        ascii_chars: [0, 0],
        key_range: SegmentKeyRange::Unknown,
    };
    let legacy_bytes = legacy.encode();
    assert_eq!(legacy_bytes.len(), 1 + Bloom4096::BYTE_LEN + 512);
    assert_eq!(
        legacy_bytes[0] & (FLAG_KIND_SOURCE_FILTER | FLAG_FUSE8_EXT),
        0
    );
    let dec_legacy = SegmentFilter::decode(&legacy_bytes).unwrap();
    assert_eq!(dec_legacy.kinds, LabelFilter::Unknown);
    assert_eq!(dec_legacy.sources, LabelFilter::Unknown);
    assert!(dec_legacy.fts.as_fuse().is_none());
    assert!(dec_legacy.fts.as_bloom().unwrap().might_contain_u64(12345));
    assert_eq!(dec_legacy.encode(), legacy_bytes);

    let mut bit6_only = legacy.clone();
    bit6_only.kinds = LabelFilter::Exact(Box::from([
        Kind::try_from("post").unwrap(),
        Kind::try_from("reply").unwrap(),
    ]));
    bit6_only.sources = LabelFilter::Exact(Box::from([InstanceName::try_from("edge-a").unwrap()]));
    let bit6_bytes = bit6_only.encode();
    assert_ne!(bit6_bytes[0] & FLAG_KIND_SOURCE_FILTER, 0);
    assert_eq!(bit6_bytes[0] & FLAG_FUSE8_EXT, 0);
    let dec_bit6 = SegmentFilter::decode(&bit6_bytes).unwrap();
    assert_eq!(dec_bit6.kinds, bit6_only.kinds);
    assert_eq!(dec_bit6.sources, bit6_only.sources);
    assert!(dec_bit6.fts.as_fuse().is_none());

    let fuse = Fuse8::build(&[10u64, 20, 30, 40, 50]).unwrap();
    let mut v2_fuse = legacy.clone();
    v2_fuse.fts = TermFilter4096::Fuse(fuse.clone());
    v2_fuse.parents = TermFilter2048::Fuse(fuse.clone());
    let v2_bytes = v2_fuse.encode();
    assert_eq!(v2_bytes[0], SEGMENT_FILTER_V2_TAG);
    assert!(v2_bytes.len() < legacy_bytes.len());
    let dec_v2 = SegmentFilter::decode(&v2_bytes).unwrap();
    assert_eq!(dec_v2.kinds, LabelFilter::Unknown);
    assert_eq!(dec_v2.fts.as_fuse(), Some(&fuse));
    assert!(dec_v2.senders.as_bloom().is_some());
    assert_eq!(dec_v2.parents.as_fuse(), Some(&fuse));

    let mut both = bit6_only;
    both.ingested_bloom = Some(Box::new(Bloom4096::default()));
    both.has_ingested_fine = true;
    both.fts = TermFilter4096::Fuse(fuse.clone());
    both.senders = TermFilter2048::Fuse(fuse);
    both.streams = LabelFilter::Exact(Box::from([Stream::try_from("room-α").unwrap()]));
    both.has_short_text = true;
    both.ascii_chars = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
    let both_bytes = both.encode();
    assert_eq!(both_bytes[0], SEGMENT_FILTER_V2_TAG);
    let dec_both = SegmentFilter::decode(&both_bytes).unwrap();
    assert_eq!(dec_both.kinds, both.kinds);
    assert_eq!(dec_both.sources, both.sources);
    assert_eq!(dec_both.streams, both.streams);
    assert_eq!(dec_both.fts, both.fts);
    assert_eq!(dec_both.senders, both.senders);
    assert!(dec_both.parents.as_fuse().is_none());
    assert!(dec_both.has_short_text);
    assert_eq!(dec_both.ascii_chars, both.ascii_chars);

    assert!(SegmentFilter::decode(&both_bytes[..both_bytes.len() - 1]).is_none());
    let mut with_extra = both_bytes.clone();
    with_extra.push(0);
    assert!(SegmentFilter::decode(&with_extra).is_none());

    let mut bad_v2_mode = v2_bytes;
    let bad_flags = u16::from_le_bytes([bad_v2_mode[1], bad_v2_mode[2]]) | (3u16 << 6);
    bad_v2_mode[1..3].copy_from_slice(&bad_flags.to_le_bytes());
    assert!(SegmentFilter::decode(&bad_v2_mode).is_none());

    let sub_pos = 1 + Bloom4096::BYTE_LEN + 512;
    let mut bad_mode = bit6_bytes.clone();
    bad_mode[sub_pos] = 9;
    assert!(SegmentFilter::decode(&bad_mode).is_none());

    let mut bad_count = bit6_bytes;
    bad_count[sub_pos + 1] = 65;
    assert!(SegmentFilter::decode(&bad_count).is_none());
}

#[test]
#[allow(clippy::too_many_lines)]
fn bucket_filtered_compaction_emits_only_used_kinds_and_over64_bloom() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let events = vec![
        StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(1).unwrap()),
            event: mk_event(EventSpec {
                source: "src-a",
                stream: "only-alpha",
                kind: "alpha",
                key: None,
                at_ms: 1_000,
                node_tag: b"n1",
                origin_seq: 1,
                parent: None,
                body: "alpha row",
            }),
        },
        StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(2).unwrap()),
            event: mk_event(EventSpec {
                source: "src-b",
                stream: "only-beta",
                kind: "beta",
                key: None,
                at_ms: 2_000,
                node_tag: b"n1",
                origin_seq: 2,
                parent: None,
                body: "beta row",
            }),
        },
    ];
    let in_path = dir.path().join("in_kinds.eblk");
    write_segment_from_arc_slice(&in_path, Arc::from(events), &opts, 2).unwrap();
    let reader = Arc::new(SegmentReader::open(&in_path, Arc::clone(&codecs)).unwrap());
    let alpha_idx = reader
        .stream_index(&StreamId {
            source: InstanceName::try_from("src-a").unwrap(),
            stream: Stream::try_from("only-alpha").unwrap(),
        })
        .unwrap();
    let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader,
        stream_indices: Some(Arc::from([alpha_idx])),
        passthrough: PassthroughMode::Disabled,
        time_epoch_filter: None,
    }]);
    let out_path = dir.path().join("out_alpha_only.eblk");
    let (summary, _) = compact_segments_inner(&out_path, &inputs, &opts, 2, fold_dedup_test)
        .unwrap()
        .unwrap();
    assert_eq!(
        summary.filter.kinds,
        LabelFilter::Exact(Box::from([Kind::try_from("alpha").unwrap()]))
    );
    assert_eq!(
        summary.filter.sources,
        LabelFilter::Exact(Box::from([InstanceName::try_from("src-a").unwrap()]))
    );

    let mut many_events = Vec::with_capacity(70);
    for i in 0..70u64 {
        let src = format!("src-{i:03}");
        let kind = format!("kind-{i:03}");
        many_events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            event: mk_event(EventSpec {
                source: &src,
                stream: "room",
                kind: &kind,
                key: None,
                at_ms: 10_000 + i64::try_from(i).unwrap(),
                node_tag: b"n1",
                origin_seq: i + 1,
                parent: None,
                body: "many labels",
            }),
        });
    }
    let many_path = dir.path().join("many_labels.eblk");
    let many_summary =
        write_segment_from_arc_slice(&many_path, Arc::from(many_events), &opts, 2).unwrap();
    assert!(matches!(many_summary.filter.kinds, LabelFilter::Bloom(_)));
    assert!(matches!(many_summary.filter.sources, LabelFilter::Bloom(_)));
    for i in 0..70u64 {
        let kind = Kind::try_from(format!("kind-{i:03}")).unwrap();
        let src = InstanceName::try_from(format!("src-{i:03}")).unwrap();
        assert!(many_summary.filter.kinds.might_contain(&kind));
        assert!(many_summary.filter.sources.might_contain(&src));
    }
}

fn build_fuse8_test_events(count: u64) -> (Vec<StoredEvent>, Vec<u64>, Vec<u64>, Vec<u64>) {
    let mut events = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut senders = Vec::with_capacity(events.capacity());
    let mut parents = Vec::with_capacity(events.capacity());
    let mut terms = Vec::new();
    for i in 0..count {
        let sender = i64::try_from(10_000 + i).unwrap();
        let parent = Origin {
            node: NodeId::from_public_key(b"parent-node"),
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
        };
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let c = char::from(b'0' + u8::try_from(i % 10).unwrap());
        let text_part = format!("tok{a}{b}{c}w{i:04}z");
        let body = format!("s={sender}|t={text_part}");
        for &term in crate::index::QueryTerms::from_needle(&text_part).as_slice() {
            terms.push(term);
        }
        senders.push(hash_i64_u64(sender));
        parents.push(hash_origin(parent));
        events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            event: mk_event(EventSpec {
                source: "edge",
                stream: "s-pt",
                kind: "post",
                key: None,
                at_ms: 1_000 + i64::try_from(i).unwrap(),
                node_tag: b"n1",
                origin_seq: i + 1,
                parent: Some(parent),
                body: &body,
            }),
        });
    }
    (events, terms, senders, parents)
}

fn assert_filter_covers_fuse_and_bloom(
    filter: &SegmentFilter,
    terms: &[u64],
    senders: &[u64],
    parents: &[u64],
) {
    let fts_fuse = filter.fts.as_fuse().unwrap();
    let sender_fuse = filter.senders.as_fuse().unwrap();
    let parent_fuse = filter.parents.as_fuse().unwrap();
    for &term in terms {
        assert!(fts_fuse.might_contain(term));
    }
    for &sh in senders {
        assert!(sender_fuse.might_contain(sh));
    }
    for &ph in parents {
        assert!(parent_fuse.might_contain(ph));
    }
}

#[test]
fn fuse8_activates_on_large_segment_and_passthrough_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes,
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let (events_a, expected_terms, expected_senders, expected_parents) =
        build_fuse8_test_events(600);
    let p_a = dir.path().join("fuse_a.eblk");
    let sum_a = write_segment_from_arc_slice(&p_a, Arc::from(events_a), &opts, 4).unwrap();
    assert_filter_covers_fuse_and_bloom(
        &sum_a.filter,
        &expected_terms,
        &expected_senders,
        &expected_parents,
    );

    let events_b = vec![
        StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(10_000).unwrap()),
            event: mk_event(EventSpec {
                source: "edge",
                stream: "s-fresh",
                kind: "post",
                key: None,
                at_ms: 50_000,
                node_tag: b"n2",
                origin_seq: 1,
                parent: None,
                body: "s=999999|t=uniquefreshtokenxyz",
            }),
        },
        StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(10_001).unwrap()),
            event: mk_event(EventSpec {
                source: "edge",
                stream: "s-fresh",
                kind: "reply",
                key: None,
                at_ms: 50_001,
                node_tag: b"n2",
                origin_seq: 2,
                parent: None,
                body: "reply payload",
            }),
        },
    ];
    let p_b = dir.path().join("fuse_b.eblk");
    write_segment_from_arc_slice(&p_b, Arc::from(events_b), &opts, 2).unwrap();

    let inputs: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::new(SegmentReader::open(&p_a, Arc::clone(&codecs)).unwrap()),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::new(SegmentReader::open(&p_b, Arc::clone(&codecs)).unwrap()),
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
    ]);
    let p_merged = dir.path().join("fuse_merged.eblk");
    let (sum_merged, stats) = compact_segments_inner(&p_merged, &inputs, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    assert!(stats.passthrough_blocks > 0);
    assert_eq!(
        sum_merged.filter.kinds,
        LabelFilter::Exact(Box::from([
            Kind::try_from("post").unwrap(),
            Kind::try_from("reply").unwrap(),
        ]))
    );
    let merged_reader = SegmentReader::open(&p_merged, codecs).unwrap();
    let mf = merged_reader.filter().unwrap();
    assert_filter_covers_fuse_and_bloom(mf, &expected_terms, &expected_senders, &expected_parents);
    let merged_fts = mf.fts.as_fuse().unwrap();
    for &term in crate::index::QueryTerms::from_needle("uniquefreshtokenxyz").as_slice() {
        assert!(merged_fts.might_contain(term));
    }
    assert!(
        mf.senders
            .as_fuse()
            .unwrap()
            .might_contain(hash_i64_u64(999_999))
    );
}

fn make_stored(seq: u64, spec: EventSpec<'_>) -> StoredEvent {
    StoredEvent {
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
        event: mk_event(spec),
    }
}

struct CountingTestCodec {
    decode_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl kernel::Codec for CountingTestCodec {
    fn id(&self) -> CodecId {
        CodecId(99)
    }

    fn name(&self) -> &'static str {
        "count-text"
    }

    fn encode(&self, raw: &[u8]) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0usize;
        while i < raw.len() {
            if raw[i] == b'p' {
                let mut run = 1usize;
                while i + run < raw.len() && raw[i + run] == b'p' && run < 255 {
                    run += 1;
                }
                if run >= 3 {
                    out.push(0xfe);
                    out.push(u8::try_from(run).unwrap());
                    i += run;
                    continue;
                }
            }
            if raw[i] == 0xfe {
                out.push(0xfe);
                out.push(0);
            } else {
                out.push(raw[i]);
            }
            i += 1;
        }
        Ok(out)
    }

    fn decode(&self, packed: &[u8], expected_len: usize) -> Result<Vec<u8>, CodecError> {
        self.decode_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut out = Vec::with_capacity(expected_len);
        let mut i = 0usize;
        while i < packed.len() {
            if packed[i] == 0xfe {
                if i + 1 >= packed.len() {
                    return Err(CodecError::Damaged("truncated escape"));
                }
                let count = packed[i + 1];
                if count == 0 {
                    out.push(0xfe);
                } else {
                    out.extend(std::iter::repeat_n(b'p', usize::from(count)));
                }
                i += 2;
            } else {
                out.push(packed[i]);
                i += 1;
            }
        }
        if out.len() != expected_len {
            return Err(CodecError::Damaged("count-text len mismatch"));
        }
        Ok(out)
    }
}

fn build_soa_diverse_events() -> Vec<StoredEvent> {
    let mut events = Vec::new();
    let mut seq = 1u64;
    let node_a = NodeId::from_public_key(b"soa-node-a");
    let node_b = NodeId::from_public_key(b"soa-node-b");

    for i in 0..40u64 {
        let mut ev = make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-const",
                kind: "post",
                key: Some(&format!("k-{i:03}")),
                at_ms: 1_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"soa-node-a",
                origin_seq: i + 1,
                parent: None,
                body: &format!("constant-kind row payload number {i:03}"),
            },
        );
        ev.event.origin = Some(Origin {
            node: node_a,
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
        });
        events.push(ev);
        seq += 1;
    }

    let big_payload = "B".repeat(SLAB_PAYLOAD_MAX + 1_024);
    for i in 0..40u64 {
        let kind = if i % 3 == 0 { "post" } else { "reply" };
        let key = if i % 2 == 0 {
            Some(format!("mk-{}", i % 7))
        } else {
            None
        };
        let parent = if i % 5 == 0 {
            Some(Origin {
                node: node_b,
                sequence: Sequence::new(NonZeroU64::new(500 + i).unwrap()),
            })
        } else {
            None
        };
        let body = if i == 17 {
            big_payload.as_str()
        } else {
            "mixed-kind payload body"
        };
        let mut ev = make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-mixed",
                kind,
                key: key.as_deref(),
                at_ms: 2_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"soa-node-a",
                origin_seq: i + 1,
                parent,
                body,
            },
        );
        ev.event.version = u16::try_from((i % 3) + 1).unwrap();
        ev.event.origin = match i % 3 {
            0 => None,
            1 => Some(Origin {
                node: node_a,
                sequence: Sequence::new(NonZeroU64::new(i + 100).unwrap()),
            }),
            _ => Some(Origin {
                node: node_b,
                sequence: Sequence::new(NonZeroU64::new(i + 200).unwrap()),
            }),
        };
        if i % 4 == 0 {
            ev.event.dedup_key = Some(DedupKey::of(format!("dedup-{i}").as_bytes()));
        }
        events.push(ev);
        seq += 1;
    }

    for i in 0..20u64 {
        let mut ev = make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-noorig",
                kind: "post",
                key: None,
                at_ms: 3_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"soa-node-a",
                origin_seq: 1,
                parent: None,
                body: "origin-none payload",
            },
        );
        ev.event.origin = None;
        events.push(ev);
        seq += 1;
    }
    events
}

#[test]
fn cached_block_soa_matches_read_block_and_shrinks_footprint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("soa.eblk");
    let codecs = Arc::new(Codecs::default());
    let events = build_soa_diverse_events();
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, events, &opts).unwrap();

    let reader = SegmentReader::open(&path, codecs).unwrap();
    let blocks = reader.all_blocks().unwrap();
    assert_eq!(blocks.len(), 3);

    for meta in &blocks {
        let expected = reader.read_block(meta).unwrap();
        let cached = reader.decode_block_soa(meta).unwrap();
        assert_eq!(cached.len(), expected.len());
        let mut payload_buf = Vec::new();
        for (row, exp) in expected.iter().enumerate() {
            assert_eq!(cached.materialize_row(row).as_ref(), Some(exp));
            assert_eq!(cached.cursor_at(row), Some(Cursor::of(exp)));
            assert_eq!(
                cached.payload_ref_into(row, &mut payload_buf),
                Some(exp.event.payload.as_ref())
            );
        }
        assert!(cached.materialize_row(expected.len()).is_none());

        let mid_cursor = Cursor::of(&expected[expected.len() / 2]);
        let expected_pp = expected.partition_point(|s| Cursor::of(s) < mid_cursor);
        assert_eq!(cached.partition_point_cursor_lt(mid_cursor), expected_pp);

        if let Some(sample_key) = expected.iter().find_map(|s| s.event.key.clone()) {
            let kh = hash_bytes_u64(sample_key.as_ref().as_bytes());
            let mut visited = Vec::new();
            cached.visit_key(&sample_key, kh, &mut payload_buf, |stored| {
                visited.push(stored.to_owned());
                true
            });
            let exp_matches: Vec<StoredEvent> = expected
                .iter()
                .filter(|s| s.event.key.as_ref() == Some(&sample_key))
                .cloned()
                .collect();
            assert_eq!(visited, exp_matches);

            let mut newest = HashMap::new();
            cached.newest_for_key(&sample_key, kh, &mut newest);
            assert_eq!(newest.get(&sample_key), exp_matches.last());
        }

        let aos_struct_bytes = expected.len() * std::mem::size_of::<StoredEvent>();
        let payload_bytes: usize = expected.iter().map(|s| s.event.payload.len()).sum();
        assert!(cached.approx_heap_bytes() < aos_struct_bytes + payload_bytes);
    }
}

fn verify_lazy_block_pruning_and_single_decode(
    reader: &SegmentReader,
    meta: &BlockMeta,
    decode_calls: &Arc<std::sync::atomic::AtomicUsize>,
    wanted_kind_idx: u16,
    absent_kind_idx: u16,
    parent: Origin,
) {
    let count = meta.event_count as usize;
    decode_calls.store(0, std::sync::atomic::Ordering::SeqCst);

    let mut lazy = LazyBlock::open(reader, meta).unwrap();
    let mut rows: Vec<usize> = (0..count).collect();
    lazy.filter_rows_by_kind(absent_kind_idx, &mut rows)
        .unwrap();
    assert!(rows.is_empty());
    assert!(!lazy.is_col_loaded(ColumnKind::Text));
    assert!(!lazy.is_col_loaded(ColumnKind::Rest));
    assert!(!lazy.is_col_loaded(ColumnKind::Sequences));
    assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut lazy_time = LazyBlock::open(reader, meta).unwrap();
    let mut rows_time: Vec<usize> = (0..count).collect();
    lazy_time
        .filter_rows_by_time(
            ColumnKind::Times,
            Some(Timestamp::from_millis(9_999_999)),
            None,
            &mut rows_time,
        )
        .unwrap();
    assert!(rows_time.is_empty());
    assert!(lazy_time.is_col_loaded(ColumnKind::Times));
    assert!(!lazy_time.is_col_loaded(ColumnKind::Text));
    assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut lazy_key = LazyBlock::open(reader, meta).unwrap();
    let mut key_rows = Vec::new();
    lazy_key
        .scan_key_rows(&Key::try_from("nonexistent-key").unwrap(), &mut key_rows)
        .unwrap();
    assert!(key_rows.is_empty());
    assert!(lazy_key.is_col_loaded(ColumnKind::Keys));
    assert!(!lazy_key.is_col_loaded(ColumnKind::Text));
    assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut lazy_match = LazyBlock::open(reader, meta).unwrap();
    let mut surviving: Vec<usize> = (0..count).collect();
    lazy_match
        .filter_rows_by_kind(wanted_kind_idx, &mut surviving)
        .unwrap();
    lazy_match
        .filter_rows_by_parent(parent, &mut surviving)
        .unwrap();
    assert_eq!(surviving, vec![3]);
    let matcher = TextMatcher::new("needle_target_row");
    let mut lower = String::new();
    assert!(
        lazy_match
            .text_column_matches(&matcher, &mut lower)
            .unwrap()
    );
    assert!(lazy_match.is_col_loaded(ColumnKind::Text));
    assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let mut decoded = Vec::new();
    lazy_match
        .decode_selected_rows(&surviving, &mut decoded)
        .unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let full = reader.read_block(meta).unwrap();
    assert_eq!(decoded[0], full[3]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_block_prunes_unneeded_columns_single_decodes_and_checks_crc() {
    let dir = tempfile::tempdir().unwrap();
    let decode_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut codecs = Codecs::default();
    codecs
        .add(CountingTestCodec {
            decode_calls: Arc::clone(&decode_calls),
        })
        .unwrap();
    let codecs = Arc::new(codecs);

    let target_parent = Origin {
        node: NodeId::from_public_key(b"lazy-block-parent"),
        sequence: Sequence::new(NonZeroU64::new(42).unwrap()),
    };

    for (label, noise_len, p_len) in [("small", 0usize, 32usize), ("large", 14_000usize, 400usize)]
    {
        let path = dir.path().join(format!("lazy-block-{label}.eblk"));
        let p_run = "p".repeat(p_len);
        let mut events = Vec::new();
        for i in 0..24u64 {
            let mut noise = String::with_capacity(noise_len);
            let mut state = crate::index::splitmix64(i + 100);
            for _ in 0..noise_len {
                state = crate::index::splitmix64(state);
                let ch = b'a' + u8::try_from(state % 26).unwrap();
                noise.push(char::from(if ch == b'p' { b'q' } else { ch }));
            }
            let body = if i == 3 {
                format!("needle_target_row {p_run} {noise}")
            } else {
                format!("other_row_{i:02} {p_run} {noise}")
            };
            events.push(make_stored(
                i + 1,
                EventSpec {
                    source: "src",
                    stream: "room",
                    kind: "post",
                    key: Some(&format!("k-{i:02}")),
                    at_ms: 10_000 + i64::try_from(i * 100).unwrap(),
                    node_tag: b"lazy-block-node",
                    origin_seq: i + 1,
                    parent: (i == 3).then_some(target_parent),
                    body: &body,
                },
            ));
        }
        events.push(make_stored(
            25,
            EventSpec {
                source: "src",
                stream: "other-stream",
                kind: "reply",
                key: None,
                at_ms: 99_000,
                node_tag: b"lazy-block-node",
                origin_seq: 25,
                parent: None,
                body: "other kind",
            },
        ));
        let opts = SegmentWriteOptions {
            codecs: &codecs,
            text_codec: Some("count-text"),
            fast_text_codec: false,
            zstd_level: 1,
            shapes: &[],
            block_events: 64,
            index: IndexConfig::default(),
            sync_file: false,
            sync_parent_dir: false,
        };
        write_segment(&path, events, &opts).unwrap();

        let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
        let room_blocks = reader
            .blocks_for_stream(&StreamId {
                source: InstanceName::try_from("src").unwrap(),
                stream: Stream::try_from("room").unwrap(),
            })
            .unwrap();
        assert_eq!(room_blocks.len(), 1);
        let meta = room_blocks[0];
        if label == "small" {
            assert!(meta.block_len <= LAZY_SINGLE_READ_MAX_BYTES);
        } else {
            assert!(meta.block_len > LAZY_SINGLE_READ_MAX_BYTES);
        }

        let post_kid = reader.kind_index(&Kind::try_from("post").unwrap()).unwrap();
        let reply_kid = reader
            .kind_index(&Kind::try_from("reply").unwrap())
            .unwrap();
        verify_lazy_block_pruning_and_single_decode(
            &reader,
            &meta,
            &decode_calls,
            post_kid,
            reply_kid,
            target_parent,
        );

        // Verify BlockReadHint::MetadataPrefix and open_with_preloaded_text avoid double text decode.
        decode_calls.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut prefix_lazy =
            LazyBlock::open_with_hint(&reader, &meta, BlockReadHint::MetadataPrefix).unwrap();
        if label == "small" {
            assert!(prefix_lazy.is_full_prefetch());
        } else {
            assert!(prefix_lazy.is_prefix_prefetch());
        }
        let mut prefix_keys = Vec::new();
        prefix_lazy
            .scan_key_rows(&Key::try_from("k-03").unwrap(), &mut prefix_keys)
            .unwrap();
        assert_eq!(prefix_keys, vec![3]);
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let text_raw = prefix_lazy
            .ensure_col(ColumnKind::Text)
            .unwrap()
            .to_vec()
            .into_boxed_slice();
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let promoted = LazyBlock::open_with_preloaded_text(
            &reader,
            &meta,
            BlockReadHint::MetadataPrefix,
            text_raw,
        )
        .unwrap()
        .into_cached_block()
        .unwrap();
        assert_eq!(decode_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(promoted.len(), meta.event_count as usize);

        let corrupt_path = dir.path().join(format!("lazy-block-{label}-corrupt.eblk"));
        let mut raw = fs::read(&path).unwrap();
        let hdr = reader.read_block_header_parsed(&meta).unwrap();
        let text_desc = hdr.descs[ColumnKind::Text as usize];
        let flip = usize::try_from(
            meta.file_offset + hdr.header_len as u64 + u64::from(text_desc.rel_offset),
        )
        .unwrap();
        raw[flip] ^= 0xff;
        fs::write(&corrupt_path, raw).unwrap();

        let corrupt_reader = SegmentReader::open(&corrupt_path, Arc::clone(&codecs)).unwrap();
        if hdr.whole_block_crc.is_some() {
            let err = LazyBlock::open(&corrupt_reader, &meta).err().unwrap();
            assert!(matches!(err, SegmentError::Corrupt { .. }));
        } else {
            let mut corrupt_lazy = LazyBlock::open(&corrupt_reader, &meta).unwrap();
            let mut keys_out = Vec::new();
            corrupt_lazy
                .scan_key_rows(&Key::try_from("k-03").unwrap(), &mut keys_out)
                .unwrap();
            assert_eq!(keys_out, vec![3]);
            let mut lower = String::new();
            let err = corrupt_lazy
                .text_column_matches(&TextMatcher::new("needle"), &mut lower)
                .unwrap_err();
            assert!(matches!(err, SegmentError::Corrupt { .. }));
        }
    }
}

#[test]
fn stream_block_id_range_lookup_is_exact_and_logarithmic_across_pages() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stream-range.eblk");
    let codecs = Arc::new(Codecs::default());
    let mut events = Vec::new();
    let mut seq = 1u64;
    for s in 0..320u64 {
        let rows_in_stream = if s % 40 == 0 { 12u64 } else { 2u64 };
        let sname = format!("stream-{s:04}");
        for j in 0..rows_in_stream {
            events.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: &sname,
                    kind: "post",
                    key: None,
                    at_ms: 1_000 + i64::try_from(j).unwrap(),
                    node_tag: b"stream-range-node",
                    origin_seq: seq,
                    parent: None,
                    body: "payload",
                },
            ));
            seq += 1;
        }
    }
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 4,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, events, &opts).unwrap();

    let reader = SegmentReader::open(&path, codecs).unwrap();
    assert!(reader.page_count() >= 3);
    for s in 0..320u64 {
        let sid = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from(format!("stream-{s:04}").as_str()).unwrap(),
        };
        let blocks = reader.blocks_for_stream(&sid).unwrap();
        let expected = (blocks[0].block_id, blocks[blocks.len() - 1].block_id);
        assert_eq!(reader.stream_block_id_range(&sid).unwrap(), Some(expected));
    }
    let missing = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("stream-absent").unwrap(),
    };
    assert_eq!(reader.stream_block_id_range(&missing).unwrap(), None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn coalesced_spans_and_block_reads_respect_gaps_caps_parity_and_crc() {
    let mk_meta = |id: u32, off: u64, len: u32| BlockMeta {
        block_id: id,
        stream_idx: 0,
        file_offset: off,
        block_len: len,
        event_count: 1,
        min_seq: Sequence::FIRST,
        max_seq: Sequence::FIRST,
        earliest_at: Timestamp::from_millis(0),
        latest_at: Timestamp::from_millis(0),
        earliest_ingested_at: Timestamp::from_millis(0),
        latest_ingested_at: Timestamp::from_millis(0),
        kind_mask: 1,
        has_parents: false,
        seq_sorted: true,
        has_dedups: false,
    };

    let synthetic = vec![
        mk_meta(0, 100, 1_000),
        mk_meta(1, 1_100, 1_000),
        mk_meta(2, 2_600, 1_000),
        mk_meta(3, 50_000, 2_000),
        mk_meta(4, 52_000, 5_000),
        mk_meta(5, 57_000, 20_000),
    ];
    let spans = plan_coalesced_spans(&synthetic, 1_000, 8_000).unwrap();
    assert_eq!(spans.len(), 3);
    assert!(plan_coalesced_spans(&[mk_meta(0, u64::MAX - 10, 100)], 1_000, 8_000).is_none());
    assert_eq!(
        spans[0],
        CoalescedSpan {
            start_idx: 0,
            end_idx: 3,
            file_offset: 100,
            span_len: 3_500
        }
    );
    assert_eq!(
        spans[1],
        CoalescedSpan {
            start_idx: 3,
            end_idx: 5,
            file_offset: 50_000,
            span_len: 7_000
        }
    );
    assert_eq!(
        spans[2],
        CoalescedSpan {
            start_idx: 5,
            end_idx: 6,
            file_offset: 57_000,
            span_len: 20_000
        }
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("coalesce.eblk");
    let codecs = Arc::new(Codecs::default());
    let mut events = Vec::new();
    for i in 0..80u64 {
        events.push(make_stored(
            i + 1,
            EventSpec {
                source: "src",
                stream: "s",
                kind: "post",
                key: Some(&format!("k-{i:03}")),
                at_ms: 1_000 + i64::try_from(i).unwrap(),
                node_tag: b"coalesce-node",
                origin_seq: i + 1,
                parent: None,
                body: &format!("coalesced block event payload {i:03} padding"),
            },
        ));
    }
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, events, &opts).unwrap();

    let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
    let blocks = reader.all_blocks().unwrap();
    assert_eq!(blocks.len(), 10);

    let mut expected = Vec::new();
    for meta in &blocks {
        expected.extend(reader.read_block(meta).unwrap());
    }
    let mut got = Vec::new();
    let mut raw_buf = Vec::new();
    let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
    let mut tmp = Vec::new();
    reader
        .for_each_block_coalesced(
            &blocks,
            COALESCE_GAP_BYTES,
            COALESCE_MAX_SPAN_BYTES,
            &mut raw_buf,
            &mut cols,
            &mut tmp,
            |_, decoded| -> Result<bool, SegmentError> {
                got.append(decoded);
                Ok(true)
            },
        )
        .unwrap();
    assert_eq!(got, expected);

    let mut early_blocks = 0usize;
    reader
        .for_each_block_coalesced(
            &blocks,
            COALESCE_GAP_BYTES,
            COALESCE_MAX_SPAN_BYTES,
            &mut raw_buf,
            &mut cols,
            &mut tmp,
            |_, _| -> Result<bool, SegmentError> {
                early_blocks += 1;
                Ok(early_blocks < 3)
            },
        )
        .unwrap();
    assert_eq!(early_blocks, 3);

    let corrupt_path = dir.path().join("coalesce-corrupt.eblk");
    let mut file_bytes = fs::read(&path).unwrap();
    let mid_meta = blocks[5];
    let mid_hdr = reader.read_block_header_parsed(&mid_meta).unwrap();
    let mid_desc = mid_hdr.descs[ColumnKind::Text as usize];
    let flip = usize::try_from(
        mid_meta.file_offset + mid_hdr.header_len as u64 + u64::from(mid_desc.rel_offset),
    )
    .unwrap();
    file_bytes[flip] ^= 0xff;
    fs::write(&corrupt_path, file_bytes).unwrap();
    let corrupt_reader = SegmentReader::open(&corrupt_path, codecs).unwrap();
    let err = corrupt_reader
        .for_each_block_coalesced(
            &blocks,
            COALESCE_GAP_BYTES,
            COALESCE_MAX_SPAN_BYTES,
            &mut raw_buf,
            &mut cols,
            &mut tmp,
            |_, _| -> Result<bool, SegmentError> { Ok(true) },
        )
        .unwrap_err();
    assert!(matches!(err, SegmentError::Corrupt { .. }));
}

#[test]
#[allow(clippy::too_many_lines)]
fn tail_coalescence_corrupt_tail_len_and_speculative_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());

    let small_path = dir.path().join("tail-small.eblk");
    let small_events: Vec<StoredEvent> = (0..16u64)
        .map(|i| {
            make_stored(
                i + 1,
                EventSpec {
                    source: "src",
                    stream: "room",
                    kind: "post",
                    key: Some(&format!("sk-{i}")),
                    at_ms: 1_000 + i64::try_from(i).unwrap(),
                    node_tag: b"tail-s",
                    origin_seq: i + 1,
                    parent: None,
                    body: &format!("smallspeculative{i:03} token"),
                },
            )
        })
        .collect();
    let small_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&small_path, small_events, &small_opts).unwrap();
    let small_reader = SegmentReader::open(&small_path, Arc::clone(&codecs)).unwrap();
    let fts_dir = small_reader
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();
    assert!(small_reader.has_inline_fts_dir());
    let term = fts_posting_key(
        crate::index::query_trigrams("smallspeculative005")[0],
        small_reader.has_canonical_posting_keys(),
    );
    let pidx = fts_dir.find_page(term).unwrap();
    let page = small_reader
        .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[pidx])
        .unwrap();
    assert!(page.lookup_entry(term).is_some());
    let ing_dir = small_reader.ingested_dir().unwrap().unwrap();
    assert!(small_reader.has_inline_ingested_dir());
    let ing_page = small_reader.read_ingested_page(ing_dir.pages[0]).unwrap();
    assert_eq!(ing_page.len(), 16);

    let big_path = dir.path().join("tail-big.eblk");
    let mut big_events = Vec::with_capacity(2_600);
    for i in 0..2_600u64 {
        let h0 = crate::index::splitmix64(i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 1);
        let h1 = crate::index::splitmix64(h0 ^ 0xbf58_476d_1ce4_e5b9);
        let h2 = crate::index::splitmix64(h1 ^ 0x94d0_49bb_1331_11eb);
        let sname = format!("s-{h0:016x}-{h1:016x}-{h2:016x}-{i:04}");
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let c = char::from(b'a' + u8::try_from((i / 676) % 26).unwrap());
        big_events.push(make_stored(
            i + 1,
            EventSpec {
                source: "src-big",
                stream: &sname,
                kind: "post",
                key: None,
                at_ms: 5_000 + i64::try_from(i).unwrap(),
                node_tag: b"tail-b",
                origin_seq: i + 1,
                parent: None,
                body: &format!("bigtail{a}{b}{c}t{i:04}q"),
            },
        ));
    }
    let big_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 4,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&big_path, big_events, &big_opts).unwrap();
    let mut raw_big = fs::read(&big_path).unwrap();
    let trailer_start = raw_big.len() - TRAILER_BYTES;
    let orig_tail_len = u32::from_be_bytes(
        raw_big[trailer_start + 16..trailer_start + 20]
            .try_into()
            .unwrap(),
    );
    assert!(u64::from(orig_tail_len) > TAIL_READ_BYTES);

    let big_reader = SegmentReader::open(&big_path, Arc::clone(&codecs)).unwrap();
    assert_eq!(big_reader.streams().len(), 2_600);
    assert_eq!(big_reader.event_count(), 2_600);
    let big_fts = big_reader
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();
    assert!(!big_fts.pages.is_empty());
    let big_term = fts_posting_key(
        crate::index::query_trigrams("bigtailaaat0000q")[0],
        big_reader.has_canonical_posting_keys(),
    );
    let bp = big_fts.find_page(big_term).unwrap();
    let bpage = big_reader
        .read_posting_page(PostingSectionKind::Fts, big_fts.pages[bp])
        .unwrap();
    assert!(bpage.lookup_entry(big_term).is_some());

    let corrupt_tail_path = dir.path().join("tail-corrupt-len.eblk");
    raw_big[trailer_start + 16..trailer_start + 20].copy_from_slice(&u32::MAX.to_be_bytes());
    fs::write(&corrupt_tail_path, &raw_big).unwrap();
    let fallback_reader = SegmentReader::open(&corrupt_tail_path, codecs).unwrap();
    assert_eq!(fallback_reader.streams().len(), 2_600);
    assert_eq!(fallback_reader.event_count(), 2_600);
    assert_eq!(
        fallback_reader.all_blocks().unwrap().len(),
        big_reader.all_blocks().unwrap().len()
    );
}

#[test]
fn block_header_slot_guards_corrupt_u32_max_span() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nit-slot.eblk");
    let codecs = Arc::new(Codecs::default());
    let events = vec![make_stored(
        1,
        EventSpec {
            source: "src",
            stream: "room",
            kind: "post",
            key: None,
            at_ms: 1_000,
            node_tag: b"nit",
            origin_seq: 1,
            parent: None,
            body: "ok",
        },
    )];
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, events, &opts).unwrap();
    let mut reader = SegmentReader::open(&path, codecs).unwrap();
    reader.corrupt_first_page_block_range(0, u32::MAX);
    assert!(matches!(
        reader.read_key_filter_page(0),
        Err(SegmentError::Corrupt { .. })
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn section_level_bitflips_in_posting_ingested_and_key_filter_pages_yield_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let seg_path = dir.path().join("sections.eblk");
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(SenderTextShape)];

    let parent_origin = Origin {
        node: NodeId::from_public_key(b"parent-node"),
        sequence: Sequence::FIRST,
    };
    let mut events = Vec::new();
    for i in 0..16u64 {
        let stream = if i < 8 { "alpha" } else { "beta" };
        let (kind, key) = match i {
            0 | 1 => ("post", Some("edited-key")),
            2 => ("post", Some("deleted-key")),
            3 => ("post.deleted", Some("deleted-key")),
            _ => ("post", Some("unique-key")),
        };
        let owned_key = key.map(|k| {
            if k == "unique-key" {
                format!("uk-{i}")
            } else {
                k.to_owned()
            }
        });
        let sender = i64::try_from(100 + (i % 4)).unwrap();
        let body = format!("s={sender}|t=sectionbitflip{i:03} alpha beta gamma");
        events.push(make_stored(
            i + 1,
            EventSpec {
                source: "src",
                stream,
                kind,
                key: owned_key.as_deref(),
                at_ms: 1_700_000_000_000 + i64::try_from(i * 100).unwrap(),
                node_tag: b"sec-node",
                origin_seq: i + 1,
                parent: (i % 2 == 0).then_some(parent_origin),
                body: &body,
            },
        ));
    }

    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 4,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&seg_path, events, &opts).unwrap();

    let clean = fs::read(&seg_path).unwrap();
    let reader = SegmentReader::open(&seg_path, Arc::clone(&codecs)).unwrap();
    let d = &reader.dir;
    assert!(d.fts.len > 0);
    assert!(d.senders.len > 0);
    assert!(d.parents.len > 0);
    assert!(d.seq_map.len > 0);
    assert!(d.ingested_index.len > 0);
    assert!(d.dicts.len > 0);
    assert!(d.overlays.len > 0);
    assert!(d.pages[0].key_filters.len > 0);

    let write_flipped = |name: &str, offset: usize| -> std::path::PathBuf {
        let mut damaged = clean.clone();
        damaged[offset] ^= 0x5a;
        let out = dir.path().join(name);
        fs::write(&out, damaged).unwrap();
        out
    };

    for (label, section) in [
        ("fts", d.fts),
        ("senders", d.senders),
        ("parents", d.parents),
        ("seq_map", d.seq_map),
    ] {
        let kind = match label {
            "fts" => PostingSectionKind::Fts,
            "senders" => PostingSectionKind::Senders,
            "parents" => PostingSectionKind::Parents,
            _ => PostingSectionKind::SeqMap,
        };
        let start = usize::try_from(section.offset).unwrap();
        let last = start + usize::try_from(section.len).unwrap() - 1;
        for (pos_tag, flip_at) in [("start", start), ("last", last)] {
            let p = write_flipped(&format!("flip-{label}-{pos_tag}.eblk"), flip_at);
            let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
            let res = r.posting_dir(kind).and_then(|opt| {
                let pdir = opt.expect("posting dir present");
                r.read_posting_page(kind, pdir.pages[0]).map(|_| ())
            });
            assert!(
                matches!(res, Err(SegmentError::Corrupt { .. })),
                "expected Corrupt for {label}/{pos_tag}, got {res:?}"
            );
        }
    }

    {
        let start = usize::try_from(d.ingested_index.offset).unwrap();
        let last = start + usize::try_from(d.ingested_index.len).unwrap() - 1;
        for (pos_tag, flip_at) in [("start", start), ("last", last)] {
            let p = write_flipped(&format!("flip-ingested-{pos_tag}.eblk"), flip_at);
            let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
            let res = r.ingested_dir().and_then(|opt| {
                let idir = opt.expect("ingested dir present");
                r.read_ingested_page(idir.pages[0]).map(|_| ())
            });
            assert!(
                matches!(res, Err(SegmentError::Corrupt { .. })),
                "expected Corrupt for ingested/{pos_tag}, got {res:?}"
            );
        }
    }

    {
        let start = usize::try_from(d.dicts.offset).unwrap();
        let last = start + usize::try_from(d.dicts.len).unwrap() - 1;
        for (pos_tag, flip_at) in [("start", start), ("last", last)] {
            let p = write_flipped(&format!("flip-dicts-{pos_tag}.eblk"), flip_at);
            let res = SegmentReader::open(&p, Arc::clone(&codecs));
            assert!(
                matches!(res, Err(SegmentError::Corrupt { .. })),
                "expected Corrupt for dicts/{pos_tag}, got {:?}",
                res.err()
            );
        }
    }

    {
        let stream = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from("alpha").unwrap(),
        };
        let key = Key::try_from("edited-key").unwrap();
        let start = usize::try_from(d.overlays.offset).unwrap();
        let last = start + usize::try_from(d.overlays.len).unwrap() - 1;
        for (pos_tag, flip_at) in [("start", start), ("last", last)] {
            let p = write_flipped(&format!("flip-overlays-{pos_tag}.eblk"), flip_at);
            let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
            let res = r.overlay_for(&stream, &key);
            assert!(
                matches!(res, Err(SegmentError::Corrupt { .. })),
                "expected Corrupt for overlays/{pos_tag}, got {res:?}"
            );
        }
    }

    {
        let kf = d.pages[0].key_filters;
        let start = usize::try_from(kf.offset).unwrap();
        let last = start + usize::try_from(kf.len).unwrap() - 1;
        for (pos_tag, flip_at) in [("start", start), ("last", last)] {
            let p = write_flipped(&format!("flip-kf-{pos_tag}.eblk"), flip_at);
            let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
            let res = r.read_key_filter_page(0);
            assert!(
                matches!(res, Err(SegmentError::Corrupt { .. })),
                "expected Corrupt for key_filters/{pos_tag}, got {res:?}"
            );
        }
    }

    // Exercise non-inline (> 16 KiB) posting and ingested page CRC paths directly.
    let big_path = dir.path().join("big-pages.eblk");
    let big_events: Vec<StoredEvent> = (0..5_000u64)
        .map(|i| {
            let c0 = char::from(b'a' + u8::try_from(i % 26).unwrap());
            let c1 = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
            let c2 = char::from(b'a' + u8::try_from((i / 676) % 26).unwrap());
            let mix = crate::index::splitmix64(i.wrapping_add(1));
            let jitter = i64::try_from(mix % 1_000_000_000_000).unwrap();
            make_stored(
                i + 1,
                EventSpec {
                    source: "src",
                    stream: &format!("s-{:02}", i % 32),
                    kind: "post",
                    key: None,
                    at_ms: 1_700_000_000_000 + jitter,
                    node_tag: b"big-node",
                    origin_seq: i + 1,
                    parent: None,
                    body: &format!("s=1|t=tok{c0}{c1}{c2}x{i:04}z"),
                },
            )
        })
        .collect();
    write_segment(&big_path, big_events, &opts).unwrap();
    let big_raw = fs::read(&big_path).unwrap();
    let big_reader = SegmentReader::open(&big_path, Arc::clone(&codecs)).unwrap();
    assert!((big_reader.dir.fts.len as usize) > super::format::SPECULATIVE_DIR_READ_BYTES);
    assert!(
        (big_reader.dir.ingested_index.len as usize) > super::format::SPECULATIVE_DIR_READ_BYTES
    );

    let fts_p0 = big_reader
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap()
        .pages[0];
    let mut big_fts_damaged = big_raw.clone();
    let fts_flip =
        usize::try_from(big_reader.dir.fts.offset + u64::from(fts_p0.rel_offset)).unwrap();
    big_fts_damaged[fts_flip] ^= 0xff;
    let big_fts_path = dir.path().join("big-fts-page-flip.eblk");
    fs::write(&big_fts_path, big_fts_damaged).unwrap();
    let big_fts_reader = SegmentReader::open(&big_fts_path, Arc::clone(&codecs)).unwrap();
    let fts_dir = big_fts_reader
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();
    assert!(matches!(
        big_fts_reader.read_posting_page(PostingSectionKind::Fts, fts_dir.pages[0]),
        Err(SegmentError::Corrupt { .. })
    ));

    let ing_p0 = big_reader.ingested_dir().unwrap().unwrap().pages[0];
    let mut big_ing_damaged = big_raw;
    let ing_flip =
        usize::try_from(big_reader.dir.ingested_index.offset + u64::from(ing_p0.rel_offset))
            .unwrap();
    big_ing_damaged[ing_flip] ^= 0xff;
    let big_ing_path = dir.path().join("big-ing-page-flip.eblk");
    fs::write(&big_ing_path, big_ing_damaged).unwrap();
    let big_ing_reader = SegmentReader::open(&big_ing_path, codecs).unwrap();
    let ing_dir = big_ing_reader.ingested_dir().unwrap().unwrap();
    assert!(matches!(
        big_ing_reader.read_ingested_page(ing_dir.pages[0]),
        Err(SegmentError::Corrupt { .. })
    ));
}

struct MultiSpanTestShape;

impl Shape for MultiSpanTestShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("post", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if let Some(sep) = payload.iter().position(|&b| b == b'|') {
            if sep > 0 {
                out.text_spans.push(0..sep);
            }
            if sep + 1 < payload.len() {
                out.text_spans.push(sep + 1..payload.len());
            }
        }
    }
}

#[test]
fn cuts_prefilter_handles_spans_unicode_and_binary() {
    let mk_post = |seq: u64, body: &str| {
        make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "room",
                kind: "post",
                key: None,
                at_ms: 1_000 + i64::try_from(seq).unwrap(),
                node_tag: b"c",
                origin_seq: seq,
                parent: None,
                body,
            },
        )
    };
    let mut bin_event = make_stored(
        6,
        EventSpec {
            source: "src",
            stream: "room",
            kind: "rawbin",
            key: None,
            at_ms: 1_006,
            node_tag: b"c",
            origin_seq: 6,
            parent: None,
            body: "",
        },
    );
    bin_event.event.payload = Payload::from(b"\xff\xfehello_bin_ascii".to_vec());

    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let path = dir.path().join("cuts-prefilter.eblk");
    let events = vec![
        mk_post(1, "alpha|beta"),
        mk_post(2, "end при|вет start"),
        mk_post(3, "prefix|мир ПрИвЕт ok"),
        mk_post(4, "abc|xyz"),
        mk_post(5, "x|große straße"),
        bin_event,
    ];
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(MultiSpanTestShape)];
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, events, &opts).unwrap();
    let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
    let meta = reader.all_blocks().unwrap()[0];

    let mut lower = String::new();
    let mut lazy = LazyBlock::open(&reader, &meta).unwrap();
    let mut rows: Vec<usize> = (0..6).collect();
    let verified = lazy
        .filter_rows_by_text_cuts(
            &TextMatcher::new("habe"),
            true,
            false,
            &mut rows,
            &mut lower,
        )
        .unwrap();
    assert!(!verified);
    assert_eq!(rows, vec![5]);
    assert!(!lazy.is_col_loaded(ColumnKind::Rest));

    let mut lazy_ru = LazyBlock::open(&reader, &meta).unwrap();
    let mut rows_ru: Vec<usize> = (0..6).collect();
    let verified_ru = lazy_ru
        .filter_rows_by_text_cuts(
            &TextMatcher::new("привет"),
            false,
            false,
            &mut rows_ru,
            &mut lower,
        )
        .unwrap();
    assert!(verified_ru);
    assert_eq!(rows_ru, vec![2]);

    let mut lazy_de = LazyBlock::open(&reader, &meta).unwrap();
    let mut rows_de: Vec<usize> = (0..6).collect();
    let verified_de = lazy_de
        .filter_rows_by_text_cuts(
            &TextMatcher::new("straße"),
            false,
            false,
            &mut rows_de,
            &mut lower,
        )
        .unwrap();
    assert!(verified_de);
    assert_eq!(rows_de, vec![4]);
}

#[test]
fn coalesced_ingested_and_seq_map_pages_match_single_reads() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let multi_path = dir.path().join("coalesced-pages.eblk");
    let multi_events: Vec<StoredEvent> = (0..4_200u64)
        .map(|i| {
            make_stored(
                i * 10 + 1,
                EventSpec {
                    source: "src",
                    stream: &format!("s-{:02}", i % 16),
                    kind: "post",
                    key: None,
                    at_ms: 2_000_000 + i64::try_from(i * 17).unwrap(),
                    node_tag: b"m",
                    origin_seq: i + 1,
                    parent: None,
                    body: &format!("row-{i}"),
                },
            )
        })
        .collect();
    let multi_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 32,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&multi_path, multi_events, &multi_opts).unwrap();
    let multi_reader = SegmentReader::open(&multi_path, codecs).unwrap();

    let ing_dir = multi_reader.ingested_dir().unwrap().unwrap();
    assert!(ing_dir.pages.len() >= 4);
    let coal_ing = multi_reader
        .read_ingested_pages_coalesced(&ing_dir.pages)
        .unwrap();
    assert_eq!(coal_ing.len(), ing_dir.pages.len());
    for (idx, (&pref, got)) in ing_dir.pages.iter().zip(coal_ing.iter()).enumerate() {
        let single = multi_reader.read_ingested_page(pref).unwrap();
        assert_eq!(got.len(), single.len(), "ingested page {idx} len mismatch");
        for row in 0..single.len() {
            assert_eq!(got.entry(row), single.entry(row));
        }
    }

    let seq_dir = multi_reader
        .posting_dir(PostingSectionKind::SeqMap)
        .unwrap()
        .unwrap();
    let coal_seq = multi_reader
        .read_seq_map_pages_coalesced(&seq_dir.pages)
        .unwrap();
    assert_eq!(coal_seq.len(), seq_dir.pages.len());
    for (&pref, got) in seq_dir.pages.iter().zip(coal_seq.iter()) {
        let single = multi_reader
            .read_posting_page(PostingSectionKind::SeqMap, pref)
            .unwrap();
        assert_eq!(got.len(), single.len());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn passthrough_remaps_non_identity_kind_and_node_dicts() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let node_a = NodeId::from_public_key(b"node-alpha");
    let node_b = NodeId::from_public_key(b"node-beta");
    let node_c = NodeId::from_public_key(b"node-gamma");
    let parent_c = Origin {
        node: node_c,
        sequence: Sequence::new(NonZeroU64::new(77).unwrap()),
    };

    // Segment 0 (larger -> primary dict): kinds = [post, reply, edit], nodes = [node_a, node_b, node_c].
    let mut seg0 = Vec::new();
    for i in 0..24u64 {
        let kind = match i % 3 {
            0 => "post",
            1 => "reply",
            _ => "edit",
        };
        let node_tag: &[u8] = if i % 2 == 0 {
            b"node-alpha"
        } else {
            b"node-beta"
        };
        seg0.push(make_stored(
            i + 1,
            EventSpec {
                source: "src",
                stream: "s_primary",
                kind,
                key: Some(&format!("p-{i}")),
                at_ms: 1_000_000 + i64::try_from(i * 100).unwrap(),
                node_tag,
                origin_seq: i + 1,
                parent: (i == 2).then_some(parent_c),
                body: &format!("primary row {i} searchable"),
            },
        ));
    }

    // Segment 1 (smaller -> REVERSED kind and node dict order!):
    // - block 0 (s_const): constant kind "edit", uniform delta origin node_c, parent node_a.
    // - block 1 (s_mixed): mixed kinds ["reply", "post"], sparse origins (None / node_b / node_a), parent node_b.
    let parent_a = Origin {
        node: node_a,
        sequence: Sequence::new(NonZeroU64::new(11).unwrap()),
    };
    let parent_b = Origin {
        node: node_b,
        sequence: Sequence::new(NonZeroU64::new(22).unwrap()),
    };
    let mut seg1 = Vec::new();
    for i in 0..8u64 {
        seg1.push(make_stored(
            100 + i,
            EventSpec {
                source: "src",
                stream: "s_const",
                kind: "edit",
                key: Some(&format!("c-{i}")),
                at_ms: 2_000_000 + i64::try_from(i * 100).unwrap(),
                node_tag: b"node-gamma",
                origin_seq: 100 + i,
                parent: (i == 4).then_some(parent_a),
                body: &format!("const remap row {i} searchable"),
            },
        ));
    }
    for i in 0..8u64 {
        let mut ev = mk_event(EventSpec {
            source: "src",
            stream: "s_mixed",
            kind: if i % 2 == 0 { "reply" } else { "post" },
            key: Some(&format!("m-{i}")),
            at_ms: 3_000_000 + i64::try_from(i * 100).unwrap(),
            node_tag: if i % 3 == 0 {
                b"node-beta"
            } else {
                b"node-alpha"
            },
            origin_seq: 200 + i,
            parent: (i == 5).then_some(parent_b),
            body: &format!("mixed remap row {i} searchable"),
        });
        if i % 3 == 1 {
            ev.origin = None;
        }
        seg1.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(200 + i).unwrap()),
            event: ev,
        });
    }

    let p0 = dir.path().join("remap0.eblk");
    let p1 = dir.path().join("remap1.eblk");
    write_segment_from_arc_slice(&p0, Arc::from(seg0), &opts, 2).unwrap();
    write_segment_from_arc_slice(&p1, Arc::from(seg1), &opts, 2).unwrap();
    let r0 = Arc::new(SegmentReader::open(&p0, Arc::clone(&codecs)).unwrap());
    let r1 = Arc::new(SegmentReader::open(&p1, Arc::clone(&codecs)).unwrap());
    assert_ne!(r0.kinds(), r1.kinds());
    assert_ne!(r0.nodes(), r1.nodes());

    let inputs_pt: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&r0),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&r1),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);
    let inputs_dec: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: r0,
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: r1,
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
    ]);

    let out_pt = dir.path().join("remap_pt.eblk");
    let out_dec = dir.path().join("remap_dec.eblk");
    let (sum_pt, stats_pt) = compact_segments_inner(&out_pt, &inputs_pt, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    let (sum_dec, _) = compact_segments_inner(&out_dec, &inputs_dec, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();

    assert_eq!(stats_pt.passthrough_blocks, 5);
    assert_eq!(stats_pt.decoded_blocks, 0);
    assert_eq!(sum_pt.event_count, sum_dec.event_count);
    assert_eq!(sum_pt.block_count, sum_dec.block_count);
    assert_eq!(sum_pt.filter_blob, sum_dec.filter_blob);

    let rpt = SegmentReader::open(&out_pt, Arc::clone(&codecs)).unwrap();
    let rdec = SegmentReader::open(&out_dec, codecs).unwrap();
    assert_readers_match(&rpt, &rdec);
    for kind in [
        PostingSectionKind::Fts,
        PostingSectionKind::Senders,
        PostingSectionKind::Parents,
        PostingSectionKind::SeqMap,
    ] {
        assert_eq!(
            all_posting_entries(&rpt, kind),
            all_posting_entries(&rdec, kind)
        );
    }
    assert_eq!(all_ingested_entries(&rpt), all_ingested_entries(&rdec));
}

#[test]
fn l2_to_l3_text_upgrade_transcodes_only_text_and_passes_through_postings() {
    let dir = tempfile::tempdir().unwrap();
    let mut codecs_mut = Codecs::default();
    codecs_mut
        .add(TagCodec {
            id: CodecId(71),
            name: "tag-v1",
            tag: 0x31,
        })
        .unwrap();
    codecs_mut
        .add(TagCodec {
            id: CodecId(72),
            name: "tag-v2",
            tag: 0x32,
        })
        .unwrap();
    let codecs = Arc::new(codecs_mut);
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts_l2 = tag_codec_options(&codecs, &shapes, "tag-v1");
    let opts_l3 = tag_codec_options(&codecs, &shapes, "tag-v2");

    let parent_a = Origin {
        node: NodeId::from_public_key(b"pnode-upgrade"),
        sequence: Sequence::FIRST,
    };
    let (seg0_events, seg1_events) = build_passthrough_fixture_events(parent_a);
    let p0 = dir.path().join("l2_0.eblk");
    let p1 = dir.path().join("l2_1.eblk");
    write_segment_from_arc_slice(&p0, Arc::from(seg0_events), &opts_l2, 2).unwrap();
    write_segment_from_arc_slice(&p1, Arc::from(seg1_events), &opts_l2, 2).unwrap();
    let r0 = Arc::new(SegmentReader::open(&p0, Arc::clone(&codecs)).unwrap());
    let r1 = Arc::new(SegmentReader::open(&p1, Arc::clone(&codecs)).unwrap());

    let inputs_upgrade: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&r0),
            stream_indices: None,
            passthrough: PassthroughMode::TextUpgrade,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&r1),
            stream_indices: None,
            passthrough: PassthroughMode::TextUpgrade,
            time_epoch_filter: None,
        },
    ]);
    let inputs_dec: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: r0,
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: r1,
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
    ]);

    let out_up = dir.path().join("l3_upgrade.eblk");
    let out_dec = dir.path().join("l3_dec.eblk");
    let (sum_up, stats_up) =
        compact_segments_inner(&out_up, &inputs_upgrade, &opts_l3, 4, fold_dedup_test)
            .unwrap()
            .unwrap();
    let (sum_dec, _) = compact_segments_inner(&out_dec, &inputs_dec, &opts_l3, 4, fold_dedup_test)
        .unwrap()
        .unwrap();

    assert_eq!(stats_up.passthrough_blocks, sum_up.block_count);
    assert_eq!(stats_up.decoded_blocks, 0);
    assert_eq!(sum_up.event_count, sum_dec.event_count);
    assert_eq!(sum_up.filter_blob, sum_dec.filter_blob);

    let rup = SegmentReader::open(&out_up, Arc::clone(&codecs)).unwrap();
    let rdec = SegmentReader::open(&out_dec, codecs).unwrap();
    for meta in rup.all_blocks().unwrap() {
        let descs = rup.read_block_header(&meta).unwrap();
        assert_eq!(descs[ColumnKind::Text as usize].codec, CodecId(72));
    }
    assert_passthrough_postings_and_overlays_match(&rup, &rdec);
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_reader_keyed_passthrough_emits_cross_reader_overlays() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 4,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    // Reader 0: stream "chat" (block 0: 4 events, singletons in r0) + stream "keyless" (4 events, no keys).
    let mut r0_events = vec![
        make_stored(
            1,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post",
                key: Some("cross-singleton"),
                at_ms: 1_000,
                node_tag: b"n1",
                origin_seq: 1,
                parent: None,
                body: "v1 cross singleton",
            },
        ),
        make_stored(
            50,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post",
                key: Some("higher-seq-in-older-block"),
                at_ms: 1_100,
                node_tag: b"n1",
                origin_seq: 50,
                parent: None,
                body: "backfilled higher seq",
            },
        ),
        make_stored(
            3,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post.deleted",
                key: Some("deleted-singleton-r0"),
                at_ms: 1_200,
                node_tag: b"n1",
                origin_seq: 3,
                parent: None,
                body: "deleted in r0",
            },
        ),
        make_stored(
            4,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post",
                key: Some("unique-r0"),
                at_ms: 1_300,
                node_tag: b"n1",
                origin_seq: 4,
                parent: None,
                body: "only r0",
            },
        ),
    ];
    for i in 0..4u64 {
        r0_events.push(make_stored(
            10 + i,
            EventSpec {
                source: "src",
                stream: "keyless",
                kind: "post",
                key: None,
                at_ms: 1_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"n1",
                origin_seq: 10 + i,
                parent: None,
                body: "no key r0",
            },
        ));
    }

    // Reader 1: stream "chat" (block 0: 4 events, strictly later timestamps) + stream "keyless" (4 events).
    let mut r1_events = vec![
        make_stored(
            20,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post",
                key: Some("cross-singleton"),
                at_ms: 2_000,
                node_tag: b"n2",
                origin_seq: 20,
                parent: None,
                body: "v2 cross singleton",
            },
        ),
        make_stored(
            21,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post",
                key: Some("higher-seq-in-older-block"),
                at_ms: 2_100,
                node_tag: b"n2",
                origin_seq: 21,
                parent: None,
                body: "lower seq in newer block",
            },
        ),
        make_stored(
            22,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post",
                key: Some("unique-r1"),
                at_ms: 2_200,
                node_tag: b"n2",
                origin_seq: 22,
                parent: None,
                body: "only r1",
            },
        ),
        make_stored(
            23,
            EventSpec {
                source: "src",
                stream: "chat",
                kind: "post.deleted",
                key: Some("deleted-singleton-r1"),
                at_ms: 2_300,
                node_tag: b"n2",
                origin_seq: 23,
                parent: None,
                body: "deleted in r1",
            },
        ),
    ];
    for i in 0..4u64 {
        r1_events.push(make_stored(
            30 + i,
            EventSpec {
                source: "src",
                stream: "keyless",
                kind: "post",
                key: None,
                at_ms: 2_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"n2",
                origin_seq: 30 + i,
                parent: None,
                body: "no key r1",
            },
        ));
    }

    let p0 = dir.path().join("mr0.eblk");
    let p1 = dir.path().join("mr1.eblk");
    write_segment_from_arc_slice(&p0, Arc::from(r0_events), &opts, 2).unwrap();
    write_segment_from_arc_slice(&p1, Arc::from(r1_events), &opts, 2).unwrap();
    let r0 = Arc::new(SegmentReader::open(&p0, Arc::clone(&codecs)).unwrap());
    let r1 = Arc::new(SegmentReader::open(&p1, Arc::clone(&codecs)).unwrap());

    let inputs_pt: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&r0),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&r1),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);
    let inputs_dec: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: r0,
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: r1,
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
    ]);

    let out_pt = dir.path().join("mr_pt.eblk");
    let out_dec = dir.path().join("mr_dec.eblk");
    let (sum_pt, stats_pt) = compact_segments_inner(&out_pt, &inputs_pt, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    let (sum_dec, _) = compact_segments_inner(&out_dec, &inputs_dec, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();

    assert_eq!(stats_pt.passthrough_blocks, 4);
    assert_eq!(stats_pt.decoded_blocks, 0);
    assert_eq!(sum_pt.event_count, sum_dec.event_count);

    let rpt = SegmentReader::open(&out_pt, Arc::clone(&codecs)).unwrap();
    let rdec = SegmentReader::open(&out_dec, codecs).unwrap();
    assert_readers_match(&rpt, &rdec);
    assert_eq!(
        rpt.read_all_overlays().unwrap(),
        rdec.read_all_overlays().unwrap()
    );

    let chat_sid = StreamId {
        source: InstanceName::try_from("src").unwrap(),
        stream: Stream::try_from("chat").unwrap(),
    };
    let ov_cross = rpt
        .overlay_for(&chat_sid, &Key::try_from("cross-singleton").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(ov_cross.latest_seq.get(), 20);
    assert!(!ov_cross.deleted);

    let ov_higher = rpt
        .overlay_for(
            &chat_sid,
            &Key::try_from("higher-seq-in-older-block").unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(ov_higher.latest_seq.get(), 50);

    let ov_del0 = rpt
        .overlay_for(&chat_sid, &Key::try_from("deleted-singleton-r0").unwrap())
        .unwrap()
        .unwrap();
    assert!(ov_del0.deleted);

    let ov_del1 = rpt
        .overlay_for(&chat_sid, &Key::try_from("deleted-singleton-r1").unwrap())
        .unwrap()
        .unwrap();
    assert!(ov_del1.deleted);

    assert!(
        rpt.overlay_for(&chat_sid, &Key::try_from("unique-r0").unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        rpt.overlay_for(&chat_sid, &Key::try_from("unique-r1").unwrap())
            .unwrap()
            .is_none()
    );
}

struct MsgSenderShape;

impl Shape for MsgSenderShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("msg", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if let Some(sep) = payload.iter().position(|&b| b == b'|') {
            if let Ok(head) = std::str::from_utf8(&payload[..sep])
                && let Some(num) = head.strip_prefix("sender=")
                && let Ok(sender) = num.parse::<i64>()
            {
                out.sender = Some(sender);
            }
            if sep + 1 < payload.len() {
                out.text_spans.push(sep + 1..payload.len());
            }
        }
    }
}

struct WideGapSingleSpanShape;

impl Shape for WideGapSingleSpanShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("widegap", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if let Some(pos) = payload.windows(5).position(|w| w == b"|TXT:") {
            let start = pos + 5;
            if let Some(end_rel) = payload[start..].windows(4).position(|w| w == b"|END") {
                out.text_spans.push(start..start + end_rel);
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn column_flags_adaptive_key_filters_compressed_meta_and_passthrough_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: [Arc<dyn Shape>; 2] = [Arc::new(MsgSenderShape), Arc::new(WideGapSingleSpanShape)];
    let write_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    // 1. Tiny 1-event keyless segment: verifies zero-byte sparse elision on all eligible columns.
    let tiny_path = dir.path().join("colflags-tiny.eblk");
    let tiny_events = vec![StoredEvent {
        sequence: Sequence::FIRST,
        event: Event {
            source: InstanceName::try_from("s").unwrap(),
            kind: Kind::try_from("k").unwrap(),
            version: 1,
            stream: Stream::try_from("r").unwrap(),
            key: None,
            at: Timestamp::from_millis(1_000),
            ingested_at: Timestamp::from_millis(1_000),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"hi".as_slice()),
        },
    }];
    write_segment(&tiny_path, tiny_events.clone(), &write_opts).unwrap();
    let tiny_reader = SegmentReader::open(&tiny_path, Arc::clone(&codecs)).unwrap();
    assert_eq!(
        tiny_reader.trailer_flags() & TRAILER_FLAG_ADAPTIVE_KEY_FILTERS,
        TRAILER_FLAG_ADAPTIVE_KEY_FILTERS
    );
    assert_eq!(
        tiny_reader.filter().unwrap().key_range,
        SegmentKeyRange::Empty
    );
    assert!(tiny_reader.page_key_filters_all_empty(0));
    let tiny_meta = tiny_reader.all_blocks().unwrap()[0];
    let tiny_descs = tiny_reader.read_block_header(&tiny_meta).unwrap();
    assert_eq!(
        tiny_descs[ColumnKind::Sequences as usize].flags,
        FLAG_SPARSE_EMPTY | FLAG_UNIT_STRIDE_SEQ
    );
    assert_eq!(tiny_descs[ColumnKind::Sequences as usize].raw_len, 0);
    assert_eq!(
        tiny_descs[ColumnKind::Times as usize].flags,
        FLAG_SPARSE_EMPTY
    );
    assert_eq!(
        tiny_descs[ColumnKind::IngestedTimes as usize].flags,
        FLAG_SPARSE_EMPTY
    );
    assert_eq!(
        tiny_descs[ColumnKind::Keys as usize].flags,
        FLAG_SPARSE_EMPTY
    );
    assert_eq!(
        tiny_descs[ColumnKind::Origins as usize].flags,
        FLAG_SPARSE_EMPTY
    );
    assert_eq!(
        tiny_descs[ColumnKind::Cuts as usize].flags,
        FLAG_CUTS_SINGLE_SPAN_TRANSPOSED | FLAG_CUTS_NO_UNSHAPED_REST
    );
    assert_eq!(tiny_reader.read_block(&tiny_meta).unwrap(), tiny_events);

    // 2. Rich multi-block segment exercising every column flag, adaptive key filter mode, and compressed metadata.
    let mut events = Vec::new();
    let mut seq = 1u64;
    let mut push_ev = |seq_step: u64,
                       stream: &str,
                       kind: &str,
                       key: Option<&str>,
                       at_ms: i64,
                       ing_ms: i64,
                       origin: Option<Origin>,
                       payload: Vec<u8>| {
        seq += seq_step;
        let s = Sequence::new(NonZeroU64::new(seq).unwrap());
        events.push(StoredEvent {
            sequence: s,
            event: Event {
                source: InstanceName::try_from("colflags").unwrap(),
                kind: Kind::try_from(kind).unwrap(),
                version: 1,
                stream: Stream::try_from(stream).unwrap(),
                key: key.map(|k| Key::try_from(k).unwrap()),
                at: Timestamp::from_millis(at_ms),
                ingested_at: Timestamp::from_millis(ing_ms),
                origin,
                parent: None,
                dedup_key: None,
                payload: Payload::from(payload),
            },
        });
    };

    // Block 0 (stream "s00-empty-gcd"): unit-stride seq, gcd1000 times, constant ingested, empty keys/origins, transposed single-span cuts.
    for i in 0..8i64 {
        push_ev(
            1,
            "s00-empty-gcd",
            "msg",
            None,
            1_700_000_000_000 + i * 2_000,
            1_700_000_999_000,
            None,
            format!("sender=7|hello gcd1000 row {i}").into_bytes(),
        );
    }
    // Block 1 (stream "s01-range-const"): unit-stride seq, constant times, non-gcd monotonic ingested, sorted keys -> ShortlexRange.
    for i in 0..8i64 {
        let k = format!("k{i:02}");
        push_ev(
            1,
            "s01-range-const",
            "msg",
            Some(&k),
            1_700_000_500_000,
            1_700_000_500_000 + i * 250,
            None,
            format!("sender=9|range row {i}").into_bytes(),
        );
    }
    // Block 2 (stream "s02-widegap"): transposed Cuts with prefix gap > u16::MAX -> falls back to SplitMultiSpan in CachedBlock!
    let wide_prefix = vec![b'P'; 70_000];
    for i in 0..4i64 {
        let mut payload = wide_prefix.clone();
        payload.extend_from_slice(format!("|TXT:wide-needle-{i}|ENDtail{i}").as_bytes());
        push_ev(
            1,
            "s02-widegap",
            "widegap",
            Some(&format!("wg-{i:02}")),
            1_700_001_000_000 + i * 1_000,
            1_700_001_000_500 - i * 10, // non-monotonic ingested -> zigzag fallback
            None,
            payload,
        );
    }
    // Block 3 (stream "s03-bloom"): high-inversion keys -> Bloom filter; non-unit-stride seq via step 3!
    let inv_keys = [
        "z-99", "a-01", "y-88", "b-02", "x-77", "c-03", "w-66", "d-04", "v-55", "e-05",
    ];
    for (idx, &k) in inv_keys.iter().enumerate() {
        let i = i64::try_from(idx).unwrap();
        push_ev(
            3,
            "s03-bloom",
            "post",
            Some(k),
            1_700_002_000_000 + i * 1_000,
            1_700_002_000_000 + i * 1_000,
            None,
            format!("plain bloom row {idx}").into_bytes(),
        );
    }
    // Additional streams so Dicts + BlockPages + KeyFilters compress strictly smaller than raw.
    for s_idx in 4..40u64 {
        let sname = format!("s{s_idx:02}-extra-stream-for-meta-compression");
        for row in 0..8i64 {
            let k = format!("ek-{s_idx:02}-{row:02}");
            push_ev(
                1,
                &sname,
                "msg",
                Some(&k),
                1_700_003_000_000 + row * 1_000,
                1_700_003_000_000 + row * 1_000,
                None,
                format!("sender=11|meta compress payload {s_idx} {row}").into_bytes(),
            );
        }
    }

    let rich_path = dir.path().join("colflags-rich.eblk");
    write_segment(&rich_path, events.clone(), &write_opts).unwrap();
    let reader = SegmentReader::open(&rich_path, Arc::clone(&codecs)).unwrap();
    assert_ne!(
        reader.trailer_flags() & TRAILER_FLAG_COMPRESSED_META,
        0,
        "expected compressed metadata on multi-stream segment"
    );
    assert_ne!(
        reader.trailer_flags() & TRAILER_FLAG_ADAPTIVE_KEY_FILTERS,
        0
    );
    // Block 3 has a Bloom filter (high inversions > 8 keys), so segment key_range falls back to Unknown.
    assert_eq!(reader.filter().unwrap().key_range, SegmentKeyRange::Unknown);

    let blocks = reader.all_blocks().unwrap();
    let b0 = blocks[0];
    let d0 = reader.read_block_header(&b0).unwrap();
    assert_eq!(
        d0[ColumnKind::Sequences as usize].flags,
        FLAG_SPARSE_EMPTY | FLAG_UNIT_STRIDE_SEQ
    );
    assert_eq!(
        d0[ColumnKind::Times as usize].flags,
        FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000
    );
    assert_eq!(
        d0[ColumnKind::IngestedTimes as usize].flags,
        FLAG_SPARSE_EMPTY
    );
    assert_eq!(d0[ColumnKind::Keys as usize].flags, FLAG_SPARSE_EMPTY);
    assert_eq!(d0[ColumnKind::Origins as usize].flags, FLAG_SPARSE_EMPTY);
    assert_eq!(
        d0[ColumnKind::Cuts as usize].flags,
        FLAG_CUTS_SINGLE_SPAN_TRANSPOSED | FLAG_CUTS_NO_UNSHAPED_REST
    );

    let b1 = blocks[1];
    let d1 = reader.read_block_header(&b1).unwrap();
    assert_eq!(d1[ColumnKind::Times as usize].flags, FLAG_SPARSE_EMPTY);
    assert_eq!(
        d1[ColumnKind::IngestedTimes as usize].flags,
        FLAG_TIMES_UNSIGNED_DELTA
    );
    assert_eq!(d1[ColumnKind::Keys as usize].flags, 0);

    let b2 = blocks[2];
    let d2 = reader.read_block_header(&b2).unwrap();
    assert_eq!(d2[ColumnKind::IngestedTimes as usize].flags, 0);
    assert_eq!(
        d2[ColumnKind::Cuts as usize].flags,
        FLAG_CUTS_SINGLE_SPAN_TRANSPOSED | FLAG_CUTS_NO_UNSHAPED_REST
    );

    // Check KeyFilterPage adaptive modes on page 0: slot 0 = Empty, slot 1 = ShortlexRange, slot 3 = Bloom.
    let kf_page = reader.read_key_filter_page(0).unwrap();
    assert!(kf_page.approx_bytes() > 0);
    assert!(matches!(
        kf_page.block_filter(0),
        Some(BlockKeyFilter::Empty)
    ));
    assert!(matches!(
        kf_page.block_filter(1),
        Some(BlockKeyFilter::ShortlexRange { .. })
    ));
    assert!(matches!(
        kf_page.block_filter(3),
        Some(BlockKeyFilter::Bloom(_))
    ));
    let range_probe = BlockBloomProbe::for_bytes(b"k03");
    let range_hits = kf_page.probe_page_mask(b"k03", range_probe, 0, 4);
    assert_eq!(range_hits & 1, 0, "slot 0 is Empty");
    assert_ne!(
        range_hits & (1 << 1),
        0,
        "slot 1 ShortlexRange contains k03"
    );
    let bloom_probe = BlockBloomProbe::for_bytes(b"z-99");
    let bloom_hits = kf_page.probe_page_mask(b"z-99", bloom_probe, 0, 5);
    assert_ne!(bloom_hits & (1 << 3), 0, "slot 3 Bloom contains z-99");

    // Verify full round-trip via read_block, decode_block_soa, AND scratch-pooled LazyBlock.
    let mut lazy_scratch = LazyScratch::new();
    let mut decoded_all = Vec::new();
    for meta in &blocks {
        let rows_direct = reader.read_block(meta).unwrap();
        let cached = reader.decode_block_soa(meta).unwrap();
        assert_eq!(cached.len(), rows_direct.len());
        for (idx, expected) in rows_direct.iter().enumerate() {
            assert_eq!(cached.materialize_row(idx).unwrap(), *expected);
        }

        let mut lazy = LazyBlock::open_with_scratch(
            &reader,
            meta,
            BlockReadHint::FullOrText,
            &mut lazy_scratch,
        )
        .unwrap();
        let mut surviving: Vec<usize> = (0..meta.event_count as usize).collect();
        lazy.filter_rows_by_time(
            ColumnKind::Times,
            Some(meta.earliest_at),
            Some(meta.latest_at),
            &mut surviving,
        )
        .unwrap();
        assert_eq!(surviving.len(), rows_direct.len());
        lazy.filter_rows_by_time(
            ColumnKind::IngestedTimes,
            Some(meta.earliest_ingested_at),
            Some(meta.latest_ingested_at),
            &mut surviving,
        )
        .unwrap();
        assert_eq!(surviving.len(), rows_direct.len());
        if meta.block_id == b2.block_id {
            let matcher = TextMatcher::new("wide-needle-2");
            let mut lower = String::new();
            let mut cut_rows = surviving.clone();
            assert!(
                lazy.filter_rows_by_text_cuts(&matcher, true, false, &mut cut_rows, &mut lower)
                    .unwrap()
            );
            assert_eq!(cut_rows, vec![2]);
        }
        let mut selected = Vec::new();
        lazy.decode_selected_rows(&surviving, &mut selected)
            .unwrap();
        assert_eq!(selected, rows_direct);
        let from_lazy = LazyBlock::open_with_scratch(
            &reader,
            meta,
            BlockReadHint::FullOrText,
            &mut lazy_scratch,
        )
        .unwrap()
        .into_cached_block()
        .unwrap();
        assert_eq!(from_lazy.len(), rows_direct.len());
        for (idx, expected) in rows_direct.iter().enumerate() {
            assert_eq!(from_lazy.materialize_row(idx).unwrap(), *expected);
        }
        decoded_all.extend(rows_direct);
    }
    let mut expected_sorted = events;
    expected_sorted.sort_by(|a, b| {
        a.event
            .stream
            .cmp(&b.event.stream)
            .then_with(|| a.event.at.cmp(&b.event.at))
            .then_with(|| a.sequence.cmp(&b.sequence))
    });
    assert_eq!(decoded_all, expected_sorted);

    // 3. Sorted-only keyed segment emits FUSE8_SUB_KEY_RANGE ShortlexRange and preserves it through passthrough!
    let range_path = dir.path().join("colflags-range-seg.eblk");
    let mut range_events = Vec::new();
    for i in 0..32u64 {
        let s = Sequence::new(NonZeroU64::new(i + 1).unwrap());
        range_events.push(StoredEvent {
            sequence: s,
            event: Event {
                source: InstanceName::try_from("rsrc").unwrap(),
                kind: Kind::try_from("msg").unwrap(),
                version: 1,
                stream: Stream::try_from(if i < 16 { "st-a" } else { "st-b" }).unwrap(),
                key: Some(Key::try_from(format!("rk-{i:03}").as_str()).unwrap()),
                at: Timestamp::from_millis(1_700_005_000_000 + i64::try_from(i).unwrap() * 1_000),
                ingested_at: Timestamp::from_millis(
                    1_700_005_000_000 + i64::try_from(i).unwrap() * 1_000,
                ),
                origin: None,
                parent: None,
                dedup_key: None,
                payload: Payload::from(format!("sender=3|range item {i}").as_bytes()),
            },
        });
    }
    write_segment(&range_path, range_events, &write_opts).unwrap();
    let range_reader = Arc::new(SegmentReader::open(&range_path, Arc::clone(&codecs)).unwrap());
    assert_eq!(
        range_reader.filter().unwrap().key_range,
        SegmentKeyRange::ShortlexRange {
            min: Box::from(b"rk-000".as_slice()),
            max: Box::from(b"rk-031".as_slice()),
        }
    );

    // Verify passthrough compaction (Full AND TextUpgrade) matches full decode bit-for-bit on filter_blob & events!
    let rich_arc = Arc::new(reader);
    let compact_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: Some(Arc::from("zstd")),
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from(shapes),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 1,
    });
    for (label, input_reader, mode) in [
        ("rich-full", Arc::clone(&rich_arc), PassthroughMode::Full),
        (
            "rich-text-upgrade",
            Arc::clone(&rich_arc),
            PassthroughMode::TextUpgrade,
        ),
        (
            "range-full",
            Arc::clone(&range_reader),
            PassthroughMode::Full,
        ),
    ] {
        let pt_path = dir.path().join(format!("colflags-pt-{label}.eblk"));
        let dec_path = dir.path().join(format!("colflags-dec-{label}.eblk"));
        let in_pt: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader: Arc::clone(&input_reader),
            stream_indices: None,
            passthrough: mode,
            time_epoch_filter: None,
        }]);
        let in_dec: Arc<[CompactInput]> = Arc::from([CompactInput {
            reader: Arc::clone(&input_reader),
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        }]);
        let (sum_pt, stats_pt) =
            compact_segments_inner(&pt_path, &in_pt, &compact_opts, 2, fold_dedup_test)
                .unwrap()
                .unwrap();
        let (sum_dec, _) =
            compact_segments_inner(&dec_path, &in_dec, &compact_opts, 2, fold_dedup_test)
                .unwrap()
                .unwrap();
        assert!(
            stats_pt.passthrough_blocks > 0 && stats_pt.decoded_blocks == 0,
            "{label}: expected pure passthrough, got {stats_pt:?}"
        );
        assert_eq!(sum_pt.filter_blob, sum_dec.filter_blob, "{label} filter");
        let r_pt = SegmentReader::open(&pt_path, Arc::clone(&codecs)).unwrap();
        let r_dec = SegmentReader::open(&dec_path, Arc::clone(&codecs)).unwrap();
        assert_readers_match(&r_pt, &r_dec);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn corrupt_column_flags_transposed_cuts_and_adaptive_key_filters_fail_cleanly() {
    // 1. KeyFilterPage::decode_adaptive rejects malformed inputs cleanly.
    assert!(KeyFilterPage::decode_adaptive(&[], 1, true).is_none());
    assert!(KeyFilterPage::decode_adaptive(&[0, 0], 0, true).is_none());
    assert!(KeyFilterPage::decode_adaptive(&[129, 0], 129, true).is_none());
    assert!(KeyFilterPage::decode_adaptive(&[2, 3, 2, 2], 2, true).is_none()); // bloom_count > page_len
    assert!(KeyFilterPage::decode_adaptive(&[2, 1, 0, 0], 2, true).is_none()); // actual_blooms != bloom_count
    assert!(KeyFilterPage::decode_adaptive(&[1, 0, 3], 1, true).is_none()); // unknown tag
    assert!(KeyFilterPage::decode_adaptive(&[1, 0, KEY_FILTER_TAG_RANGE, 0], 1, true).is_none()); // min_len == 0
    assert!(KeyFilterPage::decode_adaptive(&[1, 0, KEY_FILTER_TAG_RANGE, 65], 1, true).is_none()); // min_len > 64
    // min > max in shortlex ("bb" > "a")
    assert!(
        KeyFilterPage::decode_adaptive(
            &[1, 0, KEY_FILTER_TAG_RANGE, 2, b'b', b'b', 1, b'a'],
            1,
            true
        )
        .is_none()
    );
    // truncated bloom words
    let mut trunc_bloom = vec![1u8, 1, KEY_FILTER_TAG_BLOOM];
    trunc_bloom.extend_from_slice(&[0u8; 504]);
    assert!(KeyFilterPage::decode_adaptive(&trunc_bloom, 1, true).is_none());
    // valid 1-bloom page + 1 extra trailing byte
    let mut extra_bloom = vec![1u8, 1, KEY_FILTER_TAG_BLOOM];
    extra_bloom.extend_from_slice(&[0u8; 513]);
    assert!(KeyFilterPage::decode_adaptive(&extra_bloom, 1, true).is_none());

    // 2. SegmentFilter::decode rejects malformed key_range and unknown flags (both v1 and v2).
    let base = SegmentFilter {
        has_parents: false,
        has_fts: false,
        has_senders: false,
        has_ingested_fine: false,
        has_ingested_coarse: false,
        fts: TermFilter4096::None,
        senders: TermFilter2048::None,
        parents: TermFilter2048::None,
        ingested_bloom: None,
        kinds: LabelFilter::Unknown,
        sources: LabelFilter::Unknown,
        streams: LabelFilter::Unknown,
        has_short_text: false,
        ascii_chars: [0, 0],
        key_range: SegmentKeyRange::Empty,
    };
    let encoded_empty = base.encode();
    assert_eq!(encoded_empty[0], SEGMENT_FILTER_V2_TAG);
    let dec = SegmentFilter::decode(&encoded_empty).unwrap();
    assert_eq!(dec.key_range, SegmentKeyRange::Empty);
    assert!(!dec.key_range.may_contain(b"anything"));

    let kr_pos = encoded_empty.len() - 1;
    assert_eq!(encoded_empty[kr_pos], KEY_RANGE_MODE_EMPTY);

    let mut bad_mode = encoded_empty.clone();
    bad_mode[kr_pos] = 2;
    assert!(SegmentFilter::decode(&bad_mode).is_none());

    let mut bad_order = encoded_empty[..kr_pos].to_vec();
    bad_order.extend_from_slice(&[KEY_RANGE_MODE_SHORTLEX, 2, b'z', b'z', 1, b'a']);
    assert!(SegmentFilter::decode(&bad_order).is_none());

    let mut bad_len0 = encoded_empty[..kr_pos].to_vec();
    bad_len0.extend_from_slice(&[KEY_RANGE_MODE_SHORTLEX, 0, 1, b'a']);
    assert!(SegmentFilter::decode(&bad_len0).is_none());

    let v1_base = SegmentFilter {
        fts: TermFilter4096::Bloom(Box::default()),
        senders: TermFilter2048::Bloom(Box::default()),
        parents: TermFilter2048::Bloom(Box::default()),
        ..base
    };
    let v1_encoded = v1_base.encode();
    let sub_pos = v1_encoded.len() - 2;
    assert_eq!(v1_encoded[sub_pos], FUSE8_SUB_KEY_RANGE);
    assert_eq!(v1_encoded[sub_pos + 1], KEY_RANGE_MODE_EMPTY);
    let mut bad_sub_bit = v1_encoded;
    bad_sub_bit[sub_pos] |= 0x20;
    assert!(SegmentFilter::decode(&bad_sub_bit).is_none());

    // 3. Mutate on-disk block descriptors & payloads with valid CRCs to verify corrupt-flag guards.
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let path = dir.path().join("colflags-seed.eblk");
    let seed_events: Vec<StoredEvent> = (0..4u64)
        .map(|i| StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            event: Event {
                source: InstanceName::try_from("s").unwrap(),
                kind: Kind::try_from("k").unwrap(),
                version: 1,
                stream: Stream::try_from("r").unwrap(),
                key: Some(Key::try_from(format!("k{i}").as_str()).unwrap()),
                at: Timestamp::from_millis(10_000 + i64::try_from(i).unwrap() * 1_000),
                ingested_at: Timestamp::from_millis(10_000 + i64::try_from(i).unwrap() * 1_000),
                origin: None,
                parent: None,
                dedup_key: None,
                payload: Payload::from(format!("row {i}").as_bytes()),
            },
        })
        .collect();
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, seed_events, &opts).unwrap();
    let clean = fs::read(&path).unwrap();
    let clean_reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
    let b0 = clean_reader.all_blocks().unwrap()[0];
    let b0_off = usize::try_from(b0.file_offset).unwrap();

    // 3a. FLAG_TIMES_GCD1000 without FLAG_TIMES_UNSIGNED_DELTA -> Corrupt.
    {
        let mut bad = clean.clone();
        let hdr = clean_reader.read_block_header_parsed(&b0).unwrap();
        let mut bad_descs = hdr.descs;
        bad_descs[ColumnKind::Times as usize].flags = FLAG_TIMES_GCD1000;
        let b0_end = b0_off + b0.block_len as usize;
        let mut frame = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame.extend_from_slice(&bad[b0_off + hdr.header_len..b0_end]);
        let start = finalize_compact_block_in_place(&mut bad_descs, 0, &mut frame);
        let new_blk = &frame[start..];
        assert_eq!(new_blk.len(), b0.block_len as usize);
        bad[b0_off..b0_end].copy_from_slice(new_blk);
        let p = dir.path().join("bad-gcd-no-unsigned.eblk");
        fs::write(&p, &bad).unwrap();
        let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
        assert!(r.read_block(&b0).is_err());
        assert!(r.decode_block_soa(&b0).is_err());
    }

    // 3b. Overflow gcd1000 * 1000 (u64::MAX / 500 uvarint in Times column with valid CRC) -> Corrupt.
    {
        // Build a fresh segment with a large gap so Times raw buffer has enough space to overwrite with an overflowing delta.
        let big_t_path = dir.path().join("colflags-bigt-seed.eblk");
        let big_t_events: Vec<StoredEvent> = (0..4u64)
            .map(|i| StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
                event: Event {
                    source: InstanceName::try_from("s").unwrap(),
                    kind: Kind::try_from("k").unwrap(),
                    version: 1,
                    stream: Stream::try_from("r").unwrap(),
                    key: None,
                    at: Timestamp::from_millis(
                        10_000 + i64::try_from(i).unwrap() * 1_000_000_000_000,
                    ),
                    ingested_at: Timestamp::from_millis(10_000),
                    origin: None,
                    parent: None,
                    dedup_key: None,
                    payload: Payload::from(b"x".as_slice()),
                },
            })
            .collect();
        write_segment(&big_t_path, big_t_events, &opts).unwrap();
        let mut big_bytes = fs::read(&big_t_path).unwrap();
        let br = SegmentReader::open(&big_t_path, Arc::clone(&codecs)).unwrap();
        let bb0 = br.all_blocks().unwrap()[0];
        let bhdr = br.read_block_header_parsed(&bb0).unwrap();
        let bt = bhdr.descs[ColumnKind::Times as usize];
        assert_eq!(bt.flags, FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000);
        assert_eq!(bt.codec, RAW_CODEC);
        let boff = usize::try_from(bb0.file_offset).unwrap();
        let bend = boff + bb0.block_len as usize;
        let t_start = boff + bhdr.header_len + bt.rel_offset as usize;
        let t_len = bt.packed_len as usize;
        let mut ov = Vec::new();
        encode_uvarint(0, &mut ov);
        encode_uvarint(u64::MAX / 500, &mut ov);
        while ov.len() < t_len {
            ov.push(0);
        }
        ov.truncate(t_len);
        big_bytes[t_start..t_start + t_len].copy_from_slice(&ov);
        let mut bdescs = bhdr.descs;
        let mut frame = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame.extend_from_slice(&big_bytes[boff + bhdr.header_len..bend]);
        let start = finalize_compact_block_in_place(&mut bdescs, 0, &mut frame);
        assert_eq!(frame.len() - start, bb0.block_len as usize);
        big_bytes[boff..bend].copy_from_slice(&frame[start..]);
        let ov_path = dir.path().join("bad-gcd-overflow.eblk");
        fs::write(&ov_path, &big_bytes).unwrap();
        let ov_reader = SegmentReader::open(&ov_path, Arc::clone(&codecs)).unwrap();
        assert!(ov_reader.read_block(&bb0).is_err());
        assert!(ov_reader.decode_block_soa(&bb0).is_err());
    }

    // 3c. Truncated transposed Cuts (valid CRC, shorter raw_len) -> Corrupt.
    {
        let mut bad = clean.clone();
        let hdr = clean_reader.read_block_header_parsed(&b0).unwrap();
        let c_desc = hdr.descs[ColumnKind::Cuts as usize];
        assert_ne!(c_desc.flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, 0);
        assert_eq!(c_desc.codec, RAW_CODEC);
        let b0_end = b0_off + b0.block_len as usize;
        let c_start = b0_off + hdr.header_len + c_desc.rel_offset as usize;
        let c_len = c_desc.packed_len as usize;
        bad[c_start + c_len - 1] = 0x80;
        let mut cdescs = hdr.descs;
        let mut frame = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame.extend_from_slice(&bad[b0_off + hdr.header_len..b0_end]);
        let start = finalize_compact_block_in_place(&mut cdescs, 0, &mut frame);
        assert_eq!(frame.len() - start, b0.block_len as usize);
        bad[b0_off..b0_end].copy_from_slice(&frame[start..]);
        let p = dir.path().join("bad-transposed-cuts.eblk");
        fs::write(&p, &bad).unwrap();
        let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
        assert!(r.read_block(&b0).is_err());
        assert!(r.decode_block_soa(&b0).is_err());
    }

    // 3d. Unknown column flag bit 9 -> rejected by header validator!
    {
        let mut bad = clean;
        let hdr = clean_reader.read_block_header_parsed(&b0).unwrap();
        let mut bad_descs = hdr.descs;
        bad_descs[ColumnKind::Kinds as usize].flags = 1u16 << 9;
        let b0_end = b0_off + b0.block_len as usize;
        let mut frame = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame.extend_from_slice(&bad[b0_off + hdr.header_len..b0_end]);
        let start = finalize_compact_block_in_place(&mut bad_descs, 0, &mut frame);
        let new_blk = &frame[start..];
        assert!(parse_and_validate_block_header(new_blk, new_blk.len() as u64, true).is_none());

        let mut same_len_descs = hdr.descs;
        same_len_descs[ColumnKind::Kinds as usize].flags = FLAG_ZSTD_SEG_DICT;
        let mut frame2 = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame2.extend_from_slice(&bad[b0_off + hdr.header_len..b0_end]);
        let start2 = finalize_compact_block_in_place(&mut same_len_descs, 0, &mut frame2);
        let new_blk2 = &frame2[start2..];
        if new_blk2.len() == b0.block_len as usize {
            bad[b0_off..b0_end].copy_from_slice(new_blk2);
            let p = dir.path().join("bad-unknown-flag.eblk");
            fs::write(&p, &bad).unwrap();
            let r = SegmentReader::open(&p, codecs).unwrap();
            assert!(r.read_block(&b0).is_err());
            assert!(r.decode_block_soa(&b0).is_err());
        } else {
            assert!(
                parse_and_validate_block_header(new_blk2, new_blk2.len() as u64, true).is_none()
            );
        }
    }
}

fn rewrite_first_block_page_crc_valid(
    clean: &[u8],
    reader: &SegmentReader,
    blocks: &[BlockMeta],
    force_legacy_meta: bool,
) -> Vec<u8> {
    let mut dir = reader.dir.clone();
    let (filter_off, filter_len) = dir.filter_span;
    let f_start = usize::try_from(filter_off).unwrap();
    let f_end = f_start + filter_len as usize;
    let filter_bytes = clean[f_start..f_end].to_vec();

    let trailer = &clean[clean.len() - TRAILER_BYTES..];
    let old_dir_off =
        usize::try_from(u64::from_be_bytes(trailer[0..8].try_into().unwrap())).unwrap();
    let mut out = clean[..old_dir_off].to_vec();

    let mut new_flags = reader.trailer_flags();
    let raw_page = if force_legacy_meta {
        new_flags &= !TRAILER_FLAG_COLUMNAR_META;
        dir.trailer_flags = new_flags;
        let raw_dicts =
            super::format::encode_dicts(&reader.streams(), reader.kinds(), reader.nodes());
        let dicts_blob = if (new_flags & TRAILER_FLAG_COMPRESSED_META) != 0 {
            compress_section(&raw_dicts, 1)
        } else {
            raw_dicts
        };
        let d_off = u64::try_from(out.len()).unwrap();
        let d_len = u32::try_from(dicts_blob.len()).unwrap();
        let d_crc = crc32c::crc32c(&dicts_blob);
        out.extend_from_slice(&dicts_blob);
        dir.dicts = SectionRef {
            offset: d_off,
            len: d_len,
            crc32c: d_crc,
        };
        encode_block_page(blocks)
    } else if (new_flags & TRAILER_FLAG_COLUMNAR_META) != 0 {
        encode_block_page_columnar(blocks)
    } else {
        encode_block_page(blocks)
    };
    let page_blob = if (new_flags & TRAILER_FLAG_COMPRESSED_META) != 0 {
        compress_section(&raw_page, 1)
    } else {
        raw_page
    };
    let page_off = u64::try_from(out.len()).unwrap();
    let page_len = u32::try_from(page_blob.len()).unwrap();
    let page_crc = crc32c::crc32c(&page_blob);
    out.extend_from_slice(&page_blob);
    dir.pages[0].section = SectionRef {
        offset: page_off,
        len: page_len,
        crc32c: page_crc,
    };

    let dir_blob = encode_directory(&dir, &filter_bytes);
    let dir_off = u64::try_from(out.len()).unwrap();
    let dir_len = u32::try_from(dir_blob.len()).unwrap();
    let dir_crc = crc32c::crc32c(&dir_blob);
    out.extend_from_slice(&dir_blob);

    let tail_len = u32::try_from(out.len() + TRAILER_BYTES).unwrap();
    let mut new_trailer = [0u8; TRAILER_BYTES];
    new_trailer[0..8].copy_from_slice(&dir_off.to_be_bytes());
    new_trailer[8..12].copy_from_slice(&dir_len.to_be_bytes());
    new_trailer[12..16].copy_from_slice(&dir_crc.to_be_bytes());
    new_trailer[16..20].copy_from_slice(&tail_len.to_be_bytes());
    new_trailer[20..24].copy_from_slice(&new_flags.to_be_bytes());
    new_trailer[24..32].copy_from_slice(SEGMENT_MAGIC);
    out.extend_from_slice(&new_trailer);
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn corrupt_block_meta_event_count_and_cuts_total_fail_without_oom() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 32,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    // (a) BlockMeta.event_count = u32::MAX (and 0) with FLAG_UNIT_STRIDE_SEQ, FLAG_CONSTANT_KIND,
    // and FLAG_SPARSE_EMPTY on Times/IngestedTimes/Keys/Origins.
    {
        let seed_path = dir.path().join("oom-seed-a.eblk");
        let events: Vec<StoredEvent> = (1..=4u64)
            .map(|seq| StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: Event {
                    source: InstanceName::try_from("s").unwrap(),
                    kind: Kind::try_from("k").unwrap(),
                    version: 1,
                    stream: Stream::try_from("r").unwrap(),
                    key: None,
                    at: Timestamp::from_millis(10_000),
                    ingested_at: Timestamp::from_millis(10_000),
                    origin: None,
                    parent: None,
                    dedup_key: None,
                    payload: Payload::from(b"hi".as_slice()),
                },
            })
            .collect();
        write_segment(&seed_path, events, &opts).unwrap();
        let clean = fs::read(&seed_path).unwrap();
        let clean_reader = SegmentReader::open(&seed_path, Arc::clone(&codecs)).unwrap();
        let b0 = clean_reader.all_blocks().unwrap()[0];
        let descs = clean_reader.read_block_header(&b0).unwrap();
        assert_ne!(
            descs[ColumnKind::Sequences as usize].flags & FLAG_UNIT_STRIDE_SEQ,
            0
        );
        assert_ne!(
            descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND,
            0
        );
        for col in [
            ColumnKind::Times,
            ColumnKind::IngestedTimes,
            ColumnKind::Keys,
            ColumnKind::Origins,
        ] {
            assert_ne!(descs[col as usize].flags & FLAG_SPARSE_EMPTY, 0);
        }

        for bad_count in [u32::MAX, 0u32] {
            let mut corrupt_meta = b0;
            corrupt_meta.event_count = bad_count;
            if bad_count > 0 {
                corrupt_meta.max_seq = Sequence::new(
                    NonZeroU64::new(b0.min_seq.get() + u64::from(bad_count) - 1).unwrap(),
                );
            }

            // 1. On-disk CRC-valid block index page must reject in read_page_cached without OOM.
            let mutated = rewrite_first_block_page_crc_valid(
                &clean,
                &clean_reader,
                &[corrupt_meta],
                bad_count == 0,
            );
            let p = dir.path().join(format!("corrupt-meta-{bad_count}.eblk"));
            fs::write(&p, &mutated).unwrap();
            let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
            assert!(matches!(r.all_blocks(), Err(SegmentError::Corrupt { .. })));
            assert!(matches!(
                r.block_meta_by_id(0),
                Err(SegmentError::Corrupt { .. })
            ));

            // 2. Direct decode paths (read_block / decode_block_soa / LazyBlock) must also reject
            // via per-column minimum byte checks without allocating O(event_count).
            assert!(matches!(
                clean_reader.read_block(&corrupt_meta),
                Err(SegmentError::Corrupt { .. })
            ));
            assert!(matches!(
                clean_reader.decode_block_soa(&corrupt_meta),
                Err(SegmentError::Corrupt { .. })
            ));
            let lazy = LazyBlock::open(&clean_reader, &corrupt_meta).unwrap();
            let mut out = Vec::new();
            assert!(matches!(
                lazy.decode_selected_rows(&[0], &mut out),
                Err(SegmentError::Corrupt { .. })
            ));
            assert!(matches!(
                LazyBlock::open(&clean_reader, &corrupt_meta)
                    .unwrap()
                    .into_cached_block(),
                Err(SegmentError::Corrupt { .. })
            ));
        }
    }

    // (b) Transposed Cuts with gap + tlen + tail = 3 GiB (CRC-valid) -> Corrupt without OOM.
    {
        let seed_path = dir.path().join("oom-seed-b.eblk");
        let body = "a".repeat(200);
        let events: Vec<StoredEvent> = (1..=12u64)
            .map(|seq| StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: Event {
                    source: InstanceName::try_from("s").unwrap(),
                    kind: Kind::try_from("k").unwrap(),
                    version: 1,
                    stream: Stream::try_from("r").unwrap(),
                    key: None,
                    at: Timestamp::from_millis(20_000),
                    ingested_at: Timestamp::from_millis(20_000),
                    origin: None,
                    parent: None,
                    dedup_key: None,
                    payload: Payload::from(body.as_bytes()),
                },
            })
            .collect();
        write_segment(&seed_path, events, &opts).unwrap();
        let mut bad = fs::read(&seed_path).unwrap();
        let clean_reader = SegmentReader::open(&seed_path, Arc::clone(&codecs)).unwrap();
        let b0 = clean_reader.all_blocks().unwrap()[0];
        let b0_off = usize::try_from(b0.file_offset).unwrap();
        let b0_end = b0_off + b0.block_len as usize;
        let hdr = clean_reader.read_block_header_parsed(&b0).unwrap();
        let c_desc = hdr.descs[ColumnKind::Cuts as usize];
        assert_ne!(c_desc.flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, 0);
        assert_eq!(c_desc.codec, RAW_CODEC);
        let c_start = b0_off + hdr.header_len + c_desc.rel_offset as usize;
        let c_len = c_desc.packed_len as usize;

        let gib = 1u64 << 30;
        let mut huge_cuts = Vec::with_capacity(c_len);
        for _ in 0..3 {
            encode_uvarint(gib, &mut huge_cuts);
            for _ in 1..12 {
                encode_uvarint(0, &mut huge_cuts);
            }
        }
        assert_eq!(huge_cuts.len(), c_len);
        bad[c_start..c_start + c_len].copy_from_slice(&huge_cuts);
        let mut cdescs = hdr.descs;
        let mut frame = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame.extend_from_slice(&bad[b0_off + hdr.header_len..b0_end]);
        let start = finalize_compact_block_in_place(&mut cdescs, 0, &mut frame);
        assert_eq!(frame.len() - start, b0.block_len as usize);
        bad[b0_off..b0_end].copy_from_slice(&frame[start..]);

        let p = dir.path().join("corrupt-transposed-3gib.eblk");
        fs::write(&p, &bad).unwrap();
        let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
        assert!(matches!(
            r.read_block(&b0),
            Err(SegmentError::Corrupt { .. })
        ));
        assert!(matches!(
            r.decode_block_soa(&b0),
            Err(SegmentError::Corrupt { .. })
        ));
        let lazy = LazyBlock::open(&r, &b0).unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            lazy.decode_selected_rows(&[0], &mut out),
            Err(SegmentError::Corrupt { .. })
        ));
    }

    // (c) Legacy Cuts with total = u64::MAX / 2 (CRC-valid) -> Corrupt without OOM.
    {
        let seed_path = dir.path().join("oom-seed-c.eblk");
        let bin_payload = vec![0xFFu8; 200];
        let events: Vec<StoredEvent> = (1..=8u64)
            .map(|seq| StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: Event {
                    source: InstanceName::try_from("s").unwrap(),
                    kind: Kind::try_from("k").unwrap(),
                    version: 1,
                    stream: Stream::try_from("r").unwrap(),
                    key: None,
                    at: Timestamp::from_millis(30_000),
                    ingested_at: Timestamp::from_millis(30_000),
                    origin: None,
                    parent: None,
                    dedup_key: None,
                    payload: Payload::from(bin_payload.as_slice()),
                },
            })
            .collect();
        write_segment(&seed_path, events, &opts).unwrap();
        let mut bad = fs::read(&seed_path).unwrap();
        let clean_reader = SegmentReader::open(&seed_path, Arc::clone(&codecs)).unwrap();
        let b0 = clean_reader.all_blocks().unwrap()[0];
        let b0_off = usize::try_from(b0.file_offset).unwrap();
        let b0_end = b0_off + b0.block_len as usize;
        let hdr = clean_reader.read_block_header_parsed(&b0).unwrap();
        let c_desc = hdr.descs[ColumnKind::Cuts as usize];
        assert_eq!(c_desc.flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED, 0);
        assert_eq!(c_desc.codec, RAW_CODEC);
        let c_start = b0_off + hdr.header_len + c_desc.rel_offset as usize;
        let c_len = c_desc.packed_len as usize;

        let mut huge_legacy = Vec::with_capacity(c_len);
        encode_uvarint(u64::MAX / 2, &mut huge_legacy);
        encode_uvarint(0, &mut huge_legacy);
        for _ in 1..8 {
            encode_uvarint(0, &mut huge_legacy);
            encode_uvarint(0, &mut huge_legacy);
        }
        assert_eq!(huge_legacy.len(), c_len);
        bad[c_start..c_start + c_len].copy_from_slice(&huge_legacy);
        let mut cdescs = hdr.descs;
        let mut frame = vec![0u8; MAX_COMPACT_BLOCK_HEADER_BYTES];
        frame.extend_from_slice(&bad[b0_off + hdr.header_len..b0_end]);
        let start = finalize_compact_block_in_place(&mut cdescs, 0, &mut frame);
        assert_eq!(frame.len() - start, b0.block_len as usize);
        bad[b0_off..b0_end].copy_from_slice(&frame[start..]);

        let p = dir.path().join("corrupt-legacy-max-total.eblk");
        fs::write(&p, &bad).unwrap();
        let r = SegmentReader::open(&p, Arc::clone(&codecs)).unwrap();
        assert!(matches!(
            r.read_block(&b0),
            Err(SegmentError::Corrupt { .. })
        ));
        assert!(matches!(
            r.decode_block_soa(&b0),
            Err(SegmentError::Corrupt { .. })
        ));
        let lazy = LazyBlock::open(&r, &b0).unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            lazy.decode_selected_rows(&[0], &mut out),
            Err(SegmentError::Corrupt { .. })
        ));
    }
}

#[test]
fn blocked_bloom2_fpr_short_circuit_and_legacy_compaction_upgrade() {
    let mut bloom = Bloom4096::default();
    for i in 0..64u64 {
        bloom.insert_bytes_blocked2(format!("present-key-{i:03}").as_bytes());
    }
    for i in 0..64u64 {
        let key = format!("present-key-{i:03}");
        let probe = BlockBloomProbe::for_bytes(key.as_bytes());
        assert!(bloom.matches_probe_blocked2(probe));
        assert!(BlockKeyFilter::Bloom(Box::new(bloom)).may_contain(key.as_bytes(), probe, true));
    }
    let mut false_positives = 0usize;
    for i in 0..10_000u64 {
        let key = format!("absent-key-{i:05}");
        let probe = BlockBloomProbe::for_bytes(key.as_bytes());
        if bloom.matches_probe_blocked2(probe) {
            false_positives += 1;
        }
    }
    assert!(
        false_positives < 200,
        "2-half blocked Bloom4096 FPR too high: {false_positives}/10000"
    );

    // KeyFilterPage adaptive SoA decode + probe_page_mask parity with blocked_bloom2=true.
    let filters = vec![
        BlockKeyFilter::Empty,
        BlockKeyFilter::Bloom(Box::new(bloom)),
        BlockKeyFilter::ShortlexRange {
            min: b"present-key-000".to_vec().into_boxed_slice(),
            max: b"present-key-999".to_vec().into_boxed_slice(),
        },
    ];
    let encoded_page = encode_adaptive_key_filter_page(&filters);
    let page = KeyFilterPage::decode_adaptive(&encoded_page, filters.len(), true).unwrap();
    let hit_probe = BlockBloomProbe::for_bytes(b"present-key-017");
    let mask = page.probe_page_mask(b"present-key-017", hit_probe, 0, filters.len());
    assert_eq!(mask, (1u128 << 1) | (1u128 << 2));
    assert_eq!(page.probe_page_mask(b"present-key-017", hit_probe, 1, 2), 1);
    assert_eq!(page.probe_page_mask(b"present-key-017", hit_probe, 0, 1), 0);

    // Compacting golden v2 (non-bit-6 legacy bloom) must NOT passthrough and must upgrade to bit 6.
    let golden_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden_v2/segment_v2.eblk");
    let codecs = Arc::new(Codecs::default());
    let golden_reader = Arc::new(SegmentReader::open(&golden_path, Arc::clone(&codecs)).unwrap());
    assert!(!golden_reader.has_blocked_bloom2());
    assert!(!golden_reader.has_detached_filter());

    let dir = tempfile::tempdir().unwrap();
    let upgraded_path = dir.path().join("upgraded-bloom2.eblk");
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&golden_reader),
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let (_, stats) = compact_segments_inner(&upgraded_path, &inputs, &opts, 2, fold_dedup_test)
        .unwrap()
        .unwrap();
    assert_eq!(stats.passthrough_blocks, 0);
    assert!(stats.decoded_blocks > 0);

    let upgraded = SegmentReader::open(&upgraded_path, codecs).unwrap();
    assert!(upgraded.has_blocked_bloom2());
    assert!(upgraded.has_detached_filter());
    assert_eq!(upgraded.event_count(), golden_reader.event_count());
}

#[test]
fn segment_filter_v2_budget_streams_and_v1_drop_redundant_blooms() {
    let fts_keys: Vec<u64> = (1..=1_200u64).map(crate::index::splitmix64).collect();
    let sender_keys: Vec<u64> = (1..=600u64)
        .map(|i| crate::index::splitmix64(i ^ 0x55))
        .collect();
    let parent_keys: Vec<u64> = (1..=500u64)
        .map(|i| crate::index::splitmix64(i ^ 0xaa))
        .collect();
    let fts_fuse = Fuse8::build(&fts_keys).unwrap();
    let sender_fuse = Fuse8::build(&sender_keys).unwrap();
    let parent_fuse = Fuse8::build(&parent_keys).unwrap();

    let exact_streams = LabelFilter::Exact(
        vec![
            Stream::try_from("alpha-room").unwrap(),
            Stream::try_from("beta-room").unwrap(),
            Stream::try_from("日本語ルーム").unwrap(),
        ]
        .into_boxed_slice(),
    );
    let filter_v2 = SegmentFilter {
        has_parents: true,
        has_fts: true,
        has_senders: true,
        has_ingested_fine: false,
        has_ingested_coarse: false,
        fts: TermFilter4096::Fuse(fts_fuse.clone()),
        senders: TermFilter2048::Fuse(sender_fuse.clone()),
        parents: TermFilter2048::Fuse(parent_fuse.clone()),
        ingested_bloom: None,
        kinds: LabelFilter::Exact(vec![Kind::try_from("post").unwrap()].into_boxed_slice()),
        sources: LabelFilter::Exact(
            vec![InstanceName::try_from("src-1").unwrap()].into_boxed_slice(),
        ),
        streams: exact_streams,
        has_short_text: true,
        ascii_chars: [0x1234_5678, 0x9abc_def0],
        key_range: SegmentKeyRange::ShortlexRange {
            min: b"k-01".to_vec().into_boxed_slice(),
            max: b"k-99".to_vec().into_boxed_slice(),
        },
    };
    let encoded = filter_v2.encode();
    assert_eq!(encoded[0], SEGMENT_FILTER_V2_TAG);
    // Dropping 1,024 B of redundant blooms makes v2 strictly smaller than v1 even with streams!
    let v1_min_len = 1
        + Bloom4096::BYTE_LEN
        + 256 * 2
        + fts_fuse.encoded_len()
        + sender_fuse.encoded_len()
        + parent_fuse.encoded_len();
    assert!(encoded.len() < v1_min_len);

    let decoded = SegmentFilter::decode(&encoded).unwrap();
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(decoded.key_range, filter_v2.key_range);
    assert_eq!(decoded.ascii_chars, filter_v2.ascii_chars);
    assert!(
        decoded
            .streams
            .might_contain(&Stream::try_from("alpha-room").unwrap())
    );
    assert!(
        decoded
            .streams
            .might_contain(&Stream::try_from("日本語ルーム").unwrap())
    );
    assert!(
        !decoded
            .streams
            .might_contain(&Stream::try_from("gamma-room").unwrap())
    );

    // Verify decoding a legacy v1 blob carrying BOTH inline blooms and Fuse8 drops redundant blooms.
    let mut legacy_v1 = Vec::new();
    let v1_flags = (1 << 0) | (1 << 1) | (1 << 2) | FLAG_FUSE8_EXT;
    legacy_v1.push(v1_flags);
    legacy_v1.extend_from_slice(&[0xffu8; Bloom4096::BYTE_LEN]);
    legacy_v1.extend_from_slice(&[0xffu8; 256]);
    legacy_v1.extend_from_slice(&[0xffu8; 256]);
    legacy_v1.push((1 << 0) | (1 << 1) | (1 << 2));
    fts_fuse.encode_into(&mut legacy_v1);
    sender_fuse.encode_into(&mut legacy_v1);
    parent_fuse.encode_into(&mut legacy_v1);
    let dec_v1 = SegmentFilter::decode(&legacy_v1).unwrap();
    assert!(matches!(dec_v1.fts, TermFilter4096::Fuse(_)));
    assert!(matches!(dec_v1.senders, TermFilter2048::Fuse(_)));
    assert!(matches!(dec_v1.parents, TermFilter2048::Fuse(_)));
    assert!(matches!(dec_v1.streams, LabelFilter::Unknown));
}

#[test]
fn hot_tail_layout_detached_filter_and_zero_io_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let seg_path = dir.path().join("hot-tail-medium.eblk");
    let codecs = Arc::new(Codecs::default());
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(SenderTextShape)];
    let parent_origin = Origin {
        node: NodeId::from_public_key(b"hot-tail-parent"),
        sequence: Sequence::FIRST,
    };
    let events: Vec<StoredEvent> = (0..1_200u64)
        .map(|i| {
            let stream = format!("room-{:02}", i % 8);
            let body = format!(
                "s={}|t=hottailtoken{i:04} sharedphrase payload_body_{:04}",
                100 + (i % 7),
                i * 3
            );
            make_stored(
                i + 1,
                EventSpec {
                    source: "src-hottail",
                    stream: &stream,
                    kind: "post",
                    key: Some(&format!("k-{i:04}")),
                    at_ms: 1_700_000_000_000 + i64::try_from(i * 100).unwrap(),
                    node_tag: b"hot-tail-node",
                    origin_seq: i + 1,
                    parent: (i % 5 == 0).then_some(parent_origin),
                    body: &body,
                },
            )
        })
        .collect();
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    let summary = write_segment(&seg_path, events, &opts).unwrap();
    let clean = fs::read(&seg_path).unwrap();
    let reader = SegmentReader::open(&seg_path, Arc::clone(&codecs)).unwrap();
    assert!(reader.has_detached_filter());
    assert!(reader.has_blocked_bloom2());
    assert_ne!(reader.trailer_flags() & TRAILER_FLAG_DETACHED_FILTER, 0);
    assert_ne!(reader.trailer_flags() & TRAILER_FLAG_BLOCKED_BLOOM2, 0);
    assert!(reader.has_hot_index_dirs_loaded());

    // Verify exact hot-tail on-disk ordering:
    // blocks < bodies < key_filters < block_pages < detached filter_blob < hot_index_dirs <= dicts < dir < trailer
    let d = &reader.dir;
    let trailer = &clean[clean.len() - TRAILER_BYTES..];
    let dir_off = u64::from_be_bytes(trailer[0..8].try_into().unwrap());
    let tail_len = u32::from_be_bytes(trailer[16..20].try_into().unwrap());
    assert!(u64::from(tail_len) <= TAIL_READ_BYTES);
    assert!(d.fts.offset < d.pages[0].key_filters.offset);
    assert!(d.pages[0].key_filters.offset < d.pages[0].section.offset);
    let last_bp_end =
        d.pages.last().unwrap().section.offset + u64::from(d.pages.last().unwrap().section.len);
    assert!(last_bp_end <= d.filter_span.0);
    assert!(d.filter_span.0 + u64::from(d.filter_span.1) <= d.index_dirs.offset);
    assert!(d.index_dirs.offset + u64::from(d.index_dirs.len) <= d.dicts.offset);
    assert!(d.dicts.offset + u64::from(d.dicts.len) <= dir_off);

    // Filter loads lazily and matches summary.filter identically.
    assert_eq!(reader.filter().unwrap().encode(), summary.filter_blob);

    // Bitflip in detached FilterBlob: open() succeeds (filter is cold!), filter() returns Corrupt!
    let mut bad_filter = clean.clone();
    bad_filter[usize::try_from(d.filter_span.0).unwrap()] ^= 0x5a;
    let bad_filter_path = dir.path().join("hot-tail-bad-filter.eblk");
    fs::write(&bad_filter_path, &bad_filter).unwrap();
    let bad_filter_reader = SegmentReader::open(&bad_filter_path, Arc::clone(&codecs)).unwrap();
    assert!(matches!(
        bad_filter_reader.filter(),
        Err(SegmentError::Corrupt { .. })
    ));

    // Bitflip in hot_index_dirs: open() detects CRC mismatch and returns Corrupt!
    let mut bad_idx = clean;
    bad_idx[usize::try_from(d.index_dirs.offset).unwrap()] ^= 0x5a;
    let bad_idx_path = dir.path().join("hot-tail-bad-idx.eblk");
    fs::write(&bad_idx_path, &bad_idx).unwrap();
    assert!(matches!(
        SegmentReader::open(&bad_idx_path, codecs),
        Err(SegmentError::Corrupt { .. })
    ));
}

#[test]
fn galloping_row_for_offset_matches_partition_point() {
    let mut offsets = vec![0u32];
    let mut acc = 0u32;
    for i in 0..512u32 {
        acc += match i % 7 {
            0 => 0,
            1 => 1,
            2 => 5,
            3 => 37,
            _ => 13,
        };
        offsets.push(acc);
    }
    let total = acc as usize;
    let mut hint_lo = 0usize;
    for off in (0..total).step_by(3) {
        let got = CachedBlock::row_for_offset(&offsets, hint_lo, 512, off);
        let want = offsets[hint_lo..=512]
            .partition_point(|&start| (start as usize) <= off)
            .saturating_sub(1)
            + hint_lo;
        assert_eq!(got, want, "mismatch at off={off}, hint_lo={hint_lo}");
        hint_lo = got;
    }
    for &(lo, hi, off) in &[
        (0usize, 512usize, 0usize),
        (0, 512, total.saturating_sub(1)),
        (100, 512, offsets[100] as usize),
        (100, 512, offsets[101] as usize),
        (100, 512, offsets[450] as usize),
        (511, 512, offsets[511] as usize),
    ] {
        let got = CachedBlock::row_for_offset(&offsets, lo, hi, off);
        let want = offsets[lo..=hi]
            .partition_point(|&start| (start as usize) <= off)
            .saturating_sub(1)
            + lo;
        assert_eq!(got, want, "edge mismatch lo={lo} hi={hi} off={off}");
    }
}

struct PrefixTrackingCodec {
    full_decodes: Arc<std::sync::atomic::AtomicUsize>,
    prefix_decodes: Arc<std::sync::atomic::AtomicUsize>,
    last_prefix: Arc<std::sync::atomic::AtomicUsize>,
    last_raw: Arc<std::sync::atomic::AtomicUsize>,
}

impl kernel::Codec for PrefixTrackingCodec {
    fn id(&self) -> CodecId {
        CodecId(43)
    }

    fn name(&self) -> &'static str {
        "prefix-track"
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
        self.last_prefix
            .store(want, std::sync::atomic::Ordering::SeqCst);
        self.last_raw
            .store(raw_size, std::sync::atomic::Ordering::SeqCst);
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
fn lazy_block_prefix_decode_crc_and_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let full_decodes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prefix_decodes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let last_prefix = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let last_raw = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut codecs = Codecs::default();
    codecs
        .add(PrefixTrackingCodec {
            full_decodes: Arc::clone(&full_decodes),
            prefix_decodes: Arc::clone(&prefix_decodes),
            last_prefix: Arc::clone(&last_prefix),
            last_raw: Arc::clone(&last_raw),
        })
        .unwrap();
    let codecs = Arc::new(codecs);
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(SenderTextShape)];

    let mut events = Vec::with_capacity(128);
    for i in 0..128usize {
        events.push(make_stored(
            u64::try_from(i + 1).unwrap(),
            EventSpec {
                source: "src",
                stream: "room",
                kind: "post",
                key: Some(&format!("k-{i:03}")),
                at_ms: 10_000 + i64::try_from(i * 10).unwrap(),
                node_tag: b"prefix-node",
                origin_seq: u64::try_from(i + 1).unwrap(),
                parent: None,
                body: &format!(
                    "s={}|t=prefix row {i:03} repeated padding words for compression check ",
                    i % 7
                ),
            },
        ));
    }
    let path = dir.path().join("prefix-decode.eblk");
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: Some("prefix-track"),
        fast_text_codec: false,
        zstd_level: 3,
        shapes: &shapes,
        block_events: 128,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, events, &opts).unwrap();

    let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
    let meta = reader.all_blocks().unwrap()[0];
    let expected = reader.read_block(&meta).unwrap();

    full_decodes.store(0, std::sync::atomic::Ordering::SeqCst);
    prefix_decodes.store(0, std::sync::atomic::Ordering::SeqCst);

    // 1. decode_row_range(0, 4) uses prefix decode and leaves Text/Rest unmarked in loaded_mask.
    let mut lazy = LazyBlock::open(&reader, &meta).unwrap();
    let mut range_out = Vec::new();
    lazy.decode_row_range(0, 4, &mut range_out).unwrap();
    assert_eq!(range_out, expected[0..4]);
    assert_eq!(full_decodes.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(prefix_decodes.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        last_prefix.load(std::sync::atomic::Ordering::SeqCst)
            < last_raw.load(std::sync::atomic::Ordering::SeqCst)
    );
    assert!(!lazy.is_col_loaded(ColumnKind::Text));
    assert!(!lazy.is_col_loaded(ColumnKind::Rest));

    // 2. Subsequent into_cached_block() on the SAME LazyBlock must decode the FULL columns!
    let cached = lazy.into_cached_block().unwrap();
    assert_eq!(full_decodes.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(cached.len(), expected.len());
    for (row, want) in expected.iter().enumerate() {
        assert_eq!(cached.materialize_row(row).unwrap(), *want);
    }

    // 3. decode_selected_rows(&[1, 3]) uses prefix decode only.
    let mut selected_out = Vec::new();
    LazyBlock::open(&reader, &meta)
        .unwrap()
        .decode_selected_rows(&[1, 3], &mut selected_out)
        .unwrap();
    assert_eq!(selected_out, vec![expected[1].clone(), expected[3].clone()]);
    assert_eq!(full_decodes.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(prefix_decodes.load(std::sync::atomic::Ordering::SeqCst), 2);

    // 4. Bitflip at the very END of packed Text MUST still fail full ColumnDesc::crc32c even when
    // requesting only rows 0..2!
    let hdr = reader.read_block_header_parsed(&meta).unwrap();
    let text_desc = hdr.descs[ColumnKind::Text as usize];
    let corrupt_path = dir.path().join("prefix-decode-corrupt.eblk");
    let mut raw = fs::read(&path).unwrap();
    let last_byte = usize::try_from(
        meta.file_offset
            + hdr.header_len as u64
            + u64::from(text_desc.rel_offset)
            + u64::from(text_desc.packed_len)
            - 1,
    )
    .unwrap();
    raw[last_byte] ^= 0xff;
    fs::write(&corrupt_path, &raw).unwrap();
    let bad_reader = SegmentReader::open(&corrupt_path, codecs).unwrap();
    let bad_meta = bad_reader.all_blocks().unwrap()[0];
    let mut bad_out = Vec::new();
    let err = LazyBlock::open_with_hint(&bad_reader, &bad_meta, BlockReadHint::MetadataPrefix)
        .and_then(|mut l| l.decode_row_range(0, 2, &mut bad_out));
    assert!(matches!(err, Err(SegmentError::Corrupt { .. })));
}

#[test]
#[allow(clippy::too_many_lines)]
fn self_funding_multigranularity_budget_and_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes,
        block_events: 256,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    // Build 20 blocks (5,120 rows, row_bits = 8 -> 16 rows/mini-group) for Segment A.
    let mut events_a = Vec::with_capacity(20 * 256);
    let mut seq = 1u64;
    for blk in 0..20usize {
        for row in 0..256usize {
            let mut body = format!(
                "s=1|t=universalalpha commonphrase onlyinsega block{blk:02} filler text line {row:03}"
            );
            // Rare ASCII bigram "qx" in exactly 1 row of block 3.
            if blk == 3 && row == 5 {
                body.push_str(" qx");
            }
            // Tier 1 promoted Row candidate: 10 rows per block across blocks 0..10 = 100 rows
            // (DF = 50% < 65%, 65 <= 100 <= 256).
            if blk < 10 && row < 10 {
                body.push_str(" promorowterm");
            }
            // Tier 2 MiniGroup16 candidate: 70 rows (rows 0..70 => 5 mini-groups < 8) in blocks 0..4.
            if blk < 4 && row < 70 {
                body.push_str(" mgclustered");
            }
            events_a.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: "s-a",
                    kind: "post",
                    key: None,
                    at_ms: 1_000_000 + i64::try_from(seq * 10).unwrap(),
                    node_tag: b"multigran-a",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }
    let path_a = dir.path().join("multigran-a.eblk");
    write_segment_from_arc_slice(&path_a, Arc::from(events_a), &opts, 4).unwrap();
    let reader_a = Arc::new(SegmentReader::open(&path_a, Arc::clone(&codecs)).unwrap());
    assert_eq!(reader_a.block_count(), 20);
    let fts_dir = reader_a
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();

    let lookup_term = |reader: &SegmentReader, term: u64| {
        let dir = reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        let key = fts_posting_key(term, reader.has_canonical_posting_keys());
        let p_idx = dir.find_page(key).unwrap();
        let page = reader
            .read_posting_page(PostingSectionKind::Fts, dir.pages[p_idx])
            .unwrap();
        let entry = page.lookup_entry(key).unwrap();
        let ids: Vec<u32> = DeltaIds::new(page.slice(entry)).collect();
        (entry.granularity, entry.byte_len(), ids)
    };

    // 1. Universal term has 0 payload bytes and stays in Filter/Fuse8.
    let univ_term = crate::index::query_trigrams("universalalpha")[0];
    let (u_gran, u_len, u_ids) = lookup_term(&reader_a, univ_term);
    assert_eq!(u_gran, PostingGranularity::Universal);
    assert_eq!(u_len, 0);
    assert!(u_ids.is_empty());

    // 2. Rare ASCII bigram "qx" is Row-level with exact doc_id = (3 << 8) | 5.
    let qx_term = crate::index::pack_bigram('q', 'x');
    let (qx_gran, _, qx_ids) = lookup_term(&reader_a, qx_term);
    assert_eq!(qx_gran, PostingGranularity::Row);
    assert_eq!(qx_ids, vec![(3 << 8) | 5]);

    // 3. Promoted Row term (100 rows across 20 blocks) is Row-level.
    let promo_term = crate::index::query_trigrams("promorowterm")[0];
    let (p_gran, _, p_ids) = lookup_term(&reader_a, promo_term);
    assert_eq!(p_gran, PostingGranularity::Row);
    assert_eq!(p_ids.len(), 100);

    // 4. Clustered heavy term (70 rows in rows 0..70 across blocks 0..4 => 5 mini-groups/block)
    // is MiniGroup16 with 20 total mini-group IDs.
    let mg_term = crate::index::query_trigrams("mgclustered")[0];
    let (mg_gran, _, mg_ids) = lookup_term(&reader_a, mg_term);
    assert_eq!(mg_gran, PostingGranularity::MiniGroup16);
    assert_eq!(mg_ids.len(), 20);

    // 5. Self-funding net raw payload bytes <= baseline (where Universal & promoted terms are Block).
    let mut actual_raw_bytes = 0usize;
    let mut baseline_raw_bytes = 0usize;
    let all_20_block_bytes =
        crate::postings::delta_uvarint_byte_len(&(0..20u32).collect::<Vec<_>>());
    for &page_meta in &fts_dir.pages {
        let page = reader_a
            .read_posting_page(PostingSectionKind::Fts, page_meta)
            .unwrap();
        for idx in 0..page.len() {
            let entry = page.entry(idx).unwrap();
            actual_raw_bytes += entry.bytes.len();
            match entry.granularity {
                PostingGranularity::Universal => {
                    baseline_raw_bytes += all_20_block_bytes;
                }
                PostingGranularity::Row => {
                    let ids: Vec<u32> = DeltaIds::new(entry.bytes).collect();
                    if ids.len() <= super::format::FTS_ROW_LEVEL_MAX {
                        baseline_raw_bytes += entry.bytes.len();
                    } else {
                        let mut bids: Vec<u32> = ids.iter().map(|&d| d >> 8).collect();
                        bids.dedup();
                        baseline_raw_bytes += crate::postings::delta_uvarint_byte_len(&bids);
                    }
                }
                PostingGranularity::MiniGroup16 => {
                    let mut bids: Vec<u32> = DeltaIds::new(entry.bytes).map(|m| m >> 4).collect();
                    bids.dedup();
                    baseline_raw_bytes += crate::postings::delta_uvarint_byte_len(&bids);
                }
                PostingGranularity::Block => {
                    baseline_raw_bytes += entry.bytes.len();
                }
            }
        }
    }
    assert!(
        actual_raw_bytes <= baseline_raw_bytes,
        "multigranularity budget must be strictly self-funding: actual={actual_raw_bytes} > baseline={baseline_raw_bytes}"
    );

    // 6. Compaction with a second 20-block segment (on stream "s-b" so passthrough is 100%):
    //    - "universalalpha" stays Universal (40/40 = 100% >= 65%)
    //    - "onlyinsega" drops from 100% to 50% (< 65%) -> expands via pt_new_bids into exact Block!
    //    - "qx" rare bigram remains exact Row!
    let mut events_b = Vec::with_capacity(20 * 256);
    for blk in 0..20usize {
        for row in 0..256usize {
            let body = format!(
                "s=2|t=universalalpha commonphrase onlyinsegb otherblock{blk:02} line {row:03}"
            );
            events_b.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: "s-b",
                    kind: "post",
                    key: None,
                    at_ms: 2_000_000 + i64::try_from(seq * 10).unwrap(),
                    node_tag: b"multigran-b",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }
    let path_b = dir.path().join("multigran-b.eblk");
    write_segment_from_arc_slice(&path_b, Arc::from(events_b), &opts, 4).unwrap();
    let reader_b = Arc::new(SegmentReader::open(&path_b, Arc::clone(&codecs)).unwrap());

    let compact_path = dir.path().join("multigran-compacted.eblk");
    let inputs: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&reader_a),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&reader_b),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);
    let (_, stats) = compact_segments_inner(&compact_path, &inputs, &opts, 4, |v| v)
        .unwrap()
        .unwrap();
    assert_eq!(stats.passthrough_blocks, 40);
    assert_eq!(stats.decoded_blocks, 0);

    let reader_c = SegmentReader::open(&compact_path, codecs).unwrap();
    assert_eq!(reader_c.block_count(), 40);

    let (cu_gran, cu_len, _) = lookup_term(&reader_c, univ_term);
    assert_eq!(cu_gran, PostingGranularity::Universal);
    assert_eq!(cu_len, 0);

    let only_a_term = crate::index::query_trigrams("onlyinsega")[0];
    let (oa_gran, _, oa_ids) = lookup_term(&reader_c, only_a_term);
    assert_eq!(oa_gran, PostingGranularity::Block);
    assert_eq!(oa_ids, (0..20u32).collect::<Vec<_>>());

    let (cqx_gran, _, cqx_ids) = lookup_term(&reader_c, qx_term);
    assert_eq!(cqx_gran, PostingGranularity::Row);
    assert_eq!(cqx_ids, vec![(3 << 8) | 5]);

    let (cmg_gran, _, cmg_ids) = lookup_term(&reader_c, mg_term);
    assert!(matches!(
        cmg_gran,
        PostingGranularity::MiniGroup16 | PostingGranularity::Block
    ));
    let mut compacted_mg_blocks: Vec<u32> = if cmg_gran == PostingGranularity::MiniGroup16 {
        cmg_ids.iter().map(|&m| m >> 4).collect()
    } else {
        cmg_ids
    };
    compacted_mg_blocks.dedup();
    assert_eq!(compacted_mg_blocks, vec![0, 1, 2, 3]);
}

fn build_rolling_trigram_fuse8_test_events(parent_node: NodeId) -> Vec<StoredEvent> {
    let mut events = Vec::with_capacity(16 * 256);
    let mut seq = 1u64;
    for blk in 0..16usize {
        for row in 0..256usize {
            let heavy = if blk == 0 && (row < 64 || row == 160) {
                " cross64mg"
            } else {
                ""
            };
            let scripts = if blk == 1 && row == 7 {
                " Привет 你好世界 \u{212a}elvin \u{0130}stanbul"
            } else {
                ""
            };
            let sender_id = i64::try_from((blk * 256 + row) % 600).unwrap();
            let parent = Some(Origin {
                node: parent_node,
                sequence: Sequence::new(
                    NonZeroU64::new(1 + ((blk * 256 + row) as u64 % 600)).unwrap(),
                ),
            });
            let body = format!(
                "s={sender_id}|t=universalword u{:04x} b{blk:02} r{row:03}{heavy}{scripts}",
                blk * 256 + row
            );
            events.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: "rolling-stream",
                    kind: "post",
                    key: None,
                    at_ms: 5_000_000 + i64::try_from(seq * 10).unwrap(),
                    node_tag: b"rolling-node",
                    origin_seq: seq,
                    parent,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }
    events
}

#[test]
fn rolling_dense_multigran_crossing_64_and_parallel_fuse8() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes,
        block_events: 256,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    let parent_node = NodeId::from_public_key(b"fuse8-parent-node");
    let events = build_rolling_trigram_fuse8_test_events(parent_node);
    let path = dir.path().join("rolling-fuse8.eblk");
    let summary = write_segment_from_arc_slice(&path, Arc::from(events), &opts, 4).unwrap();

    let fts_fuse = summary.filter.fts.as_fuse().expect("expected FTS Fuse8");
    let sender_fuse = summary
        .filter
        .senders
        .as_fuse()
        .expect("expected Sender Fuse8");
    let parent_fuse = summary
        .filter
        .parents
        .as_fuse()
        .expect("expected Parent Fuse8");

    let reader = SegmentReader::open(&path, codecs).unwrap();
    let lookup_fts = |term: u64| {
        let dir = reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        let key = fts_posting_key(term, reader.has_canonical_posting_keys());
        let p_idx = dir.find_page(key).unwrap();
        let page = reader
            .read_posting_page(PostingSectionKind::Fts, dir.pages[p_idx])
            .unwrap();
        let entry = page.lookup_entry(key).unwrap();
        let ids: Vec<u32> = DeltaIds::new(page.slice(entry)).collect();
        (entry.granularity, ids)
    };

    for &term in crate::index::QueryTerms::from_needle("cross64mg").as_slice() {
        assert!(fts_fuse.might_contain(term));
        let (gran, ids) = lookup_fts(term);
        assert_eq!(gran, PostingGranularity::MiniGroup16);
        assert_eq!(ids, vec![0, 1, 2, 3, 10]);
    }
    for needle in ["привет", "你好世", "kelvin", "i\u{0307}stanbul"] {
        for &term in crate::index::QueryTerms::from_needle(needle).as_slice() {
            assert!(fts_fuse.might_contain(term), "missing term for {needle:?}");
            assert!(!lookup_fts(term).1.is_empty(), "empty list for {needle:?}");
        }
    }
    let k_uni = crate::index::pack_unigram('k');
    assert!(fts_fuse.might_contain(k_uni));
    assert_eq!(lookup_fts(k_uni), (PostingGranularity::Block, vec![1]));

    let w_uni = crate::index::pack_unigram('w');
    assert!(fts_fuse.might_contain(w_uni));
    assert_eq!(lookup_fts(w_uni).0, PostingGranularity::Universal);

    for sid in 0..600i64 {
        assert!(sender_fuse.might_contain(crate::index::hash_i64_u64(sid)));
    }
    for pseq in 1..=600u64 {
        let p = Origin {
            node: parent_node,
            sequence: Sequence::new(NonZeroU64::new(pseq).unwrap()),
        };
        assert!(parent_fuse.might_contain(crate::index::hash_origin(p)));
    }
}

fn mk_passthrough_opts(
    codecs: &Arc<Codecs>,
    shapes: &Arc<[Arc<dyn Shape>]>,
    block_events: usize,
) -> Arc<OwnedWriteOptions> {
    Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::clone(shapes),
        block_events,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    })
}

fn build_span_test_events(
    stream: &str,
    count: usize,
    start_at: i64,
    start_seq: u64,
    tag: &str,
    shared_key: Option<(&str, &str)>,
) -> Vec<StoredEvent> {
    let parent_node = NodeId::from_public_key(b"span-parent");
    let mut events = Vec::with_capacity(count);
    for i in 0..count {
        let seq = start_seq + u64::try_from(i).unwrap();
        let at_ms = start_at + i64::try_from(i * 10).unwrap();
        let (key_str, kind) = if i == count / 2
            && let Some((sk, skind)) = shared_key
        {
            (sk.to_owned(), skind)
        } else {
            (format!("{tag}-k-{i}"), "post")
        };
        let body = format!("s={}|t=span_{tag}_row_{i} common_token", 100 + (i % 7));
        let parent = (i == 0).then(|| Origin {
            node: parent_node,
            sequence: Sequence::new(NonZeroU64::new(seq.max(1)).unwrap()),
        });
        events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: mk_event(EventSpec {
                source: "src",
                stream,
                kind,
                key: Some(&key_str),
                at_ms,
                node_tag: b"span-node",
                origin_seq: seq,
                parent,
                body: &body,
            }),
        });
    }
    events
}

fn build_doc_id_to_seq_map(
    reader: &SegmentReader,
) -> (Vec<StoredEvent>, HashMap<u32, Sequence>, Vec<Vec<Sequence>>) {
    let row_bits = reader.row_bits();
    let mut all_events = Vec::new();
    let mut doc_to_seq = HashMap::new();
    let mut block_seqs = Vec::new();
    for meta in reader.all_blocks().unwrap() {
        let evs = reader.read_block(&meta).unwrap();
        let mut bseqs = Vec::with_capacity(evs.len());
        for (row, ev) in evs.iter().enumerate() {
            let doc_id = (meta.block_id << row_bits) | u32::try_from(row).unwrap();
            doc_to_seq.insert(doc_id, ev.sequence);
            bseqs.push(ev.sequence);
        }
        block_seqs.push(bseqs);
        all_events.extend(evs);
    }
    (all_events, doc_to_seq, block_seqs)
}

fn posting_row_seqs(
    reader: &SegmentReader,
    kind: PostingSectionKind,
    doc_to_seq: &HashMap<u32, Sequence>,
) -> Vec<(u64, Vec<Sequence>)> {
    all_posting_entries_with_granularity(reader, kind)
        .into_iter()
        .map(|(k, g, ids)| {
            assert_eq!(g, PostingGranularity::Row);
            let mut seqs: Vec<Sequence> = ids.into_iter().map(|d| doc_to_seq[&d]).collect();
            seqs.sort_unstable();
            (k, seqs)
        })
        .collect()
}

fn assert_logical_segment_equivalence(
    label: &str,
    rpt: &SegmentReader,
    rdec: &SegmentReader,
    check_keys: &[(&str, &str)],
) {
    assert_eq!(rpt.streams(), rdec.streams(), "{label}: streams mismatch");
    assert_eq!(
        rpt.block_count(),
        rdec.block_count(),
        "{label}: block_count mismatch"
    );
    let (evs_pt, doc_pt, block_seqs_pt) = build_doc_id_to_seq_map(rpt);
    let (evs_dec, doc_dec, _) = build_doc_id_to_seq_map(rdec);
    assert_eq!(evs_pt, evs_dec, "{label}: decoded events mismatch");

    // Ingested index: exact (ingested_at, event_sequence) multiset in sorted timestamp order.
    let ing_pt: Vec<(i64, Sequence)> = all_ingested_entries(rpt)
        .into_iter()
        .map(|(ts, doc)| (ts, doc_pt[&doc]))
        .collect();
    let ing_dec: Vec<(i64, Sequence)> = all_ingested_entries(rdec)
        .into_iter()
        .map(|(ts, doc)| (ts, doc_dec[&doc]))
        .collect();
    let mut ing_pt_norm = ing_pt;
    let mut ing_dec_norm = ing_dec;
    ing_pt_norm.sort_unstable();
    ing_dec_norm.sort_unstable();
    assert_eq!(ing_pt_norm, ing_dec_norm, "{label}: ingested mismatch");

    // Row-level Senders and Parents resolve to identical event sequences for every key.
    for kind in [PostingSectionKind::Senders, PostingSectionKind::Parents] {
        assert_eq!(
            posting_row_seqs(rpt, kind, &doc_pt),
            posting_row_seqs(rdec, kind, &doc_dec),
            "{label}: {kind:?} posting mismatch"
        );
    }

    // FTS and SeqMap have identical key sets and zero false negatives on candidate events.
    for kind in [PostingSectionKind::Fts, PostingSectionKind::SeqMap] {
        let e_pt = all_posting_entries_with_granularity(rpt, kind);
        let e_dec = all_posting_entries_with_granularity(rdec, kind);
        assert_eq!(
            e_pt.len(),
            e_dec.len(),
            "{label}: {kind:?} key count mismatch"
        );
        let row_bits = rpt.row_bits();
        for ((k1, g1, ids1), (k2, g2, ids2)) in e_pt.iter().zip(e_dec.iter()) {
            assert_eq!(k1, k2, "{label}: {kind:?} key mismatch");
            if *g1 == PostingGranularity::Row && *g2 == PostingGranularity::Row {
                let mut s1: Vec<Sequence> = ids1.iter().map(|d| doc_pt[d]).collect();
                let mut s2: Vec<Sequence> = ids2.iter().map(|d| doc_dec[d]).collect();
                s1.sort_unstable();
                s2.sort_unstable();
                assert_eq!(s1, s2, "{label}: {kind:?} row seqs mismatch for key {k1}");
            } else {
                let blocks1 = posting_entry_blocks(*g1, ids1, row_bits, rpt.block_count());
                let cand1: std::collections::HashSet<Sequence> = blocks1
                    .into_iter()
                    .flat_map(|b| block_seqs_pt[b as usize].iter().copied())
                    .collect();
                if *g2 == PostingGranularity::Row {
                    for d in ids2 {
                        assert!(
                            cand1.contains(&doc_dec[d]),
                            "{label}: {kind:?} missing candidate event for key {k1}"
                        );
                    }
                } else {
                    assert!(
                        !cand1.is_empty(),
                        "{label}: {kind:?} empty candidate set for key {k1}"
                    );
                }
            }
        }
    }

    for &(stream_name, key_name) in check_keys {
        let sid = StreamId {
            source: InstanceName::try_from("src").unwrap(),
            stream: Stream::try_from(stream_name).unwrap(),
        };
        let key = Key::try_from(key_name).unwrap();
        assert_eq!(
            rpt.overlay_for(&sid, &key).unwrap(),
            rdec.overlay_for(&sid, &key).unwrap(),
            "{label}: overlay mismatch for {stream_name}/{key_name}"
        );
    }
}

fn assert_compaction_matches_full_decode(
    dir: &Path,
    label: &str,
    readers: &[Arc<SegmentReader>],
    modes: &[PassthroughMode],
    opts: &Arc<OwnedWriteOptions>,
    codecs: &Arc<Codecs>,
    check_keys: &[(&str, &str)],
) -> (SegmentSummary, CompactionStats) {
    let inputs_pt: Arc<[CompactInput]> = readers
        .iter()
        .zip(modes.iter())
        .map(|(r, &mode)| CompactInput {
            reader: Arc::clone(r),
            stream_indices: None,
            passthrough: mode,
            time_epoch_filter: None,
        })
        .collect::<Vec<_>>()
        .into();
    let inputs_dec: Arc<[CompactInput]> = readers
        .iter()
        .map(|r| CompactInput {
            reader: Arc::clone(r),
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        })
        .collect::<Vec<_>>()
        .into();

    let out_pt = dir.join(format!("{label}_pt.eblk"));
    let out_dec = dir.join(format!("{label}_dec.eblk"));
    let (sum_pt, stats_pt) = compact_segments_inner(&out_pt, &inputs_pt, opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    let (sum_dec, stats_dec) =
        compact_segments_inner(&out_dec, &inputs_dec, opts, 4, fold_dedup_test)
            .unwrap()
            .unwrap();

    assert_eq!(stats_dec.passthrough_blocks, 0);
    assert_eq!(
        sum_pt.block_count, sum_dec.block_count,
        "{label}: zero extra blocks violated"
    );
    assert_eq!(sum_pt.event_count, sum_dec.event_count);

    let rpt = SegmentReader::open(&out_pt, Arc::clone(codecs)).unwrap();
    let rdec = SegmentReader::open(&out_dec, Arc::clone(codecs)).unwrap();
    assert_logical_segment_equivalence(label, &rpt, &rdec, check_keys);
    (sum_pt, stats_pt)
}

#[test]
fn non_contiguous_passthrough_interior_partial_and_multiway_merges_match_full_decode() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = mk_passthrough_opts(&codecs, &shapes, 16);

    let write_seg = |name: &str, evs: Vec<StoredEvent>| -> Arc<SegmentReader> {
        let p = dir.path().join(name);
        write_segment_from_arc_slice(&p, Arc::from(evs), &opts, 2).unwrap();
        Arc::new(SegmentReader::open(&p, Arc::clone(&codecs)).unwrap())
    };
    let build_way =
        |prefix: &str, stream: &str, key: &str, counts: &[usize]| -> Vec<Arc<SegmentReader>> {
            counts
                .iter()
                .enumerate()
                .map(|(i, &cnt)| {
                    let kind = if i + 1 == counts.len() {
                        "post.deleted"
                    } else {
                        "post"
                    };
                    let evs = build_span_test_events(
                        stream,
                        cnt,
                        1_000 + i64::try_from(i * 10_000).unwrap(),
                        1 + u64::try_from(i * 100).unwrap(),
                        &format!("{prefix}_{i}"),
                        Some((key, kind)),
                    );
                    write_seg(&format!("{prefix}_{i}.eblk"), evs)
                })
                .collect()
        };

    // Case 1: Interior partial with r1 + r2 > block_cap (10 + 12 = 22 > 16) -> 100% passthrough.
    let ip = build_way("ip", "s_ip", "shared_ip", &[42, 44]);
    let (sum_ip, stats_ip) = assert_compaction_matches_full_decode(
        dir.path(),
        "interior_partial",
        &ip,
        &[PassthroughMode::Full; 2],
        &opts,
        &codecs,
        &[("s_ip", "shared_ip")],
    );
    assert_eq!(stats_ip.passthrough_blocks, sum_ip.block_count);
    assert_eq!(stats_ip.decoded_blocks, 0);

    // Case 2: Four-way merge with excess = 1 (remainders 10, 6, 12, 10).
    let w1 = build_way("ex1", "s_4w1", "k_ov", &[42, 22, 44, 42]);
    let (_, stats_ex1) = assert_compaction_matches_full_decode(
        dir.path(),
        "four_way_ex1",
        &w1,
        &[PassthroughMode::Full; 4],
        &opts,
        &codecs,
        &[("s_4w1", "k_ov")],
    );
    assert!(stats_ex1.passthrough_blocks >= 8);

    // Case 3: Four-way merge with excess = 2 (remainders 5, 5, 5, 5).
    let w2 = build_way("ex2", "s_4w2", "k_ov2", &[37, 21, 37, 21]);
    let (_, stats_ex2) = assert_compaction_matches_full_decode(
        dir.path(),
        "four_way_ex2",
        &w2,
        &[PassthroughMode::Full; 4],
        &opts,
        &codecs,
        &[("s_4w2", "k_ov2")],
    );
    assert!(stats_ex2.passthrough_blocks >= 4);
}

#[test]
fn non_contiguous_passthrough_interior_overlap_and_adjacent_partials_match_full_decode() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = mk_passthrough_opts(&codecs, &shapes, 16);

    let write_seg = |name: &str, evs: Vec<StoredEvent>| -> Arc<SegmentReader> {
        let p = dir.path().join(name);
        write_segment_from_arc_slice(&p, Arc::from(evs), &opts, 2).unwrap();
        Arc::new(SegmentReader::open(&p, Arc::clone(&codecs)).unwrap())
    };

    // Case 1: Interior overlap [Full*3, OverlapA(8), OverlapB(8), Full*3].
    let mut ov_seg0 =
        build_span_test_events("s_ov", 48, 1_000, 1, "ov_pre", Some(("k_shared", "post")));
    ov_seg0.extend(build_span_test_events(
        "s_ov",
        8,
        5_000,
        100,
        "ov_mid_a",
        Some(("k_mid", "post")),
    ));
    let ov_seg1 = build_span_test_events(
        "s_ov",
        8,
        5_005,
        200,
        "ov_mid_b",
        Some(("k_mid", "post.deleted")),
    );
    let ov_seg2 = build_span_test_events(
        "s_ov",
        48,
        10_000,
        300,
        "ov_post",
        Some(("k_shared", "post")),
    );
    let ov0 = write_seg("ov0.eblk", ov_seg0);
    let ov1 = write_seg("ov1.eblk", ov_seg1);
    let ov2 = write_seg("ov2.eblk", ov_seg2);
    let (_, stats_ov) = assert_compaction_matches_full_decode(
        dir.path(),
        "interior_overlap",
        &[ov0, ov1, ov2],
        &[PassthroughMode::Full; 3],
        &opts,
        &codecs,
        &[("s_ov", "k_shared"), ("s_ov", "k_mid")],
    );
    assert_eq!(stats_ov.passthrough_blocks, 6);
    assert_eq!(stats_ov.decoded_blocks, 1);

    // Case 2: Adjacent partials [Partial(6), Partial(6), Full*3].
    let adj0 = write_seg(
        "adj0.eblk",
        build_span_test_events("s_adj", 6, 1_000, 1, "adj0", Some(("k_adj", "post"))),
    );
    let adj1 = write_seg(
        "adj1.eblk",
        build_span_test_events(
            "s_adj",
            6,
            2_000,
            100,
            "adj1",
            Some(("k_adj", "post.deleted")),
        ),
    );
    let adj2 = write_seg(
        "adj2.eblk",
        build_span_test_events("s_adj", 48, 5_000, 200, "adj2", None),
    );
    let (_, stats_adj) = assert_compaction_matches_full_decode(
        dir.path(),
        "adjacent_partials",
        &[adj0, adj1, adj2],
        &[PassthroughMode::Full; 3],
        &opts,
        &codecs,
        &[("s_adj", "k_adj")],
    );
    assert_eq!(stats_adj.passthrough_blocks, 3);
    assert_eq!(stats_adj.decoded_blocks, 1);
}

#[test]
fn non_contiguous_passthrough_enclosing_block_prevents_nested_block_passthrough() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = mk_passthrough_opts(&codecs, &shapes, 16);

    let mk_events_at = |timestamps: &[i64], start_seq: u64, tag: &str| -> Vec<StoredEvent> {
        let mut events = Vec::with_capacity(timestamps.len());
        for (i, &at_ms) in timestamps.iter().enumerate() {
            let seq = start_seq + u64::try_from(i).unwrap();
            let key_str = format!("{tag}-k-{i}");
            let body = format!("s={}|t=enc_{tag}_row_{i} common_token", 100 + (i % 7));
            events.push(StoredEvent {
                sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                event: mk_event(EventSpec {
                    source: "src",
                    stream: "s_enc",
                    kind: "post",
                    key: Some(&key_str),
                    at_ms,
                    node_tag: b"enc-node",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                }),
            });
        }
        events
    };

    let write_seg = |name: &str, evs: Vec<StoredEvent>| -> Arc<SegmentReader> {
        let p = dir.path().join(name);
        write_segment_from_arc_slice(&p, Arc::from(evs), &opts, 2).unwrap();
        Arc::new(SegmentReader::open(&p, Arc::clone(&codecs)).unwrap())
    };

    // Enclosing [100..500] spans nested [200..250] and [300..350], followed by disjoint [600..650].
    let ts_0 = [
        100, 126, 152, 178, 204, 230, 256, 282, 308, 334, 360, 386, 412, 438, 464, 500,
    ];
    let ts_1 = [
        200, 201, 203, 205, 207, 209, 211, 213, 215, 217, 219, 221, 223, 225, 227, 250,
    ];
    let ts_2 = [
        300, 301, 303, 305, 307, 309, 311, 313, 315, 317, 319, 321, 323, 325, 327, 350,
    ];
    let ts_3 = [
        600, 603, 606, 609, 612, 615, 618, 621, 624, 627, 630, 633, 636, 639, 642, 650,
    ];
    let seg0 = write_seg("enc0.eblk", mk_events_at(&ts_0, 1, "b0"));
    let seg1 = write_seg("enc1.eblk", mk_events_at(&ts_1, 101, "b1"));
    let seg2 = write_seg("enc2.eblk", mk_events_at(&ts_2, 201, "b2"));
    let seg3 = write_seg("enc3.eblk", mk_events_at(&ts_3, 301, "b3"));

    let (summary, stats) = assert_compaction_matches_full_decode(
        dir.path(),
        "enclosing_overlap",
        &[seg0, seg1, seg2, seg3],
        &[PassthroughMode::Full; 4],
        &opts,
        &codecs,
        &[],
    );
    assert_eq!(summary.block_count, 4);
    assert_eq!(stats.decoded_blocks, 3);
    assert_eq!(stats.passthrough_blocks, 1);

    // Every output block and event in the compacted segment must be strictly monotonically ordered.
    let compacted =
        SegmentReader::open(&dir.path().join("enclosing_overlap_pt.eblk"), codecs).unwrap();
    let out_blocks = compacted.all_blocks().unwrap();
    assert_eq!(out_blocks.len(), 4);
    for pair in out_blocks.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            a.latest_at < b.earliest_at || (a.latest_at == b.earliest_at && a.max_seq < b.min_seq),
            "output blocks out of order: {:?} before {:?}",
            (a.earliest_at, a.latest_at, a.min_seq, a.max_seq),
            (b.earliest_at, b.latest_at, b.min_seq, b.max_seq)
        );
    }
    let mut prev_key: Option<(Timestamp, Sequence)> = None;
    for meta in &out_blocks {
        for ev in compacted.read_block(meta).unwrap() {
            let cur = (ev.event.at, ev.sequence);
            if let Some(prev) = prev_key {
                assert!(prev < cur, "events out of order: {prev:?} before {cur:?}");
            }
            prev_key = Some(cur);
        }
    }
}

#[test]
fn passthrough_ingested_merge_disjoint_pages_and_boundary_ties_match_full_decode() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([]);
    let opts = mk_passthrough_opts(&codecs, &shapes, 128);

    let mk_ing_event = |stream: &str, seq: u64, at_ms: i64, ing_ms: i64| -> StoredEvent {
        let mut ev = mk_event(EventSpec {
            source: "src",
            stream,
            kind: "post",
            key: None,
            at_ms,
            node_tag: b"ing-node",
            origin_seq: seq,
            parent: None,
            body: "ingested merge body",
        });
        ev.ingested_at = Timestamp::from_millis(ing_ms);
        StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: ev,
        }
    };

    let boundary_ts = 1_700_005_200i64;
    // Seg 0: >1 full ingested page (4,352 events = 34 full blocks), ending with 8 rows at boundary_ts.
    let seg0_evs: Vec<StoredEvent> = (0..4_352u64)
        .map(|i| {
            let ing = if i >= 4_344 {
                boundary_ts
            } else {
                1_700_000_000 + i64::try_from(i).unwrap()
            };
            mk_ing_event("s_a", i + 1, 1_000 + i64::try_from(i).unwrap(), ing)
        })
        .collect();
    // Seg 1: >1 full ingested page (4,352 events = 34 full blocks), starting with 8 rows at boundary_ts.
    let seg1_evs: Vec<StoredEvent> = (0..4_352u64)
        .map(|i| {
            let ing = if i < 8 {
                boundary_ts
            } else {
                boundary_ts + 1 + i64::try_from(i).unwrap()
            };
            mk_ing_event("s_b", 10_000 + i, 10_000 + i64::try_from(i).unwrap(), ing)
        })
        .collect();
    // Seg 2 (fresh decoded): mixes earlier timestamps, boundary_ts ties, and later timestamps.
    let seg2_evs: Vec<StoredEvent> = (0..512u64)
        .map(|i| {
            let ing = if i < 200 {
                1_699_999_000 + i64::try_from(i).unwrap()
            } else if i < 220 {
                boundary_ts
            } else {
                boundary_ts + 20_000 + i64::try_from(i).unwrap()
            };
            mk_ing_event("s_c", 20_000 + i, 20_000 + i64::try_from(i).unwrap(), ing)
        })
        .collect();

    let write_seg = |name: &str, evs: Vec<StoredEvent>| -> Arc<SegmentReader> {
        let p = dir.path().join(name);
        write_segment_from_arc_slice(&p, Arc::from(evs), &opts, 2).unwrap();
        Arc::new(SegmentReader::open(&p, Arc::clone(&codecs)).unwrap())
    };
    let r0 = write_seg("ing0.eblk", seg0_evs);
    let r1 = write_seg("ing1.eblk", seg1_evs);
    let r2 = write_seg("ing2.eblk", seg2_evs);
    assert!(r0.ingested_dir().unwrap().unwrap().pages.len() >= 2);
    assert!(r1.ingested_dir().unwrap().unwrap().pages.len() >= 2);

    let (sum_pt, stats_pt) = assert_compaction_matches_full_decode(
        dir.path(),
        "ingested_disjoint_ties",
        &[r0, r1, r2],
        &[
            PassthroughMode::Full,
            PassthroughMode::Full,
            PassthroughMode::Disabled,
        ],
        &opts,
        &codecs,
        &[],
    );
    assert_eq!(stats_pt.passthrough_blocks, 68);
    assert_eq!(stats_pt.decoded_blocks, 4);
    assert!(sum_pt.filter.ingested_bloom.is_some());
}

fn build_parallel_merge_segment_events(
    stream: &str,
    count: usize,
    seq_base: u64,
    sender_base: i64,
    parent_base: u64,
    tag: &str,
) -> Vec<StoredEvent> {
    let parent_node = NodeId::from_public_key(b"parallel-merge-parent");
    let mut events = Vec::with_capacity(count);
    for i in 0..count {
        // Space sequences by SEQUENCE_STRIDE (4_096) so every event lands in a distinct SeqMap
        // stride key, ensuring >= 16 posting pages in the range-bucketed SeqMap section as well
        // as FTS/Senders/Parents.
        let seq = seq_base + u64::try_from(i).unwrap() * 4_096;
        let sender_id = sender_base + i64::try_from(i).unwrap();
        let parent = Some(Origin {
            node: parent_node,
            sequence: Sequence::new(
                NonZeroU64::new(parent_base + u64::try_from(i).unwrap()).unwrap(),
            ),
        });
        let c0 = char::from(b'a' + u8::try_from((i / 676) % 26).unwrap());
        let c1 = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let c2 = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let word = format!("{tag}{c0}{c1}{c2}{c2}{c1}");
        let body = format!("s={sender_id}|t=universal_term {word} promo_{:03}", i % 40);
        events.push(StoredEvent {
            sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
            event: mk_event(EventSpec {
                source: "src",
                stream,
                kind: "post",
                key: None,
                at_ms: 1_700_000_000_000 + i64::try_from(seq).unwrap(),
                node_tag: b"pm-node",
                origin_seq: seq,
                parent,
                body: &body,
            }),
        });
    }
    events
}

fn all_posting_entries_with_granularity(
    reader: &SegmentReader,
    kind: PostingSectionKind,
) -> Vec<(u64, PostingGranularity, Vec<u32>)> {
    let Some(dir) = reader.posting_dir(kind).unwrap() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &page_ref in &dir.pages {
        let page = reader.read_posting_page(kind, page_ref).unwrap();
        for idx in 0..page.len() {
            let entry = page.entry(idx).unwrap();
            let ids: Vec<u32> = DeltaIds::new(entry.bytes).collect();
            out.push((entry.key, entry.granularity, ids));
        }
    }
    out
}

fn posting_entry_blocks(
    gran: PostingGranularity,
    ids: &[u32],
    row_bits: u8,
    total_blocks: u32,
) -> Vec<u32> {
    match gran {
        PostingGranularity::Row => {
            let mut blocks: Vec<u32> = ids.iter().map(|&d| d >> row_bits).collect();
            blocks.dedup();
            blocks
        }
        PostingGranularity::MiniGroup16 => {
            let mut blocks: Vec<u32> = ids
                .iter()
                .map(|&m| m >> crate::postings::MINI_GROUP_BITS)
                .collect();
            blocks.dedup();
            blocks
        }
        PostingGranularity::Block => ids.to_vec(),
        PostingGranularity::Universal => (0..total_blocks).collect(),
    }
}

fn assert_parallel_merge_outputs_match(
    reader_1: &SegmentReader,
    reader_4: &SegmentReader,
    sum_1: &SegmentSummary,
    sum_4: &SegmentSummary,
) {
    assert_readers_match(reader_1, reader_4);
    assert_eq!(
        all_ingested_entries(reader_1),
        all_ingested_entries(reader_4)
    );
    for kind in [
        PostingSectionKind::Fts,
        PostingSectionKind::Senders,
        PostingSectionKind::Parents,
        PostingSectionKind::SeqMap,
    ] {
        let dir4 = reader_4.posting_dir(kind).unwrap().unwrap();
        assert!(
            dir4.first_keys.windows(2).all(|w| w[0] < w[1]),
            "non-monotonic PostingDir first_keys for {kind:?}"
        );
    }
    for kind in [
        PostingSectionKind::Senders,
        PostingSectionKind::Parents,
        PostingSectionKind::SeqMap,
    ] {
        assert_eq!(
            all_posting_entries(reader_1, kind),
            all_posting_entries(reader_4, kind),
            "parallel vs single-worker mismatch for {kind:?}"
        );
    }

    let fts_1 = all_posting_entries_with_granularity(reader_1, PostingSectionKind::Fts);
    let fts_4 = all_posting_entries_with_granularity(reader_4, PostingSectionKind::Fts);
    assert_eq!(fts_1.len(), fts_4.len());
    let row_bits = reader_1.row_bits();
    let fts_fuse = sum_4.filter.fts.as_fuse().expect("expected FTS Fuse8");
    let sender_fuse = sum_4
        .filter
        .senders
        .as_fuse()
        .expect("expected Senders Fuse8");
    let parent_fuse = sum_4
        .filter
        .parents
        .as_fuse()
        .expect("expected Parents Fuse8");
    for ((k1, g1, ids1), (k4, g4, ids4)) in fts_1.iter().zip(fts_4.iter()) {
        assert_eq!(k1, k4);
        assert_eq!(
            posting_entry_blocks(*g1, ids1, row_bits, sum_1.block_count),
            posting_entry_blocks(*g4, ids4, row_bits, sum_4.block_count),
            "FTS block hit mismatch for key {k1}"
        );
        let filter_key = if reader_4.has_canonical_posting_keys() {
            canonical_fts_to_filter_hash(*k4)
        } else {
            *k4
        };
        assert!(fts_fuse.might_contain(filter_key));
    }
    for (k, _, _) in all_posting_entries(reader_4, PostingSectionKind::Senders) {
        let filter_key = if reader_4.has_canonical_posting_keys() {
            canonical_sender_to_filter_hash(k)
        } else {
            k
        };
        assert!(sender_fuse.might_contain(filter_key));
    }
    for (k, _, _) in all_posting_entries(reader_4, PostingSectionKind::Parents) {
        assert!(parent_fuse.might_contain(k));
    }
}

#[test]
fn parallel_key_range_passthrough_merge_matches_single_worker_across_all_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = mk_passthrough_opts(&codecs, &shapes, 32);

    let write_seg = |name: &str, evs: Vec<StoredEvent>| -> Arc<SegmentReader> {
        let p = dir.path().join(name);
        write_segment_from_arc_slice(&p, Arc::from(evs), &opts, 4).unwrap();
        Arc::new(SegmentReader::open(&p, Arc::clone(&codecs)).unwrap())
    };
    let r0 = write_seg(
        "pm0.eblk",
        build_parallel_merge_segment_events("s_pm0", 4_608, 4_096, 1, 1, "aa"),
    );
    let r1 = write_seg(
        "pm1.eblk",
        build_parallel_merge_segment_events("s_pm1", 4_608, 10_000_000, 2_500, 2_500, "bb"),
    );
    let r2 = write_seg(
        "pm2.eblk",
        build_parallel_merge_segment_events("s_pm2", 1_024, 5_000_000, 6_000, 6_000, "cc"),
    );

    // Ensure every posting section exceeds PARALLEL_MERGE_MIN_PAGES (16) across inputs.
    for kind in [
        PostingSectionKind::Fts,
        PostingSectionKind::Senders,
        PostingSectionKind::Parents,
        PostingSectionKind::SeqMap,
    ] {
        let total_pages: usize = r0.posting_dir(kind).unwrap().unwrap().pages.len()
            + r1.posting_dir(kind).unwrap().unwrap().pages.len();
        assert!(
            total_pages >= 16,
            "expected >= 16 input pages for {kind:?}, got {total_pages}"
        );
    }

    let inputs: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&r0),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&r1),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&r2),
            stream_indices: None,
            passthrough: PassthroughMode::Disabled,
            time_epoch_filter: None,
        },
    ]);

    let out_seq = dir.path().join("pm_out_1.eblk");
    let out_par = dir.path().join("pm_out_4.eblk");
    let (sum_1, stats_1) = compact_segments_inner(&out_seq, &inputs, &opts, 1, fold_dedup_test)
        .unwrap()
        .unwrap();
    let sum_4 = compact_segments_streaming_staged(&out_par, &inputs, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap()
        .publish()
        .unwrap();

    assert_eq!(stats_1.passthrough_blocks, 288);
    assert_eq!(stats_1.decoded_blocks, 32);
    assert_eq!(sum_1.block_count, sum_4.block_count);
    assert_eq!(sum_1.event_count, sum_4.event_count);

    let reader_1 = SegmentReader::open(&out_seq, Arc::clone(&codecs)).unwrap();
    let reader_4 = SegmentReader::open(&out_par, Arc::clone(&codecs)).unwrap();
    assert_parallel_merge_outputs_match(&reader_1, &reader_4, &sum_1, &sum_4);
}

#[test]
#[allow(clippy::too_many_lines)]
fn compacted_segment_trains_rest_dictionary_and_round_trips_lazy_reads() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let l1_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let l3_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: Some(Arc::from("zstd")),
        fast_text_codec: false,
        zstd_level: 3,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    // Build 48 distinct small streams with repetitive JSON-like payloads across 2 hours and 2 kinds.
    let base_hour = 1_736_899_200_000i64;
    let mut events_a = Vec::new();
    let mut events_b = Vec::new();
    let mut seq = 1u64;
    for stream_idx in 0..48usize {
        let stream_name = format!("org-{:02}:repo-{:02}", stream_idx / 4, stream_idx);
        let dst = if stream_idx < 24 {
            &mut events_a
        } else {
            &mut events_b
        };
        for row in 0..4usize {
            let kind = if (stream_idx + row).is_multiple_of(2) {
                "push"
            } else {
                "issue"
            };
            let hour = if row < 2 {
                base_hour
            } else {
                base_hour + 3_600_000
            };
            let body = format!(
                r#"{{"type":"{kind}","actor":{{"id":{},"login":"user_{stream_idx}","url":"https://api.github.com/users/user_{stream_idx}","avatar_url":"https://avatars.githubusercontent.com/u/{}?"}},"repo":{{"name":"{stream_name}","url":"https://api.github.com/repos/{stream_name}"}},"payload":{{"ref":"refs/heads/main","size":1,"distinct":true,"message":"fix regression in module {row}"}}}}"#,
                1000 + stream_idx,
                1000 + stream_idx
            );
            dst.push(make_stored(
                seq,
                EventSpec {
                    source: "gh",
                    stream: &stream_name,
                    kind,
                    key: Some(&format!("ev-{seq}")),
                    at_ms: hour + i64::try_from(row * 10_000).unwrap(),
                    node_tag: b"dict-node",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }

    let path_a = dir.path().join("dict_in_a.eblk");
    let path_b = dir.path().join("dict_in_b.eblk");
    write_segment_from_arc_slice(&path_a, Arc::from(events_a.clone()), &l1_opts, 2).unwrap();
    write_segment_from_arc_slice(&path_b, Arc::from(events_b.clone()), &l1_opts, 2).unwrap();
    let reader_a = Arc::new(SegmentReader::open(&path_a, Arc::clone(&codecs)).unwrap());
    let reader_b = Arc::new(SegmentReader::open(&path_b, Arc::clone(&codecs)).unwrap());

    let inputs: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: reader_a,
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: reader_b,
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);

    let l3_path = dir.path().join("dict_l3.eblk");
    let _ = compact_segments_inner(&l3_path, &inputs, &l3_opts, 2, fold_dedup_test)
        .unwrap()
        .unwrap();
    let l3_reader = Arc::new(SegmentReader::open(&l3_path, Arc::clone(&codecs)).unwrap());
    assert!(
        l3_reader.has_rest_dict(),
        "expected L3 compaction to train and persist a per-segment Zstd dictionary"
    );

    // Verify segment-level kind and hour summary pushdowns match exact totals.
    let kind_counts = l3_reader.kind_counts().expect("expected kind_counts");
    assert_eq!(kind_counts.iter().sum::<u64>(), 48 * 4);
    let hour_counts = l3_reader.hour_counts().expect("expected hour_counts");
    assert_eq!(hour_counts, &[(base_hour, 96), (base_hour + 3_600_000, 96)]);

    // Verify both full block reads and lazy prefix/full reads match original events exactly.
    let mut expected_all = events_a;
    expected_all.extend(events_b);
    expected_all.sort_by_key(|ev| ev.sequence);

    let mut read_full = Vec::new();
    let mut read_lazy = Vec::new();
    for meta in l3_reader.all_blocks().unwrap() {
        read_full.extend(l3_reader.read_block(&meta).unwrap());
        let mut lazy =
            LazyBlock::open_with_hint(&l3_reader, &meta, BlockReadHint::MetadataPrefix).unwrap();
        lazy.decode_row_range(0, meta.event_count as usize, &mut read_lazy)
            .unwrap();
    }
    read_full.sort_by_key(|ev| ev.sequence);
    read_lazy.sort_by_key(|ev| ev.sequence);
    assert_eq!(read_full, expected_all);
    assert_eq!(read_lazy, expected_all);

    // Re-compact the dict-compressed L3 segment into a second L3 segment and verify round-trip.
    let re_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: l3_reader,
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let l3_re_path = dir.path().join("dict_l3_recompact.eblk");
    let _ = compact_segments_inner(&l3_re_path, &re_inputs, &l3_opts, 2, fold_dedup_test)
        .unwrap()
        .unwrap();
    let re_reader = SegmentReader::open(&l3_re_path, codecs).unwrap();
    assert!(re_reader.has_rest_dict());
    let mut re_read = Vec::new();
    for meta in re_reader.all_blocks().unwrap() {
        re_read.extend(re_reader.read_block(&meta).unwrap());
    }
    re_read.sort_by_key(|ev| ev.sequence);
    assert_eq!(re_read, expected_all);
}

#[test]
#[allow(clippy::too_many_lines)]
fn compaction_dict_training_respects_stream_indices_and_time_epoch_filter() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let l1_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let l3_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: Some(Arc::from("zstd")),
        fast_text_codec: false,
        zstd_level: 3,
        shapes: Arc::from([]),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    // Build a single parent segment with 80 small 1-block streams (> 64 blocks total):
    // streams 0..70 live in day epoch A; streams 70..80 (10 blocks) live in day epoch B.
    let epoch_ms = 86_400_000i64;
    let day_a = 1_736_899_200_000i64; // exact UTC midnight
    let epoch_a = day_a.div_euclid(epoch_ms);
    let day_b = day_a + epoch_ms;
    let epoch_b = day_b.div_euclid(epoch_ms);
    let mut all_events = Vec::new();
    let mut seq = 1u64;
    for stream_idx in 0..80usize {
        let stream_name = format!("bucket-{stream_idx:03}");
        let base_ts = if stream_idx < 70 { day_a } else { day_b };
        for row in 0..4usize {
            let kind = if row.is_multiple_of(2) {
                "push"
            } else {
                "issue"
            };
            let body = format!(
                r#"{{"type":"{kind}","actor":{{"id":{},"login":"user_{stream_idx}","url":"https://api.github.com/users/user_{stream_idx}"}},"repo":{{"name":"org/{stream_name}","url":"https://api.github.com/repos/org/{stream_name}"}},"payload":{{"ref":"refs/heads/main","size":1,"distinct":true,"message":"consistent json payload for stream {stream_idx} row {row}"}}}}"#,
                2000 + stream_idx,
            );
            all_events.push(make_stored(
                seq,
                EventSpec {
                    source: "gh",
                    stream: &stream_name,
                    kind,
                    key: Some(&format!("ev-{seq}")),
                    at_ms: base_ts + i64::try_from(row * 1_000).unwrap(),
                    node_tag: b"dict-subset-node",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }

    let parent_path = dir.path().join("parent_80_blocks.eblk");
    write_segment_from_arc_slice(&parent_path, Arc::from(all_events.clone()), &l1_opts, 2).unwrap();
    let parent_reader = Arc::new(SegmentReader::open(&parent_path, Arc::clone(&codecs)).unwrap());
    assert_eq!(parent_reader.block_count(), 80);

    // 1. Subset of < 32 blocks from the 80-block parent must NOT train or embed a rest_dict
    //    and stays on the zero-copy passthrough path.
    let small_indices: Arc<[u32]> = Arc::from((0..16u32).collect::<Vec<_>>());
    let small_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&parent_reader),
        stream_indices: Some(small_indices),
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let small_out_path = dir.path().join("subset_16_blocks.eblk");
    let (_, small_stats) =
        compact_segments_inner(&small_out_path, &small_inputs, &l3_opts, 2, fold_dedup_test)
            .unwrap()
            .unwrap();
    let small_reader = SegmentReader::open(&small_out_path, Arc::clone(&codecs)).unwrap();
    assert!(
        !small_reader.has_rest_dict(),
        "subset compaction with < 32 blocks must not train or embed rest_dict"
    );
    assert_eq!(small_stats.passthrough_blocks, 16);
    assert_eq!(small_stats.decoded_blocks, 0);
    let mut small_actual = Vec::new();
    for meta in small_reader.all_blocks().unwrap() {
        small_actual.extend(small_reader.read_block(&meta).unwrap());
    }
    small_actual.sort_by_key(|ev| ev.sequence);
    let mut small_expected: Vec<StoredEvent> = all_events[..16 * 4].to_vec();
    small_expected.sort_by_key(|ev| ev.sequence);
    assert_eq!(small_actual, small_expected);

    // 2. Subset of >= 32 small blocks from the same parent DOES train rest_dict and round-trips.
    let large_indices: Arc<[u32]> = Arc::from((0..40u32).collect::<Vec<_>>());
    let large_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&parent_reader),
        stream_indices: Some(large_indices),
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let large_out_path = dir.path().join("subset_40_blocks.eblk");
    let _ = compact_segments_inner(&large_out_path, &large_inputs, &l3_opts, 2, fold_dedup_test)
        .unwrap()
        .unwrap();
    let large_reader = SegmentReader::open(&large_out_path, Arc::clone(&codecs)).unwrap();
    assert!(
        large_reader.has_rest_dict(),
        "subset compaction with >= 32 small blocks should train and embed rest_dict"
    );
    let mut large_actual = Vec::new();
    let mut large_lazy = Vec::new();
    for meta in large_reader.all_blocks().unwrap() {
        large_actual.extend(large_reader.read_block(&meta).unwrap());
        let mut lazy =
            LazyBlock::open_with_hint(&large_reader, &meta, BlockReadHint::MetadataPrefix).unwrap();
        lazy.decode_row_range(0, meta.event_count as usize, &mut large_lazy)
            .unwrap();
    }
    large_actual.sort_by_key(|ev| ev.sequence);
    large_lazy.sort_by_key(|ev| ev.sequence);
    let mut large_expected: Vec<StoredEvent> = all_events[..40 * 4].to_vec();
    large_expected.sort_by_key(|ev| ev.sequence);
    assert_eq!(large_actual, large_expected);
    assert_eq!(large_lazy, large_expected);

    // 3. Time-epoch filter matching only 10 blocks (< 32) skips dict training;
    //    time-epoch filter matching 70 blocks (>= 32) trains rest_dict.
    let epoch_small_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&parent_reader),
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: Some((RetentionTimeBasis::EventAt, epoch_b, epoch_ms)),
    }]);
    let epoch_small_path = dir.path().join("epoch_10_blocks.eblk");
    let _ = compact_segments_inner(
        &epoch_small_path,
        &epoch_small_inputs,
        &l3_opts,
        2,
        fold_dedup_test,
    )
    .unwrap()
    .unwrap();
    let epoch_small_reader = SegmentReader::open(&epoch_small_path, Arc::clone(&codecs)).unwrap();
    assert!(!epoch_small_reader.has_rest_dict());
    let mut epoch_small_actual = Vec::new();
    for meta in epoch_small_reader.all_blocks().unwrap() {
        epoch_small_actual.extend(epoch_small_reader.read_block(&meta).unwrap());
    }
    epoch_small_actual.sort_by_key(|ev| ev.sequence);
    let mut epoch_small_expected: Vec<StoredEvent> = all_events[70 * 4..].to_vec();
    epoch_small_expected.sort_by_key(|ev| ev.sequence);
    assert_eq!(epoch_small_actual, epoch_small_expected);

    let epoch_large_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: parent_reader,
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: Some((RetentionTimeBasis::EventAt, epoch_a, epoch_ms)),
    }]);
    let epoch_large_path = dir.path().join("epoch_70_blocks.eblk");
    let _ = compact_segments_inner(
        &epoch_large_path,
        &epoch_large_inputs,
        &l3_opts,
        2,
        fold_dedup_test,
    )
    .unwrap()
    .unwrap();
    let epoch_large_reader = SegmentReader::open(&epoch_large_path, codecs).unwrap();
    assert!(epoch_large_reader.has_rest_dict());
}

#[test]
#[allow(clippy::too_many_lines)]
fn shared_compaction_dict_reuses_trained_dict_for_eligible_buckets_and_skips_ineligible_buckets() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let l1_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::from([]),
        block_events: 128,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let l2_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: Some(Arc::from("zstd")),
        fast_text_codec: true,
        zstd_level: 3,
        shapes: Arc::from([]),
        block_events: 128,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    // Build a fanout parent containing:
    // - 40 small streams (4 events each -> 40 blocks, avg 4 events/block): eligible for shared dict
    // - 16 small streams (4 events each -> 16 blocks < 32): skips embedding shared dict
    // - 32 dense streams (128 events each -> 32 blocks, avg 128 events/block): skips embedding shared dict
    let mut all_events = Vec::new();
    let mut eligible_expected = Vec::new();
    let mut tiny_expected = Vec::new();
    let mut dense_expected = Vec::new();
    let mut seq = 1u64;

    for stream_idx in 0..56usize {
        let stream_name = format!("a-small-{stream_idx:03}");
        for row in 0..4usize {
            let kind = if row.is_multiple_of(2) {
                "push"
            } else {
                "issue"
            };
            let body = format!(
                r#"{{"type":"{kind}","actor":{{"id":{},"login":"user_{stream_idx}","url":"https://api.github.com/users/user_{stream_idx}"}},"repo":{{"name":"org/{stream_name}","url":"https://api.github.com/repos/org/{stream_name}"}},"payload":{{"ref":"refs/heads/main","size":1,"distinct":true,"message":"shared compaction dict test event {stream_idx} row {row}"}}}}"#,
                3000 + stream_idx,
            );
            let stored = make_stored(
                seq,
                EventSpec {
                    source: "gh",
                    stream: &stream_name,
                    kind,
                    key: Some(&format!("ev-{seq}")),
                    at_ms: 1_737_000_000_000 + i64::try_from(seq * 1_000).unwrap(),
                    node_tag: b"shared-dict-node",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            );
            if stream_idx < 40 {
                eligible_expected.push(stored.clone());
            } else {
                tiny_expected.push(stored.clone());
            }
            all_events.push(stored);
            seq += 1;
        }
    }

    for stream_idx in 0..32usize {
        let stream_name = format!("b-dense-{stream_idx:03}");
        for row in 0..128usize {
            let body = format!(
                r#"{{"type":"push","actor":{{"id":{},"login":"dense_{stream_idx}"}},"repo":{{"name":"org/{stream_name}"}},"payload":{{"ref":"refs/heads/main","row":{row},"message":"dense block payload for {stream_name} row {row}"}}}}"#,
                4000 + stream_idx,
            );
            let stored = make_stored(
                seq,
                EventSpec {
                    source: "gh",
                    stream: &stream_name,
                    kind: "push",
                    key: Some(&format!("dense-{seq}")),
                    at_ms: 1_737_100_000_000 + i64::try_from(seq * 1_000).unwrap(),
                    node_tag: b"shared-dict-node",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            );
            dense_expected.push(stored.clone());
            all_events.push(stored);
            seq += 1;
        }
    }

    let parent_path = dir.path().join("shared_dict_parent.eblk");
    write_segment_from_arc_slice(&parent_path, Arc::from(all_events), &l1_opts, 2).unwrap();
    let parent_reader = Arc::new(SegmentReader::open(&parent_path, Arc::clone(&codecs)).unwrap());
    assert_eq!(parent_reader.block_count(), 88);

    // zstd_level < 3 skips training.
    assert!(train_shared_compaction_dict(&[Arc::clone(&parent_reader)], &l1_opts).is_none());

    // Train ONE shared dictionary across the fanout input readers.
    let shared_dict = train_shared_compaction_dict(&[Arc::clone(&parent_reader)], &l2_opts)
        .expect("expected shared dictionary to train at zstd_level >= 3");
    assert!(shared_dict.raw_dict.len() >= 256);
    assert!(shared_dict.raw_dict.len() <= (48 << 10));

    // 1. Eligible bucket (>= 32 blocks, avg_events < 128) reuses the shared dict verbatim.
    let eligible_indices: Arc<[u32]> = Arc::from((0..40u32).collect::<Vec<_>>());
    let eligible_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&parent_reader),
        stream_indices: Some(eligible_indices),
        passthrough: PassthroughMode::Disabled,
        time_epoch_filter: None,
    }]);
    let eligible_path = dir.path().join("shared_bucket_eligible.eblk");
    let eligible_staged = compact_segments_streaming_staged_with_dict(
        &eligible_path,
        &eligible_inputs,
        &l2_opts,
        2,
        Some(&shared_dict),
        fold_dedup_test,
    )
    .unwrap()
    .unwrap();
    eligible_staged.publish().unwrap();

    let eligible_reader = SegmentReader::open(&eligible_path, Arc::clone(&codecs)).unwrap();
    assert!(
        eligible_reader.has_rest_dict(),
        "bucket with >= 32 small blocks must reuse the shared dictionary"
    );
    let eligible_raw = fs::read(&eligible_path).unwrap();
    let dict_off = usize::try_from(eligible_reader.dir.rest_dict.offset).unwrap();
    let dict_len = usize::try_from(eligible_reader.dir.rest_dict.len).unwrap();
    let expected_comp_dict = compress_section(&shared_dict.raw_dict, l2_opts.zstd_level);
    assert_eq!(
        &eligible_raw[dict_off..dict_off + dict_len],
        expected_comp_dict.as_slice(),
        "eligible bucket must embed the exact shared dictionary without retraining"
    );

    let mut eligible_actual = Vec::new();
    let mut eligible_lazy = Vec::new();
    let mut used_dict_blocks = 0usize;
    for meta in eligible_reader.all_blocks().unwrap() {
        let descs = eligible_reader.read_block_header(&meta).unwrap();
        let rest_used = descs[ColumnKind::Rest as usize].flags & FLAG_ZSTD_SEG_DICT != 0;
        let text_used = descs[ColumnKind::Text as usize].flags & FLAG_ZSTD_SEG_DICT != 0;
        if rest_used || text_used {
            used_dict_blocks += 1;
        }
        eligible_actual.extend(eligible_reader.read_block(&meta).unwrap());
        let mut lazy =
            LazyBlock::open_with_hint(&eligible_reader, &meta, BlockReadHint::MetadataPrefix)
                .unwrap();
        lazy.decode_row_range(0, meta.event_count as usize, &mut eligible_lazy)
            .unwrap();
    }
    assert!(used_dict_blocks > 0);
    eligible_actual.sort_by_key(|ev| ev.sequence);
    eligible_lazy.sort_by_key(|ev| ev.sequence);
    eligible_expected.sort_by_key(|ev| ev.sequence);
    assert_eq!(eligible_actual, eligible_expected);
    assert_eq!(eligible_lazy, eligible_expected);

    // 2. Small bucket (< 32 blocks) skips embedding the shared dictionary and round-trips.
    let tiny_indices: Arc<[u32]> = Arc::from((40..56u32).collect::<Vec<_>>());
    let tiny_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&parent_reader),
        stream_indices: Some(tiny_indices),
        passthrough: PassthroughMode::Disabled,
        time_epoch_filter: None,
    }]);
    let tiny_path = dir.path().join("shared_bucket_tiny.eblk");
    let tiny_staged = compact_segments_streaming_staged_with_dict(
        &tiny_path,
        &tiny_inputs,
        &l2_opts,
        2,
        Some(&shared_dict),
        fold_dedup_test,
    )
    .unwrap()
    .unwrap();
    tiny_staged.publish().unwrap();

    let tiny_reader = SegmentReader::open(&tiny_path, Arc::clone(&codecs)).unwrap();
    assert!(
        !tiny_reader.has_rest_dict(),
        "bucket with < 32 blocks must skip embedding the shared dictionary"
    );
    let mut tiny_actual = Vec::new();
    for meta in tiny_reader.all_blocks().unwrap() {
        tiny_actual.extend(tiny_reader.read_block(&meta).unwrap());
    }
    tiny_actual.sort_by_key(|ev| ev.sequence);
    tiny_expected.sort_by_key(|ev| ev.sequence);
    assert_eq!(tiny_actual, tiny_expected);

    // 3. Dense bucket (>= 32 blocks, avg_events >= 128) skips embedding the shared dictionary and round-trips.
    let dense_indices: Arc<[u32]> = Arc::from((56..88u32).collect::<Vec<_>>());
    let dense_inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: parent_reader,
        stream_indices: Some(dense_indices),
        passthrough: PassthroughMode::Disabled,
        time_epoch_filter: None,
    }]);
    let dense_path = dir.path().join("shared_bucket_dense.eblk");
    let dense_staged = compact_segments_streaming_staged_with_dict(
        &dense_path,
        &dense_inputs,
        &l2_opts,
        2,
        Some(&shared_dict),
        fold_dedup_test,
    )
    .unwrap()
    .unwrap();
    dense_staged.publish().unwrap();

    let dense_reader = SegmentReader::open(&dense_path, codecs).unwrap();
    assert!(
        !dense_reader.has_rest_dict(),
        "bucket with avg_events >= 128 must skip embedding the shared dictionary"
    );
    let mut dense_actual = Vec::new();
    for meta in dense_reader.all_blocks().unwrap() {
        dense_actual.extend(dense_reader.read_block(&meta).unwrap());
    }
    dense_actual.sort_by_key(|ev| ev.sequence);
    dense_expected.sort_by_key(|ev| ev.sequence);
    assert_eq!(dense_actual, dense_expected);
}

#[test]
fn passthrough_agg_count_decoders_reject_corrupt_columns() {
    let kind_map = [10u16, 20u16];

    // Non-constant kinds: exact length succeeds, truncated or trailing bytes rejected.
    let valid_kinds = [0u8, 0, 0, 1, 0, 1, 0, 1];
    assert_eq!(
        decode_passthrough_kind_counts(&valid_kinds, 2, 0, &kind_map),
        Some(vec![(10, 1), (20, 1)])
    );
    assert_eq!(
        decode_passthrough_kind_counts(&valid_kinds[..4], 2, 0, &kind_map),
        None
    );
    assert_eq!(
        decode_passthrough_kind_counts(&[0, 0, 0, 1, 0, 1, 0, 1, 0], 2, 0, &kind_map),
        None
    );
    // Constant kinds: exact 4-byte entry succeeds, 2-byte or 5-byte rejected.
    assert_eq!(
        decode_passthrough_kind_counts(&[0, 1, 0, 1], 5, FLAG_CONSTANT_KIND, &kind_map),
        Some(vec![(20, 5)])
    );
    assert_eq!(
        decode_passthrough_kind_counts(&[0, 1], 5, FLAG_CONSTANT_KIND, &kind_map),
        None
    );
    assert_eq!(
        decode_passthrough_kind_counts(&[0, 1, 0, 1, 0], 5, FLAG_CONSTANT_KIND, &kind_map),
        None
    );

    // Times: valid unsigned gcd1000 delta succeeds across 2 hours.
    let base_hour = 1_736_899_200_000i64;
    let earliest = Timestamp::from_millis(base_hour);
    let mut times_buf = Vec::new();
    encode_uvarint(0, &mut times_buf);
    encode_uvarint(3_600, &mut times_buf);
    assert_eq!(
        decode_passthrough_hour_counts(
            &times_buf,
            2,
            earliest,
            FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000,
        ),
        Some(vec![(base_hour, 1), (base_hour + 3_600_000, 1)])
    );
    // Invalid flag combination: gcd1000 without unsigned delta must be rejected.
    assert_eq!(
        decode_passthrough_hour_counts(&times_buf, 2, earliest, FLAG_TIMES_GCD1000),
        None
    );
    // Trailing garbage bytes after decoding event_count rows must be rejected.
    let mut trailing_buf = times_buf.clone();
    trailing_buf.push(0);
    assert_eq!(
        decode_passthrough_hour_counts(
            &trailing_buf,
            2,
            earliest,
            FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000,
        ),
        None
    );
    // FLAG_SPARSE_EMPTY on multi-hour decode must be rejected.
    assert_eq!(
        decode_passthrough_hour_counts(&[], 2, earliest, FLAG_SPARSE_EMPTY),
        None
    );
    // Unsigned gcd1000 overflow must be rejected cleanly.
    let mut overflow_buf = Vec::new();
    encode_uvarint(u64::MAX, &mut overflow_buf);
    assert_eq!(
        decode_passthrough_hour_counts(
            &overflow_buf,
            1,
            earliest,
            FLAG_TIMES_UNSIGNED_DELTA | FLAG_TIMES_GCD1000,
        ),
        None
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn compact_block_headers_whole_block_crc_text_only_hint_and_passthrough() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let write_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    // Block 0 (stream "s-small"): <= 16 KiB -> compact header with whole-block CRC.
    // Block 1 (stream "s-large"): > 16 KiB with large Rest column past 16 KiB -> per-column CRC
    // so BlockReadHint::TextOnly skips Rest completely.
    let mut events = Vec::new();
    let mut seq = 1u64;
    for row in 0..4usize {
        events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-0-small",
                kind: "post",
                key: Some("k-small"),
                at_ms: 1_700_000_000_000 + i64::try_from(row * 1000).unwrap(),
                node_tag: b"compact-hdr",
                origin_seq: seq,
                parent: None,
                body: &format!("s=1|t=small compact header row {row}"),
            },
        ));
        seq += 1;
    }
    // High-entropy Rest prefixes push the compressed Rest column well beyond 16 KiB while
    // keeping Cuts+Text compact and located before Rest.
    for row in 0..48usize {
        let mut rest = String::with_capacity(1400);
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (row as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        for _ in 0..175 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let v = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            let _ = write!(rest, "{:08x}", (v >> 32) as u32);
        }
        let body = format!("s=7|r={rest}|t=searchable text needle-{row:02} in large block");
        events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-1-large",
                kind: "post",
                key: None,
                at_ms: 1_700_001_000_000 + i64::try_from(row * 1000).unwrap(),
                node_tag: b"compact-hdr",
                origin_seq: seq,
                parent: None,
                body: &body,
            },
        ));
        seq += 1;
    }

    let path = dir.path().join("compact-blocks.eblk");
    write_segment(&path, events.clone(), &write_opts).unwrap();
    let reader = Arc::new(SegmentReader::open(&path, Arc::clone(&codecs)).unwrap());
    assert_ne!(reader.trailer_flags() & TRAILER_FLAG_COMPACT_BLOCKS, 0);
    assert_ne!(reader.trailer_flags() & TRAILER_FLAG_COLUMNAR_META, 0);

    let blocks = reader.all_blocks().unwrap();
    assert_eq!(blocks.len(), 2);
    let small_meta = blocks[0];
    let large_meta = blocks[1];
    assert!(small_meta.block_len <= LAZY_METADATA_PREFIX_BYTES);
    assert!(large_meta.block_len > LAZY_METADATA_PREFIX_BYTES);

    let small_hdr = reader.read_block_header_parsed(&small_meta).unwrap();
    assert!(small_hdr.header_len < BLOCK_HEADER_BYTES);
    assert!(small_hdr.whole_block_crc.is_some());

    let large_hdr = reader.read_block_header_parsed(&large_meta).unwrap();
    assert!(large_hdr.header_len < BLOCK_HEADER_BYTES);
    assert!(large_hdr.whole_block_crc.is_none());

    // 1. Whole-block CRC detects any single-bit flip in the <= 16 KiB block body.
    {
        let mut damaged = fs::read(&path).unwrap();
        let body_pos = usize::try_from(small_meta.file_offset).unwrap() + small_hdr.header_len;
        damaged[body_pos] ^= 0x01;
        let bad_path = dir.path().join("compact-small-bitflip.eblk");
        fs::write(&bad_path, &damaged).unwrap();
        let bad_reader = SegmentReader::open(&bad_path, Arc::clone(&codecs)).unwrap();
        assert!(matches!(
            bad_reader.read_block(&small_meta),
            Err(SegmentError::Corrupt { .. })
        ));
        assert!(matches!(
            bad_reader.decode_block_soa(&small_meta),
            Err(SegmentError::Corrupt { .. })
        ));
        assert!(matches!(
            bad_reader.read_column(&small_meta, ColumnKind::Text),
            Err(SegmentError::Corrupt { .. })
        ));
        assert!(matches!(
            LazyBlock::open(&bad_reader, &small_meta),
            Err(SegmentError::Corrupt { .. })
        ));
    }

    // 2. BlockReadHint::TextOnly skips Rest on > 16 KiB blocks, then loads Rest on demand.
    {
        let mut scratch = LazyScratch::new();
        let mut lazy = LazyBlock::open_with_scratch(
            &reader,
            &large_meta,
            BlockReadHint::TextOnly,
            &mut scratch,
        )
        .unwrap();
        assert!(lazy.is_prefix_prefetch());
        assert!(
            lazy.prefetched_bytes() < large_meta.block_len as usize,
            "TextOnly hint must stop before Rest: prefetched={} block_len={}",
            lazy.prefetched_bytes(),
            large_meta.block_len
        );
        assert!(!lazy.is_col_loaded(ColumnKind::Rest));

        let matcher = TextMatcher::new("needle-27");
        let mut lower = String::new();
        assert!(lazy.text_column_matches(&matcher, &mut lower).unwrap());
        let mut surviving: Vec<usize> = (0..large_meta.event_count as usize).collect();
        assert!(
            lazy.filter_rows_by_text_cuts(&matcher, true, false, &mut surviving, &mut lower)
                .unwrap()
        );
        assert_eq!(surviving, vec![27]);
        assert!(
            !lazy.is_col_loaded(ColumnKind::Rest),
            "text filtering must not load Rest"
        );

        let rest_bytes = lazy.ensure_col(ColumnKind::Rest).unwrap();
        assert!(!rest_bytes.is_empty());
        assert!(lazy.is_col_loaded(ColumnKind::Rest));
        let cached = lazy.into_cached_block().unwrap();
        assert_eq!(cached.materialize_row(27).unwrap(), events[4 + 27]);
    }

    // 3. Per-column CRC on > 16 KiB block: corrupting Rest does not block TextOnly scans,
    //    but loading Rest returns Corrupt.
    {
        let rest_desc = large_hdr.descs[ColumnKind::Rest as usize];
        assert!(rest_desc.packed_len > 0);
        let rest_abs = usize::try_from(large_meta.file_offset).unwrap()
            + large_hdr.header_len
            + rest_desc.rel_offset as usize;
        let mut damaged = fs::read(&path).unwrap();
        damaged[rest_abs + rest_desc.packed_len as usize / 2] ^= 0x80;
        let bad_path = dir.path().join("compact-large-rest-bitflip.eblk");
        fs::write(&bad_path, &damaged).unwrap();
        let bad_reader = SegmentReader::open(&bad_path, Arc::clone(&codecs)).unwrap();
        let mut lazy =
            LazyBlock::open_with_hint(&bad_reader, &large_meta, BlockReadHint::TextOnly).unwrap();
        let matcher = TextMatcher::new("needle-05");
        let mut lower = String::new();
        assert!(lazy.text_column_matches(&matcher, &mut lower).unwrap());
        assert!(matches!(
            lazy.ensure_col(ColumnKind::Rest),
            Err(SegmentError::Corrupt { .. })
        ));
    }

    // 4. Compact -> compact zero-decode passthrough preserves all rows.
    let owned_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::clone(&shapes),
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let pt_path = dir.path().join("compact-passthrough.eblk");
    let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&reader),
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    let (_, stats) = compact_segments_inner(&pt_path, &inputs, &owned_opts, 2, |v| v)
        .unwrap()
        .unwrap();
    assert_eq!(stats.passthrough_blocks, 2);
    assert_eq!(stats.decoded_blocks, 0);
    let pt_reader = SegmentReader::open(&pt_path, Arc::clone(&codecs)).unwrap();
    assert_ne!(pt_reader.trailer_flags() & TRAILER_FLAG_COMPACT_BLOCKS, 0);
    let mut pt_events = Vec::new();
    for meta in pt_reader.all_blocks().unwrap() {
        pt_events.extend(pt_reader.read_block(&meta).unwrap());
    }
    assert_eq!(pt_events, events);
}

#[test]
#[allow(clippy::too_many_lines)]
fn columnar_block_meta_front_coded_stream_table_and_single_key_filter_round_trip() {
    // 1. Columnar BlockMeta round-trip across negative/positive timestamps and all flags.
    let mut metas = Vec::new();
    let mut offset = 16u64;
    let mut seq = 100u64;
    for i in 0..32u32 {
        let block_len = 512 + (i % 7) * 333;
        let event_count = 1 + (i % 13) * 5;
        let min_seq = Sequence::new(NonZeroU64::new(seq).unwrap());
        let max_seq = Sequence::new(
            NonZeroU64::new(seq + u64::from(event_count) + u64::from(i % 3)).unwrap(),
        );
        seq = max_seq.get() + 1;
        let earliest_ms = if i % 2 == 0 {
            -50_000_000 + i64::from(i) * 12_345
        } else {
            1_700_000_000_000 + i64::from(i) * 98_765
        };
        let latest_ms = earliest_ms + i64::from(i) * 500;
        let earliest_ing_ms = earliest_ms + if i % 3 == 0 { -250 } else { 750 };
        let latest_ing_ms = earliest_ing_ms + i64::from(i % 5) * 120;
        metas.push(BlockMeta {
            block_id: 128 + i,
            stream_idx: i / 3,
            file_offset: offset,
            block_len,
            event_count,
            min_seq,
            max_seq,
            earliest_at: Timestamp::from_millis(earliest_ms),
            latest_at: Timestamp::from_millis(latest_ms),
            earliest_ingested_at: Timestamp::from_millis(earliest_ing_ms),
            latest_ingested_at: Timestamp::from_millis(latest_ing_ms),
            kind_mask: 1u64 << (i % 8),
            has_parents: i % 3 == 0,
            seq_sorted: i % 5 != 0,
            has_dedups: i % 7 == 0,
        });
        offset += u64::from(block_len);
    }
    let legacy_page = encode_block_page(&metas);
    let columnar_page = encode_block_page_columnar(&metas);
    assert!(
        columnar_page.len() < legacy_page.len(),
        "columnar BlockMeta page must shrink vs legacy: {} vs {}",
        columnar_page.len(),
        legacy_page.len()
    );
    let decoded_metas = decode_block_page_columnar(&columnar_page).unwrap();
    assert_eq!(decoded_metas, metas);

    // 2. Source-RLE front-coded Dictionaries -> flat StreamTable arena.
    let mut stream_ids = Vec::new();
    for src in ["alpha-edge", "beta-edge", "gamma-edge"] {
        for idx in 0..20u32 {
            stream_ids.push(StreamId {
                source: InstanceName::try_from(src).unwrap(),
                stream: kernel::Stream::try_from(format!("service/prod/shard-{idx:02}")).unwrap(),
            });
        }
    }
    let kinds = vec![
        Kind::try_from("msg").unwrap(),
        Kind::try_from("log").unwrap(),
    ];
    let nodes = vec![
        NodeId::from_public_key(b"node-a"),
        NodeId::from_public_key(b"node-b"),
    ];
    let legacy_dicts = encode_dicts(&stream_ids, &kinds, &nodes);
    let compact_dicts = encode_dicts_compact(&stream_ids, &kinds, &nodes);
    assert!(
        compact_dicts.len() < legacy_dicts.len(),
        "compact Dictionaries must shrink vs legacy: {} vs {}",
        compact_dicts.len(),
        legacy_dicts.len()
    );
    let decoded_dicts = decode_dicts_compact(&compact_dicts).unwrap();
    assert!(!decoded_dicts.streams.is_empty());
    assert_eq!(decoded_dicts.streams.len(), stream_ids.len());
    assert!(decoded_dicts.streams.approx_bytes() > 0);
    for (idx, expected) in stream_ids.iter().enumerate() {
        assert_eq!(
            decoded_dicts.streams.get_parts(idx),
            Some((&expected.source, expected.stream.as_ref()))
        );
        assert_eq!(
            decoded_dicts.streams.get_owned(idx).as_ref(),
            Some(expected)
        );
        assert_eq!(decoded_dicts.streams.binary_search(expected), Ok(idx));
    }
    let beta = InstanceName::try_from("beta-edge").unwrap();
    assert!(decoded_dicts.streams.has_source(&beta));
    assert!(
        !decoded_dicts
            .streams
            .has_source(&InstanceName::try_from("missing-edge").unwrap())
    );
    assert_eq!(
        decoded_dicts
            .streams
            .prefix_range(&beta, "service/prod/shard-1"),
        30..40
    );

    // 3. KEY_FILTER_TAG_SINGLE unit + end-to-end segment verification.
    let single_block = BlockKeyFilter::ShortlexRange {
        min: Box::from(*b"only-key"),
        max: Box::from(*b"only-key"),
    };
    let range_block = BlockKeyFilter::ShortlexRange {
        min: Box::from(*b"key-0001"),
        max: Box::from(*b"key-0099"),
    };
    let page_single = encode_adaptive_key_filter_page(&[
        BlockKeyFilter::Empty,
        single_block.clone(),
        range_block.clone(),
    ]);
    assert_eq!(page_single[3], KEY_FILTER_TAG_SINGLE);
    let page_double_key = encode_adaptive_key_filter_page(&[
        BlockKeyFilter::Empty,
        BlockKeyFilter::ShortlexRange {
            min: Box::from(*b"only-key"),
            max: Box::from(*b"only-kez"),
        },
        range_block,
    ]);
    assert!(
        page_single.len() < page_double_key.len(),
        "single-key filter must encode the key once"
    );
    let decoded_kf = KeyFilterPage::decode_adaptive(&page_single, 3, true).unwrap();
    assert_eq!(decoded_kf.block_filter(1), Some(single_block));
    let hit_probe = BlockBloomProbe::for_bytes(b"only-key");
    let miss_probe = BlockBloomProbe::for_bytes(b"only-kez");
    assert_eq!(
        decoded_kf.probe_page_mask(b"only-key", hit_probe, 0, 3),
        1 << 1
    );
    assert_eq!(decoded_kf.probe_page_mask(b"only-kez", miss_probe, 0, 3), 0);

    // End-to-end segment with a single-key block.
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let path = dir.path().join("single-key-filter.eblk");
    let seg_events = vec![
        make_stored(
            1,
            EventSpec {
                source: "src",
                stream: "s-one-key",
                kind: "msg",
                key: Some("singleton-key"),
                at_ms: 1_700_000_000_000,
                node_tag: b"sk",
                origin_seq: 1,
                parent: None,
                body: "first",
            },
        ),
        make_stored(
            2,
            EventSpec {
                source: "src",
                stream: "s-one-key",
                kind: "msg",
                key: Some("singleton-key"),
                at_ms: 1_700_000_001_000,
                node_tag: b"sk",
                origin_seq: 2,
                parent: None,
                body: "second",
            },
        ),
    ];
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    write_segment(&path, seg_events, &opts).unwrap();
    let reader = SegmentReader::open(&path, codecs).unwrap();
    let kf = reader.read_key_filter_page(0).unwrap();
    assert_eq!(
        kf.block_filter(0),
        Some(BlockKeyFilter::ShortlexRange {
            min: Box::from(*b"singleton-key"),
            max: Box::from(*b"singleton-key"),
        })
    );
}

struct ZeroSpanShape;

impl Shape for ZeroSpanShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("zero_span", 1)
    }

    fn extract(&self, _payload: &[u8], out: &mut Extracted) {
        out.sender = Some(1);
    }
}

struct TwoSpanShape;

impl Shape for TwoSpanShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("multi_span", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if let Some(mid) = payload.iter().position(|&b| b == b'|') {
            out.sender = Some(2);
            out.text_spans.push(0..mid);
            out.text_spans.push((mid + 1)..payload.len());
        }
    }
}

struct InvalidUtf8SpanShape;

impl Shape for InvalidUtf8SpanShape {
    fn kind(&self) -> kernel::KindVersion {
        kernel::KindVersion::static_new("bad_utf8_span", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        out.sender = Some(3);
        out.text_spans.push(0..payload.len());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cuts_no_unshaped_rest_flag_distinguishes_shaped_binary_and_dropped_spans() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([
        Arc::new(ZeroSpanShape) as Arc<dyn Shape>,
        Arc::new(TwoSpanShape) as Arc<dyn Shape>,
        Arc::new(InvalidUtf8SpanShape) as Arc<dyn Shape>,
    ]);
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    let mk_raw = |seq: u64, stream: &str, kind: &str, bytes: Vec<u8>| StoredEvent {
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
        event: Event {
            source: InstanceName::try_from("src").unwrap(),
            kind: Kind::try_from(kind).unwrap(),
            version: 1,
            stream: kernel::Stream::try_from(stream).unwrap(),
            key: None,
            at: Timestamp::from_millis(1_700_000_000_000 + i64::try_from(seq * 1000).unwrap()),
            ingested_at: Timestamp::from_millis(
                1_700_000_000_000 + i64::try_from(seq * 1000).unwrap(),
            ),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(bytes),
        },
    };

    let events = vec![
        // Block 0: shaped 0-span rows (Rest has non-empty payload, but all rows matched shape).
        mk_raw(
            1,
            "s0-zero-span",
            "zero_span",
            b"opaque-header-only".to_vec(),
        ),
        mk_raw(
            2,
            "s0-zero-span",
            "zero_span",
            b"opaque-header-two".to_vec(),
        ),
        // Block 1: shaped multi-span rows (non-transposed Cuts, still no unshaped rest).
        mk_raw(3, "s1-multi-span", "multi_span", b"alpha|beta".to_vec()),
        mk_raw(4, "s1-multi-span", "multi_span", b"gamma|delta".to_vec()),
        // Block 2: unshaped non-UTF-8 binary row -> must clear FLAG_CUTS_NO_UNSHAPED_REST.
        mk_raw(
            5,
            "s2-unshaped-bin",
            "unshaped_bin",
            vec![0xff, 0xfe, b'a', b'b'],
        ),
        // Block 3: shaped row whose extracted span is invalid UTF-8 and gets dropped -> must clear flag.
        mk_raw(
            6,
            "s3-dropped-span",
            "bad_utf8_span",
            vec![0xff, 0xfe, b'x', b'y'],
        ),
    ];

    let path = dir.path().join("cuts-no-unshaped-rest.eblk");
    write_segment(&path, events, &opts).unwrap();
    let reader = SegmentReader::open(&path, codecs).unwrap();
    let blocks = reader.all_blocks().unwrap();
    assert_eq!(blocks.len(), 4);

    // Block 0 (shaped 0-span): flag set; may_have_unshaped_rest_rows(false) == false, (true) == true.
    let d0 = reader.read_block_header(&blocks[0]).unwrap();
    assert_ne!(
        d0[ColumnKind::Cuts as usize].flags & FLAG_CUTS_NO_UNSHAPED_REST,
        0
    );
    let lazy0 = LazyBlock::open(&reader, &blocks[0]).unwrap();
    assert!(!lazy0.may_have_unshaped_rest_rows(false));
    assert!(lazy0.may_have_unshaped_rest_rows(true));
    assert!(
        !reader
            .decode_block_soa(&blocks[0])
            .unwrap()
            .has_unshaped_rest_rows()
    );

    // Block 1 (shaped multi-span): flag set; not transposed; no unshaped rest.
    let d1 = reader.read_block_header(&blocks[1]).unwrap();
    assert_ne!(
        d1[ColumnKind::Cuts as usize].flags & FLAG_CUTS_NO_UNSHAPED_REST,
        0
    );
    assert_eq!(
        d1[ColumnKind::Cuts as usize].flags & FLAG_CUTS_SINGLE_SPAN_TRANSPOSED,
        0
    );
    let lazy1 = LazyBlock::open(&reader, &blocks[1]).unwrap();
    assert!(!lazy1.may_have_unshaped_rest_rows(false));
    assert!(
        !reader
            .decode_block_soa(&blocks[1])
            .unwrap()
            .has_unshaped_rest_rows()
    );

    // Block 2 (unshaped binary): flag cleared.
    let d2 = reader.read_block_header(&blocks[2]).unwrap();
    assert_eq!(
        d2[ColumnKind::Cuts as usize].flags & FLAG_CUTS_NO_UNSHAPED_REST,
        0
    );
    let lazy2 = LazyBlock::open(&reader, &blocks[2]).unwrap();
    assert!(lazy2.may_have_unshaped_rest_rows(false));
    assert!(
        reader
            .decode_block_soa(&blocks[2])
            .unwrap()
            .has_unshaped_rest_rows()
    );

    // Block 3 (dropped non-UTF-8 span): flag cleared.
    let d3 = reader.read_block_header(&blocks[3]).unwrap();
    assert_eq!(
        d3[ColumnKind::Cuts as usize].flags & FLAG_CUTS_NO_UNSHAPED_REST,
        0
    );
    let lazy3 = LazyBlock::open(&reader, &blocks[3]).unwrap();
    assert!(lazy3.may_have_unshaped_rest_rows(false));
    assert!(
        reader
            .decode_block_soa(&blocks[3])
            .unwrap()
            .has_unshaped_rest_rows()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn small_blocks_skip_minigroup_sparse_rows_stay_row_and_l2_adaptive_dict_covers_256k() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);

    let lookup_gran = |reader: &SegmentReader, term: u64| {
        let dir = reader
            .posting_dir(PostingSectionKind::Fts)
            .unwrap()
            .unwrap();
        let key = fts_posting_key(term, reader.has_canonical_posting_keys());
        let p_idx = dir.find_page(key).unwrap();
        let page = reader
            .read_posting_page(PostingSectionKind::Fts, dir.pages[p_idx])
            .unwrap();
        page.lookup_entry(key).unwrap().granularity
    };

    // 1. Small blocks (2 rows per block with block_events = 256 -> mg_size = 16):
    //    - No term may promote to MiniGroup16 because no block exceeds one mini-group.
    //    - Sparse medium term (72 rows across 36 blocks, <= block_df * 2) stays Row unconditionally
    //      even with 0 universal terms (saved_raw == 0).
    let small_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::clone(&shapes),
        block_events: 256,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let mut small_events = Vec::new();
    let mut seq = 1u64;
    for blk in 0..80usize {
        let stream = format!("small-{blk:03}");
        for row in 0..2usize {
            let sparse = if blk < 36 { " sparserowterm" } else { "" };
            let heavy = if blk < 45 { " smallblkheavy" } else { "" };
            // Distinct per-block token prevents universal terms (DF < 65% for all words).
            let body = format!(
                "s=1|t=grp{g:02} blk{blk:03} row{row}{sparse}{heavy}",
                g = blk % 4
            );
            small_events.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: &stream,
                    kind: "post",
                    key: None,
                    at_ms: 1_700_000_000_000 + i64::try_from(seq * 1000).unwrap(),
                    node_tag: b"mg-small",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }
    let small_path = dir.path().join("small-blocks-no-mg.eblk");
    write_segment_from_arc_slice(&small_path, Arc::from(small_events), &small_opts, 2).unwrap();
    let small_reader = SegmentReader::open(&small_path, Arc::clone(&codecs)).unwrap();
    assert_eq!(small_reader.block_count(), 80);
    let fts_dir = small_reader
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();
    for &pmeta in &fts_dir.pages {
        let page = small_reader
            .read_posting_page(PostingSectionKind::Fts, pmeta)
            .unwrap();
        for idx in 0..page.len() {
            let entry = page.entry(idx).unwrap();
            assert_ne!(
                entry.granularity,
                PostingGranularity::MiniGroup16,
                "small blocks (<= 1 mini-group/block) must never emit MiniGroup16"
            );
        }
    }
    let sparse_term = crate::index::query_trigrams("sparserowterm")[0];
    assert_eq!(
        lookup_gran(&small_reader, sparse_term),
        PostingGranularity::Row,
        "sparse medium term (<= 2 * block_df and <= 256) must remain Row unconditionally"
    );

    // 2. L2 compaction (zstd_level = 3, fast_text_codec = true) trains adaptive unified Rest+Text
    //    dictionary and applies it to Rest columns > 64 KiB (<= 256 KiB).
    let l1_opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &shapes,
        block_events: 128,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    let mut dict_events = Vec::new();
    // 39 small structured blocks + 1 large block with ~120 KiB raw Rest payload (> 64 KiB, <= 256 KiB).
    for blk in 0..39usize {
        let stream = format!("dict-s-{blk:02}");
        for row in 0..8usize {
            let body = format!(
                "s=42|meta={{\"service\":\"payments-api\",\"region\":\"us-east-1\",\"env\":\"prod\",\"blk\":{blk},\"row\":{row},\"status\":\"ok\"}}|t=structured text message payload for payments-api block {blk} row {row}"
            );
            dict_events.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: &stream,
                    kind: "post",
                    key: None,
                    at_ms: 1_700_005_000_000 + i64::try_from(seq * 1000).unwrap(),
                    node_tag: b"l2-dict",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }
    for row in 0..128usize {
        let repeated_meta = format!(
            "{{\"service\":\"payments-api\",\"region\":\"us-east-1\",\"env\":\"prod\",\"trace\":\"trace-{row:04}\",\"fields\":[{{\"k\":\"merchant_id\",\"v\":\"m-{row:04}\"}},{{\"k\":\"currency\",\"v\":\"USD\"}},{{\"k\":\"gateway\",\"v\":\"stripe-primary\"}},{{\"k\":\"tier\",\"v\":\"enterprise\"}},{{\"k\":\"shard\",\"v\":\"payments-shard-07\"}},{{\"k\":\"datacenter\",\"v\":\"iad-03\"}},{{\"k\":\"pipeline\",\"v\":\"ingest-v2\"}},{{\"k\":\"schema\",\"v\":\"payment.authorized.v4\"}},{{\"k\":\"attempt\",\"v\":\"1\"}},{{\"k\":\"route\",\"v\":\"/v4/payments/authorize\"}},{{\"k\":\"customer_segment\",\"v\":\"global-enterprise-north-america\"}},{{\"k\":\"settlement_bank\",\"v\":\"jpm-chase-commercial-clearing\"}},{{\"k\":\"risk_engine\",\"v\":\"radar-realtime-v7-enforced\"}},{{\"k\":\"compliance_profile\",\"v\":\"pci-dss-4-level-1-verified\"}},{{\"k\":\"idempotency_scope\",\"v\":\"checkout-order-authorization\"}}]}}"
        );
        let body = format!(
            "s=42|meta={repeated_meta}|t=large block payment authorization event {row:04} for payments-api"
        );
        dict_events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "dict-s-99-large",
                kind: "post",
                key: None,
                at_ms: 1_700_006_000_000 + i64::try_from(seq * 1000).unwrap(),
                node_tag: b"l2-dict",
                origin_seq: seq,
                parent: None,
                body: &body,
            },
        ));
        seq += 1;
    }

    let l1_path = dir.path().join("l1-for-l2-dict.eblk");
    write_segment(&l1_path, dict_events.clone(), &l1_opts).unwrap();
    let l1_reader = Arc::new(SegmentReader::open(&l1_path, Arc::clone(&codecs)).unwrap());
    assert!(!l1_reader.has_rest_dict());

    let l2_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: true,
        zstd_level: 3,
        shapes: Arc::clone(&shapes),
        block_events: 128,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let l2_path = dir.path().join("l2-adaptive-dict.eblk");
    let inputs: Arc<[CompactInput]> = Arc::from([CompactInput {
        reader: Arc::clone(&l1_reader),
        stream_indices: None,
        passthrough: PassthroughMode::Full,
        time_epoch_filter: None,
    }]);
    compact_segments_inner(&l2_path, &inputs, &l2_opts, 2, |v| v)
        .unwrap()
        .unwrap();
    let l2_reader = SegmentReader::open(&l2_path, Arc::clone(&codecs)).unwrap();
    assert!(
        l2_reader.has_rest_dict(),
        "L2 compaction (zstd_level = 3, fast_text_codec = true) must train adaptive Rest+Text dictionary"
    );

    let l2_blocks = l2_reader.all_blocks().unwrap();
    let large_meta = l2_blocks.last().copied().unwrap();
    let large_descs = l2_reader.read_block_header(&large_meta).unwrap();
    let rest_desc = large_descs[ColumnKind::Rest as usize];
    assert!(
        rest_desc.raw_len > (64 << 10) && rest_desc.raw_len <= (256 << 10),
        "expected Rest raw_len in (64 KiB, 256 KiB], got {}",
        rest_desc.raw_len
    );
    assert_ne!(
        rest_desc.flags & FLAG_ZSTD_SEG_DICT,
        0,
        "Rest column in (64 KiB, 256 KiB] must use segment Zstd dictionary"
    );

    let mut roundtrip = Vec::new();
    for meta in &l2_blocks {
        roundtrip.extend(l2_reader.read_block(meta).unwrap());
    }
    assert_eq!(roundtrip, dict_events);
}

#[test]
#[allow(clippy::too_many_lines)]
fn compact_cached_block_columns_and_streaming_compaction_reader() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };

    let mut events = Vec::new();
    let mut seq = 10u64;
    // Block 0: unit-stride sequences, constant event timestamp, constant ingested timestamp.
    for row in 0..16usize {
        events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-000-compact",
                kind: "msg",
                key: None,
                at_ms: 1_700_000_000_000,
                node_tag: b"soa",
                origin_seq: seq,
                parent: None,
                body: &format!("compact soa row {row}"),
            },
        ));
        seq += 1;
    }
    // Block 1: non-unit-stride sequences and varying timestamps.
    for row in 0..8usize {
        seq += 2;
        events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: "s-001-explicit",
                kind: "msg",
                key: None,
                at_ms: 1_700_000_100_000 + i64::try_from(row * 1000).unwrap(),
                node_tag: b"soa",
                origin_seq: seq,
                parent: None,
                body: &format!("explicit soa row {row}"),
            },
        ));
    }
    // Extra streams to span > PAGE_BLOCKS (2 BlockMeta pages) for streaming compaction open.
    for extra in 2..(PAGE_BLOCKS + 10) {
        seq += 1;
        events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: &format!("s-{extra:03}-page"),
                kind: "msg",
                key: None,
                at_ms: 1_700_000_200_000,
                node_tag: b"soa",
                origin_seq: seq,
                parent: None,
                body: "page stream row",
            },
        ));
    }

    let path = dir.path().join("compact-soa-streaming.eblk");
    write_segment(&path, events, &opts).unwrap();

    let query_reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
    let blocks = query_reader.all_blocks().unwrap();
    assert_eq!(blocks.len(), PAGE_BLOCKS + 10);
    assert!(query_reader.loaded_page_count() >= 2);

    let compact_cached = query_reader.decode_block_soa(&blocks[0]).unwrap();
    assert!(matches!(
        compact_cached.sequences_col(),
        SeqCol::UnitStride { start: 10, len: 16 }
    ));
    assert!(matches!(
        compact_cached.times_col(),
        TimeCol::Const {
            value: 1_700_000_000_000,
            len: 16
        }
    ));
    assert!(matches!(
        compact_cached.ingested_times_col(),
        TimeCol::Const {
            value: 1_700_000_000_050,
            len: 16
        }
    ));
    assert_eq!(compact_cached.sequences_col().len(), 16);
    assert_eq!(compact_cached.sequences_col().get(5), Some(15));
    assert_eq!(compact_cached.times_col().get(15), Some(1_700_000_000_000));

    let explicit_cached = query_reader.decode_block_soa(&blocks[1]).unwrap();
    assert!(matches!(
        explicit_cached.sequences_col(),
        SeqCol::Explicit(_)
    ));
    assert!(matches!(explicit_cached.times_col(), TimeCol::Explicit(_)));

    // Compaction reader streams multi-page BlockMeta without retaining pages in pages_cache.
    let seg_len = fs::metadata(&path).unwrap().len();
    let compact_reader = SegmentReader::open_for_compaction(&path, seg_len, codecs).unwrap();
    assert_eq!(compact_reader.loaded_page_count(), 0);
    let streamed_blocks = compact_reader.all_blocks().unwrap();
    assert_eq!(streamed_blocks.len(), PAGE_BLOCKS + 10);
    assert_eq!(
        compact_reader.loaded_page_count(),
        0,
        "open_for_compaction must stream BlockMeta pages without populating pages_cache"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn mixed_legacy_and_canonical_compaction_upgrades_postings_and_shrinks_key_headers() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);

    // 1. Open golden legacy segment (has_canonical_posting_keys() == false) alongside a fresh
    //    canonical segment, then compact both together.
    let golden_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden_v2/segment_v2.eblk");
    let legacy_reader = Arc::new(SegmentReader::open(&golden_path, Arc::clone(&codecs)).unwrap());
    assert!(!legacy_reader.has_canonical_posting_keys());
    assert_eq!(legacy_reader.top_streams(), None);
    assert_eq!(legacy_reader.top_senders(), None);

    let mut canonical_events = Vec::new();
    for i in 0..48u64 {
        let sender = if i % 3 == 0 {
            -1_001_000_000i64 - i64::try_from(i).unwrap()
        } else {
            101 + i64::try_from(i % 10).unwrap()
        };
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let body = format!(
            "s={sender}|t=canonical alpha{a}{b} token{i:03} привет золотой 你好世界 emoji\u{1f600}"
        );
        canonical_events.push(make_stored(
            100 + i,
            EventSpec {
                source: "chat",
                stream: "zzz-canonical",
                kind: "post",
                key: None,
                at_ms: 1_700_000_100_000 + i64::try_from(i * 1_000).unwrap(),
                node_tag: b"canon-node",
                origin_seq: 100 + i,
                parent: None,
                body: &body,
            },
        ));
    }
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::clone(&shapes),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let canon_path = dir.path().join("canon_input.eblk");
    write_segment_from_arc_slice(&canon_path, Arc::from(canonical_events), &opts, 2).unwrap();
    let canon_reader = Arc::new(SegmentReader::open(&canon_path, Arc::clone(&codecs)).unwrap());
    assert!(canon_reader.has_canonical_posting_keys());

    let inputs: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&legacy_reader),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&canon_reader),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);
    let merged_path = dir.path().join("mixed_merged.eblk");
    let (merged_sum, stats) =
        compact_segments_inner(&merged_path, &inputs, &opts, 2, fold_dedup_test)
            .unwrap()
            .unwrap();
    // Canonical input passed through zero-decode; legacy golden input decoded & upgraded cleanly.
    assert_eq!(stats.passthrough_blocks, canon_reader.block_count());
    assert!(stats.decoded_blocks > 0);

    let merged = SegmentReader::open(&merged_path, Arc::clone(&codecs)).unwrap();
    assert!(merged.has_canonical_posting_keys());
    assert_ne!(
        merged.trailer_flags() & TRAILER_FLAG_CANONICAL_POSTING_KEYS,
        0
    );
    assert_eq!(
        merged.event_count(),
        legacy_reader.event_count() + canon_reader.event_count()
    );

    // Verify FTS queries from BOTH legacy golden events and canonical events hit in merged postings
    // and in the legacy-hashed SegmentFilter.
    let fts_dir = merged
        .posting_dir(PostingSectionKind::Fts)
        .unwrap()
        .unwrap();
    for needle in [
        "golden",
        "привет",
        "你好黄金",
        "alpha",
        "token047",
        "你好世界",
        "emoji\u{1f600}",
    ] {
        for &legacy_term in crate::index::QueryTerms::from_needle(needle).as_slice() {
            let filter_hit = match &merged_sum.filter.fts {
                TermFilter4096::Bloom(b) => b.might_contain_u64(legacy_term),
                TermFilter4096::Fuse(f) => f.might_contain(legacy_term),
                TermFilter4096::None => false,
            };
            assert!(filter_hit, "SegmentFilter missed FTS term for {needle:?}");

            let canon_key = fts_posting_key(legacy_term, true);
            let pidx = fts_dir
                .find_page(canon_key)
                .unwrap_or_else(|| panic!("missing FTS page for {needle:?}"));
            let page = merged
                .read_posting_page(PostingSectionKind::Fts, fts_dir.pages[pidx])
                .unwrap();
            assert!(
                page.lookup_entry(canon_key).is_some(),
                "missing canonical FTS posting for {needle:?}"
            );
        }
    }

    // Verify Senders from BOTH legacy golden events (101, 102, 201, 202) and negative canonical
    // senders hit in canonical Senders postings and legacy-hashed SegmentFilter.
    let sender_dir = merged
        .posting_dir(PostingSectionKind::Senders)
        .unwrap()
        .unwrap();
    for sender in [101i64, 102, 201, 202, -1_001_000_000, -1_001_000_045] {
        let legacy_hash = hash_i64_u64(sender);
        let filter_hit = match &merged_sum.filter.senders {
            TermFilter2048::Bloom(b) => b.might_contain_u64(legacy_hash),
            TermFilter2048::Fuse(f) => f.might_contain(legacy_hash),
            TermFilter2048::None => false,
        };
        assert!(filter_hit, "SegmentFilter missed sender {sender}");

        let canon_key = crate::index::ordered_i64_to_u64(sender);
        let pidx = sender_dir
            .find_page(canon_key)
            .unwrap_or_else(|| panic!("missing Senders page for {sender}"));
        let page = merged
            .read_posting_page(PostingSectionKind::Senders, sender_dir.pages[pidx])
            .unwrap();
        assert!(
            page.lookup_entry(canon_key).is_some(),
            "missing canonical sender posting for {sender}"
        );
    }

    // 2. Measure Golomb-Rice key header savings directly: 512 dense canonical ASCII trigrams vs
    //    their 512 legacy splitmix64-hashed equivalents on an identical compact posting page.
    let mut canon_keys = Vec::with_capacity(512);
    let mut legacy_keys = Vec::with_capacity(512);
    for i in 0..512u32 {
        let a = char::from(b'a' + u8::try_from(i % 26).unwrap());
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap());
        let c = char::from(b'a' + u8::try_from((i / 676) % 26).unwrap());
        canon_keys.push(crate::index::pack_canonical_trigram(a, b, c));
        legacy_keys.push(crate::index::pack_trigram(a, b, c));
    }
    canon_keys.sort_unstable();
    legacy_keys.sort_unstable();

    let mut canon_bucket = crate::postings::BucketEncoded::default();
    let mut legacy_bucket = crate::postings::BucketEncoded::default();
    for (&ck, &lk) in canon_keys.iter().zip(legacy_keys.iter()) {
        canon_bucket.push_delta_ids(ck, PostingGranularity::Row, &[42]);
        legacy_bucket.push_delta_ids(lk, PostingGranularity::Row, &[42]);
    }
    let (_, canon_body) = crate::postings::encode_single_posting_bucket(&canon_bucket, 1);
    let (_, legacy_body) = crate::postings::encode_single_posting_bucket(&legacy_bucket, 1);
    assert!(
        canon_body.len() * 3 < legacy_body.len(),
        "expected canonical Golomb-Rice posting page ({} B) to be >3x smaller than legacy ({} B)",
        canon_body.len(),
        legacy_body.len()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn directory_topk_summary_exactness_across_fresh_write_passthrough_compaction_and_disabled_senders()
{
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);

    // 1. Fresh write with 90 streams (> 64) and 180 senders (> 128) including ties and negatives.
    let mut events = Vec::new();
    let mut expected_stream_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut expected_sender_counts: HashMap<i64, u64> = HashMap::new();
    let mut seq = 1u64;

    for s_idx in 0..90usize {
        let sname = format!("stream-{s_idx:03}");
        // Deliberate ties and distinct counts across top-64 and tail (26 tail streams).
        let n_rows = if s_idx < 20 {
            10 + (s_idx % 5)
        } else if s_idx < 64 {
            5
        } else if s_idx == 70 {
            4
        } else {
            1 + (s_idx % 3)
        };
        for r in 0..n_rows {
            let sender = match seq % 180 {
                0 => i64::MIN,
                1 => -1,
                2 => 0,
                3 => 1,
                4 => i64::MAX,
                k => i64::try_from(k).unwrap() - 90,
            };
            let body = format!("s={sender}|t=topk row {s_idx} {r}");
            *expected_stream_counts.entry(sname.clone()).or_insert(0) += 1;
            *expected_sender_counts.entry(sender).or_insert(0) += 1;
            events.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: &sname,
                    kind: "post",
                    key: None,
                    at_ms: 1_700_000_000_000 + i64::try_from(seq * 10).unwrap(),
                    node_tag: b"topk-n",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }
    // Add extra concentrated sender activity so top-128 vs tail-max (> 0) is non-trivial.
    for extra in 0..180i64 {
        let sender = match extra {
            0 => i64::MIN,
            1 => -1,
            2 => 0,
            3 => 1,
            4 => i64::MAX,
            k => k - 90,
        };
        let extra_rows = if extra < 30 {
            6
        } else if extra < 128 {
            3
        } else if extra == 150 {
            2
        } else {
            1
        };
        for _ in 0..extra_rows {
            let sname = "stream-000";
            let body = format!("s={sender}|t=extra sender boost");
            *expected_stream_counts.entry(sname.to_owned()).or_insert(0) += 1;
            *expected_sender_counts.entry(sender).or_insert(0) += 1;
            events.push(make_stored(
                seq,
                EventSpec {
                    source: "src",
                    stream: sname,
                    kind: "post",
                    key: None,
                    at_ms: 1_700_000_000_000 + i64::try_from(seq * 10).unwrap(),
                    node_tag: b"topk-n",
                    origin_seq: seq,
                    parent: None,
                    body: &body,
                },
            ));
            seq += 1;
        }
    }

    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::clone(&shapes),
        block_events: 16,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let fresh_path = dir.path().join("topk_fresh.eblk");
    write_segment_from_arc_slice(&fresh_path, Arc::from(events.clone()), &opts, 4).unwrap();
    let fresh_reader = Arc::new(SegmentReader::open(&fresh_path, Arc::clone(&codecs)).unwrap());
    assert_ne!(fresh_reader.trailer_flags() & TRAILER_FLAG_TOPK_SUMMARY, 0);

    let verify_topk = |reader: &SegmentReader,
                       stream_map: &BTreeMap<String, u64>,
                       sender_map: &HashMap<i64, u64>| {
        let mut all_streams: Vec<(u32, u64)> = reader
            .streams()
            .iter()
            .enumerate()
            .map(|(idx, sid)| (u32::try_from(idx).unwrap(), stream_map[sid.stream.as_ref()]))
            .collect();
        all_streams.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let want_top_streams = &all_streams[..all_streams.len().min(TOPK_SUMMARY_STREAMS)];
        let want_stream_tail = all_streams.get(TOPK_SUMMARY_STREAMS).map_or(0, |&(_, c)| c);
        let (got_streams, got_stream_tail) = reader.top_streams().expect("expected top_streams");
        assert_eq!(got_streams, want_top_streams);
        assert_eq!(got_stream_tail, want_stream_tail);

        let mut all_senders: Vec<(i64, u64)> = sender_map.iter().map(|(&s, &c)| (s, c)).collect();
        all_senders.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let want_top_senders = &all_senders[..all_senders.len().min(TOPK_SUMMARY_SENDERS)];
        let want_sender_tail = all_senders.get(TOPK_SUMMARY_SENDERS).map_or(0, |&(_, c)| c);
        let (got_senders, got_sender_tail) = reader.top_senders().expect("expected top_senders");
        assert_eq!(got_senders, want_top_senders);
        assert_eq!(got_sender_tail, want_sender_tail);
        assert!(reader.approx_bytes() > 0);
    };

    verify_topk(
        &fresh_reader,
        &expected_stream_counts,
        &expected_sender_counts,
    );
    assert!(fresh_reader.top_streams().unwrap().1 > 0);
    assert!(fresh_reader.top_senders().unwrap().1 > 0);

    // 2. Passthrough compaction combining `fresh_reader` with a second segment containing
    //    both overlapping senders and new streams + senders (including >= 16 sender pages to
    //    exercise parallel range-merge TopKTracker merging!).
    let mut extra_events = Vec::new();
    for i in 0..8_500u64 {
        let sname = format!("zzz-extra-{:03}", i % 75);
        let sender = 10_000 + i64::try_from(i).unwrap();
        let body = format!("s={sender}|t=parallel sender merge {i}");
        *expected_stream_counts.entry(sname.clone()).or_insert(0) += 1;
        *expected_sender_counts.entry(sender).or_insert(0) += 1;
        extra_events.push(make_stored(
            seq,
            EventSpec {
                source: "src",
                stream: &sname,
                kind: "post",
                key: None,
                at_ms: 1_700_001_000_000 + i64::try_from(seq * 10).unwrap(),
                node_tag: b"topk-n2",
                origin_seq: seq,
                parent: None,
                body: &body,
            },
        ));
        seq += 1;
    }
    let second_path = dir.path().join("topk_second.eblk");
    write_segment_from_arc_slice(&second_path, Arc::from(extra_events), &opts, 4).unwrap();
    let second_reader = Arc::new(SegmentReader::open(&second_path, Arc::clone(&codecs)).unwrap());
    assert!(
        second_reader
            .posting_dir(PostingSectionKind::Senders)
            .unwrap()
            .unwrap()
            .pages
            .len()
            >= 16
    );

    let pt_path = dir.path().join("topk_passthrough.eblk");
    let inputs: Arc<[CompactInput]> = Arc::from([
        CompactInput {
            reader: Arc::clone(&fresh_reader),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
        CompactInput {
            reader: Arc::clone(&second_reader),
            stream_indices: None,
            passthrough: PassthroughMode::Full,
            time_epoch_filter: None,
        },
    ]);
    let (_, stats) = compact_segments_inner(&pt_path, &inputs, &opts, 4, fold_dedup_test)
        .unwrap()
        .unwrap();
    assert!(stats.passthrough_blocks > 0);
    let pt_reader = SegmentReader::open(&pt_path, Arc::clone(&codecs)).unwrap();
    verify_topk(&pt_reader, &expected_stream_counts, &expected_sender_counts);

    // 3. Disabled sender indexing (`sender_enabled = false`) keeps `top_streams() == Some(...)`
    //    while reporting `top_senders() == None` (never confused with 0 senders!).
    let no_sender_opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: Arc::clone(&shapes),
        block_events: 16,
        index: IndexConfig {
            fts_enabled: true,
            sender_enabled: false,
        },
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });
    let no_sender_path = dir.path().join("topk_no_senders.eblk");
    write_segment_from_arc_slice(&no_sender_path, Arc::from(events), &no_sender_opts, 2).unwrap();
    let no_sender_reader = SegmentReader::open(&no_sender_path, Arc::clone(&codecs)).unwrap();
    assert!(no_sender_reader.top_streams().is_some());
    assert_eq!(no_sender_reader.top_senders(), None);

    // 4. Enabled sender indexing with genuinely 0 senders returns `Some((&[], 0))`.
    let zero_sender_events = vec![make_stored(
        1,
        EventSpec {
            source: "src",
            stream: "only-stream",
            kind: "note",
            key: None,
            at_ms: 1_700_000_000_000,
            node_tag: b"zero-s",
            origin_seq: 1,
            parent: None,
            body: "unshaped message with no sender",
        },
    )];
    let zero_sender_path = dir.path().join("topk_zero_senders.eblk");
    write_segment_from_arc_slice(&zero_sender_path, Arc::from(zero_sender_events), &opts, 1)
        .unwrap();
    let zero_sender_reader = SegmentReader::open(&zero_sender_path, codecs).unwrap();
    assert_eq!(
        zero_sender_reader.top_streams(),
        Some((&[(0u32, 1u64)][..], 0))
    );
    assert_eq!(zero_sender_reader.top_senders(), Some((&[][..], 0)));
}

#[test]
fn directory_topk_summary_decoder_rejects_malformed_inputs_without_oom() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    let path = dir.path().join("topk_corrupt_base.eblk");
    let events = vec![
        make_stored(
            1,
            EventSpec {
                source: "src",
                stream: "s0",
                kind: "msg",
                key: None,
                at_ms: 1_700_000_000_000,
                node_tag: b"c",
                origin_seq: 1,
                parent: None,
                body: "one",
            },
        ),
        make_stored(
            2,
            EventSpec {
                source: "src",
                stream: "s1",
                kind: "msg",
                key: None,
                at_ms: 1_700_000_000_001,
                node_tag: b"c",
                origin_seq: 2,
                parent: None,
                body: "two",
            },
        ),
    ];
    write_segment(&path, events, &opts).unwrap();
    let reader = SegmentReader::open(&path, codecs).unwrap();
    let mut base_dir = reader.dir.clone();
    base_dir.trailer_flags &= !TRAILER_FLAG_TOPK_SUMMARY;
    let base_without_topk = encode_directory(&base_dir, &[]);
    let flags_with_topk = base_dir.trailer_flags | TRAILER_FLAG_TOPK_SUMMARY;

    // 1. Unknown summary_flags bit rejected.
    let mut bad_flags = base_without_topk.clone();
    bad_flags.push(0x04);
    assert!(decode_directory(&bad_flags, 0, flags_with_topk).is_none());

    // 2. Oversized stream count (> TOPK_SUMMARY_STREAMS) rejected without OOM.
    let mut huge_count = base_without_topk.clone();
    huge_count.push(1);
    encode_uvarint(0, &mut huge_count);
    encode_uvarint(
        u64::try_from(TOPK_SUMMARY_STREAMS + 1).unwrap(),
        &mut huge_count,
    );
    assert!(decode_directory(&huge_count, 0, flags_with_topk).is_none());

    // 3. Non-zero tail_max when fewer than K entries are present rejected.
    let mut bad_tail = base_without_topk.clone();
    bad_tail.push(1);
    encode_uvarint(5, &mut bad_tail);
    encode_uvarint(1, &mut bad_tail);
    encode_uvarint(0, &mut bad_tail);
    encode_uvarint(10, &mut bad_tail);
    assert!(decode_directory(&bad_tail, 0, flags_with_topk).is_none());

    // 4. Out-of-order stream entries (wrong tie-break order) rejected.
    let mut bad_order = base_without_topk.clone();
    bad_order.push(1);
    encode_uvarint(0, &mut bad_order);
    encode_uvarint(2, &mut bad_order);
    encode_uvarint(1, &mut bad_order);
    encode_uvarint(5, &mut bad_order);
    encode_uvarint(0, &mut bad_order);
    encode_uvarint(5, &mut bad_order);
    assert!(decode_directory(&bad_order, 0, flags_with_topk).is_none());

    // 5. Zero event count in sender top-k rejected.
    let mut zero_sender_cnt = base_without_topk;
    zero_sender_cnt.push(2);
    encode_uvarint(0, &mut zero_sender_cnt);
    encode_uvarint(1, &mut zero_sender_cnt);
    encode_uvarint(0, &mut zero_sender_cnt);
    encode_uvarint(0, &mut zero_sender_cnt);
    assert!(decode_directory(&zero_sender_cnt, 0, flags_with_topk).is_none());
}

#[test]
fn fuse8_sender_and_parent_thresholds_activate_above_150_keys() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let shapes: Arc<[Arc<dyn Shape>]> = Arc::from([Arc::new(SenderTextShape) as Arc<dyn Shape>]);
    let opts = Arc::new(OwnedWriteOptions {
        codecs: Arc::clone(&codecs),
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes,
        block_events: 64,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
        boot_gen: 0,
    });

    // 120 unique senders & parents -> stays Bloom2048.
    let (events_small, _, _, _) = build_fuse8_test_events(120);
    let p_small = dir.path().join("fuse_threshold_120.eblk");
    let sum_small =
        write_segment_from_arc_slice(&p_small, Arc::from(events_small), &opts, 2).unwrap();
    assert!(sum_small.filter.senders.as_bloom().is_some());
    assert!(sum_small.filter.parents.as_bloom().is_some());

    // 200 unique senders & parents (> 150) -> upgrades to Fuse8 with zero false negatives.
    let (events_mid, _, expected_senders, expected_parents) = build_fuse8_test_events(200);
    let p_mid = dir.path().join("fuse_threshold_200.eblk");
    let sum_mid = write_segment_from_arc_slice(&p_mid, Arc::from(events_mid), &opts, 2).unwrap();
    let sender_fuse = sum_mid
        .filter
        .senders
        .as_fuse()
        .expect("expected Sender Fuse8 above 150 keys");
    let parent_fuse = sum_mid
        .filter
        .parents
        .as_fuse()
        .expect("expected Parent Fuse8 above 150 keys");
    for &sh in &expected_senders {
        assert!(sender_fuse.might_contain(sh));
    }
    for &ph in &expected_parents {
        assert!(parent_fuse.might_contain(ph));
    }
}

#[test]
fn stream_table_supports_more_than_65536_distinct_sources_in_legacy_and_compact_dicts() {
    let source_count = 65_540usize;
    let mut stream_ids = Vec::with_capacity(source_count + 1);
    for idx in 0..source_count {
        let source = InstanceName::try_from(format!("src-{idx:06}")).unwrap();
        stream_ids.push(StreamId {
            source: source.clone(),
            stream: kernel::Stream::try_from("s0").unwrap(),
        });
        if idx == source_count - 1 {
            stream_ids.push(StreamId {
                source,
                stream: kernel::Stream::try_from("s1").unwrap(),
            });
        }
    }
    let kinds = vec![Kind::try_from("msg").unwrap()];
    let nodes = vec![NodeId::from_public_key(b"wide-sources-node")];

    // Exact u16 boundary (65_536 distinct sources) stays in U16 mode.
    let at_u16_cap = StreamTable::from_stream_ids(&stream_ids[..65_536]).unwrap();
    assert!(!at_u16_cap.uses_u32_source_indices());
    assert_eq!(at_u16_cap.binary_search(&stream_ids[65_535]), Ok(65_535));
    let compact_at_cap = encode_dicts_compact(&stream_ids[..65_536], &kinds, &nodes);
    let decoded_at_cap = decode_dicts_compact(&compact_at_cap).unwrap();
    assert_eq!(decoded_at_cap.streams, at_u16_cap);
    assert!(!decoded_at_cap.streams.uses_u32_source_indices());

    // Above 65_536 distinct sources upgrades seamlessly to U32 mode across direct, compact, and legacy paths.
    let direct = StreamTable::from_stream_ids(&stream_ids).unwrap();
    assert!(direct.uses_u32_source_indices());
    assert_eq!(direct.len(), stream_ids.len());
    assert!(direct.approx_bytes() > at_u16_cap.approx_bytes());

    let compact_bytes = encode_dicts_compact(&stream_ids, &kinds, &nodes);
    let decoded_compact = decode_dicts_compact(&compact_bytes).unwrap();
    assert_eq!(decoded_compact.streams, direct);
    assert!(decoded_compact.streams.uses_u32_source_indices());

    let legacy_bytes = encode_dicts(&stream_ids, &kinds, &nodes);
    let decoded_legacy = decode_dicts(&legacy_bytes).unwrap();
    assert_eq!(decoded_legacy.streams, direct);
    assert!(decoded_legacy.streams.uses_u32_source_indices());

    let sample_indices = [0usize, 1, 65_535, 65_536, 65_537, 65_539, 65_540];
    for table in [&direct, &decoded_compact.streams, &decoded_legacy.streams] {
        for &idx in &sample_indices {
            let expected = &stream_ids[idx];
            assert_eq!(
                table.get_parts(idx),
                Some((&expected.source, expected.stream.as_ref()))
            );
            assert_eq!(table.get_owned(idx).as_ref(), Some(expected));
            assert_eq!(table.binary_search(expected), Ok(idx));
            assert!(table.has_source(&expected.source));
        }
        let last_source = &stream_ids[source_count].source;
        assert_eq!(
            table.prefix_range(last_source, "s"),
            (source_count - 1)..(source_count + 1)
        );
        let missing = StreamId {
            source: InstanceName::try_from("src-999999").unwrap(),
            stream: kernel::Stream::try_from("s0").unwrap(),
        };
        assert_eq!(table.binary_search(&missing), Err(stream_ids.len()));
        assert!(!table.has_source(&missing.source));
    }
}

fn encode_stream_topk_suffix(base: &[u8], tail_max: u64, entries: &[(u32, u64)]) -> Vec<u8> {
    let mut out = base.to_vec();
    out.push(1);
    encode_uvarint(tail_max, &mut out);
    encode_uvarint(entries.len() as u64, &mut out);
    for &(sid, cnt) in entries {
        encode_uvarint(u64::from(sid), &mut out);
        encode_uvarint(cnt, &mut out);
    }
    out
}

fn encode_sender_topk_suffix(base: &[u8], tail_max: u64, entries: &[(i64, u64)]) -> Vec<u8> {
    let mut out = base.to_vec();
    out.push(2);
    encode_uvarint(tail_max, &mut out);
    encode_uvarint(entries.len() as u64, &mut out);
    for &(sender, cnt) in entries {
        encode_uvarint(zigzag_encode(sender), &mut out);
        encode_uvarint(cnt, &mut out);
    }
    out
}

fn rewrite_segment_directory_crc_valid(clean: &[u8], dir: &super::format::Directory) -> Vec<u8> {
    let trailer = &clean[clean.len() - TRAILER_BYTES..];
    let old_dir_off =
        usize::try_from(u64::from_be_bytes(trailer[0..8].try_into().unwrap())).unwrap();
    let mut rewritten = clean[..old_dir_off].to_vec();
    let dir_blob = encode_directory(dir, &[]);
    let dir_off = u64::try_from(rewritten.len()).unwrap();
    let dir_len = u32::try_from(dir_blob.len()).unwrap();
    let dir_crc = crc32c::crc32c(&dir_blob);
    rewritten.extend_from_slice(&dir_blob);
    let tail_len = u32::try_from(rewritten.len() + TRAILER_BYTES).unwrap();
    let mut new_trailer = [0u8; TRAILER_BYTES];
    new_trailer[0..8].copy_from_slice(&dir_off.to_be_bytes());
    new_trailer[8..12].copy_from_slice(&dir_len.to_be_bytes());
    new_trailer[12..16].copy_from_slice(&dir_crc.to_be_bytes());
    new_trailer[16..20].copy_from_slice(&tail_len.to_be_bytes());
    new_trailer[20..24].copy_from_slice(&dir.trailer_flags.to_be_bytes());
    new_trailer[24..32].copy_from_slice(SEGMENT_MAGIC);
    rewritten.extend_from_slice(&new_trailer);
    rewritten
}

#[test]
fn directory_topk_summary_rejects_empty_streams_on_nonempty_segment_and_overflowing_sums() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = Arc::new(Codecs::default());
    let opts = SegmentWriteOptions {
        codecs: &codecs,
        text_codec: None,
        fast_text_codec: false,
        zstd_level: 1,
        shapes: &[],
        block_events: 8,
        index: IndexConfig::default(),
        sync_file: false,
        sync_parent_dir: false,
    };
    let path = dir.path().join("topk_bounds_base.eblk");
    let mk = |seq, stream| {
        make_stored(
            seq,
            EventSpec {
                source: "src",
                stream,
                kind: "msg",
                key: None,
                at_ms: 1_700_000_000_000 + i64::try_from(seq).unwrap(),
                node_tag: b"b",
                origin_seq: seq,
                parent: None,
                body: "payload",
            },
        )
    };
    write_segment(&path, vec![mk(1, "s0"), mk(2, "s1")], &opts).unwrap();
    let reader = SegmentReader::open(&path, Arc::clone(&codecs)).unwrap();
    let mut base_dir = reader.dir.clone();
    base_dir.trailer_flags &= !TRAILER_FLAG_TOPK_SUMMARY;
    let flags_with_topk = base_dir.trailer_flags | TRAILER_FLAG_TOPK_SUMMARY;
    let base_with_events = |event_count: u64| {
        let mut d = base_dir.clone();
        d.event_count = event_count;
        encode_directory(&d, &[])
    };
    let base_2 = base_with_events(2);
    let base_3 = base_with_events(3);
    let base_64 = base_with_events(64);
    let base_128 = base_with_events(128);
    let base_200 = base_with_events(200);
    let base_max = base_with_events(u64::MAX);

    let full_streams: Vec<(u32, u64)> = (0..u32::try_from(TOPK_SUMMARY_STREAMS).unwrap())
        .map(|i| (i, 1))
        .collect();
    for bad in [
        encode_stream_topk_suffix(&base_2, 0, &[]),
        encode_stream_topk_suffix(&base_2, 0, &[(0, 2), (1, 1)]),
        encode_stream_topk_suffix(&base_max, 0, &[(0, u64::MAX), (1, 1)]),
        encode_stream_topk_suffix(&base_2, 3, &full_streams),
        encode_stream_topk_suffix(&base_64, 1, &full_streams),
        encode_stream_topk_suffix(&base_200, 2, &full_streams),
        encode_stream_topk_suffix(&base_2, 0, &[(0, 1)]),
        encode_stream_topk_suffix(&base_3, 0, &[(0, 2), (0, 1)]),
    ] {
        assert!(decode_directory(&bad, 0, flags_with_topk).is_none());
    }

    let full_senders: Vec<(i64, u64)> = (0..i64::try_from(TOPK_SUMMARY_SENDERS).unwrap())
        .map(|i| (i, 1))
        .collect();
    for bad in [
        encode_sender_topk_suffix(&base_2, 0, &[(10, 2), (20, 1)]),
        encode_sender_topk_suffix(&base_max, 0, &[(10, u64::MAX), (20, 1)]),
        encode_sender_topk_suffix(&base_2, 3, &full_senders),
        encode_sender_topk_suffix(&base_200, 2, &full_senders),
        encode_sender_topk_suffix(&base_128, 1, &full_senders),
        encode_sender_topk_suffix(&base_3, 0, &[(10, 2), (10, 1)]),
    ] {
        assert!(decode_directory(&bad, 0, flags_with_topk).is_none());
    }
    for ok in [
        encode_sender_topk_suffix(&base_2, 0, &[]),
        encode_sender_topk_suffix(&base_2, 0, &[(10, 1)]),
    ] {
        assert!(decode_directory(&ok, 0, flags_with_topk).is_some());
    }

    // SegmentReader::open rejects a CRC-valid rewritten segment whose exact top_streams omits a dictionary stream.
    let clean = fs::read(&path).unwrap();
    let mut bad_dir = reader.dir.clone();
    bad_dir.top_streams = Box::from([(0u32, 2u64)]);
    bad_dir.stream_tail_max = 0;
    let corrupt_path = dir.path().join("topk_missing_dict_stream.eblk");
    fs::write(
        &corrupt_path,
        rewrite_segment_directory_crc_valid(&clean, &bad_dir),
    )
    .unwrap();
    assert!(matches!(
        SegmentReader::open(&corrupt_path, codecs),
        Err(SegmentError::Corrupt { .. })
    ));
}
