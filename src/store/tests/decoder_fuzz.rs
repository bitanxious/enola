#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "files")]
use kernel::{CodecId, FileHash};
use kernel::{
    Codecs, DedupKey, Event, Extracted, InstanceName, JournalReader, Key, Kind, KindVersion,
    NodeId, Origin, Payload, Sequence, Shape, Stream, StreamId, Timestamp,
};
#[cfg(feature = "files")]
use store::{
    ActivePackWriter, CHUNK_MAGIC, ChunkManifest, ChunkRef, IDX_MAGIC, PACK_MAGIC, PackId,
    ShardTableReader, read_sealed_pack_footer, read_sealed_pack_footer_bytes, write_shard_table,
};
use store::{
    ActiveWal, ColumnKind, SEGMENT_MAGIC, SegmentFilter, SegmentReader, Store, StoreConfig,
    WAL_MAGIC,
};

const DEFAULT_SEED: u64 = 0xdec0_de77_f022_0003;
const DEFAULT_CASES: usize = 160;
const DEFAULT_FSYNC_CASES: usize = 48;
const BLOCK_HEADER_BYTES: usize = 11 * 20;
const ALL_COLUMNS: [ColumnKind; 11] = [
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
];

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

fn mutate_in_place(rng: &mut SplitMix64, buf: &mut Vec<u8>) {
    match rng.gen_range(5) {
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
            let extra = 1 + rng.gen_range(48);
            let old = buf.len();
            buf.resize(old + extra, 0);
            rng.fill_bytes(&mut buf[old..]);
        }
        3 if buf.len() >= 4 => {
            let idx = rng.gen_range(buf.len() - 3);
            let interesting: [u32; 6] = [0, 1, 2, 0xffff, 0x7fff_ffff, u32::MAX];
            let v = interesting[rng.gen_range(interesting.len())];
            let bytes = if rng.gen_range(2) == 0 {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            };
            buf[idx..idx + 4].copy_from_slice(&bytes);
        }
        _ if !buf.is_empty() => {
            let start = rng.gen_range(buf.len());
            let span = (1 + rng.gen_range(16)).min(buf.len() - start);
            rng.fill_bytes(&mut buf[start..start + span]);
        }
        _ => {}
    }
}

struct FuzzShape;

impl Shape for FuzzShape {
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

fn make_codecs() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

fn build_seed_events() -> Vec<Event> {
    let origin_node = NodeId::from_public_key(b"fuzz-origin");
    let parent_node = NodeId::from_public_key(b"fuzz-parent");
    let mut events = Vec::with_capacity(24);
    for i in 0..24u64 {
        let stream = if i % 2 == 0 { "room-a" } else { "room-b" };
        let kind = if i % 3 == 0 { "post" } else { "note" };
        let at = 1_700_000_000_000 + i64::try_from(i).unwrap() * 250;
        let payload = if kind == "post" {
            format!("s={}|t=hello world привет 你好 event {i}", 10 + (i % 5))
        } else {
            format!("plain note payload {i}")
        };
        events.push(Event {
            source: InstanceName::try_from("fuzz-src").unwrap(),
            kind: Kind::try_from(kind).unwrap(),
            version: 1,
            stream: Stream::try_from(stream).unwrap(),
            key: (i % 2 == 0).then(|| Key::try_from(format!("key-{}", i % 6).as_str()).unwrap()),
            at: Timestamp::from_millis(at),
            ingested_at: Timestamp::from_millis(at + 15),
            origin: Some(Origin {
                node: origin_node,
                sequence: Sequence::new(NonZeroU64::new(i + 1).unwrap()),
            }),
            parent: (i % 4 == 0).then(|| Origin {
                node: parent_node,
                sequence: Sequence::new(NonZeroU64::new(i + 100).unwrap()),
            }),
            dedup_key: (i % 3 == 0).then(|| DedupKey::of(format!("dedup-{i}").as_bytes())),
            payload: Payload::from(payload.as_bytes()),
        });
    }
    events
}

fn build_column_transform_seed_events() -> Vec<Event> {
    let mut events = Vec::with_capacity(64);
    for i in 0..64u64 {
        let stream = match i / 8 {
            0 => "col-empty-gcd",
            1 => "col-range-const",
            2 => "col-bloom-mixed",
            n => match n % 4 {
                0 => "col-extra-a",
                1 => "col-extra-b",
                2 => "col-extra-c",
                _ => "col-extra-d",
            },
        };
        let (at, ing, key) = if i < 8 {
            (
                1_700_000_000_000 + i64::try_from(i).unwrap() * 1_000,
                1_700_000_000_000,
                None,
            )
        } else if i < 16 {
            (
                1_700_000_100_000,
                1_700_000_100_000 + i64::try_from(i).unwrap() * 1_000,
                Some(Key::try_from(format!("rk-{i:02}").as_str()).unwrap()),
            )
        } else {
            (
                1_700_000_200_000 + i64::try_from(i).unwrap() * 1_000,
                1_700_000_200_000 + i64::try_from(i).unwrap() * 500,
                Some(Key::try_from(format!("bk-{:02}", (i * 7) % 19).as_str()).unwrap()),
            )
        };
        events.push(Event {
            source: InstanceName::try_from("fuzz-src").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from(stream).unwrap(),
            key,
            at: Timestamp::from_millis(at),
            ingested_at: Timestamp::from_millis(ing),
            origin: None,
            parent: None,
            dedup_key: None,
            payload: Payload::from(
                format!("s=42|t=coltrans transposed cuts payload {i}").as_bytes(),
            ),
        });
    }
    events
}

fn build_seed_segment_from_events(
    codecs: &Arc<Codecs>,
    events: &[Event],
) -> (Vec<u8>, Vec<u8>, Vec<u64>) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_events = 8;
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(FuzzShape)];
    let store = Store::open(cfg, Arc::clone(codecs), shapes).unwrap();
    store.append(events).unwrap();
    let sealed = store.seal_wal().unwrap();
    assert_eq!(sealed.len(), 1);
    let live = store.manifest().unwrap().live_segments().unwrap();
    let seg_meta = live.iter().find(|m| m.seg_id == sealed[0]).unwrap();
    let seg_path = dir.path().join(&seg_meta.rel_path);
    let seg_bytes = fs::read(&seg_path).unwrap();
    let reader = SegmentReader::open(&seg_path, Arc::clone(codecs)).unwrap();
    let block_offsets: Vec<u64> = reader
        .all_blocks()
        .unwrap()
        .into_iter()
        .map(|b| b.file_offset)
        .collect();
    let filter_bytes = reader.filter().unwrap().encode();
    (seg_bytes, filter_bytes, block_offsets)
}

fn build_seed_segment_and_filter(codecs: &Arc<Codecs>) -> (Vec<u8>, Vec<u8>, Vec<u64>) {
    build_seed_segment_from_events(codecs, &build_seed_events())
}

fn exercise_segment_bytes(path: &Path, bytes: &[u8], codecs: &Arc<Codecs>) {
    fs::write(path, bytes).unwrap();
    let Ok(reader) = SegmentReader::open(path, Arc::clone(codecs)) else {
        return;
    };
    let _ = reader.filter();
    if let Ok(blocks) = reader.all_blocks() {
        for block in blocks.iter().take(4) {
            let _ = reader.read_block(block);
            for col in ALL_COLUMNS {
                let _ = reader.read_column(block, col);
            }
        }
    }
    if let Some(first_stream) = reader.streams().first() {
        let key = Key::try_from("rk-08").unwrap();
        let _ = reader.overlay_for(first_stream, &key);
    }
}

fn exercise_corrupt_store_find(
    base_dir: &Path,
    seg_rel: &str,
    mutated: &[u8],
    codecs: &Arc<Codecs>,
) {
    let seg_path = base_dir.join(seg_rel);
    fs::write(&seg_path, mutated).unwrap();
    let mut cfg = StoreConfig::new(base_dir);
    cfg.block_events = 8;
    let Ok(store) = Store::open(cfg, Arc::clone(codecs), vec![Arc::new(FuzzShape)]) else {
        return;
    };
    let sid = StreamId {
        source: InstanceName::try_from("fuzz-src").unwrap(),
        stream: Stream::try_from("col-range-const").unwrap(),
    };
    let key = Key::try_from("rk-08").unwrap();
    let _ = store.find(&sid, &key);
    let mut keys = HashSet::new();
    keys.insert(key);
    let _ = store.newest_of(&sid, &keys);
}

#[allow(clippy::too_many_lines)]
#[test]
fn fuzz_segment_reader_and_filter_never_panic_or_oom() {
    let seed = fuzz_seed();
    let cases = fuzz_cases(DEFAULT_CASES);
    let mut rng = SplitMix64::new(seed);
    let codecs = make_codecs();
    let (valid_seg, valid_filter, block_offsets) = build_seed_segment_and_filter(&codecs);
    let dir = tempfile::tempdir().unwrap();
    let seg_path = dir.path().join("fuzz.eblk");

    // Extract valid directory offset/len from trailer for CRC-recomputing mutations.
    let tail = &valid_seg[valid_seg.len() - 32..];
    let dir_off = usize::try_from(u64::from_be_bytes(tail[0..8].try_into().unwrap())).unwrap();
    let dir_len = u32::from_be_bytes(tail[8..12].try_into().unwrap()) as usize;

    for case in 0..cases {
        // 1. SegmentFilter::decode
        let mut fbuf = if case % 3 == 0 {
            let mut v = vec![0u8; rng.gen_range(1_200)];
            rng.fill_bytes(&mut v);
            v
        } else {
            let mut v = valid_filter.clone();
            mutate_in_place(&mut rng, &mut v);
            v
        };
        if case % 5 == 0 && !fbuf.is_empty() {
            fbuf[0] = u8::try_from(rng.next_u64() & 0xff).unwrap();
        }
        let _ = SegmentFilter::decode(&fbuf);

        // 2. SegmentReader::open + all_blocks + read_block + read_column
        let mut sbuf = match case % 5 {
            0 => {
                // Arbitrary random bytes (sometimes with valid magic prefix/suffix).
                let len = rng.gen_range(512);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                if len >= 40 && case % 10 == 0 {
                    v[..8].copy_from_slice(SEGMENT_MAGIC);
                    v[len - 8..].copy_from_slice(SEGMENT_MAGIC);
                }
                v
            }
            1 => {
                // Raw byte mutation of valid segment.
                let mut v = valid_seg.clone();
                mutate_in_place(&mut rng, &mut v);
                v
            }
            2 => {
                // CRC-recomputing directory mutation: flips bytes inside directory, recomputes trailer dir_crc32c!
                let mut v = valid_seg.clone();
                if dir_off + dir_len <= v.len() - 32 && dir_len > 0 {
                    let flips = 1 + rng.gen_range(3);
                    for _ in 0..flips {
                        let pos = dir_off + rng.gen_range(dir_len);
                        v[pos] ^= 1u8 << rng.gen_range(8);
                    }
                    let new_crc = crc32c::crc32c(&v[dir_off..dir_off + dir_len]);
                    let trailer_start = v.len() - 32;
                    v[trailer_start + 12..trailer_start + 16]
                        .copy_from_slice(&new_crc.to_be_bytes());
                }
                v
            }
            3 => {
                // CRC-recomputing column payload mutation: flips bytes inside a column body and recomputes its CRC!
                let mut v = valid_seg.clone();
                if let Some(&blk_off_u64) = block_offsets.get(rng.gen_range(block_offsets.len())) {
                    let blk_off = usize::try_from(blk_off_u64).unwrap();
                    let col_idx = rng.gen_range(11);
                    let hdr_base = blk_off + col_idx * 20;
                    if hdr_base + 20 <= v.len() {
                        let rel = u32::from_be_bytes(v[hdr_base..hdr_base + 4].try_into().unwrap())
                            as usize;
                        let packed =
                            u32::from_be_bytes(v[hdr_base + 4..hdr_base + 8].try_into().unwrap())
                                as usize;
                        let data_start = blk_off + BLOCK_HEADER_BYTES + rel;
                        if packed > 0 && data_start + packed <= v.len() {
                            let flips = 1 + rng.gen_range(3);
                            for _ in 0..flips {
                                let pos = data_start + rng.gen_range(packed);
                                v[pos] ^= 1u8 << rng.gen_range(8);
                            }
                            let new_crc = crc32c::crc32c(&v[data_start..data_start + packed]);
                            v[hdr_base + 16..hdr_base + 20].copy_from_slice(&new_crc.to_be_bytes());
                        }
                    }
                }
                v
            }
            _ => {
                // Adversarial column header mutation (extreme raw_len / flags / codec) with valid payload CRC.
                let mut v = valid_seg.clone();
                if let Some(&blk_off_u64) = block_offsets.get(rng.gen_range(block_offsets.len())) {
                    let blk_off = usize::try_from(blk_off_u64).unwrap();
                    let col_idx = rng.gen_range(11);
                    let hdr_base = blk_off + col_idx * 20;
                    if hdr_base + 20 <= v.len() {
                        match rng.gen_range(3) {
                            0 => {
                                // Extreme raw_len (OOM bomb test).
                                let bad_raw = if rng.gen_range(2) == 0 {
                                    u32::MAX
                                } else {
                                    1u32 << 28
                                };
                                v[hdr_base + 8..hdr_base + 12]
                                    .copy_from_slice(&bad_raw.to_be_bytes());
                            }
                            1 => {
                                // Mutate flags/codec.
                                let bad_codec = u16::try_from(rng.next_u64() & 0x0f).unwrap();
                                let bad_flags = u16::try_from(rng.next_u64() & 0xffff).unwrap();
                                v[hdr_base + 12..hdr_base + 14]
                                    .copy_from_slice(&bad_codec.to_be_bytes());
                                v[hdr_base + 14..hdr_base + 16]
                                    .copy_from_slice(&bad_flags.to_be_bytes());
                            }
                            _ => {
                                // Mutate rel_offset / packed_len.
                                let bad_packed =
                                    u32::try_from(rng.next_u64() & 0xffff_ffff).unwrap();
                                v[hdr_base + 4..hdr_base + 8]
                                    .copy_from_slice(&bad_packed.to_be_bytes());
                            }
                        }
                    }
                }
                v
            }
        };
        if sbuf.len() > valid_seg.len() + 1024 {
            sbuf.truncate(valid_seg.len() + 1024);
        }
        exercise_segment_bytes(&seg_path, &sbuf, &codecs);
    }

    // 3. Column-transform targeted fuzzing: column flags (0..=6), gcd1000 overflow, truncated
    // transposed Cuts, compressed metadata, and corrupt adaptive KeyFilterPage via Store::find/newest_of.
    let (col_seg, col_filter, col_offsets) =
        build_seed_segment_from_events(&codecs, &build_column_transform_seed_events());
    let col_store_dir = tempfile::tempdir().unwrap();
    let mut col_cfg = StoreConfig::new(col_store_dir.path());
    col_cfg.block_events = 8;
    let col_rel = {
        let s = Store::open(col_cfg, Arc::clone(&codecs), vec![Arc::new(FuzzShape)]).unwrap();
        s.append(&build_column_transform_seed_events()).unwrap();
        let sealed = s.seal_wal().unwrap();
        let live = s.manifest().unwrap().live_segments().unwrap();
        live.iter()
            .find(|m| m.seg_id == sealed[0])
            .unwrap()
            .rel_path
            .clone()
    };
    let col_tail = &col_seg[col_seg.len() - 32..];
    let col_dir_off =
        usize::try_from(u64::from_be_bytes(col_tail[0..8].try_into().unwrap())).unwrap();
    let col_dir_len = u32::from_be_bytes(col_tail[8..12].try_into().unwrap()) as usize;

    for case in 0..cases.min(128) {
        let mut fbuf = col_filter.clone();
        mutate_in_place(&mut rng, &mut fbuf);
        let _ = SegmentFilter::decode(&fbuf);

        let mut v = col_seg.clone();
        match case % 4 {
            0 => {
                // Inject gcd1000 * 1000 overflow (0xff uvarint bytes) or truncated transposed Cuts with valid CRC.
                if let Some(&blk_off_u64) = col_offsets.get(rng.gen_range(col_offsets.len())) {
                    let blk_off = usize::try_from(blk_off_u64).unwrap();
                    let col_idx = if case % 8 == 0 {
                        ColumnKind::Times as usize
                    } else {
                        ColumnKind::Cuts as usize
                    };
                    let hdr = blk_off + col_idx * 20;
                    if hdr + 20 <= v.len() {
                        let rel = u32::from_be_bytes(v[hdr..hdr + 4].try_into().unwrap()) as usize;
                        let packed =
                            u32::from_be_bytes(v[hdr + 4..hdr + 8].try_into().unwrap()) as usize;
                        let start = blk_off + BLOCK_HEADER_BYTES + rel;
                        if packed > 0 && start + packed <= v.len() {
                            if col_idx == ColumnKind::Times as usize {
                                v[start..start + packed].fill(0xff);
                                let flags = (1u16 << 4) | (1u16 << 5);
                                v[hdr + 14..hdr + 16].copy_from_slice(&flags.to_be_bytes());
                            } else {
                                v[start + packed - 1] = 0x80;
                                let flags = 1u16 << 6;
                                v[hdr + 14..hdr + 16].copy_from_slice(&flags.to_be_bytes());
                            }
                            let new_crc = crc32c::crc32c(&v[start..start + packed]);
                            v[hdr + 16..hdr + 20].copy_from_slice(&new_crc.to_be_bytes());
                        }
                    }
                }
            }
            1 => {
                // Mutate column flag bits across all 0..=7 combinations on random block columns.
                if let Some(&blk_off_u64) = col_offsets.get(rng.gen_range(col_offsets.len())) {
                    let blk_off = usize::try_from(blk_off_u64).unwrap();
                    let col_idx = rng.gen_range(11);
                    let hdr = blk_off + col_idx * 20;
                    if hdr + 20 <= v.len() {
                        let flags = u16::try_from(rng.next_u64() & 0x00ff).unwrap();
                        v[hdr + 14..hdr + 16].copy_from_slice(&flags.to_be_bytes());
                    }
                }
            }
            2 => {
                // Mutate directory + recompute trailer CRC (covers adaptive KeyFilterPage & compressed metadata offsets/flags).
                if col_dir_off + col_dir_len <= v.len() - 32 && col_dir_len > 0 {
                    let pos = col_dir_off + rng.gen_range(col_dir_len);
                    v[pos] ^= 1u8 << rng.gen_range(8);
                    let new_crc = crc32c::crc32c(&v[col_dir_off..col_dir_off + col_dir_len]);
                    let t_start = v.len() - 32;
                    v[t_start + 12..t_start + 16].copy_from_slice(&new_crc.to_be_bytes());
                }
            }
            _ => {
                // Corrupt metadata/key-filter payload bytes between last block and directory.
                let meta_start = col_offsets
                    .last()
                    .copied()
                    .and_then(|o| usize::try_from(o).ok())
                    .unwrap_or(0)
                    .min(col_dir_off);
                if meta_start < col_dir_off {
                    let span = col_dir_off - meta_start;
                    let pos = meta_start + rng.gen_range(span);
                    v[pos] ^= 1u8 << rng.gen_range(8);
                }
            }
        }
        exercise_segment_bytes(&seg_path, &v, &codecs);
        if case % 8 == 0 {
            exercise_corrupt_store_find(col_store_dir.path(), &col_rel, &v, &codecs);
        }
    }

    // 4. Filter v2 and hot-tail targeted fuzzing: SegmentFilter v2 (tag 0x30), detached FilterBlob +
    // hot_index_dirs, compact Golomb-Rice posting pages, byte-transposed ingested pages, and
    // Store::query exercising both full decode and one-shot cold posting lookup.
    let hottail_store_dir = tempfile::tempdir().unwrap();
    let mut hottail_cfg = StoreConfig::new(hottail_store_dir.path());
    hottail_cfg.block_events = 8;
    let hottail_events = build_column_transform_seed_events();
    let (hottail_seg, hottail_rel) = {
        let s = Store::open(hottail_cfg, Arc::clone(&codecs), vec![Arc::new(FuzzShape)]).unwrap();
        s.append(&hottail_events).unwrap();
        let sealed = s.seal_wal().unwrap();
        let live = s.manifest().unwrap().live_segments().unwrap();
        let rel = live
            .iter()
            .find(|m| m.seg_id == sealed[0])
            .unwrap()
            .rel_path
            .clone();
        let bytes = fs::read(hottail_store_dir.path().join(&rel)).unwrap();
        (bytes, rel)
    };
    let hottail_tail = &hottail_seg[hottail_seg.len() - 32..];
    let hottail_dir_off =
        usize::try_from(u64::from_be_bytes(hottail_tail[0..8].try_into().unwrap())).unwrap();
    let hottail_dir_len = u32::from_be_bytes(hottail_tail[8..12].try_into().unwrap()) as usize;

    for case in 0..cases.min(96) {
        // Fuzz SegmentFilter v2 tag 0x30 + arbitrary 16-bit v2_flags.
        let mut v2_buf = vec![0x30u8; 3 + rng.gen_range(512)];
        rng.fill_bytes(&mut v2_buf[1..]);
        let _ = SegmentFilter::decode(&v2_buf);

        let mut v = hottail_seg.clone();
        match case % 3 {
            0 => {
                // Mutate hot-tail directory with recomputed trailer CRC + toggle bit 5/6 flags.
                if hottail_dir_off + hottail_dir_len <= v.len() - 32 && hottail_dir_len > 0 {
                    let pos = hottail_dir_off + rng.gen_range(hottail_dir_len);
                    v[pos] ^= 1u8 << rng.gen_range(8);
                    let new_crc =
                        crc32c::crc32c(&v[hottail_dir_off..hottail_dir_off + hottail_dir_len]);
                    let t_start = v.len() - 32;
                    v[t_start + 12..t_start + 16].copy_from_slice(&new_crc.to_be_bytes());
                }
            }
            1 => {
                // Corrupt detached FilterBlob, hot_index_dirs, or compact posting/ingested bodies.
                let span = hottail_dir_off.max(1);
                let pos = rng.gen_range(span);
                v[pos] ^= 1u8 << rng.gen_range(8);
            }
            _ => {
                mutate_in_place(&mut rng, &mut v);
            }
        }
        exercise_segment_bytes(&seg_path, &v, &codecs);
        if case % 6 == 0 {
            let hottail_path = hottail_store_dir.path().join(&hottail_rel);
            fs::write(&hottail_path, &v).unwrap();
            let mut qcfg = StoreConfig::new(hottail_store_dir.path());
            qcfg.block_events = 8;
            if let Ok(s) = Store::open(qcfg, Arc::clone(&codecs), vec![Arc::new(FuzzShape)]) {
                let _ = s.query(&kernel::Query {
                    text: Some("coltrans".to_owned()),
                    ..kernel::Query::default()
                });
                let _ = s.query(&kernel::Query {
                    text: Some("xyz".to_owned()),
                    ..kernel::Query::default()
                });
            }
        }
    }
}

#[test]
fn fuzz_active_wal_open_all_and_open_unsealed_never_panic_or_oom() {
    let seed = fuzz_seed().wrapping_add(1);
    let cases = fuzz_cases(DEFAULT_FSYNC_CASES);
    let mut rng = SplitMix64::new(seed);

    let seed_dir = tempfile::tempdir().unwrap();
    let mut wal = ActiveWal::open_all(seed_dir.path(), 1).unwrap().1;
    wal.append(Sequence::FIRST, &build_seed_events()[..6])
        .unwrap();
    let valid_wal = fs::read(wal.path()).unwrap();
    drop(wal);

    let work_dir = tempfile::tempdir().unwrap();
    let wal_file = work_dir.path().join("00000000000000000001.elog");
    let rotated_file = work_dir.path().join("00000000000000000002.elog");

    for case in 0..cases {
        let _ = fs::remove_file(&rotated_file);
        let buf = match case % 4 {
            0 => {
                let len = rng.gen_range(256);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                if len >= 16 && case % 8 == 0 {
                    v[..8].copy_from_slice(WAL_MAGIC);
                }
                v
            }
            1 => {
                let mut v = valid_wal.clone();
                mutate_in_place(&mut rng, &mut v);
                v
            }
            2 => {
                // CRC-recomputing frame body mutation: bypasses WAL CRC gate to fuzz inner event decoder!
                let mut v = valid_wal.clone();
                if v.len() > 16 {
                    let body_len = u32::from_be_bytes(v[8..12].try_into().unwrap()) as usize;
                    if 16 + body_len <= v.len() && body_len > 0 {
                        let flips = 1 + rng.gen_range(4);
                        for _ in 0..flips {
                            let pos = 16 + rng.gen_range(body_len);
                            v[pos] ^= 1u8 << rng.gen_range(8);
                        }
                        let new_crc = crc32c::crc32c(&v[16..16 + body_len]);
                        v[12..16].copy_from_slice(&new_crc.to_be_bytes());
                    }
                }
                v
            }
            _ => {
                // Synthetic WAL frame with valid header & CRC32C over random body bytes.
                let body_len = rng.gen_range(192);
                let mut body = vec![0u8; body_len];
                rng.fill_bytes(&mut body);
                let mut v = Vec::with_capacity(16 + body_len);
                v.extend_from_slice(WAL_MAGIC);
                v.extend_from_slice(&u32::try_from(body_len).unwrap().to_be_bytes());
                v.extend_from_slice(&crc32c::crc32c(&body).to_be_bytes());
                v.extend_from_slice(&body);
                v
            }
        };
        fs::write(&wal_file, &buf).unwrap();
        if case % 5 == 0 {
            fs::write(&rotated_file, &valid_wal).unwrap();
            let mut skip = HashSet::new();
            skip.insert(2);
            let _ = ActiveWal::open_unsealed(work_dir.path(), 1, &skip);
        } else {
            let _ = ActiveWal::open_all(work_dir.path(), 1);
        }
    }
}

#[cfg(feature = "files")]
#[allow(clippy::too_many_lines)]
#[test]
fn fuzz_pack_shard_and_chunk_manifest_decoders_never_panic_or_oom() {
    let seed = fuzz_seed().wrapping_add(2);
    let cases = fuzz_cases(DEFAULT_CASES);
    let mut rng = SplitMix64::new(seed);
    let dir = tempfile::tempdir().unwrap();

    // Build valid active pack, sealed pack, shard table, and chunk manifest seeds.
    let seed_active_path = dir.path().join("seed_active.pack");
    let mut writer = ActivePackWriter::create(&seed_active_path, PackId(7), false).unwrap();
    let blob_a = b"alpha blob payload for pack fuzzing";
    let blob_b = b"beta blob payload repeated repeated repeated";
    let loc_a = writer
        .append(
            FileHash::of(blob_a),
            blob_a.len() as u64,
            CodecId(0),
            0,
            blob_a,
        )
        .unwrap();
    let loc_b = writer
        .append(
            FileHash::of(blob_b),
            blob_b.len() as u64,
            CodecId(0),
            0,
            blob_b,
        )
        .unwrap();
    let valid_active = fs::read(&seed_active_path).unwrap();
    let (_summary, mut sealed_entries) = writer.seal().unwrap();
    let valid_sealed = fs::read(&seed_active_path).unwrap();

    let seed_shard_path = dir.path().join("seed.idx");
    write_shard_table(&seed_shard_path, &mut sealed_entries).unwrap();
    let valid_shard = fs::read(&seed_shard_path).unwrap();

    let valid_manifest = ChunkManifest {
        raw_size: (blob_a.len() + blob_b.len()) as u64,
        chunk_size: 4096,
        chunks: vec![
            ChunkRef {
                hash: loc_a.hash,
                raw_len: u32::try_from(blob_a.len()).unwrap(),
            },
            ChunkRef {
                hash: loc_b.hash,
                raw_len: u32::try_from(blob_b.len()).unwrap(),
            },
        ],
    }
    .encode();

    let active_scratch = dir.path().join("fuzz_active.pack");
    let sealed_scratch = dir.path().join("fuzz_sealed.pack");
    let shard_scratch = dir.path().join("fuzz_shard.idx");

    for case in 0..cases {
        // 1. ActivePackWriter::open_recover (raw + mutated + CRC-recomputed record hdr/body).
        // Capped at DEFAULT_FSYNC_CASES (unless ENOLA_FUZZ_CASES is set) since torn-tail recovery fsyncs.
        if case < fuzz_cases(DEFAULT_FSYNC_CASES) {
            let abuf = match case % 3 {
                0 => {
                    let mut v = vec![0u8; rng.gen_range(256)];
                    rng.fill_bytes(&mut v);
                    if v.len() >= 20 {
                        v[0..8].copy_from_slice(PACK_MAGIC);
                        v[8..16].copy_from_slice(&7u64.to_be_bytes());
                    }
                    v
                }
                1 => {
                    let mut v = valid_active.clone();
                    mutate_in_place(&mut rng, &mut v);
                    v
                }
                _ => {
                    // Mutate first record header/body and recompute both body CRC and header CRC!
                    let mut v = valid_active.clone();
                    if v.len() >= 80 {
                        let pos = 20 + rng.gen_range(52);
                        v[pos] ^= 1u8 << rng.gen_range(8);
                        let packed_sz = u32::from_be_bytes(v[60..64].try_into().unwrap()) as usize;
                        if 80 + packed_sz <= v.len() {
                            let data_crc = crc32c::crc32c(&v[80..80 + packed_sz]);
                            v[68..72].copy_from_slice(&data_crc.to_be_bytes());
                        }
                        let hdr_crc = crc32c::crc32c(&v[20..72]);
                        v[72..76].copy_from_slice(&hdr_crc.to_be_bytes());
                    }
                    v
                }
            };
            fs::write(&active_scratch, &abuf).unwrap();
            let _ = ActivePackWriter::open_recover(&active_scratch, PackId(7), false);
        }

        // 2. read_sealed_pack_footer & read_sealed_pack_footer_bytes (with CRC-recomputed footer).
        let sbuf = match case % 3 {
            0 => {
                let mut v = vec![0u8; rng.gen_range(256)];
                rng.fill_bytes(&mut v);
                v
            }
            1 => {
                let mut v = valid_sealed.clone();
                mutate_in_place(&mut rng, &mut v);
                v
            }
            _ => {
                let mut v = valid_sealed.clone();
                if v.len() > 52 {
                    let t_start = v.len() - 32;
                    let f_off = usize::try_from(u64::from_be_bytes(
                        v[t_start..t_start + 8].try_into().unwrap(),
                    ))
                    .unwrap_or(0);
                    if f_off < t_start {
                        let flip_at = f_off + rng.gen_range(t_start - f_off);
                        v[flip_at] ^= 1u8 << rng.gen_range(8);
                        let fcrc = crc32c::crc32c(&v[f_off..t_start]);
                        v[t_start + 12..t_start + 16].copy_from_slice(&fcrc.to_be_bytes());
                    }
                }
                v
            }
        };
        let _ = read_sealed_pack_footer_bytes(&sbuf, &sealed_scratch);
        fs::write(&sealed_scratch, &sbuf).unwrap();
        let _ = read_sealed_pack_footer(&sealed_scratch);

        // 3. ShardTableReader::open / verify_crc / lookup / read_all_entries (with CRC-recomputed entries).
        let ibuf = match case % 3 {
            0 => {
                let mut v = vec![0u8; rng.gen_range(256)];
                rng.fill_bytes(&mut v);
                if v.len() >= 20 {
                    v[0..8].copy_from_slice(IDX_MAGIC);
                }
                v
            }
            1 => {
                let mut v = valid_shard.clone();
                mutate_in_place(&mut rng, &mut v);
                v
            }
            _ => {
                let mut v = valid_shard.clone();
                if v.len() > 20 {
                    let bloom_words = u32::from_be_bytes(v[12..16].try_into().unwrap()) as usize;
                    let entries_off = 20 + bloom_words * 8;
                    if entries_off < v.len() {
                        let flip_at = entries_off + rng.gen_range(v.len() - entries_off);
                        v[flip_at] ^= 1u8 << rng.gen_range(8);
                        let ecrc = crc32c::crc32c(&v[entries_off..]);
                        v[16..20].copy_from_slice(&ecrc.to_be_bytes());
                    }
                }
                v
            }
        };
        fs::write(&shard_scratch, &ibuf).unwrap();
        if let Ok(reader) = ShardTableReader::open(&shard_scratch, 1) {
            let _ = reader.verify_crc();
            let _ = reader.read_all_entries();
            let _ = reader.lookup(&loc_a.hash);
            let mut probe = [0u8; 32];
            rng.fill_bytes(&mut probe);
            let _ = reader.lookup(&FileHash::from(probe));
        }

        // 4. ChunkManifest::decode (mutated + extreme count/chunk_size + random).
        let mut mbuf = match case % 3 {
            0 => {
                let mut v = vec![0u8; rng.gen_range(256)];
                rng.fill_bytes(&mut v);
                if v.len() >= 24 {
                    v[0..8].copy_from_slice(CHUNK_MAGIC);
                }
                v
            }
            1 => {
                let mut v = valid_manifest.clone();
                mutate_in_place(&mut rng, &mut v);
                v
            }
            _ => {
                let mut v = valid_manifest.clone();
                v[16..20].copy_from_slice(&0u32.to_be_bytes());
                if case % 6 == 2 {
                    v[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
                }
                v
            }
        };
        let _ = ChunkManifest::decode(&mbuf);
        mbuf.truncate(rng.gen_range(25));
        let _ = ChunkManifest::decode(&mbuf);
    }
}
