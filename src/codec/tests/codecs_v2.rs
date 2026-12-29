#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::Arc;

use codec::{
    CHAT_1, CHAT_2, Chat, Chat2, DictFetcher, DictId, DictStore, PHOTO_2, Photo, Photo2,
    TrainConfig, train_chat_dict,
};
use kernel::{Codec, CodecError, Codecs};

const SAMPLES: [&[u8]; 6] = [
    include_bytes!("photos/portrait.jpg"),
    include_bytes!("photos/grey.jpg"),
    include_bytes!("photos/progressive.jpg"),
    include_bytes!("photos/restarts.jpg"),
    include_bytes!("photos/standard.jpg"),
    include_bytes!("photos/wide.jpg"),
];
const ARITHMETIC: &[u8] = include_bytes!("photos/arithmetic.jpg");

struct MemoryFetcher {
    map: HashMap<DictId, Vec<u8>>,
}

impl DictFetcher for MemoryFetcher {
    fn fetch(&self, id: DictId) -> Option<Vec<u8>> {
        self.map.get(&id).cloned()
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % limit as u64).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[3]
    }
}

fn synthetic_chat_corpus(rng: &mut Rng, lines: usize) -> Vec<u8> {
    let users = ["alice", "bob", "charlie", "diana", "eve", "frank"];
    let phrases = [
        "hey everyone how is the deployment going",
        "looks good to me shipping to production now",
        "check the latest status on node primary",
        "relay throughput hit three hundred thousand events per second",
        "verified sha256 checksum on cloudflare r2 backup",
        "all tests passed without a single warning",
        "waiting for compaction to seal the active segment",
        "привет как дела проверка юникода 🔥",
    ];
    let mut out = Vec::with_capacity(lines * 96);
    for idx in 0..lines {
        let user = users[rng.below(users.len())];
        let text = phrases[rng.below(phrases.len())];
        let line = format!("{{\"id\":{idx},\"from\":\"{user}\",\"msg\":\"{text}\"}}\n");
        out.extend_from_slice(line.as_bytes());
    }
    out
}

#[test]
fn chat2_trains_dict_decodes_multitile_and_enforces_missing_dict() {
    let mut rng = Rng(0x42_1337);
    let corpus_a = synthetic_chat_corpus(&mut rng, 400);
    let corpus_b = synthetic_chat_corpus(&mut rng, 400);
    let dict_bytes = train_chat_dict(&[&corpus_a, &corpus_b], &TrainConfig::default()).unwrap();
    let expected_id = DictId::of(&dict_bytes);

    let dir = tempfile::tempdir().unwrap();
    let dicts = Arc::new(DictStore::open(dir.path(), 4).unwrap());
    let (dict_id, saved_path) = dicts.register_bytes_persisted(&dict_bytes).unwrap();
    assert_eq!(dict_id, expected_id);
    assert!(saved_path.unwrap().exists());

    let chat2 = Chat2::new(Arc::clone(&dicts), Some(dict_id));
    let test_small = synthetic_chat_corpus(&mut rng, 8);
    let test_multi_tile = synthetic_chat_corpus(&mut rng, 600);
    let repeated_across_tiles =
        b"{\"channel\":\"ops\",\"event\":\"heartbeat\",\"ok\":true}\n".repeat(400);

    for block in [
        Vec::new(),
        b"x".to_vec(),
        test_small,
        test_multi_tile.clone(),
        repeated_across_tiles,
        (0..20_000).map(|_| rng.byte()).collect(),
    ] {
        let packed = chat2.encode(&block).unwrap();
        let decoded = chat2.decode(&packed, block.len()).unwrap();
        assert_eq!(decoded, block);
    }

    let packed_phrase = chat2.encode(&test_multi_tile).unwrap();
    assert_eq!(packed_phrase[0], 2);
    assert_eq!(&packed_phrase[1..9], dict_id.as_bytes());
    assert!(packed_phrase.len() < test_multi_tile.len() / 4);

    let empty_dicts = Arc::new(DictStore::in_memory(4));
    let reader_without_dict = Chat2::new(Arc::clone(&empty_dicts), None);
    assert_eq!(
        reader_without_dict.decode(&packed_phrase, test_multi_tile.len()),
        Err(CodecError::MissingDictionary(dict_id.0))
    );

    let mut map = HashMap::new();
    map.insert(dict_id, dict_bytes);
    empty_dicts.set_fetcher(Arc::new(MemoryFetcher { map }));
    assert_eq!(
        reader_without_dict
            .decode(&packed_phrase, test_multi_tile.len())
            .unwrap(),
        test_multi_tile
    );

    let disk_reopened = Arc::new(DictStore::open(dir.path(), 2).unwrap());
    let reader_from_disk = Chat2::new(disk_reopened, None);
    assert_eq!(
        reader_from_disk
            .decode(&packed_phrase, test_multi_tile.len())
            .unwrap(),
        test_multi_tile
    );
}

#[test]
fn chat2_rejects_corrupted_blocks() {
    let mut rng = Rng(0x9999);
    let corpus = synthetic_chat_corpus(&mut rng, 300);
    let dict_bytes = train_chat_dict(&[&corpus], &TrainConfig::default()).unwrap();
    let dicts = Arc::new(DictStore::in_memory(4));
    let dict_id = dicts.register_bytes(&dict_bytes).unwrap();
    let chat2 = Chat2::new(dicts, Some(dict_id));

    let block = synthetic_chat_corpus(&mut rng, 150);
    let packed = chat2.encode(&block).unwrap();
    assert_eq!(packed[0], 2);

    let mut rejected = 0usize;
    for _ in 0..2_000 {
        let mut damaged = packed.clone();
        let pos = rng.below(damaged.len());
        damaged[pos] ^= 1 << rng.below(8);
        if rng.below(5) == 0 {
            damaged.truncate(rng.below(damaged.len()));
        }
        match chat2.decode(&damaged, block.len()) {
            Ok(out) => assert_eq!(out, block),
            Err(_) => rejected += 1,
        }
    }
    assert!(rejected > 1_900);
    assert!(chat2.decode(&packed, block.len() + 1).is_err());
}

#[test]
fn photo2_parallel_strips_and_zstd_tables_round_trip_bit_exact() {
    let zstd_tables = Photo2::export_zstd_tables(3).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("photo-2.zst");
    let photo_default = Photo2::new();
    let photo_zstd = Photo2::from_zstd_tables(&zstd_tables).unwrap();
    let photo_cached = Photo2::open_or_cache_zstd(&cache_path).unwrap();
    assert!(cache_path.exists());
    let photo_reloaded = Photo2::open_or_cache_zstd(&cache_path).unwrap();
    let photo_fine = Photo2::new().with_strip_mcu_rows(4);

    for jpeg in SAMPLES {
        let p1 = photo_default.encode(jpeg).unwrap();
        let p2 = photo_zstd.encode(jpeg).unwrap();
        let p3 = photo_cached.encode(jpeg).unwrap();
        let p4 = photo_reloaded.encode(jpeg).unwrap();
        assert!(!Photo2::is_stored(&p1));
        assert!(p1.len() < jpeg.len());
        assert_eq!(p1, p2);
        assert_eq!(p1, p3);
        assert_eq!(p1, p4);
        assert_eq!(photo_default.decode(&p1, jpeg.len()).unwrap(), jpeg);
        assert_eq!(photo_zstd.decode(&p2, jpeg.len()).unwrap(), jpeg);

        let fine = photo_fine.encode(jpeg).unwrap();
        assert!(!Photo2::is_stored(&fine));
        assert_eq!(photo_default.decode(&fine, jpeg.len()).unwrap(), jpeg);
    }

    for odd in [&[][..], &[0xff, 0xd8], b"not a jpeg", ARITHMETIC] {
        let packed = photo_default.encode(odd).unwrap();
        assert!(Photo2::is_stored(&packed));
        assert_eq!(photo_default.decode(&packed, odd.len()).unwrap(), odd);
    }

    let mut rng = Rng(0x7777);
    let sample = SAMPLES[0];
    let packed = photo_default.encode(sample).unwrap();
    for _ in 0..200 {
        let mut damaged = packed.clone();
        let at = rng.below(damaged.len());
        damaged[at] ^= 1 << rng.below(8);
        if rng.below(4) == 0 {
            damaged.truncate(at);
        }
        if let Ok(restored) = photo_default.decode(&damaged, sample.len()) {
            assert_eq!(restored, sample);
        }
    }
}

#[test]
fn registered_v2_codecs_decode_by_id() {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let chat2 = codecs.named("chat-2").unwrap();
    assert_eq!(chat2.id(), CHAT_2);
    let photo2 = codecs.named("photo-2").unwrap();
    assert_eq!(photo2.id(), PHOTO_2);

    let msg = b"hello world from enola chat-2\n".repeat(40);
    let packed_chat = chat2.encode(&msg).unwrap();
    assert_eq!(codecs.decode(CHAT_2, &packed_chat, msg.len()).unwrap(), msg);

    let jpeg = SAMPLES[0];
    let packed_photo = photo2.encode(jpeg).unwrap();
    assert_eq!(
        codecs.decode(PHOTO_2, &packed_photo, jpeg.len()).unwrap(),
        jpeg
    );
}

#[test]
fn rejects_large_distance_bombs_and_heals_corrupt_dicts() {
    let mut rng = Rng(0x55aa_1234);
    let mut big = Vec::with_capacity(320_000);
    big.extend_from_slice(b"UNIQUE_PREFIX_320KB_TEST_LINE\n");
    for _ in 0..319_000 {
        big.push(b'a' + u8::try_from(rng.below(26)).unwrap());
    }
    big.extend_from_slice(b"UNIQUE_PREFIX_320KB_TEST_LINE\n");

    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    if let Some(chat1) = codecs.named("chat-1") {
        let packed = chat1.encode(&big).unwrap();
        assert_eq!(chat1.decode(&packed, big.len()).unwrap(), big);
    }
    let chat2 = codecs.named("chat-2").unwrap();
    let packed2 = chat2.encode(&big).unwrap();
    assert_eq!(chat2.decode(&packed2, big.len()).unwrap(), big);

    let zstd = codecs.named("zstd").unwrap();
    let z_small = zstd.encode(b"short").unwrap();
    assert!(zstd.decode(&z_small, 100).is_err());
    assert!(zstd.decode(b"x", 1 << 27).is_err());

    let mut bomb_plain = vec![1u8, 0x80, 0x80, 0x80, 0x08, 0, 0, 0, 0, 0];
    assert!(chat2.decode(&bomb_plain, 1).is_err());
    bomb_plain[0] = 2;
    assert!(chat2.decode(&bomb_plain, 1).is_err());

    let photo1 = codecs.named("photo-1").unwrap();
    let photo2 = codecs.named("photo-2").unwrap();
    let empty_photo_bomb = [0, 0, 0, 0, 0, 100, 100];
    assert!(photo1.decode(&empty_photo_bomb, 65_536).is_err());
    let empty_strip_bomb = [0, 0, 0, 0, 2, 255, 0, 100, 100, 1, 0];
    assert!(photo2.decode(&empty_strip_bomb, 65_536).is_err());

    let corpus = synthetic_chat_corpus(&mut rng, 100);
    let dict_bytes = train_chat_dict(&[&corpus], &TrainConfig::default()).unwrap();
    let dict_id = DictId::of(&dict_bytes);
    let dir = tempfile::tempdir().unwrap();
    let corrupt_path = dir.path().join(dict_id.filename());
    std::fs::write(&corrupt_path, b"corrupted").unwrap();

    let store = DictStore::open(dir.path(), 4).unwrap();
    assert!(!store.contains(dict_id));
    let mut map = HashMap::new();
    map.insert(dict_id, dict_bytes.clone());
    store.set_fetcher(Arc::new(MemoryFetcher { map }));
    let chat2_heal = Chat2::new(Arc::new(store), Some(dict_id));
    let packed = chat2_heal.encode(&corpus).unwrap();
    assert_eq!(chat2_heal.decode(&packed, corpus.len()).unwrap(), corpus);
    assert_eq!(std::fs::read(&corrupt_path).unwrap(), dict_bytes);
}

#[test]
fn dual_mode_chat1_and_chat2_round_trip_ratio_and_corrupt_rejection() {
    let mut rng = Rng(0xc1_5eed);
    let corpus = synthetic_chat_corpus(&mut rng, 500);
    let dict_bytes = train_chat_dict(&[&corpus], &TrainConfig::default()).unwrap();
    let dicts = Arc::new(DictStore::in_memory(4));
    let dict_id = dicts.register_bytes(&dict_bytes).unwrap();
    let chat2 = Chat2::new(dicts, Some(dict_id));
    let chat1 = Chat::with_table(CHAT_1, "chat-1", include_bytes!("../tables/chat-1.bin")).unwrap();

    let mut max_dist_payload = Vec::with_capacity(270_000);
    max_dist_payload.extend_from_slice(b"{\"anchor\":\"boundary-distance-match-0123456789\"}\n");
    for _ in 0..262_100 {
        max_dist_payload.push(b'a' + u8::try_from(rng.below(26)).unwrap());
    }
    max_dist_payload.extend_from_slice(b"{\"anchor\":\"boundary-distance-match-0123456789\"}\n");

    let mut payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"a".to_vec(),
        b"\0".to_vec(),
        b"\xff".to_vec(),
        b"hi".to_vec(),
        b"hey".to_vec(),
        b"hello world!".to_vec(),
        b"a".repeat(4_096),
        b"ab".repeat(2_048),
        b"{\"k\":\"v\"}\n".repeat(1_024),
        (0..32_768).map(|_| rng.byte()).collect(),
        "привет мир مرحبا بالعالم 你好世界 🔥👨‍👩‍👧‍👦\n"
            .repeat(120)
            .into_bytes(),
        synthetic_chat_corpus(&mut rng, 15),
        synthetic_chat_corpus(&mut rng, 400),
        max_dist_payload,
    ];
    for size in [1023usize, 1024, 1025, 2047, 2048, 2049] {
        let mut exact = Vec::with_capacity(size);
        while exact.len() < size {
            exact.extend_from_slice(b"hey what is up ");
        }
        exact.truncate(size);
        payloads.push(exact);
    }

    for payload in &payloads {
        for packed in [
            chat1.encode(payload).unwrap(),
            chat1.encode_fast(payload).unwrap(),
        ] {
            assert_eq!(chat1.decode(&packed, payload.len()).unwrap(), *payload);
        }
        for packed in [
            chat2.encode(payload).unwrap(),
            chat2.encode_fast(payload).unwrap(),
        ] {
            assert_eq!(chat2.decode(&packed, payload.len()).unwrap(), *payload);
        }
    }

    let chat_fixture = synthetic_chat_corpus(&mut rng, 600);
    let compact2 = chat2.encode(&chat_fixture).unwrap();
    let fast2 = chat2.encode_fast(&chat_fixture).unwrap();
    assert_eq!(compact2[0], 2);
    assert_eq!(fast2[0], 2);
    assert_eq!(
        chat2.decode(&compact2, chat_fixture.len()).unwrap(),
        chat_fixture
    );
    assert_eq!(
        chat2.decode(&fast2, chat_fixture.len()).unwrap(),
        chat_fixture
    );
    assert!(
        fast2.len() * 9 <= compact2.len() * 10,
        "fast2={} vs compact2={}",
        fast2.len(),
        compact2.len()
    );

    let mut rejected = 0usize;
    for _ in 0..500 {
        let mut damaged = fast2.clone();
        let pos = rng.below(damaged.len());
        damaged[pos] ^= 1 << rng.below(8);
        if rng.below(4) == 0 {
            damaged.truncate(rng.below(damaged.len()));
        }
        match chat2.decode(&damaged, chat_fixture.len()) {
            Ok(out) => assert_eq!(out, chat_fixture),
            Err(_) => rejected += 1,
        }
    }
    assert!(rejected > 450);
}

fn build_baseline_grey_jpeg(width: u16, height: u16, quant: u8, dc_values: &[i16]) -> Vec<u8> {
    const DC_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    const DC_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const DC_CODES: [(u16, u8); 12] = [
        (0b00, 2),
        (0b010, 3),
        (0b011, 3),
        (0b100, 3),
        (0b101, 3),
        (0b110, 3),
        (0b1110, 4),
        (0b11110, 5),
        (0b11_1110, 6),
        (0b111_1110, 7),
        (0b1111_1110, 8),
        (0b1_1111_1110, 9),
    ];

    let mut out = vec![0xff, 0xd8];
    out.extend_from_slice(&[0xff, 0xdb, 0x00, 0x43, 0x00]);
    out.extend(std::iter::repeat_n(quant.max(1), 64));

    out.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);

    let dc_len = u16::try_from(2 + 1 + 16 + DC_VALS.len()).unwrap();
    out.extend_from_slice(&[0xff, 0xc4]);
    out.extend_from_slice(&dc_len.to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&DC_BITS);
    out.extend_from_slice(&DC_VALS);

    out.extend_from_slice(&[0xff, 0xc4, 0x00, 0x14, 0x10]);
    out.push(1);
    out.extend(std::iter::repeat_n(0u8, 15));
    out.push(0x00);

    out.extend_from_slice(&[0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);

    let blocks_x = usize::from(width).div_ceil(8);
    let blocks_y = usize::from(height).div_ceil(8);
    let total_blocks = blocks_x * blocks_y;
    let mut bit_buf = 0u64;
    let mut bit_count = 0u8;
    let mut emit_bits = |code: u32, len: u8, dst: &mut Vec<u8>| {
        bit_buf = (bit_buf << len) | u64::from(code);
        bit_count += len;
        while bit_count >= 8 {
            bit_count -= 8;
            let byte = ((bit_buf >> bit_count) & 0xff) as u8;
            dst.push(byte);
            if byte == 0xff {
                dst.push(0x00);
            }
        }
    };

    let mut prev_dc = 0i32;
    for idx in 0..total_blocks {
        let dc = i32::from(dc_values[idx % dc_values.len()]);
        let diff = dc - prev_dc;
        prev_dc = dc;
        let abs = diff.unsigned_abs();
        let cat = if abs == 0 {
            0usize
        } else {
            (32 - abs.leading_zeros()) as usize
        };
        let (code, code_len) = DC_CODES[cat];
        emit_bits(u32::from(code), code_len, &mut out);
        if cat > 0 {
            let val = if diff >= 0 {
                diff.cast_unsigned()
            } else {
                ((1i32 << cat) - 1 + diff).cast_unsigned()
            };
            emit_bits(val, u8::try_from(cat).unwrap(), &mut out);
        }
        emit_bits(0, 1, &mut out);
    }
    if bit_count > 0 {
        let pad = 8 - bit_count;
        let byte = (((bit_buf << pad) | ((1u64 << pad) - 1)) & 0xff) as u8;
        out.push(byte);
        if byte == 0xff {
            out.push(0x00);
        }
    }
    out.extend_from_slice(&[0xff, 0xd9]);
    out
}

#[test]
fn photo_non_multiple_dimensions_boundary_pixels_and_strip_heights() {
    let photo1 = Photo::default();
    let photo2 = Photo2::new();

    for rows in [1u8, 2, 3, 4, 7, 16] {
        let p2 = Photo2::new().with_strip_mcu_rows(rows);
        for jpeg in SAMPLES {
            let packed = p2.encode(jpeg).unwrap();
            assert!(!Photo2::is_stored(&packed));
            assert_eq!(photo2.decode(&packed, jpeg.len()).unwrap(), jpeg);
        }
    }

    let boundary_dcs: [&[i16]; 5] = [
        &[-1024],
        &[-8],
        &[0],
        &[1016],
        &[-1024, 1016, -8, 0, 1016, -1024],
    ];
    for (w, h) in [(1u16, 1u16), (7, 9), (17, 19), (33, 13), (65, 51)] {
        for dcs in boundary_dcs {
            let jpeg = build_baseline_grey_jpeg(w, h, 1, dcs);
            let p1 = photo1.encode(&jpeg).unwrap();
            assert_eq!(photo1.decode(&p1, jpeg.len()).unwrap(), jpeg);
            for strip_rows in [1u8, 3, 16] {
                let p2 = Photo2::new().with_strip_mcu_rows(strip_rows);
                let packed = p2.encode(&jpeg).unwrap();
                assert_eq!(p2.decode(&packed, jpeg.len()).unwrap(), jpeg);
            }
        }
    }
}
