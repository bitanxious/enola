#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::Arc;

use codec::{
    CHAT_2, Chat2, DictFetcher, DictId, DictStore, PHOTO_2, Photo2, TrainConfig, train_chat_dict,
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
