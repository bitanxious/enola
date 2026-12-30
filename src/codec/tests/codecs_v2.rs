#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::Arc;

use codec::{
    CHAT_1, CHAT_2, Chat, Chat2, DictFetcher, DictId, DictStore, TrainConfig, train_chat_dict,
};
use kernel::{Codec, CodecError, Codecs};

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
fn registered_v2_codecs_decode_by_id() {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    let chat2 = codecs.named("chat-2").unwrap();
    assert_eq!(chat2.id(), CHAT_2);

    let msg = b"hello world from enola chat-2\n".repeat(40);
    let packed_chat = chat2.encode(&msg).unwrap();
    assert_eq!(codecs.decode(CHAT_2, &packed_chat, msg.len()).unwrap(), msg);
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

fn codec_fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn golden_chat2_sample() -> Vec<u8> {
    let mut rng = Rng(0x601d_0003);
    synthetic_chat_corpus(&mut rng, 16)
}

#[test]
fn golden_enodct_v2_dict_and_chat2_block_remain_decodable() {
    let dir = codec_fixture_dir();
    let dict_bytes = std::fs::read(dir.join("dict_v2.dict")).unwrap();
    let packed = std::fs::read(dir.join("sample_v2.chat2")).unwrap();

    assert!(dict_bytes.starts_with(b"ENODCT\0\x02"));
    let dict_id = DictId::of(&dict_bytes);
    assert_eq!(packed[0], 2);
    assert_eq!(&packed[1..9], dict_id.as_bytes());

    let expected = golden_chat2_sample();

    let mem_dicts = Arc::new(DictStore::in_memory(4));
    assert_eq!(mem_dicts.register_bytes(&dict_bytes).unwrap(), dict_id);
    let chat2 = Chat2::new(mem_dicts, Some(dict_id));
    let decoded = chat2.decode(&packed, expected.len()).unwrap();
    assert_eq!(decoded, expected);

    // Also verify disk-backed DictStore on a temp copy without mutating the fixture.
    let temp = tempfile::tempdir().unwrap();
    std::fs::copy(
        dir.join("dict_v2.dict"),
        temp.path().join(dict_id.filename()),
    )
    .unwrap();
    let disk_dicts = Arc::new(DictStore::open(temp.path(), 4).unwrap());
    let reader = Chat2::new(disk_dicts, None);
    assert_eq!(reader.decode(&packed, expected.len()).unwrap(), expected);
}

#[test]
#[ignore = "manual fixture generator for dict_v2"]
fn regenerate_golden_dict_v2() {
    let dir = codec_fixture_dir();
    std::fs::create_dir_all(&dir).unwrap();

    let mut rng = Rng(0x601d_0002);
    let corpus = synthetic_chat_corpus(&mut rng, 120);
    let cfg = TrainConfig {
        max_phrases: 512,
        zstd_level: Some(19),
    };
    let dict_bytes = train_chat_dict(&[&corpus], &cfg).unwrap();
    let dict_id = DictId::of(&dict_bytes);

    let dicts = Arc::new(DictStore::in_memory(4));
    assert_eq!(dicts.register_bytes(&dict_bytes).unwrap(), dict_id);
    let chat2 = Chat2::new(dicts, Some(dict_id));
    let sample = golden_chat2_sample();
    let packed = chat2.encode(&sample).unwrap();

    std::fs::write(dir.join("dict_v2.dict"), &dict_bytes).unwrap();
    std::fs::write(dir.join("sample_v2.chat2"), &packed).unwrap();
}
