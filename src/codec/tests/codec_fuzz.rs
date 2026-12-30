#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

#[cfg(feature = "builtin-chat-1")]
use codec::Chat;
use codec::{Chat2, DictStore, TrainConfig, Zstd, train_chat_dict};
use kernel::Codec;

const DEFAULT_SEED: u64 = 0xc0de_cf02_2026_0009;
const DEFAULT_ROUNDTRIP_CASES: usize = 64;
const DEFAULT_FUZZ_CASES: usize = 350;
const DICT_V2_MAGIC: &[u8; 8] = b"ENODCT\0\x02";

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

fn write_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        out.push(u8::try_from(value & 127).unwrap() | 128);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap());
}

fn read_varint(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    for (used, &byte) in bytes.iter().take(4).enumerate() {
        value |= usize::from(byte & 127) << (7 * used);
        if byte < 128 {
            return Some((value, used + 1));
        }
    }
    None
}

fn mutate_bytes(rng: &mut SplitMix64, buf: &mut Vec<u8>) {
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
            let extra = 1 + rng.gen_range(32);
            let old = buf.len();
            buf.resize(old + extra, 0);
            rng.fill_bytes(&mut buf[old..]);
        }
        3 if buf.len() >= 4 => {
            let idx = rng.gen_range(buf.len() - 3);
            let interesting: [u32; 5] = [0, 1, 0xffff, 0x0100_0001, u32::MAX];
            let v = interesting[rng.gen_range(interesting.len())].to_le_bytes();
            buf[idx..idx + 4].copy_from_slice(&v);
        }
        _ => {
            let len = rng.gen_range(256);
            buf.resize(len, 0);
            rng.fill_bytes(buf);
        }
    }
}

fn synthetic_chat_block(rng: &mut SplitMix64, target_bytes: usize) -> Vec<u8> {
    const USERS: [&str; 6] = ["alice", "bob", "charlie", "diana", "eve", "frank"];
    const PHRASES: [&str; 8] = [
        "hey everyone how is the deployment going",
        "looks good to me shipping to production now",
        "check the latest status on node primary",
        "relay throughput hit three hundred thousand events per second",
        "verified sha256 checksum on cloudflare r2 backup",
        "all tests passed without a single warning",
        "привет как дела проверка юникода 🔥",
        "你好世界 テストメッセージ 🚀🤝",
    ];
    let mut out = Vec::with_capacity(target_bytes + 128);
    let mut idx = 0usize;
    while out.len() < target_bytes {
        let user = USERS[rng.gen_range(USERS.len())];
        let text = PHRASES[rng.gen_range(PHRASES.len())];
        let line = format!("{{\"id\":{idx},\"from\":\"{user}\",\"msg\":\"{text}\"}}\n");
        out.extend_from_slice(line.as_bytes());
        idx += 1;
    }
    out.truncate(target_bytes);
    out
}

fn gen_payload_block(rng: &mut SplitMix64, case: usize) -> Vec<u8> {
    let target_len = match case {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 31,
        4 => 32,
        5 => 33,
        6 => 4_096,
        7 => 65_536,
        _ => match rng.gen_range(4) {
            0 => rng.gen_range(64),
            1 => 64 + rng.gen_range(4_096),
            2 => 4_096 + rng.gen_range(24_000),
            _ => 32_768 + rng.gen_range(32_769),
        },
    };
    match rng.gen_range(5) {
        0 => synthetic_chat_block(rng, target_len),
        1 => {
            // Pure binary random bytes.
            let mut v = vec![0u8; target_len];
            rng.fill_bytes(&mut v);
            v
        }
        2 => {
            // Highly repetitive pattern spanning multiple tiles (exercises LZ back-copies!).
            let pat = b"{\"channel\":\"ops\",\"event\":\"heartbeat\",\"ok\":true}\n";
            let mut v = Vec::with_capacity(target_len);
            while v.len() < target_len {
                let take = pat.len().min(target_len - v.len());
                v.extend_from_slice(&pat[..take]);
            }
            v
        }
        3 => {
            // Mixed UTF-8 multibyte + binary nulls.
            let chunks: [&[u8]; 5] = [
                "привет мир ".as_bytes(),
                "你好世界 ".as_bytes(),
                "🚀🎉🤝 ".as_bytes(),
                b"\0\x01\xff\xfe",
                b"plain ascii text ",
            ];
            let mut v = Vec::with_capacity(target_len);
            while v.len() < target_len {
                let c = chunks[rng.gen_range(chunks.len())];
                let take = c.len().min(target_len - v.len());
                v.extend_from_slice(&c[..take]);
            }
            v
        }
        _ => {
            // Constant byte run.
            vec![u8::try_from(rng.next_u64() & 0xff).unwrap(); target_len]
        }
    }
}

fn train_seed_dict() -> Vec<u8> {
    let mut rng = SplitMix64::new(0x1234_5678_9abc_def0);
    let c1 = synthetic_chat_block(&mut rng, 18_000);
    let c2 = synthetic_chat_block(&mut rng, 18_000);
    train_chat_dict(&[&c1, &c2], &TrainConfig::default()).unwrap()
}

fn encode_plain_with_crc(mode: u8, raw_payload: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + 4 + body.len());
    out.push(mode);
    write_varint(&mut out, raw_payload.len());
    out.extend_from_slice(&crc32c::crc32c(raw_payload).to_le_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn prop_chat2_and_chat1_round_trip_randomized_blocks() {
    let seed = fuzz_seed();
    let cases = fuzz_cases(DEFAULT_ROUNDTRIP_CASES).min(128);
    let mut rng = SplitMix64::new(seed);

    let dict_bytes = train_seed_dict();
    let dicts = Arc::new(DictStore::in_memory(8));
    let dict_id = dicts.register_bytes(&dict_bytes).unwrap();
    let chat2 = Chat2::new(Arc::clone(&dicts), Some(dict_id));

    #[cfg(feature = "builtin-chat-1")]
    let chat1 = Chat::first().unwrap();

    for case in 0..cases {
        let block = gen_payload_block(&mut rng, case);

        let p2 = chat2.encode(&block).unwrap();
        assert_eq!(
            chat2.decode(&p2, block.len()).unwrap(),
            block,
            "chat2 normal round-trip failed (seed={seed}, case={case}, len={})",
            block.len()
        );
        let p2_fast = chat2.encode_fast(&block).unwrap();
        assert_eq!(
            chat2.decode(&p2_fast, block.len()).unwrap(),
            block,
            "chat2 fast round-trip failed (seed={seed}, case={case}, len={})",
            block.len()
        );

        #[cfg(feature = "builtin-chat-1")]
        {
            let p1 = chat1.encode(&block).unwrap();
            assert_eq!(
                chat1.decode(&p1, block.len()).unwrap(),
                block,
                "chat1 normal round-trip failed (seed={seed}, case={case}, len={})",
                block.len()
            );
            let p1_fast = chat1.encode_fast(&block).unwrap();
            assert_eq!(
                chat1.decode(&p1_fast, block.len()).unwrap(),
                block,
                "chat1 fast round-trip failed (seed={seed}, case={case}, len={})",
                block.len()
            );
        }
    }
}

fn build_chat2_fuzz_input(
    rng: &mut SplitMix64,
    valid_chat2_phrase: &[u8],
    sample_len: usize,
    case: usize,
) -> (Vec<u8>, usize) {
    match case % 5 {
        0 => {
            let mut v = valid_chat2_phrase.to_vec();
            if v.len() > 12 {
                let flips = 1 + rng.gen_range(4);
                for _ in 0..flips {
                    let idx = 9 + rng.gen_range(v.len() - 9);
                    v[idx] ^= 1u8 << rng.gen_range(8);
                }
                if case.is_multiple_of(10) {
                    let cut = 9 + rng.gen_range(v.len() - 9);
                    v.truncate(cut);
                }
            }
            let sz = if rng.gen_range(4) == 0 {
                rng.gen_range(16_384)
            } else {
                sample_len
            };
            (v, sz)
        }
        1 => {
            let len = rng.gen_range(256);
            let mut raw = vec![0u8; len];
            rng.fill_bytes(&mut raw);
            let mut packed = encode_plain_with_crc(0, &raw, &raw);
            if rng.gen_range(3) == 0 {
                mutate_bytes(rng, &mut packed);
            }
            (packed, len)
        }
        2 => {
            let len = rng.gen_range(512);
            let mut raw = vec![0u8; len];
            rng.fill_bytes(&mut raw);
            let mut zbody = zstd::bulk::compress(&raw, 1).unwrap();
            if rng.gen_range(2) == 0 {
                mutate_bytes(rng, &mut zbody);
            }
            let packed = encode_plain_with_crc(1, &raw, &zbody);
            (packed, len)
        }
        3 => {
            let mut v = valid_chat2_phrase.to_vec();
            mutate_bytes(rng, &mut v);
            (v, sample_len)
        }
        _ => {
            let mut v = vec![0u8; rng.gen_range(256)];
            rng.fill_bytes(&mut v);
            let sz = match rng.gen_range(4) {
                0 => 0,
                1 => rng.gen_range(4_096),
                2 => 1 << 24,
                _ => (1 << 24) + 1,
            };
            (v, sz)
        }
    }
}

fn build_dict_fuzz_input(
    rng: &mut SplitMix64,
    raw_v2_inner: &[u8],
    dict_v2: &[u8],
    valid_dict_v1: &[u8],
    case: usize,
) -> Vec<u8> {
    match case % 4 {
        0 => {
            let mut inner = raw_v2_inner.to_vec();
            mutate_bytes(rng, &mut inner);
            let mut out = Vec::new();
            out.extend_from_slice(DICT_V2_MAGIC);
            if rng.gen_range(2) == 0 {
                out.push(0);
                out.extend_from_slice(&inner);
            } else if let Ok(comp) = zstd::bulk::compress(&inner, 1) {
                out.push(1);
                write_varint(&mut out, inner.len());
                out.extend_from_slice(&comp);
            }
            out
        }
        1 => {
            let mut v = dict_v2.to_vec();
            mutate_bytes(rng, &mut v);
            v
        }
        2 => {
            let mut v = valid_dict_v1.to_vec();
            mutate_bytes(rng, &mut v);
            v
        }
        _ => {
            let mut v = vec![0u8; rng.gen_range(256)];
            rng.fill_bytes(&mut v);
            v
        }
    }
}

#[test]
fn fuzz_chat_chat2_and_dict_store_decoders_never_panic_or_oom() {
    let seed = fuzz_seed().wrapping_add(1);
    let cases = fuzz_cases(DEFAULT_FUZZ_CASES);
    let mut rng = SplitMix64::new(seed);

    let dict_v2 = train_seed_dict();
    let dicts = Arc::new(DictStore::in_memory(16));
    let dict_id = dicts.register_bytes(&dict_v2).unwrap();
    let chat2 = Chat2::new(Arc::clone(&dicts), Some(dict_id));

    let sample_text = synthetic_chat_block(&mut rng, 12_000);
    let valid_chat2_phrase = chat2.encode(&sample_text).unwrap();
    assert_eq!(valid_chat2_phrase[0], 2);

    assert_eq!(&dict_v2[..8], DICT_V2_MAGIC);
    let raw_v2_inner: Vec<u8> = match dict_v2[8] {
        0 => dict_v2[9..].to_vec(),
        1 => {
            let (raw_len, used) = read_varint(&dict_v2[9..]).unwrap();
            zstd::bulk::decompress(&dict_v2[9 + used..], raw_len).unwrap()
        }
        other => panic!("unexpected dict v2 comp mode {other}"),
    };
    let mut valid_dict_v1 = Vec::with_capacity(raw_v2_inner.len());
    valid_dict_v1.push(raw_v2_inner[0]);
    valid_dict_v1.extend_from_slice(&raw_v2_inner[2..]);
    let fuzz_dict_store = DictStore::in_memory(4);
    assert!(fuzz_dict_store.register_bytes(&valid_dict_v1).is_ok());

    #[cfg(feature = "builtin-chat-1")]
    let chat1 = Chat::first().unwrap();
    #[cfg(feature = "builtin-chat-1")]
    let valid_chat1_phrase = chat1.encode(&sample_text).unwrap();

    assert!(chat2.decode(&valid_chat2_phrase, (1 << 24) + 1).is_err());
    assert!(chat2.decode(&valid_chat2_phrase, usize::MAX).is_err());
    let mut dict_bomb = Vec::new();
    dict_bomb.extend_from_slice(DICT_V2_MAGIC);
    dict_bomb.push(1);
    write_varint(&mut dict_bomb, (32 << 20) + 1);
    dict_bomb.extend_from_slice(b"corrupt");
    assert!(fuzz_dict_store.register_bytes(&dict_bomb).is_err());

    for case in 0..cases {
        let (packed2, raw_sz2) =
            build_chat2_fuzz_input(&mut rng, &valid_chat2_phrase, sample_text.len(), case);
        let _ = chat2.decode(&packed2, raw_sz2);

        #[cfg(feature = "builtin-chat-1")]
        {
            let mut v1 = match case % 3 {
                0 => {
                    let mut v = valid_chat1_phrase.clone();
                    if v.len() > 2 {
                        let flips = 1 + rng.gen_range(4);
                        for _ in 0..flips {
                            let idx = 1 + rng.gen_range(v.len() - 1);
                            v[idx] ^= 1u8 << rng.gen_range(8);
                        }
                    }
                    v
                }
                1 => packed2.clone(),
                _ => {
                    let mut v = vec![0u8; rng.gen_range(256)];
                    rng.fill_bytes(&mut v);
                    v
                }
            };
            if case.is_multiple_of(7) && !v1.is_empty() {
                let cut = rng.gen_range(v1.len());
                v1.truncate(cut);
            }
            let _ = chat1.decode(&v1, raw_sz2);
        }

        let dict_input =
            build_dict_fuzz_input(&mut rng, &raw_v2_inner, &dict_v2, &valid_dict_v1, case);
        let _ = fuzz_dict_store.register_bytes(&dict_input);
    }
}

#[test]
fn prop_and_fuzz_decode_prefix_into_matches_full_decode_and_never_panics() {
    let seed = fuzz_seed().wrapping_add(2);
    let cases = fuzz_cases(DEFAULT_ROUNDTRIP_CASES).min(64);
    let mut rng = SplitMix64::new(seed);

    let dict_bytes = train_seed_dict();
    let dicts = Arc::new(DictStore::in_memory(8));
    let dict_id = dicts.register_bytes(&dict_bytes).unwrap();
    let chat2 = Chat2::new(Arc::clone(&dicts), Some(dict_id));
    let zstd = Zstd::default();
    #[cfg(feature = "builtin-chat-1")]
    let chat1 = Chat::first().unwrap();

    let mut out = Vec::new();
    for case in 0..cases {
        let block = gen_payload_block(&mut rng, case);
        let raw_size = block.len();
        let prefixes = [
            0usize,
            1,
            17,
            4096,
            raw_size.saturating_sub(1),
            raw_size,
            raw_size.saturating_add(37),
        ];

        let p_zstd = zstd.encode(&block).unwrap();
        let p_chat2 = chat2.encode(&block).unwrap();
        let p_chat2_fast = chat2.encode_fast(&block).unwrap();
        #[cfg(feature = "builtin-chat-1")]
        let p_chat1 = chat1.encode(&block).unwrap();

        for prefix in prefixes {
            let want = prefix.min(raw_size);

            zstd.decode_prefix_into(&p_zstd, raw_size, prefix, &mut out)
                .unwrap();
            assert_eq!(
                out,
                &block[..want],
                "zstd prefix mismatch case={case} prefix={prefix}"
            );

            chat2
                .decode_prefix_into(&p_chat2, raw_size, prefix, &mut out)
                .unwrap();
            assert_eq!(
                out,
                &block[..want],
                "chat2 prefix mismatch case={case} prefix={prefix}"
            );

            chat2
                .decode_prefix_into(&p_chat2_fast, raw_size, prefix, &mut out)
                .unwrap();
            assert_eq!(
                out,
                &block[..want],
                "chat2 fast prefix mismatch case={case} prefix={prefix}"
            );

            #[cfg(feature = "builtin-chat-1")]
            {
                chat1
                    .decode_prefix_into(&p_chat1, raw_size, prefix, &mut out)
                    .unwrap();
                assert_eq!(
                    out,
                    &block[..want],
                    "chat1 prefix mismatch case={case} prefix={prefix}"
                );
            }
        }
    }

    // Corrupt prefix fuzz across Zstd, Chat2, and Chat1.
    let sample_text = synthetic_chat_block(&mut rng, 18_000);
    let valid_chat2_phrase = chat2.encode(&sample_text).unwrap();
    assert_eq!(valid_chat2_phrase[0], 2);
    let valid_zstd = zstd.encode(&sample_text).unwrap();
    #[cfg(feature = "builtin-chat-1")]
    let valid_chat1_phrase = chat1.encode(&sample_text).unwrap();

    let corrupt_cases = fuzz_cases(DEFAULT_FUZZ_CASES);
    for case in 0..corrupt_cases {
        let (packed2, raw_sz) =
            build_chat2_fuzz_input(&mut rng, &valid_chat2_phrase, sample_text.len(), case);
        let prefix = match case % 6 {
            0 => 0,
            1 => 1,
            2 => 17,
            3 => 4096,
            4 => raw_sz.saturating_sub(1),
            _ => raw_sz,
        };
        let _ = chat2.decode_prefix_into(&packed2, raw_sz, prefix, &mut out);

        let mut z_corrupt = valid_zstd.clone();
        mutate_bytes(&mut rng, &mut z_corrupt);
        let _ = zstd.decode_prefix_into(&z_corrupt, raw_sz, prefix, &mut out);

        #[cfg(feature = "builtin-chat-1")]
        {
            let mut v1 = valid_chat1_phrase.clone();
            mutate_bytes(&mut rng, &mut v1);
            let _ = chat1.decode_prefix_into(&v1, raw_sz, prefix, &mut out);
        }
    }
}
