#![allow(clippy::unwrap_used)]

use codec::{CHAT_1, Chat, Zstd};
use kernel::{Codec, CodecError, CodecId, Codecs};

const TABLE: &[u8] = include_bytes!("../tables/chat-1.bin");
const PLAIN: &str =
    "hey is anyone here\nyeah whats up\ni sold it yesterday\nthat is so good lmao\n";
const GOLDEN: &str = include_str!("golden.txt");

struct Random(u64);

impl Random {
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

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn chatter(random: &mut Random, lines: usize) -> Vec<u8> {
    let words = [
        "hey",
        "what",
        "is",
        "the",
        "price",
        "lol",
        "nah",
        "i",
        "dont",
        "know",
        "😳",
        "привет",
        "مرحبا",
        "你好",
        "https://t.me/x",
        "OK",
        "\\n",
        "??",
        "1234",
    ];
    (0..lines)
        .map(|_| {
            let count = 1 + random.below(9);
            let line: Vec<&str> = (0..count)
                .map(|_| words[random.below(words.len())])
                .collect();
            line.join(" ") + "\n"
        })
        .collect::<String>()
        .into_bytes()
}

fn check(codec: &impl Codec, block: &[u8]) -> Vec<u8> {
    let packed = codec.encode(block).unwrap();
    assert_eq!(codec.decode(&packed, block.len()).unwrap(), block);
    packed
}

fn damage(packed: &[u8], random: &mut Random) -> Vec<u8> {
    let mut damaged = packed.to_vec();
    for _ in 0..=random.below(3) {
        let place = random.below(damaged.len());
        damaged[place] = random.byte();
    }
    if random.below(4) == 0 {
        damaged.truncate(random.below(damaged.len()));
    }
    damaged
}

#[cfg(feature = "builtin-chat-1")]
fn first_chat() -> Chat {
    Chat::first().unwrap()
}

#[cfg(not(feature = "builtin-chat-1"))]
fn first_chat() -> Chat {
    Chat::with_table(CHAT_1, "chat-1", TABLE).unwrap()
}

#[test]
fn awkward_blocks_round_trip_and_never_grow_much() {
    let chat = first_chat();
    let mut random = Random(7);
    let noise: Vec<u8> = (0..70_000).map(|_| random.byte()).collect();
    let blocks: Vec<Vec<u8>> = vec![
        vec![],
        b"\n".to_vec(),
        b"a".to_vec(),
        vec![0; 100_000],
        b"a".repeat(1_000_000),
        b"same post\n".repeat(5_000),
        noise[..5].to_vec(),
        noise,
        chatter(&mut random, 1_024),
        "😳👍🏽👨‍👩‍👧 ❤️\n".repeat(50).into_bytes(),
        PLAIN.replace('\n', "").repeat(2_000).into_bytes(),
    ];
    for block in &blocks {
        for packed in [check(&chat, block), check(&Zstd::default(), block)] {
            assert!(packed.len() <= block.len() + 32);
        }
    }
    for size in 0..200 {
        let start = random.below(blocks[7].len() - size);
        check(&chat, &blocks[7][start..start + size]);
        check(&chat, &blocks[8][..size]);
    }
}

#[test]
fn the_first_format_never_changes() {
    let packed = first_chat().encode(PLAIN.as_bytes()).unwrap();
    assert_eq!(packed[0], 2);
    assert_eq!(hex(&packed), GOLDEN.trim());
}

#[test]
fn damaged_blocks_are_errors_and_never_wrong_text() {
    let chat = first_chat();
    let mut random = Random(99);
    for block in [PLAIN.as_bytes().to_vec(), chatter(&mut random, 12)] {
        let packed = chat.encode(&block).unwrap();
        assert_eq!(packed[0], 2);
        let mut refused = 0;
        for _ in 0..20_000 {
            let damaged = damage(&packed, &mut random);
            match chat.decode(&damaged, block.len()) {
                Ok(text) => assert_eq!(text, block),
                Err(_) => refused += 1,
            }
        }
        assert!(refused > 19_000);
        assert!(chat.decode(&packed, block.len() + 1).is_err());
    }
}

#[test]
fn damaged_tables_are_errors_or_still_safe() {
    let mut random = Random(3);
    let load = |bytes: &[u8]| Chat::with_table(CodecId(9), "test", bytes);
    for size in [0, 1, 5, 1_000, 100_000, TABLE.len() - 1] {
        assert!(load(&TABLE[..size]).is_err());
    }
    assert!(load(&[TABLE, &[0]].concat()).is_err());
    for _ in 0..40 {
        let mut damaged = TABLE.to_vec();
        let place = random.below(damaged.len());
        damaged[place] ^= 1 << random.below(8);
        if let Ok(chat) = load(&damaged) {
            check(&chat, PLAIN.as_bytes());
        }
    }
}

#[test]
fn registered_codecs_decode_by_id() {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    #[cfg(not(feature = "builtin-chat-1"))]
    {
        assert!(codecs.named("chat-1").is_none());
        codecs.add(first_chat()).unwrap();
    }
    let packed = codecs
        .named("chat-1")
        .unwrap()
        .encode(PLAIN.as_bytes())
        .unwrap();
    assert_eq!(
        codecs.decode(CHAT_1, &packed, PLAIN.len()).unwrap(),
        PLAIN.as_bytes()
    );
    let huge = vec![0; (1 << 24) + 1];
    let refused = codecs.named("chat-1").unwrap().encode(&huge);
    assert_eq!(refused, Err(CodecError::TooLarge(huge.len())));
}
