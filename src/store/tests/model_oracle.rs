#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use kernel::{
    Codecs, Cursor, DedupKey, Event, Extracted, InstanceName, JournalReader, Key, Kind,
    KindVersion, NodeId, Origin, Payload, Query, ReplayOrder, Sequence, Shape, StoredEvent, Stream,
    StreamId, Timestamp,
};
use store::{Store, StoreConfig};

const DEFAULT_SEED: u64 = 0x0a1e_c1e5_2026_030c;
const DEFAULT_TRACES: usize = 30;
const OPS_PER_TRACE: usize = 80;

const SOURCES: [&str; 2] = ["alpha", "beta"];
const STREAMS: [&str; 4] = ["room-1", "room-2", "room-3", "room-4"];
const KINDS: [&str; 2] = ["post", "note"];
const KEYS: [&str; 5] = ["k-0", "k-1", "k-2", "k-3", "k-4"];
const SENDERS: [i64; 4] = [10, 20, -42, 999];
const WORDS: [&str; 10] = [
    "hello",
    "World",
    "rust",
    "Enola",
    "привет",
    "ПРИВЕТ",
    "你好世界",
    "xy",
    "z",
    "Rocket",
];
const DEDUP_TAGS: [&[u8]; 4] = [b"dup-a", b"dup-b", b"dup-c", b"dup-d"];

type DedupIdentity = (InstanceName, Stream, Option<Key>, Kind, u16, DedupKey);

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

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }
}

fn fuzz_seed() -> u64 {
    std::env::var("ENOLA_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SEED)
}

fn fuzz_traces() -> usize {
    std::env::var("ENOLA_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_TRACES)
}

struct OraclePostShape;

impl Shape for OraclePostShape {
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

#[derive(Debug, Clone)]
enum Op {
    Append(Vec<Event>),
    SealWal,
    CompactStep,
    Reopen,
    Query(Query),
    Latest {
        stream: StreamId,
        before_idx: Option<usize>,
        limit: usize,
    },
    Find {
        stream: StreamId,
        key: Key,
    },
    Streams,
    ReadAfter {
        pos_offset: Option<u64>,
        limit: usize,
        order: ReplayOrder,
    },
}

struct NaiveOracle(Vec<StoredEvent>);

impl NaiveOracle {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn record_append(&mut self, first: Sequence, events: &[Event]) {
        for (offset, event) in events.iter().enumerate() {
            self.0.push(StoredEvent {
                sequence: first.plus(offset as u64),
                event: event.clone(),
            });
        }
    }

    fn must_and_may(
        &self,
    ) -> (
        HashMap<Sequence, &StoredEvent>,
        HashMap<Sequence, &StoredEvent>,
    ) {
        let mut may: HashMap<Sequence, &StoredEvent> = HashMap::with_capacity(self.0.len());
        let mut must: HashMap<Sequence, &StoredEvent> = HashMap::with_capacity(self.0.len());
        let mut winners: HashMap<DedupIdentity, &StoredEvent> = HashMap::new();

        for stored in &self.0 {
            may.insert(stored.sequence, stored);
            let Some(dk) = stored.event.dedup_key else {
                must.insert(stored.sequence, stored);
                continue;
            };
            let id = (
                stored.event.source.clone(),
                stored.event.stream.clone(),
                stored.event.key.clone(),
                stored.event.kind.clone(),
                stored.event.version,
                dk,
            );
            match winners.get(&id) {
                Some(existing) if dedup_rank(existing) <= dedup_rank(stored) => {}
                _ => {
                    winners.insert(id, stored);
                }
            }
        }
        for winner in winners.into_values() {
            must.insert(winner.sequence, winner);
        }
        (must, may)
    }

    fn cursor_by_idx(&self, idx: usize) -> Option<Cursor> {
        if self.0.is_empty() {
            return None;
        }
        Some(Cursor::of(&self.0[idx % self.0.len()]))
    }

    fn last_seq(&self) -> Option<Sequence> {
        self.0.last().map(|s| s.sequence)
    }
}

fn dedup_rank(stored: &StoredEvent) -> (Timestamp, Option<([u8; 16], u64)>, Sequence) {
    let origin_rank = stored
        .event
        .origin
        .map(|origin| (*origin.node.as_bytes(), origin.sequence.get()));
    (stored.event.at, origin_rank, stored.sequence)
}

fn oracle_matches_query(event: &Event, query: &Query) -> bool {
    if let (Some(src), Some(stream)) = (&query.source, &query.stream)
        && &stream.source != src
    {
        return false;
    }
    if let Some(src) = &query.source
        && &event.source != src
    {
        return false;
    }
    if let Some(stream) = &query.stream
        && !stream.holds(event)
    {
        return false;
    }
    if let Some(kind) = &query.kind
        && &event.kind != kind
    {
        return false;
    }
    if let Some(since) = query.since
        && event.at < since
    {
        return false;
    }
    if let Some(until) = query.until
        && event.at > until
    {
        return false;
    }
    if let Some(since) = query.ingested_since
        && event.ingested_at < since
    {
        return false;
    }
    if let Some(until) = query.ingested_until
        && event.ingested_at > until
    {
        return false;
    }
    if let Some(parent) = query.parent
        && event.parent != Some(parent)
    {
        return false;
    }
    let needle = query
        .text
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    if query.sender.is_none() && needle.is_none() {
        return true;
    }
    let shape = OraclePostShape;
    let is_post = event.kind.as_ref() == "post" && event.version == 1;
    let mut extracted = Extracted::default();
    if is_post {
        shape.extract(event.payload.as_ref(), &mut extracted);
    }
    if let Some(want_sender) = query.sender
        && extracted.sender != Some(want_sender)
    {
        return false;
    }
    if let Some(needle_lower) = needle {
        if is_post {
            let hit = extracted.text_spans.iter().any(|span| {
                event
                    .payload
                    .as_ref()
                    .get(span.clone())
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .is_some_and(|text| text.to_lowercase().contains(&needle_lower))
            });
            if !hit {
                return false;
            }
        } else {
            let hit = std::str::from_utf8(event.payload.as_ref())
                .is_ok_and(|text| text.to_lowercase().contains(&needle_lower));
            if !hit {
                return false;
            }
        }
    }
    true
}

fn make_codecs() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

fn open_store(dir: &std::path::Path, codecs: &Arc<Codecs>) -> Store {
    let mut cfg = StoreConfig::new(dir);
    cfg.block_events = 8;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    let shapes: Vec<Arc<dyn Shape>> = vec![Arc::new(OraclePostShape)];
    Store::open(cfg, Arc::clone(codecs), shapes).unwrap()
}

fn gen_stream_id(rng: &mut SplitMix64) -> StreamId {
    StreamId {
        source: InstanceName::try_from(SOURCES[rng.gen_range(SOURCES.len())]).unwrap(),
        stream: Stream::try_from(STREAMS[rng.gen_range(STREAMS.len())]).unwrap(),
    }
}

fn gen_origin(rng: &mut SplitMix64) -> Origin {
    let node_tag = if rng.gen_bool() {
        b"node-a".as_slice()
    } else {
        b"node-b".as_slice()
    };
    let seq = 1 + (rng.next_u64() % 12);
    Origin {
        node: NodeId::from_public_key(node_tag),
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
    }
}

fn gen_event(rng: &mut SplitMix64, base_ms: i64, step: usize) -> Event {
    let sid = gen_stream_id(rng);
    let kind_str = KINDS[rng.gen_range(KINDS.len())];
    let key = rng
        .gen_bool()
        .then(|| Key::try_from(KEYS[rng.gen_range(KEYS.len())]).unwrap());
    let jitter = i64::try_from(rng.gen_range(2_000)).unwrap() - 1_000;
    let at = Timestamp::from_millis(base_ms + i64::try_from(step).unwrap() * 100 + jitter);
    let ingested_at = Timestamp::from_millis(
        base_ms + i64::try_from(step).unwrap() * 100 + i64::try_from(rng.gen_range(500)).unwrap(),
    );
    let origin = rng.gen_bool().then(|| gen_origin(rng));
    let parent = (rng.gen_range(3) == 0).then(|| gen_origin(rng));
    let dedup_key =
        (rng.gen_range(4) == 0).then(|| DedupKey::of(DEDUP_TAGS[rng.gen_range(DEDUP_TAGS.len())]));

    let w1 = WORDS[rng.gen_range(WORDS.len())];
    let w2 = WORDS[rng.gen_range(WORDS.len())];
    let payload_str = if kind_str == "post" {
        if rng.gen_range(5) == 0 {
            format!("unstructured {w1} {w2}")
        } else {
            let sender = SENDERS[rng.gen_range(SENDERS.len())];
            if rng.gen_range(6) == 0 {
                format!("s={sender}|t=")
            } else {
                format!("s={sender}|t={w1} {w2} step{step}")
            }
        }
    } else {
        format!("raw note {w1} {w2}")
    };

    Event {
        source: sid.source,
        kind: Kind::try_from(kind_str).unwrap(),
        version: 1,
        stream: sid.stream,
        key,
        at,
        ingested_at,
        origin,
        parent,
        dedup_key,
        payload: Payload::from(payload_str.as_bytes()),
    }
}

fn gen_query(rng: &mut SplitMix64, base_ms: i64) -> Query {
    let mut q = Query::default();
    if rng.gen_range(3) == 0 {
        q.source = Some(InstanceName::try_from(SOURCES[rng.gen_range(SOURCES.len())]).unwrap());
    }
    if rng.gen_range(3) == 0 {
        q.stream = Some(gen_stream_id(rng));
    }
    if rng.gen_range(3) == 0 {
        q.kind = Some(Kind::try_from(KINDS[rng.gen_range(KINDS.len())]).unwrap());
    }
    if rng.gen_range(3) == 0 {
        q.sender = Some(SENDERS[rng.gen_range(SENDERS.len())]);
    }
    if rng.gen_range(2) == 0 {
        let word = WORDS[rng.gen_range(WORDS.len())];
        q.text = Some(if rng.gen_bool() {
            word.to_uppercase()
        } else {
            word.to_lowercase()
        });
    }
    if rng.gen_range(3) == 0 {
        let lo = base_ms + i64::try_from(rng.gen_range(4_000)).unwrap() - 500;
        let hi = lo + i64::try_from(rng.gen_range(4_000)).unwrap();
        if rng.gen_bool() {
            q.since = Some(Timestamp::from_millis(lo));
        }
        if rng.gen_bool() {
            q.until = Some(Timestamp::from_millis(hi));
        }
    }
    if rng.gen_range(3) == 0 {
        let lo = base_ms + i64::try_from(rng.gen_range(4_000)).unwrap();
        let hi = lo + i64::try_from(rng.gen_range(4_000)).unwrap();
        if rng.gen_bool() {
            q.ingested_since = Some(Timestamp::from_millis(lo));
        }
        if rng.gen_bool() {
            q.ingested_until = Some(Timestamp::from_millis(hi));
        }
    }
    if rng.gen_range(4) == 0 {
        q.parent = Some(gen_origin(rng));
    }
    q.limit = match rng.gen_range(4) {
        0 => 0,
        1 => 1,
        2 => 5,
        _ => 25,
    };
    q
}

fn gen_trace(rng: &mut SplitMix64, ops_len: usize) -> Vec<Op> {
    let base_ms = 1_700_000_000_000i64;
    let mut ops = Vec::with_capacity(ops_len);
    for step in 0..ops_len {
        let op = match rng.gen_range(40) {
            0..=7 => {
                let batch_len = 1 + rng.gen_range(5);
                let batch = (0..batch_len)
                    .map(|j| gen_event(rng, base_ms, step * 5 + j))
                    .collect();
                Op::Append(batch)
            }
            8..=9 => Op::SealWal,
            10..=11 => Op::CompactStep,
            12 => Op::Reopen,
            13..=22 => Op::Query(gen_query(rng, base_ms)),
            23..=27 => Op::Latest {
                stream: gen_stream_id(rng),
                before_idx: rng.gen_bool().then(|| rng.gen_range(64)),
                limit: 1 + rng.gen_range(12),
            },
            28..=31 => Op::Find {
                stream: gen_stream_id(rng),
                key: Key::try_from(KEYS[rng.gen_range(KEYS.len())]).unwrap(),
            },
            32..=34 => Op::Streams,
            _ => Op::ReadAfter {
                pos_offset: rng.gen_bool().then(|| rng.next_u64() % 40),
                limit: 1 + rng.gen_range(20),
                order: if rng.gen_bool() {
                    ReplayOrder::StrictSequence
                } else {
                    ReplayOrder::SegmentOrder
                },
            },
        };
        ops.push(op);
    }
    ops
}

fn execute_trace(ops: &[Op]) -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let codecs = make_codecs();
    let mut store = open_store(dir.path(), &codecs);
    let mut oracle = NaiveOracle::new();

    for (idx, op) in ops.iter().enumerate() {
        match op {
            Op::Append(batch) => {
                let first = store
                    .append(batch)
                    .map_err(|e| format!("step {idx}: append failed: {e}"))?;
                oracle.record_append(first, batch);
                let got_last = JournalReader::last(&store)
                    .map_err(|e| format!("step {idx}: last failed: {e}"))?;
                if got_last != oracle.last_seq() {
                    return Err(format!(
                        "step {idx}: last mismatch got={got_last:?} want={:?}",
                        oracle.last_seq()
                    ));
                }
            }
            Op::SealWal => {
                store
                    .seal_wal()
                    .map_err(|e| format!("step {idx}: seal_wal failed: {e}"))?;
            }
            Op::CompactStep => {
                store
                    .compact_step()
                    .map_err(|e| format!("step {idx}: compact_step failed: {e}"))?;
            }
            Op::Reopen => {
                drop(store);
                store = open_store(dir.path(), &codecs);
                let got_last = JournalReader::last(&store)
                    .map_err(|e| format!("step {idx}: reopen last failed: {e}"))?;
                if got_last != oracle.last_seq() {
                    return Err(format!(
                        "step {idx}: reopen last mismatch got={got_last:?} want={:?}",
                        oracle.last_seq()
                    ));
                }
            }
            Op::Query(q) => {
                let got = store
                    .query(q)
                    .map_err(|e| format!("step {idx}: query failed: {e}"))?;
                verify_query(idx, &oracle, q, &got)?;
            }
            Op::Latest {
                stream,
                before_idx,
                limit,
            } => {
                let before = before_idx.and_then(|i| oracle.cursor_by_idx(i));
                let got = store
                    .latest(stream, before, NonZeroUsize::new(*limit).unwrap())
                    .map_err(|e| format!("step {idx}: latest failed: {e}"))?;
                verify_latest(idx, &oracle, stream, before, *limit, &got)?;
            }
            Op::Find { stream, key } => {
                let got = store
                    .find(stream, key)
                    .map_err(|e| format!("step {idx}: find failed: {e}"))?;
                verify_find(idx, &oracle, stream, key, &got)?;
            }
            Op::Streams => {
                let got = store
                    .streams()
                    .map_err(|e| format!("step {idx}: streams failed: {e}"))?;
                verify_streams(idx, &oracle, &got)?;
            }
            Op::ReadAfter {
                pos_offset,
                limit,
                order,
            } => {
                let pos = pos_offset
                    .and_then(|off| NonZeroU64::new(off.max(1)))
                    .map(Sequence::new);
                let got = store
                    .read_after(pos, NonZeroUsize::new(*limit).unwrap(), *order)
                    .map_err(|e| format!("step {idx}: read_after failed: {e}"))?;
                verify_read_after(idx, &oracle, pos, *limit, *order, &got)?;
            }
        }
    }
    Ok(())
}

fn verify_query(
    step: usize,
    oracle: &NaiveOracle,
    q: &Query,
    got: &[StoredEvent],
) -> Result<(), String> {
    let (must, may) = oracle.must_and_may();
    let eff_limit = if q.limit == 0 { usize::MAX } else { q.limit };
    if got.len() > eff_limit {
        return Err(format!(
            "step {step}: query returned {} > limit {}",
            got.len(),
            eff_limit
        ));
    }
    let mut seen = HashSet::with_capacity(got.len());
    for pair in got.windows(2) {
        if pair[0].sequence >= pair[1].sequence {
            return Err(format!(
                "step {step}: query output not strictly ascending by sequence: {:?} >= {:?}",
                pair[0].sequence, pair[1].sequence
            ));
        }
    }
    for item in got {
        if !seen.insert(item.sequence) {
            return Err(format!(
                "step {step}: duplicate sequence {:?} in query",
                item.sequence
            ));
        }
        let Some(&expected) = may.get(&item.sequence) else {
            return Err(format!(
                "step {step}: unknown sequence {:?} in query",
                item.sequence
            ));
        };
        if expected != item {
            return Err(format!(
                "step {step}: event mismatch for {:?} in query",
                item.sequence
            ));
        }
        if !oracle_matches_query(&item.event, q) {
            return Err(format!(
                "step {step}: query {q:?} returned non-matching event {:?}",
                item.sequence
            ));
        }
    }
    if got.len() < eff_limit {
        for (&seq, &stored) in &must {
            if oracle_matches_query(&stored.event, q) && !seen.contains(&seq) {
                return Err(format!(
                    "step {step}: query {q:?} missed required event {seq:?} ({:?})",
                    stored.event
                ));
            }
        }
    }
    Ok(())
}

fn verify_latest(
    step: usize,
    oracle: &NaiveOracle,
    stream: &StreamId,
    before: Option<Cursor>,
    limit: usize,
    got: &[StoredEvent],
) -> Result<(), String> {
    let (must, may) = oracle.must_and_may();
    if got.len() > limit {
        return Err(format!(
            "step {step}: latest returned {} > limit {limit}",
            got.len()
        ));
    }
    for pair in got.windows(2) {
        if Cursor::of(&pair[0]) <= Cursor::of(&pair[1]) {
            return Err(format!(
                "step {step}: latest not strictly descending by cursor: {:?} <= {:?}",
                Cursor::of(&pair[0]),
                Cursor::of(&pair[1])
            ));
        }
    }
    let mut seen = HashSet::with_capacity(got.len());
    for item in got {
        seen.insert(item.sequence);
        let Some(&expected) = may.get(&item.sequence) else {
            return Err(format!(
                "step {step}: latest returned unknown seq {:?}",
                item.sequence
            ));
        };
        if expected != item {
            return Err(format!(
                "step {step}: latest event mismatch for {:?}",
                item.sequence
            ));
        }
        if !stream.holds(&item.event) {
            return Err(format!(
                "step {step}: latest returned wrong stream for {:?}",
                item.sequence
            ));
        }
        if let Some(cur) = before
            && Cursor::of(item) >= cur
        {
            return Err(format!(
                "step {step}: latest returned cursor >= before for {:?}",
                item.sequence
            ));
        }
    }
    let lowest_returned = got.last().map(Cursor::of);
    for (&seq, &stored) in &must {
        if !stream.holds(&stored.event) {
            continue;
        }
        let cur = Cursor::of(stored);
        if before.is_some_and(|b| cur >= b) {
            continue;
        }
        let should_be_present = got.len() < limit || lowest_returned.is_some_and(|low| cur > low);
        if should_be_present && !seen.contains(&seq) {
            return Err(format!(
                "step {step}: latest({stream}, {before:?}, {limit}) missed required event {seq:?}"
            ));
        }
    }
    Ok(())
}

fn verify_find(
    step: usize,
    oracle: &NaiveOracle,
    stream: &StreamId,
    key: &Key,
    got: &[StoredEvent],
) -> Result<(), String> {
    let (must, may) = oracle.must_and_may();
    for pair in got.windows(2) {
        if pair[0].sequence >= pair[1].sequence {
            return Err(format!(
                "step {step}: find not strictly ascending by sequence"
            ));
        }
    }
    let mut seen = HashSet::with_capacity(got.len());
    for item in got {
        seen.insert(item.sequence);
        let Some(&expected) = may.get(&item.sequence) else {
            return Err(format!(
                "step {step}: find returned unknown seq {:?}",
                item.sequence
            ));
        };
        if expected != item {
            return Err(format!(
                "step {step}: find event mismatch for {:?}",
                item.sequence
            ));
        }
        if !stream.holds(&item.event) || item.event.key.as_ref() != Some(key) {
            return Err(format!(
                "step {step}: find returned mismatched key/stream for {:?}",
                item.sequence
            ));
        }
    }
    for (&seq, &stored) in &must {
        if stream.holds(&stored.event)
            && stored.event.key.as_ref() == Some(key)
            && !seen.contains(&seq)
        {
            return Err(format!(
                "step {step}: find({stream}, {key}) missed required event {seq:?}"
            ));
        }
    }
    Ok(())
}

fn verify_streams(step: usize, oracle: &NaiveOracle, got: &[StreamId]) -> Result<(), String> {
    let (must, may) = oracle.must_and_may();
    for pair in got.windows(2) {
        if pair[0] >= pair[1] {
            return Err(format!(
                "step {step}: streams not strictly sorted/unique: {:?} >= {:?}",
                pair[0], pair[1]
            ));
        }
    }
    let may_streams: HashSet<StreamId> = may.values().map(|s| StreamId::of(&s.event)).collect();
    let must_streams: HashSet<StreamId> = must.values().map(|s| StreamId::of(&s.event)).collect();
    let got_set: HashSet<&StreamId> = got.iter().collect();
    for sid in got {
        if !may_streams.contains(sid) {
            return Err(format!("step {step}: streams returned unknown {sid}"));
        }
    }
    for sid in &must_streams {
        if !got_set.contains(sid) {
            return Err(format!("step {step}: streams missed {sid}"));
        }
    }
    Ok(())
}

fn verify_read_after(
    step: usize,
    oracle: &NaiveOracle,
    pos: Option<Sequence>,
    limit: usize,
    order: ReplayOrder,
    got: &[StoredEvent],
) -> Result<(), String> {
    let (must, may) = oracle.must_and_may();
    if got.len() > limit {
        return Err(format!(
            "step {step}: read_after returned {} > limit {limit}",
            got.len()
        ));
    }
    let mut seen = HashSet::with_capacity(got.len());
    for item in got {
        if !seen.insert(item.sequence) {
            return Err(format!(
                "step {step}: read_after duplicate seq {:?}",
                item.sequence
            ));
        }
        if Some(item.sequence) <= pos {
            return Err(format!(
                "step {step}: read_after returned seq {:?} <= pos {pos:?}",
                item.sequence
            ));
        }
        let Some(&expected) = may.get(&item.sequence) else {
            return Err(format!(
                "step {step}: read_after returned unknown seq {:?}",
                item.sequence
            ));
        };
        if expected != item {
            return Err(format!(
                "step {step}: read_after event mismatch for {:?}",
                item.sequence
            ));
        }
    }
    if order == ReplayOrder::StrictSequence {
        for pair in got.windows(2) {
            if pair[0].sequence >= pair[1].sequence {
                return Err(format!(
                    "step {step}: StrictSequence read_after not ascending: {:?} >= {:?}",
                    pair[0].sequence, pair[1].sequence
                ));
            }
        }
        let max_ret = got.last().map(|s| s.sequence);
        for &seq in must.keys() {
            if Some(seq) <= pos {
                continue;
            }
            let required = got.len() < limit || max_ret.is_some_and(|hi| seq < hi);
            if required && !seen.contains(&seq) {
                return Err(format!(
                    "step {step}: StrictSequence read_after({pos:?}, {limit}) missed {seq:?}"
                ));
            }
        }
    } else if got.len() < limit {
        for &seq in must.keys() {
            if Some(seq) > pos && !seen.contains(&seq) {
                return Err(format!(
                    "step {step}: SegmentOrder read_after({pos:?}, {limit}) missed {seq:?}"
                ));
            }
        }
    }
    Ok(())
}

/// Greedy delta-debugging shrinker that reduces a failing op sequence to a minimal reproducer.
fn shrink_failing_ops<T: Clone>(
    initial: &[T],
    mut fails: impl FnMut(&[T]) -> Option<String>,
) -> (Vec<T>, String) {
    let mut best = initial.to_vec();
    let mut best_err = fails(&best).unwrap_or_default();

    // First try trimming prefixes/halves for rapid reduction on long traces.
    let mut chunk = best.len() / 2;
    while chunk >= 1 {
        let mut i = 0usize;
        let mut progress = false;
        while i < best.len() {
            let end = (i + chunk).min(best.len());
            let mut candidate = Vec::with_capacity(best.len() - (end - i));
            candidate.extend_from_slice(&best[..i]);
            candidate.extend_from_slice(&best[end..]);
            if !candidate.is_empty()
                && let Some(err) = fails(&candidate)
            {
                best = candidate;
                best_err = err;
                progress = true;
                continue;
            }
            i += chunk;
        }
        if !progress {
            chunk /= 2;
        }
    }
    (best, best_err)
}

#[test]
fn stateful_store_matches_naive_oracle_across_randomized_traces() {
    let seed = fuzz_seed();
    let traces = fuzz_traces();
    let mut rng = SplitMix64::new(seed);
    let all_traces: Vec<Vec<Op>> = (0..traces)
        .map(|_| gen_trace(&mut rng, OPS_PER_TRACE))
        .collect();

    let workers = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(4)
        .min(8)
        .min(traces.max(1));
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let failure = std::sync::Mutex::new(None::<(usize, String)>);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let trace_idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if trace_idx >= traces {
                        break;
                    }
                    if let Err(initial_err) = execute_trace(&all_traces[trace_idx]) {
                        let mut slot = failure.lock().unwrap();
                        if slot.as_ref().is_none_or(|(prev, _)| trace_idx < *prev) {
                            *slot = Some((trace_idx, initial_err));
                        }
                    }
                }
            });
        }
    });

    if let Some((trace_idx, initial_err)) = failure.into_inner().unwrap() {
        let ops = &all_traces[trace_idx];
        let (minimal, minimal_err) = shrink_failing_ops(ops, |cand| execute_trace(cand).err());
        panic!(
            "model oracle mismatch (seed={seed}, trace={trace_idx})\n\
             initial error: {initial_err}\n\
             shrunk from {} ops to {} ops\n\
             minimal error: {minimal_err}\n\
             minimal ops: {minimal:#?}",
            ops.len(),
            minimal.len()
        );
    }
}

#[test]
fn greedy_shrinker_reduces_synthetic_failing_trace_to_minimal_reproducer() {
    let trace: Vec<usize> = (0..32).collect();
    let (shrunk, err) = shrink_failing_ops(&trace, |seq| {
        if seq.contains(&7) && seq.contains(&23) {
            Some("contains 7 and 23".to_owned())
        } else {
            None
        }
    });
    assert_eq!(shrunk, vec![7, 23]);
    assert_eq!(err, "contains 7 and 23");
}
