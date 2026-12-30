#![forbid(unsafe_code)]

use std::env;
use std::error::Error;
use std::fmt::{self, Write as _};
use std::fs;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use store::{
    CacheUsage, Codecs, Event, Extracted, InstanceName, Key, Kind, KindVersion, NodeId, Origin,
    Payload, Query, Sequence, Shape, Store, StoreConfig, Stream, StreamId, Timestamp,
};
use tempfile::TempDir;

const DEFAULT_EVENTS: usize = 100_000;
const DEFAULT_STREAMS: usize = 500;
const DEFAULT_BATCH_SIZE: usize = 500;
const DEFAULT_SEED: u64 = 0x5EED_E401_A000_0001;
const DEFAULT_SOAK_CACHE_MIB: usize = 16;

const BASE_TS_MS: i64 = 1_700_000_000_000;
const LATEST_LIMIT: usize = 50;
const QUERY_LIMIT: usize = 200;
const WARMUP_ITERS: usize = 5;
const WARM_ITERS: usize = 50;
const COLD_SAMPLES: usize = 5;
const TARGET_SENDER: i64 = 42;
const SENDER_CARDINALITY: u64 = 200;

const EN_NEEDLE: &str = "quorum";
const RU_NEEDLE: &str = "репликация";
const CJK_NEEDLE: &str = "分布式日志";

const CACHE_SLACK_BYTES: usize = 4 << 20;
const MIN_CACHE_BUDGET_BYTES: usize = 64 << 10;
const RSS_MIN_SLACK_BYTES: u64 = 96 << 20;
const SOAK_QUERY_THREADS: usize = 4;

const QUERY_NAMES: [&str; 8] = [
    "latest (50 rows)",
    "find (Stream and Key)",
    "Full-Text Search (English)",
    "Full-Text Search (Cyrillic)",
    "Full-Text Search (CJK)",
    "Sender Lookup",
    "Provenance (parent)",
    "Ingested Time Window",
];

const EN_PHRASES: [&str; 6] = [
    "checked metrics after shard balance on edge node",
    "flushed buffered telemetry batch to local archive",
    "verified manifest epoch before rotating active log",
    "completed routine health probe across gateway links",
    "archived audit snapshot with verified checksums",
    "scheduled background merge for cold bucket tables",
];

const RU_PHRASES: [&str; 4] = [
    "проверили журнал событий на узле хранения",
    "сохранили архив сообщений после ротации сегмента",
    "выполнили плановую проверку контрольных сумм",
    "завершили сжатие холодных блоков на диске",
];

const CJK_PHRASES: [&str; 4] = [
    "完成节点状态巡检并记录归档摘要",
    "已刷新本地缓存并校验段文件完整性",
    "后台合并任务按计划整理冷数据分区",
    "同步通道保持稳定且延迟处于正常区间",
];

#[derive(Debug)]
struct BenchError(String);

#[derive(Debug, Clone)]
struct CliConfig {
    events: usize,
    streams: usize,
    batch_size: usize,
    seed: u64,
    skip_sqlite: bool,
    soak_secs: u64,
    cache_mib: usize,
    json: bool,
    show_help: bool,
}

#[derive(Debug, Clone, Copy)]
struct SplitMix64(u64);

struct BenchJsonShape;

struct DatasetSpec {
    source: InstanceName,
    kind: Kind,
    streams: Vec<Stream>,
    origin_node: NodeId,
    parent_node: NodeId,
    target_parent: Origin,
    seed: u64,
}

struct GeneratedEvent {
    event: Event,
    stream_idx: usize,
    key_str: String,
    sender_id: i64,
    body: String,
}

struct BenchQueries {
    latest_stream: StreamId,
    find_stream: StreamId,
    find_key: Key,
    target_sender: i64,
    target_parent: Origin,
    ingested_since: Timestamp,
    ingested_until: Timestamp,
}

#[derive(Debug, Clone, Copy)]
struct QueryStats {
    name: &'static str,
    hits: usize,
    warm_p50_us: f64,
    warm_p99_us: f64,
    cold_p50_us: f64,
    cold_p99_us: f64,
}

#[derive(Debug, Clone)]
struct EngineBenchResult {
    ingest_ms: f64,
    ingest_eps: f64,
    compact_ms: f64,
    cold_boot_ms: f64,
    disk_bytes: u64,
    bytes_per_event: f64,
    queries: Vec<QueryStats>,
}

#[derive(Debug, Clone, Copy)]
struct CacheBudgets {
    readers: usize,
    blocks: usize,
    posting_pages: usize,
    ingested_pages: usize,
    key_filters: usize,
}

#[derive(Debug, Clone, Copy)]
struct SoakReport {
    duration_secs: f64,
    events_appended: u64,
    seals: u64,
    compactions: u64,
    queries_executed: u64,
    budgets: CacheBudgets,
    peak_cache: CacheUsage,
    warmup_rss_bytes: Option<u64>,
    peak_rss_bytes: Option<u64>,
    end_rss_bytes: Option<u64>,
}

struct SoakCounters {
    stop: Arc<AtomicBool>,
    events_appended: Arc<AtomicU64>,
    seals_done: Arc<AtomicU64>,
    compactions_done: Arc<AtomicU64>,
    queries_done: Arc<AtomicU64>,
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for BenchError {}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Shape for BenchJsonShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new("message", 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let Some(after_sender) = text.strip_prefix(r#"{"sender_id":"#) else {
            return;
        };
        let Some(comma_idx) = after_sender.find(',') else {
            return;
        };
        if let Ok(sender) = after_sender[..comma_idx].parse::<i64>() {
            out.sender = Some(sender);
        }
        let body_marker = r#","body":""#;
        let Some(marker_pos) = text.find(body_marker) else {
            return;
        };
        let body_start = marker_pos + body_marker.len();
        let Some(body_tail) = text.get(body_start..) else {
            return;
        };
        let Some(body_end_rel) = body_tail.rfind(r#""}"#) else {
            return;
        };
        let body_end = body_start + body_end_rel;
        if body_start < body_end {
            out.text_spans.push(body_start..body_end);
        }
    }

    fn has_file_hash_fields(&self) -> bool {
        false
    }
}

impl DatasetSpec {
    fn new(streams_count: usize, seed: u64) -> Result<Self, Box<dyn Error>> {
        let source = InstanceName::try_from("bench")?;
        let kind = Kind::try_from("message")?;
        let mut streams = Vec::with_capacity(streams_count);
        for idx in 0..streams_count {
            let name = format!("stream-{idx:04}");
            streams.push(Stream::try_from(name.as_str())?);
        }
        let origin_node = NodeId::from_public_key(b"enola-bench-origin-node");
        let parent_node = NodeId::from_public_key(b"enola-bench-parent-node");
        let target_parent = Origin {
            node: parent_node,
            sequence: Sequence::FIRST,
        };
        Ok(Self {
            source,
            kind,
            streams,
            origin_node,
            parent_node,
            target_parent,
            seed,
        })
    }

    fn generate(&self, idx: usize) -> Result<GeneratedEvent, Box<dyn Error>> {
        let ordinal = u64::try_from(idx)?;
        let ts_step = i64::try_from(idx)?;
        let mut rng = SplitMix64::new(self.seed ^ mix64(ordinal.wrapping_add(1)));

        let stream_idx = idx % self.streams.len();
        let stream = self.streams[stream_idx].clone();
        let key_str = format!("k-{idx}");
        let key = Key::try_from(key_str.as_str())?;

        let at_ms = BASE_TS_MS.saturating_add(ts_step.saturating_mul(10));
        let ingested_ms = at_ms.saturating_add(ts_step % 5);

        let sender_id = if idx == 0 {
            TARGET_SENDER
        } else {
            let raw = (rng.next_u64() % SENDER_CARDINALITY) + 1;
            i64::try_from(raw)?
        };

        let origin = Origin {
            node: self.origin_node,
            sequence: Sequence::FIRST.plus(ordinal),
        };
        let parent = if idx == 3 || (idx > 0 && idx.is_multiple_of(500)) {
            Some(self.target_parent)
        } else if rng.next_u64().is_multiple_of(10) {
            let parent_seq_raw = (rng.next_u64() % 4_000) + 2;
            let parent_seq = NonZeroU64::new(parent_seq_raw)
                .ok_or_else(|| BenchError("parent sequence must be non-zero".to_owned()))?;
            Some(Origin {
                node: self.parent_node,
                sequence: Sequence::new(parent_seq),
            })
        } else {
            None
        };

        let lang_roll = rng.next_u64() % 4;
        let base_phrase = match lang_roll {
            0 | 1 => {
                let pos = usize::try_from(rng.next_u64() % u64::try_from(EN_PHRASES.len())?)?;
                EN_PHRASES[pos]
            }
            2 => {
                let pos = usize::try_from(rng.next_u64() % u64::try_from(RU_PHRASES.len())?)?;
                RU_PHRASES[pos]
            }
            _ => {
                let pos = usize::try_from(rng.next_u64() % u64::try_from(CJK_PHRASES.len())?)?;
                CJK_PHRASES[pos]
            }
        };

        let tag = rng.next_u64() % 10_000;
        let mut body = format!("{base_phrase} tag-{tag:04}");
        if idx == 0 || idx.is_multiple_of(197) {
            body.push(' ');
            body.push_str(EN_NEEDLE);
        }
        if idx == 1 || idx.is_multiple_of(211) {
            body.push(' ');
            body.push_str(RU_NEEDLE);
        }
        if idx == 2 || idx.is_multiple_of(223) {
            body.push(' ');
            body.push_str(CJK_NEEDLE);
        }

        let payload_json = format!(r#"{{"sender_id":{sender_id},"body":"{body}"}}"#);
        let event = Event {
            source: self.source.clone(),
            kind: self.kind.clone(),
            version: 1,
            stream,
            key: Some(key),
            at: Timestamp::from_millis(at_ms),
            ingested_at: Timestamp::from_millis(ingested_ms),
            origin: Some(origin),
            parent,
            dedup_key: None,
            payload: Payload::from(payload_json.into_bytes()),
        };

        Ok(GeneratedEvent {
            event,
            stream_idx,
            key_str,
            sender_id,
            body,
        })
    }

    fn build_queries(&self, total_events: usize) -> Result<BenchQueries, Box<dyn Error>> {
        let latest_stream = StreamId {
            source: self.source.clone(),
            stream: self.streams[0].clone(),
        };
        let find_idx = total_events / 2;
        let find_stream = StreamId {
            source: self.source.clone(),
            stream: self.streams[find_idx % self.streams.len()].clone(),
        };
        let find_key_str = format!("k-{find_idx}");
        let find_key = Key::try_from(find_key_str.as_str())?;

        let win_start_idx = (total_events.saturating_mul(60)) / 100;
        let win_span = (total_events / 100).max(10);
        let ingested_since =
            Timestamp::from_millis(BASE_TS_MS + i64::try_from(win_start_idx)? * 10);
        let ingested_until = Timestamp::from_millis(
            ingested_since
                .as_millis()
                .saturating_add(i64::try_from(win_span)? * 10),
        );

        Ok(BenchQueries {
            latest_stream,
            find_stream,
            find_key,
            target_sender: TARGET_SENDER,
            target_parent: self.target_parent,
            ingested_since,
            ingested_until,
        })
    }
}

impl CacheBudgets {
    fn from_mib(cache_mib: usize) -> Self {
        let total = cache_mib.saturating_mul(1 << 20);
        let readers = (total.saturating_mul(4) / 16).max(MIN_CACHE_BUDGET_BYTES);
        let blocks = (total.saturating_mul(8) / 16).max(MIN_CACHE_BUDGET_BYTES);
        let posting_pages = (total.saturating_mul(2) / 16).max(MIN_CACHE_BUDGET_BYTES);
        let ingested_pages = (total / 16).max(MIN_CACHE_BUDGET_BYTES);
        let allocated = readers
            .saturating_add(blocks)
            .saturating_add(posting_pages)
            .saturating_add(ingested_pages);
        let key_filters = total.saturating_sub(allocated).max(MIN_CACHE_BUDGET_BYTES);
        Self {
            readers,
            blocks,
            posting_pages,
            ingested_pages,
            key_filters,
        }
    }

    fn apply_to(self, config: &mut StoreConfig) {
        config.reader_cache_max_bytes = self.readers;
        config.block_cache_max_bytes = self.blocks;
        config.posting_page_cache_max_bytes = self.posting_pages;
        config.ingested_page_cache_max_bytes = self.ingested_pages;
        config.key_filter_cache_max_bytes = self.key_filters;
    }

    fn check_usage(self, usage: CacheUsage) -> Result<(), BenchError> {
        let checks = [
            ("readers", usage.readers_bytes, self.readers),
            ("blocks", usage.blocks_bytes, self.blocks),
            (
                "posting_pages",
                usage.posting_pages_bytes,
                self.posting_pages,
            ),
            (
                "ingested_pages",
                usage.ingested_pages_bytes,
                self.ingested_pages,
            ),
            ("key_filters", usage.key_filters_bytes, self.key_filters),
        ];
        for (name, actual, budget) in checks {
            let limit = budget.saturating_add(CACHE_SLACK_BYTES);
            if actual > limit {
                return Err(BenchError(format!(
                    "cache budget exceeded for {name}: actual={actual}B limit={limit}B (budget={budget}B + slack={CACHE_SLACK_BYTES}B)"
                )));
            }
        }
        Ok(())
    }
}

const fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn u64_to_f64(value: u64) -> f64 {
    const TWO_32: f64 = 4_294_967_296.0;
    let hi = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let lo = u32::try_from(value & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(hi) * TWO_32 + f64::from(lo)
}

fn usize_to_f64(value: usize) -> f64 {
    u64_to_f64(u64::try_from(value).unwrap_or(u64::MAX))
}

fn parse_args() -> Result<CliConfig, Box<dyn Error>> {
    let mut cfg = CliConfig {
        events: DEFAULT_EVENTS,
        streams: DEFAULT_STREAMS,
        batch_size: DEFAULT_BATCH_SIZE,
        seed: DEFAULT_SEED,
        skip_sqlite: false,
        soak_secs: 0,
        cache_mib: DEFAULT_SOAK_CACHE_MIB,
        json: false,
        show_help: false,
    };

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                cfg.show_help = true;
                return Ok(cfg);
            }
            "--events" => {
                cfg.events = parse_next_usize(&mut args, "--events")?;
            }
            "--streams" => {
                cfg.streams = parse_next_usize(&mut args, "--streams")?;
            }
            "--batch-size" => {
                cfg.batch_size = parse_next_usize(&mut args, "--batch-size")?;
            }
            "--seed" => {
                cfg.seed = parse_next_u64(&mut args, "--seed")?;
            }
            "--skip-sqlite" => {
                cfg.skip_sqlite = true;
            }
            "--soak-secs" => {
                cfg.soak_secs = parse_next_u64(&mut args, "--soak-secs")?;
            }
            "--cache-mib" => {
                cfg.cache_mib = parse_next_usize(&mut args, "--cache-mib")?;
            }
            "--json" => {
                cfg.json = true;
            }
            other => {
                return Err(Box::new(BenchError(format!("unknown argument: {other}"))));
            }
        }
    }

    if cfg.events == 0 {
        return Err(Box::new(BenchError("--events must be >= 1".to_owned())));
    }
    if cfg.streams == 0 {
        return Err(Box::new(BenchError("--streams must be >= 1".to_owned())));
    }
    if cfg.batch_size == 0 {
        return Err(Box::new(BenchError("--batch-size must be >= 1".to_owned())));
    }
    if cfg.cache_mib == 0 {
        return Err(Box::new(BenchError("--cache-mib must be >= 1".to_owned())));
    }
    Ok(cfg)
}

fn parse_next_usize(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<usize, Box<dyn Error>> {
    let raw = args
        .next()
        .ok_or_else(|| BenchError(format!("missing value for {flag}")))?;
    raw.parse::<usize>()
        .map_err(|err| Box::new(BenchError(format!("invalid {flag} value {raw:?}: {err}"))) as _)
}

fn parse_next_u64(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<u64, Box<dyn Error>> {
    let raw = args
        .next()
        .ok_or_else(|| BenchError(format!("missing value for {flag}")))?;
    raw.parse::<u64>()
        .map_err(|err| Box::new(BenchError(format!("invalid {flag} value {raw:?}: {err}"))) as _)
}

fn print_usage() {
    println!(
        "Usage: bench [OPTIONS]\n\
         \n\
         Options:\n\
           --events <N>      Number of events to generate (default: {DEFAULT_EVENTS})\n\
           --streams <N>     Number of distinct streams (default: {DEFAULT_STREAMS})\n\
           --batch-size <N>  Batch size per durable append/commit (default: {DEFAULT_BATCH_SIZE})\n\
           --seed <u64>      Deterministic dataset seed (default: {DEFAULT_SEED})\n\
           --skip-sqlite     Skip SQLite FTS5 comparison in benchmark mode\n\
           --soak-secs <N>   Run bounded-resource soak for N seconds (default: 0, disabled)\n\
           --cache-mib <N>   Total cache budget in MiB for soak mode (default: {DEFAULT_SOAK_CACHE_MIB})\n\
           --json            Emit machine-readable JSON output\n\
           -h, --help        Show this help message"
    );
}

fn build_codecs() -> Result<Arc<Codecs>, Box<dyn Error>> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs)?;
    Ok(Arc::new(codecs))
}

fn build_shapes() -> Vec<Arc<dyn Shape>> {
    vec![Arc::new(BenchJsonShape)]
}

fn dir_size_bytes(path: &Path) -> Result<u64, Box<dyn Error>> {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn percentile_us(samples: &[Duration], pct_num: usize, pct_den: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = (sorted.len().saturating_sub(1).saturating_mul(pct_num)) / pct_den;
    sorted[idx].as_secs_f64() * 1_000_000.0
}

fn median_ms(samples: &[Duration]) -> f64 {
    percentile_us(samples, 50, 100) / 1_000.0
}

fn run_enola_query(
    store: &Store,
    op_idx: usize,
    queries: &BenchQueries,
) -> Result<usize, Box<dyn Error>> {
    let latest_limit = NonZeroUsize::new(LATEST_LIMIT)
        .ok_or_else(|| BenchError("latest limit must be non-zero".to_owned()))?;
    let hits = match op_idx {
        0 => store
            .latest(&queries.latest_stream, None, latest_limit)?
            .len(),
        1 => store.find(&queries.find_stream, &queries.find_key)?.len(),
        2 => store
            .query(&Query {
                text: Some(EN_NEEDLE.to_owned()),
                limit: QUERY_LIMIT,
                ..Query::default()
            })?
            .len(),
        3 => store
            .query(&Query {
                text: Some(RU_NEEDLE.to_owned()),
                limit: QUERY_LIMIT,
                ..Query::default()
            })?
            .len(),
        4 => store
            .query(&Query {
                text: Some(CJK_NEEDLE.to_owned()),
                limit: QUERY_LIMIT,
                ..Query::default()
            })?
            .len(),
        5 => store
            .query(&Query {
                sender: Some(queries.target_sender),
                limit: QUERY_LIMIT,
                ..Query::default()
            })?
            .len(),
        6 => store
            .query(&Query {
                parent: Some(queries.target_parent),
                limit: QUERY_LIMIT,
                ..Query::default()
            })?
            .len(),
        7 => store
            .query(&Query {
                ingested_since: Some(queries.ingested_since),
                ingested_until: Some(queries.ingested_until),
                limit: QUERY_LIMIT,
                ..Query::default()
            })?
            .len(),
        _ => return Err(Box::new(BenchError(format!("unknown query op {op_idx}")))),
    };
    Ok(hits)
}

fn run_enola_bench(
    cfg: &CliConfig,
    spec: &DatasetSpec,
    queries: &BenchQueries,
) -> Result<EngineBenchResult, Box<dyn Error>> {
    let dir = TempDir::new()?;
    let codecs = build_codecs()?;
    let shapes = build_shapes();
    let store_cfg = StoreConfig::new(dir.path());
    let store = Store::open(store_cfg.clone(), Arc::clone(&codecs), shapes.clone())?;

    let mut ingest_elapsed = Duration::ZERO;
    let mut batch = Vec::with_capacity(cfg.batch_size);
    for idx in 0..cfg.events {
        batch.push(spec.generate(idx)?.event);
        if batch.len() == cfg.batch_size || idx + 1 == cfg.events {
            let start = Instant::now();
            store.append(&batch)?;
            ingest_elapsed += start.elapsed();
            batch.clear();
        }
    }

    let compact_start = Instant::now();
    let _ = store.seal_wal()?;
    store.compact_all()?;
    let compact_elapsed = compact_start.elapsed();
    drop(store);

    let disk_bytes = dir_size_bytes(dir.path())?;

    let mut boot_samples = Vec::with_capacity(COLD_SAMPLES);
    for _ in 0..COLD_SAMPLES {
        let start = Instant::now();
        let reopened = Store::open(store_cfg.clone(), Arc::clone(&codecs), shapes.clone())?;
        boot_samples.push(start.elapsed());
        drop(reopened);
    }

    let mut cold_samples_by_op: [Vec<Duration>; 8] =
        std::array::from_fn(|_| Vec::with_capacity(COLD_SAMPLES));
    let mut cold_hits = [0usize; 8];
    for (op_idx, slot) in cold_samples_by_op.iter_mut().enumerate() {
        for _ in 0..COLD_SAMPLES {
            let reopened = Store::open(store_cfg.clone(), Arc::clone(&codecs), shapes.clone())?;
            let start = Instant::now();
            let hits = run_enola_query(&reopened, op_idx, queries)?;
            slot.push(start.elapsed());
            cold_hits[op_idx] = hits;
            drop(reopened);
        }
    }

    let warm_store = Store::open(store_cfg, codecs, shapes)?;
    let mut stats = Vec::with_capacity(QUERY_NAMES.len());
    for (op_idx, &name) in QUERY_NAMES.iter().enumerate() {
        for _ in 0..WARMUP_ITERS {
            let _ = run_enola_query(&warm_store, op_idx, queries)?;
        }
        let mut warm_samples = Vec::with_capacity(WARM_ITERS);
        let mut hits = cold_hits[op_idx];
        for _ in 0..WARM_ITERS {
            let start = Instant::now();
            hits = run_enola_query(&warm_store, op_idx, queries)?;
            warm_samples.push(start.elapsed());
        }
        stats.push(QueryStats {
            name,
            hits,
            warm_p50_us: percentile_us(&warm_samples, 50, 100),
            warm_p99_us: percentile_us(&warm_samples, 99, 100),
            cold_p50_us: percentile_us(&cold_samples_by_op[op_idx], 50, 100),
            cold_p99_us: percentile_us(&cold_samples_by_op[op_idx], 99, 100),
        });
    }

    let ingest_secs = ingest_elapsed.as_secs_f64().max(1e-9);
    Ok(EngineBenchResult {
        ingest_ms: ingest_elapsed.as_secs_f64() * 1_000.0,
        ingest_eps: usize_to_f64(cfg.events) / ingest_secs,
        compact_ms: compact_elapsed.as_secs_f64() * 1_000.0,
        cold_boot_ms: median_ms(&boot_samples),
        disk_bytes,
        bytes_per_event: u64_to_f64(disk_bytes) / usize_to_f64(cfg.events),
        queries: stats,
    })
}

fn configure_sqlite(conn: &Connection) -> Result<(), Box<dyn Error>> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

fn init_sqlite_schema(conn: &Connection) -> Result<(), Box<dyn Error>> {
    conn.execute_batch(
        "CREATE TABLE events (
             seq INTEGER PRIMARY KEY,
             source TEXT NOT NULL,
             stream TEXT NOT NULL,
             kind TEXT NOT NULL,
             ev_key TEXT,
             at_ms INTEGER NOT NULL,
             ingested_ms INTEGER NOT NULL,
             sender_id INTEGER,
             parent_node BLOB,
             parent_seq INTEGER,
             body TEXT NOT NULL,
             payload BLOB NOT NULL
         );
         CREATE INDEX idx_events_stream_at ON events(source, stream, at_ms DESC, seq DESC);
         CREATE INDEX idx_events_stream_key ON events(source, stream, ev_key);
         CREATE INDEX idx_events_sender ON events(sender_id, at_ms DESC, seq DESC);
         CREATE INDEX idx_events_parent ON events(parent_node, parent_seq);
         CREATE INDEX idx_events_ingested ON events(ingested_ms);
         CREATE VIRTUAL TABLE events_fts USING fts5(
             body,
             content='events',
             content_rowid='seq',
             tokenize='trigram'
         );",
    )?;
    Ok(())
}

fn run_sqlite_query(
    conn: &Connection,
    op_idx: usize,
    queries: &BenchQueries,
) -> Result<usize, Box<dyn Error>> {
    let latest_limit = i64::try_from(LATEST_LIMIT)?;
    let query_limit = i64::try_from(QUERY_LIMIT)?;
    let count = match op_idx {
        0 => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, source, stream, kind, ev_key, at_ms, ingested_ms, payload
                 FROM events
                 WHERE source = ?1 AND stream = ?2
                 ORDER BY at_ms DESC, seq DESC
                 LIMIT ?3",
            )?;
            let mut rows = stmt.query(params![
                queries.latest_stream.source.as_ref(),
                queries.latest_stream.stream.as_ref(),
                latest_limit
            ])?;
            drain_sqlite_rows(&mut rows)?
        }
        1 => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, source, stream, kind, ev_key, at_ms, ingested_ms, payload
                 FROM events
                 WHERE source = ?1 AND stream = ?2 AND ev_key = ?3",
            )?;
            let mut rows = stmt.query(params![
                queries.find_stream.source.as_ref(),
                queries.find_stream.stream.as_ref(),
                queries.find_key.as_ref()
            ])?;
            drain_sqlite_rows(&mut rows)?
        }
        2 => run_sqlite_fts_query(conn, EN_NEEDLE, query_limit)?,
        3 => run_sqlite_fts_query(conn, RU_NEEDLE, query_limit)?,
        4 => run_sqlite_fts_query(conn, CJK_NEEDLE, query_limit)?,
        5 => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, source, stream, kind, ev_key, at_ms, ingested_ms, payload
                 FROM events
                 WHERE sender_id = ?1
                 ORDER BY at_ms DESC, seq DESC
                 LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![queries.target_sender, query_limit])?;
            drain_sqlite_rows(&mut rows)?
        }
        6 => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, source, stream, kind, ev_key, at_ms, ingested_ms, payload
                 FROM events
                 WHERE parent_node = ?1 AND parent_seq = ?2
                 ORDER BY at_ms DESC, seq DESC
                 LIMIT ?3",
            )?;
            let parent_seq = i64::try_from(queries.target_parent.sequence.get())?;
            let mut rows = stmt.query(params![
                queries.target_parent.node.as_bytes().as_slice(),
                parent_seq,
                query_limit
            ])?;
            drain_sqlite_rows(&mut rows)?
        }
        7 => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, source, stream, kind, ev_key, at_ms, ingested_ms, payload
                 FROM events
                 WHERE ingested_ms BETWEEN ?1 AND ?2
                 ORDER BY at_ms DESC, seq DESC
                 LIMIT ?3",
            )?;
            let mut rows = stmt.query(params![
                queries.ingested_since.as_millis(),
                queries.ingested_until.as_millis(),
                query_limit
            ])?;
            drain_sqlite_rows(&mut rows)?
        }
        _ => return Err(Box::new(BenchError(format!("unknown query op {op_idx}")))),
    };
    Ok(count)
}

fn run_sqlite_fts_query(
    conn: &Connection,
    needle: &str,
    limit: i64,
) -> Result<usize, Box<dyn Error>> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.seq, e.source, e.stream, e.kind, e.ev_key, e.at_ms, e.ingested_ms, e.payload
         FROM events_fts f
         JOIN events e ON e.seq = f.rowid
         WHERE events_fts MATCH ?1
         ORDER BY e.at_ms DESC, e.seq DESC
         LIMIT ?2",
    )?;
    let fts_expr = format!("\"{needle}\"");
    let mut rows = stmt.query(params![fts_expr, limit])?;
    drain_sqlite_rows(&mut rows)
}

fn drain_sqlite_rows(rows: &mut rusqlite::Rows<'_>) -> Result<usize, Box<dyn Error>> {
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        let _seq: i64 = row.get(0)?;
        let _payload: Vec<u8> = row.get(7)?;
        count += 1;
    }
    Ok(count)
}

fn ingest_sqlite_batches(
    conn: &mut Connection,
    cfg: &CliConfig,
    spec: &DatasetSpec,
) -> Result<Duration, Box<dyn Error>> {
    let mut ingest_elapsed = Duration::ZERO;
    let mut batch = Vec::with_capacity(cfg.batch_size);
    let mut seq_counter = 1i64;
    for idx in 0..cfg.events {
        batch.push(spec.generate(idx)?);
        if batch.len() == cfg.batch_size || idx + 1 == cfg.events {
            let start = Instant::now();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            {
                let mut ins_ev = tx.prepare_cached(
                    "INSERT INTO events (
                         seq, source, stream, kind, ev_key, at_ms, ingested_ms,
                         sender_id, parent_node, parent_seq, body, payload
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )?;
                let mut ins_fts =
                    tx.prepare_cached("INSERT INTO events_fts (rowid, body) VALUES (?1, ?2)")?;
                for item in &batch {
                    let parent_node = item
                        .event
                        .parent
                        .as_ref()
                        .map(|origin| origin.node.as_bytes().as_slice());
                    let parent_seq = match item.event.parent {
                        Some(origin) => Some(i64::try_from(origin.sequence.get())?),
                        None => None,
                    };
                    ins_ev.execute(params![
                        seq_counter,
                        item.event.source.as_ref(),
                        spec.streams[item.stream_idx].as_ref(),
                        item.event.kind.as_ref(),
                        item.key_str.as_str(),
                        item.event.at.as_millis(),
                        item.event.ingested_at.as_millis(),
                        item.sender_id,
                        parent_node,
                        parent_seq,
                        item.body.as_str(),
                        item.event.payload.as_slice()
                    ])?;
                    ins_fts.execute(params![seq_counter, item.body.as_str()])?;
                    seq_counter += 1;
                }
            }
            tx.commit()?;
            ingest_elapsed += start.elapsed();
            batch.clear();
        }
    }
    Ok(ingest_elapsed)
}

fn run_sqlite_bench(
    cfg: &CliConfig,
    spec: &DatasetSpec,
    queries: &BenchQueries,
) -> Result<EngineBenchResult, Box<dyn Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("bench.db");
    let mut conn = Connection::open(&db_path)?;
    configure_sqlite(&conn)?;
    init_sqlite_schema(&conn)?;

    let ingest_elapsed = ingest_sqlite_batches(&mut conn, cfg, spec)?;

    let compact_start = Instant::now();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let compact_elapsed = compact_start.elapsed();
    drop(conn);

    let disk_bytes = dir_size_bytes(dir.path())?;

    let mut boot_samples = Vec::with_capacity(COLD_SAMPLES);
    for _ in 0..COLD_SAMPLES {
        let start = Instant::now();
        let reopened = Connection::open(&db_path)?;
        let _max_seq: Option<i64> =
            reopened.query_row("SELECT max(seq) FROM events", [], |row| row.get(0))?;
        boot_samples.push(start.elapsed());
        drop(reopened);
    }

    let mut cold_samples_by_op: [Vec<Duration>; 8] =
        std::array::from_fn(|_| Vec::with_capacity(COLD_SAMPLES));
    let mut cold_hits = [0usize; 8];
    for (op_idx, slot) in cold_samples_by_op.iter_mut().enumerate() {
        for _ in 0..COLD_SAMPLES {
            let reopened = Connection::open(&db_path)?;
            let start = Instant::now();
            let hits = run_sqlite_query(&reopened, op_idx, queries)?;
            slot.push(start.elapsed());
            cold_hits[op_idx] = hits;
            drop(reopened);
        }
    }

    let warm_conn = Connection::open(&db_path)?;
    let mut stats = Vec::with_capacity(QUERY_NAMES.len());
    for (op_idx, &name) in QUERY_NAMES.iter().enumerate() {
        for _ in 0..WARMUP_ITERS {
            let _ = run_sqlite_query(&warm_conn, op_idx, queries)?;
        }
        let mut warm_samples = Vec::with_capacity(WARM_ITERS);
        let mut hits = cold_hits[op_idx];
        for _ in 0..WARM_ITERS {
            let start = Instant::now();
            hits = run_sqlite_query(&warm_conn, op_idx, queries)?;
            warm_samples.push(start.elapsed());
        }
        stats.push(QueryStats {
            name,
            hits,
            warm_p50_us: percentile_us(&warm_samples, 50, 100),
            warm_p99_us: percentile_us(&warm_samples, 99, 100),
            cold_p50_us: percentile_us(&cold_samples_by_op[op_idx], 50, 100),
            cold_p99_us: percentile_us(&cold_samples_by_op[op_idx], 99, 100),
        });
    }

    let ingest_secs = ingest_elapsed.as_secs_f64().max(1e-9);
    Ok(EngineBenchResult {
        ingest_ms: ingest_elapsed.as_secs_f64() * 1_000.0,
        ingest_eps: usize_to_f64(cfg.events) / ingest_secs,
        compact_ms: compact_elapsed.as_secs_f64() * 1_000.0,
        cold_boot_ms: median_ms(&boot_samples),
        disk_bytes,
        bytes_per_event: u64_to_f64(disk_bytes) / usize_to_f64(cfg.events),
        queries: stats,
    })
}

fn verify_parity(
    enola: &EngineBenchResult,
    sqlite: &EngineBenchResult,
) -> Result<(), Box<dyn Error>> {
    if enola.queries.len() != sqlite.queries.len() {
        return Err(Box::new(BenchError(format!(
            "query count mismatch: enola={} sqlite={}",
            enola.queries.len(),
            sqlite.queries.len()
        ))));
    }
    for (e, s) in enola.queries.iter().zip(sqlite.queries.iter()) {
        if e.hits != s.hits {
            return Err(Box::new(BenchError(format!(
                "hit-count parity mismatch for {}: enola={} sqlite={}",
                e.name, e.hits, s.hits
            ))));
        }
    }
    Ok(())
}

fn read_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kib_str = rest.split_whitespace().next()?;
                let kib = kib_str.parse::<u64>().ok()?;
                return Some(kib.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        let kib = text.trim().parse::<u64>().ok()?;
        Some(kib.saturating_mul(1024))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

fn max_cache_usage(a: CacheUsage, b: CacheUsage) -> CacheUsage {
    CacheUsage {
        readers_bytes: a.readers_bytes.max(b.readers_bytes),
        blocks_bytes: a.blocks_bytes.max(b.blocks_bytes),
        posting_pages_bytes: a.posting_pages_bytes.max(b.posting_pages_bytes),
        ingested_pages_bytes: a.ingested_pages_bytes.max(b.ingested_pages_bytes),
        key_filters_bytes: a.key_filters_bytes.max(b.key_filters_bytes),
    }
}

fn spawn_soak_writer(
    store: Arc<Store>,
    spec: Arc<DatasetSpec>,
    counters: &SoakCounters,
    start_idx: usize,
    soak_batch: usize,
) -> thread::JoinHandle<Result<(), String>> {
    let stop = Arc::clone(&counters.stop);
    let events_appended = Arc::clone(&counters.events_appended);
    let seals_done = Arc::clone(&counters.seals_done);
    let compactions_done = Arc::clone(&counters.compactions_done);
    thread::spawn(move || -> Result<(), String> {
        let mut next_idx = start_idx;
        let mut round = 0u64;
        let mut batch = Vec::with_capacity(soak_batch);
        while !stop.load(Ordering::Acquire) {
            batch.clear();
            for _ in 0..soak_batch {
                let generated = spec.generate(next_idx).map_err(|err| err.to_string())?;
                batch.push(generated.event);
                next_idx = next_idx.saturating_add(1);
            }
            store.append(&batch).map_err(|err| err.to_string())?;
            events_appended.fetch_add(u64::try_from(batch.len()).unwrap_or(0), Ordering::Relaxed);
            round = round.saturating_add(1);
            if round.is_multiple_of(2) {
                let sealed = store.seal_wal().map_err(|err| err.to_string())?;
                if !sealed.is_empty() {
                    seals_done.fetch_add(1, Ordering::Relaxed);
                }
            }
            if round.is_multiple_of(3) && store.compact_step().map_err(|err| err.to_string())? {
                compactions_done.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    })
}

fn spawn_soak_readers(
    store: &Arc<Store>,
    queries: &Arc<BenchQueries>,
    counters: &SoakCounters,
) -> Vec<thread::JoinHandle<Result<(), String>>> {
    let mut handles = Vec::with_capacity(SOAK_QUERY_THREADS);
    for worker_id in 0..SOAK_QUERY_THREADS {
        let store = Arc::clone(store);
        let queries = Arc::clone(queries);
        let stop = Arc::clone(&counters.stop);
        let queries_done = Arc::clone(&counters.queries_done);
        handles.push(thread::spawn(move || -> Result<(), String> {
            let mut query_cursor = worker_id;
            while !stop.load(Ordering::Acquire) {
                let op_idx = query_cursor % QUERY_NAMES.len();
                let _ = run_enola_query(&store, op_idx, &queries).map_err(|err| err.to_string())?;
                queries_done.fetch_add(1, Ordering::Relaxed);
                query_cursor = query_cursor.wrapping_add(1);
            }
            Ok(())
        }));
    }
    handles
}

fn join_soak_workers(
    writer_handle: thread::JoinHandle<Result<(), String>>,
    query_handles: Vec<thread::JoinHandle<Result<(), String>>>,
) -> Option<String> {
    let mut worker_error = match writer_handle.join() {
        Ok(Ok(())) => None,
        Ok(Err(msg)) => Some(format!("soak writer failed: {msg}")),
        Err(_) => Some("soak writer thread panicked".to_owned()),
    };
    for (idx, handle) in query_handles.into_iter().enumerate() {
        match handle.join() {
            Ok(Err(msg)) if worker_error.is_none() => {
                worker_error = Some(format!("soak query thread {idx} failed: {msg}"));
            }
            Err(_) if worker_error.is_none() => {
                worker_error = Some(format!("soak query thread {idx} panicked"));
            }
            _ => {}
        }
    }
    worker_error
}

fn seed_soak_store(
    store: &Store,
    cfg: &CliConfig,
    spec: &DatasetSpec,
    queries: &BenchQueries,
) -> Result<(), Box<dyn Error>> {
    let mut seed_batch = Vec::with_capacity(cfg.batch_size);
    for idx in 0..cfg.events {
        seed_batch.push(spec.generate(idx)?.event);
        if seed_batch.len() == cfg.batch_size || idx + 1 == cfg.events {
            store.append(&seed_batch)?;
            seed_batch.clear();
        }
    }
    let _ = store.seal_wal()?;
    let _ = store.compact_step()?;
    for op_idx in 0..QUERY_NAMES.len() {
        let _ = run_enola_query(store, op_idx, queries)?;
    }
    Ok(())
}

fn run_soak(
    cfg: &CliConfig,
    spec: &Arc<DatasetSpec>,
    queries: &Arc<BenchQueries>,
) -> Result<SoakReport, Box<dyn Error>> {
    let dir = TempDir::new()?;
    let codecs = build_codecs()?;
    let shapes = build_shapes();
    let budgets = CacheBudgets::from_mib(cfg.cache_mib);

    let mut store_cfg = StoreConfig::new(dir.path());
    budgets.apply_to(&mut store_cfg);
    store_cfg.wal_rotate_bytes = 512 << 10;
    store_cfg.l0_compaction_trigger = 2;
    store_cfg.l1_compaction_trigger = 2;
    store_cfg.l2_bucket_compaction_trigger = 2;

    let store = Arc::new(Store::open(store_cfg, codecs, shapes)?);
    seed_soak_store(&store, cfg, spec, queries)?;

    let counters = SoakCounters {
        stop: Arc::new(AtomicBool::new(false)),
        events_appended: Arc::new(AtomicU64::new(u64::try_from(cfg.events)?)),
        seals_done: Arc::new(AtomicU64::new(1)),
        compactions_done: Arc::new(AtomicU64::new(0)),
        queries_done: Arc::new(AtomicU64::new(0)),
    };

    let soak_batch = cfg.batch_size.clamp(32, 200);
    let writer_handle = spawn_soak_writer(
        Arc::clone(&store),
        Arc::clone(spec),
        &counters,
        cfg.events,
        soak_batch,
    );
    let query_handles = spawn_soak_readers(&store, queries, &counters);

    let soak_duration = Duration::from_secs(cfg.soak_secs);
    let poll_interval = if cfg.soak_secs <= 5 {
        Duration::from_millis(250)
    } else {
        Duration::from_millis(500)
    };
    let start = Instant::now();
    let mut peak_cache = store.cache_usage();
    let mut warmup_rss: Option<u64> = None;
    let mut peak_rss: Option<u64> = None;
    let mut end_rss: Option<u64> = None;
    let mut violation: Option<BenchError> = None;

    while start.elapsed() < soak_duration {
        let remaining = soak_duration.saturating_sub(start.elapsed());
        thread::sleep(poll_interval.min(remaining));

        let usage = store.cache_usage();
        peak_cache = max_cache_usage(peak_cache, usage);
        if let Err(err) = budgets.check_usage(usage) {
            violation = Some(err);
            break;
        }
        if let Some(rss) = read_process_rss_bytes() {
            warmup_rss.get_or_insert(rss);
            peak_rss = Some(peak_rss.map_or(rss, |prev| prev.max(rss)));
            end_rss = Some(rss);
        }
    }

    counters.stop.store(true, Ordering::Release);
    let elapsed = start.elapsed();
    let worker_error = join_soak_workers(writer_handle, query_handles);

    if let Some(err) = violation {
        return Err(Box::new(err));
    }
    if let Some(msg) = worker_error {
        return Err(Box::new(BenchError(msg)));
    }

    let final_usage = store.cache_usage();
    peak_cache = max_cache_usage(peak_cache, final_usage);
    budgets.check_usage(final_usage)?;

    if let Some(rss) = read_process_rss_bytes() {
        warmup_rss.get_or_insert(rss);
        peak_rss = Some(peak_rss.map_or(rss, |prev| prev.max(rss)));
        end_rss = Some(rss);
    }

    if let (Some(base), Some(final_rss)) = (warmup_rss, end_rss) {
        let rss_limit = base
            .saturating_mul(2)
            .max(base.saturating_add(RSS_MIN_SLACK_BYTES));
        if final_rss > rss_limit {
            return Err(Box::new(BenchError(format!(
                "process RSS exceeded bound: end={final_rss}B limit={rss_limit}B warmup={base}B"
            ))));
        }
    }

    Ok(SoakReport {
        duration_secs: elapsed.as_secs_f64(),
        events_appended: counters.events_appended.load(Ordering::Relaxed),
        seals: counters.seals_done.load(Ordering::Relaxed),
        compactions: counters.compactions_done.load(Ordering::Relaxed),
        queries_executed: counters.queries_done.load(Ordering::Relaxed),
        budgets,
        peak_cache,
        warmup_rss_bytes: warmup_rss,
        peak_rss_bytes: peak_rss,
        end_rss_bytes: end_rss,
    })
}

fn print_bench_markdown(
    cfg: &CliConfig,
    enola: &EngineBenchResult,
    sqlite: Option<&EngineBenchResult>,
) {
    const MIB: f64 = 1_048_576.0;

    println!(
        "## Benchmark Summary\n\n\
         Dataset: {} events across {} streams (batch size {}, seed {}).\n",
        cfg.events, cfg.streams, cfg.batch_size, cfg.seed
    );

    println!("### Ingest and Footprint\n");
    println!(
        "| Engine | Ingest (events/s) | Seal and Compact (ms) | Cold Boot (ms) | Disk Size (MiB) | Bytes per Event (B) |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    println!(
        "| Enola H. | {:.0} | {:.2} | {:.2} | {:.2} | {:.2} |",
        enola.ingest_eps,
        enola.compact_ms,
        enola.cold_boot_ms,
        u64_to_f64(enola.disk_bytes) / MIB,
        enola.bytes_per_event
    );
    if let Some(sql) = sqlite {
        println!(
            "| SQLite FTS5 | {:.0} | {:.2} | {:.2} | {:.2} | {:.2} |",
            sql.ingest_eps,
            sql.compact_ms,
            sql.cold_boot_ms,
            u64_to_f64(sql.disk_bytes) / MIB,
            sql.bytes_per_event
        );
    }

    println!("\n### Enola H. Query Latency\n");
    println!(
        "| Operation | Hits | Warm p50 (us) | Warm p99 (us) | Cold p50 (us) | Cold p99 (us) |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    for row in &enola.queries {
        println!(
            "| {} | {} | {:.2} | {:.2} | {:.2} | {:.2} |",
            row.name, row.hits, row.warm_p50_us, row.warm_p99_us, row.cold_p50_us, row.cold_p99_us
        );
    }

    if let Some(sql) = sqlite {
        println!("\n### Enola H. vs SQLite FTS5 Query Latency\n");
        println!(
            "| Operation | Hits | Enola H. Warm (us) | SQLite Warm (us) | Enola H. Cold (us) | SQLite Cold (us) | Warm Speedup (x) | Cold Speedup (x) |"
        );
        println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        for (e, s) in enola.queries.iter().zip(sql.queries.iter()) {
            let warm_speedup = s.warm_p50_us / e.warm_p50_us.max(0.01);
            let cold_speedup = s.cold_p50_us / e.cold_p50_us.max(0.01);
            println!(
                "| {} | {} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} |",
                e.name,
                e.hits,
                e.warm_p50_us,
                s.warm_p50_us,
                e.cold_p50_us,
                s.cold_p50_us,
                warm_speedup,
                cold_speedup
            );
        }
    }
}

fn format_engine_json(result: &EngineBenchResult) -> String {
    let mut out = format!(
        "{{\"ingestMs\":{:.3},\"ingestEventsPerSec\":{:.2},\"compactMs\":{:.3},\"coldBootMs\":{:.3},\"diskBytes\":{},\"bytesPerEvent\":{:.3},\"queries\":[",
        result.ingest_ms,
        result.ingest_eps,
        result.compact_ms,
        result.cold_boot_ms,
        result.disk_bytes,
        result.bytes_per_event
    );
    for (idx, q) in result.queries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"operation\":\"{}\",\"hits\":{},\"warmP50Us\":{:.3},\"warmP99Us\":{:.3},\"coldP50Us\":{:.3},\"coldP99Us\":{:.3}}}",
            q.name, q.hits, q.warm_p50_us, q.warm_p99_us, q.cold_p50_us, q.cold_p99_us
        );
    }
    out.push_str("]}");
    out
}

fn print_bench_json(
    cfg: &CliConfig,
    enola: &EngineBenchResult,
    sqlite: Option<&EngineBenchResult>,
) {
    let sqlite_json = sqlite.map_or_else(|| "null".to_owned(), format_engine_json);
    println!(
        "{{\"mode\":\"benchmark\",\"events\":{},\"streams\":{},\"batchSize\":{},\"seed\":{},\"enola\":{},\"sqlite\":{}}}",
        cfg.events,
        cfg.streams,
        cfg.batch_size,
        cfg.seed,
        format_engine_json(enola),
        sqlite_json
    );
}

fn print_soak_markdown(cfg: &CliConfig, report: &SoakReport) {
    const MIB: f64 = 1_048_576.0;

    println!(
        "## Bounded-Resource Soak Summary\n\n\
         Duration: {:.2} s, cache budget: {} MiB, seed: {}.\n",
        report.duration_secs, cfg.cache_mib, cfg.seed
    );
    println!("### Activity\n");
    println!("| Metric | Value |");
    println!("| --- | ---: |");
    println!("| Events Appended | {} |", report.events_appended);
    println!("| WAL Seals | {} |", report.seals);
    println!("| Compaction Steps | {} |", report.compactions);
    println!("| Queries Executed | {} |", report.queries_executed);

    println!("\n### Cache Budgets and Peak Usage\n");
    println!("| Cache | Budget (MiB) | Peak Usage (MiB) | Limit with Slack (MiB) |");
    println!("| --- | ---: | ---: | ---: |");
    let rows = [
        (
            "Readers",
            report.budgets.readers,
            report.peak_cache.readers_bytes,
        ),
        (
            "Blocks",
            report.budgets.blocks,
            report.peak_cache.blocks_bytes,
        ),
        (
            "Posting Pages",
            report.budgets.posting_pages,
            report.peak_cache.posting_pages_bytes,
        ),
        (
            "Ingested Pages",
            report.budgets.ingested_pages,
            report.peak_cache.ingested_pages_bytes,
        ),
        (
            "Key Filters",
            report.budgets.key_filters,
            report.peak_cache.key_filters_bytes,
        ),
    ];
    for (label, budget, peak) in rows {
        let limit = budget.saturating_add(CACHE_SLACK_BYTES);
        println!(
            "| {label} | {:.2} | {:.2} | {:.2} |",
            usize_to_f64(budget) / MIB,
            usize_to_f64(peak) / MIB,
            usize_to_f64(limit) / MIB
        );
    }

    if let (Some(warmup), Some(peak), Some(end)) = (
        report.warmup_rss_bytes,
        report.peak_rss_bytes,
        report.end_rss_bytes,
    ) {
        println!("\n### Process RSS\n");
        println!("| Metric | Value (MiB) |");
        println!("| --- | ---: |");
        println!("| Warmup RSS | {:.2} |", u64_to_f64(warmup) / MIB);
        println!("| Peak RSS | {:.2} |", u64_to_f64(peak) / MIB);
        println!("| End RSS | {:.2} |", u64_to_f64(end) / MIB);
    }
}

fn format_opt_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

fn print_soak_json(cfg: &CliConfig, report: &SoakReport) {
    println!(
        "{{\"mode\":\"soak\",\"durationSecs\":{:.3},\"cacheMib\":{},\"seed\":{},\"eventsAppended\":{},\"seals\":{},\"compactions\":{},\"queriesExecuted\":{},\"peakCache\":{{\"readersBytes\":{},\"blocksBytes\":{},\"postingPagesBytes\":{},\"ingestedPagesBytes\":{},\"keyFiltersBytes\":{},\"totalBytes\":{}}},\"rssBytes\":{{\"warmup\":{},\"peak\":{},\"end\":{}}}}}",
        report.duration_secs,
        cfg.cache_mib,
        cfg.seed,
        report.events_appended,
        report.seals,
        report.compactions,
        report.queries_executed,
        report.peak_cache.readers_bytes,
        report.peak_cache.blocks_bytes,
        report.peak_cache.posting_pages_bytes,
        report.peak_cache.ingested_pages_bytes,
        report.peak_cache.key_filters_bytes,
        report.peak_cache.total_bytes(),
        format_opt_u64(report.warmup_rss_bytes),
        format_opt_u64(report.peak_rss_bytes),
        format_opt_u64(report.end_rss_bytes),
    );
}

fn main() -> Result<(), Box<dyn Error>> {
    let cfg = parse_args()?;
    if cfg.show_help {
        print_usage();
        return Ok(());
    }

    let spec = Arc::new(DatasetSpec::new(cfg.streams, cfg.seed)?);
    let queries = Arc::new(spec.build_queries(cfg.events)?);

    if cfg.soak_secs > 0 {
        let report = run_soak(&cfg, &spec, &queries)?;
        if cfg.json {
            print_soak_json(&cfg, &report);
        } else {
            print_soak_markdown(&cfg, &report);
        }
        return Ok(());
    }

    let enola = run_enola_bench(&cfg, &spec, &queries)?;
    let sqlite = if cfg.skip_sqlite {
        None
    } else {
        let sql = run_sqlite_bench(&cfg, &spec, &queries)?;
        verify_parity(&enola, &sql)?;
        Some(sql)
    };

    if cfg.json {
        print_bench_json(&cfg, &enola, sqlite.as_ref());
    } else {
        print_bench_markdown(&cfg, &enola, sqlite.as_ref());
    }
    Ok(())
}
