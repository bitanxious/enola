<div align="center">
  <p align="center">
    <img src="media/enola.png" alt="Enola H." width="156" height="156" />
  </p>
  <h1 align="center">Enola H.</h1>
  <p align="center">
    <em>Embeddable and single-binary Rust columnar archive for high-volume structured events and messages.</em>
  </p>
  <p align="center">
    <a href="https://github.com/bitanxious/enola/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/bitanxious/enola/ci.yml?branch=main&style=flat-square&label=ci&color=111111" alt="ci" /></a>
    <img src="https://img.shields.io/badge/rust-2024-111111?style=flat-square" alt="rust 2024" />
    <img src="https://img.shields.io/badge/unsafe-forbidden%20in%20core-111111?style=flat-square" alt="unsafe forbidden in core" />
    <img src="https://img.shields.io/badge/license-mit-111111?style=flat-square" alt="license mit" />
  </p>
  <p align="center">
    <a href="#quickstart">Quickstart</a> |
    <a href="#capabilities">Capabilities</a> |
    <a href="#how-it-works">How It Works</a> |
    <a href="#benchmarks">Benchmarks</a> |
    <a href="#cargo-features">Features</a> |
    <a href="docs/operations.md">Operations</a>
  </p>
</div>

Enola H. is an embeddable or single-binary Rust columnar archive built for high-volume structured events and messages. It delivers ClickHouse-class disk density (~28 B/event indexed at 1B rows) with sub-millisecond substring, regex, key, provenance, and timeline queries, columnar pushdown aggregations, and zero cluster dependencies. Optional Cargo features extend the core with content-addressed file packs (`files`), `ENOBUS` mTLS relay, R2 replication, stateless remote readers, and scatter-gather queries (`mesh`), domain chat codecs (`chat-codecs`), and streaming Apache Parquet export (`export-parquet`).

Every event records source time (`at`), node ingest time (`ingested_at`), origin (`NodeId`, `Sequence`), and an optional `parent` origin so derived events trace back to the raw record that produced them.

## Quickstart

### Binary (30 Seconds)

Start a local server (binds `127.0.0.1:8080` in loopback dev mode, writing segments to `./data`):

```bash
cargo run --release -p enola -- serve --data ./data
```

In a second terminal, ingest NDJSON events, query them, and run a columnar pushdown aggregation (`--url http://127.0.0.1:8080` is the default, or pass `--data ./data` when no server is running):

```bash
printf '{"stream":"chat-1","kind":"message","key":"m-1","payload":{"body":"hello enola"}}\n' \
  | cargo run --release -p enola -- ingest --source app

cargo run --release -p enola -- query --text "hello enola"
cargo run --release -p enola -- aggregate --op count
```

### Embedded Rust

Depend on `store` and start storing and querying events in seven lines:

```rust
use store::{Event, InstanceName, Kind, Query, Store, Stream};

let store = Store::open_default("./data")?;
store.append(&[Event::new(
    InstanceName::try_from("app")?,
    Stream::try_from("chat-1")?,
    Kind::try_from("message")?,
    br#"{"body":"hello enola"}"#.as_slice(),
)])?;
let hits = store.query(&Query { text: Some("hello".into()), limit: 10, ..Query::default() })?;
```

## Capabilities

| Capability | Surface | Highlights |
| --- | --- | --- |
| Boolean and Regex Search | Default (`store`, HTTP `POST /v1/events/search`, CLI `query`) | Composable `And`, `Or`, `Not` trees with literal-anchor trigram pruning for regex predicates and bounded DFA execution |
| Context Windows (`grep -C N`) | Default (`store`, HTTP `/v1/events`, CLI `query -C/-B/-A`) | Fetches `before` and `after` neighbor rows around matches in a single stream without scanning unrelated columns |
| Pushdown Aggregations | Default (`store`, HTTP `/v1/events/aggregate`, CLI `aggregate`) | Commutative monoid rollups (`COUNT(*)`, `GROUP BY`, `TimeHistogram`, `TopK`, HyperLogLog++ `CountDistinct`) over segment metadata and narrow columns |
| Bi-Temporal Views | Default (`store`, HTTP, CLI `--as-of-ingested`, `--final`) | Point-in-time historical snapshots by `ingested_at` and latest-version `FINAL` deduplication by `(stream, key)` |
| Multi-Hop Provenance | Default (`store`, HTTP `/v1/lineage/{origin}`, CLI `lineage`) | Bounded ancestor and descendant DAG traversal with depth, node, and timeout caps plus `origin_seq_stride` pruning |
| Live Streaming | Default (HTTP `GET /v1/stream`) | SSE and NDJSON tailing with bounded replay catch-up, isolated connection permits, heartbeats, and live token re-checks |
| Rules and Webhooks | Default (`[[rules]]` in `enola.toml`) | Declarative `FilterExpr` pipelines emitting derived events with `parent` provenance or live-only SSRF-hardened webhooks with circuit breakers and bounded DLQ |
| Epoch Retention and Pack GC | Default (`[storage.retention]`) | O(1) expired-segment retirement from `manifest.db`, pack reference tracking (`files`), and grace-period remote delete queues (`mesh`) |
| Zero-Copy Branching | Default (`Store::branch_to`, CLI `branch`) | Hardlink-based local clone of an archive in milliseconds with zero segment bytes copied and independent WAL/manifest |
| Signed Snapshots and Remote Reads | Default (`snapshot create/verify`), `mesh` (`publish`, `sync`, `--remote-snapshot`) | Ed25519-signed hash-chained snapshot bundles, O(Delta) local sync, and stateless read-only HTTP serving directly over R2 |
| Static-Shard Scatter-Gather | `mesh` (`[cluster.scatter]`) | Parallel `ENOBUS` fan-out across static shard routes with partial-failure policies and monoid aggregation merging |
| Parquet Export | `export-parquet` (CLI `export`) | Opt-in streaming Apache Arrow and Zstd Parquet export without adding Arrow to `default` or `full` builds |

## How It Works

A single `enola` binary runs as a standalone single-node event store, an edge collector, a query hub, a storage peer, a stateless remote reader, or any mix via `enola.toml`.

```mermaid
flowchart LR
    Modules["Modules / HTTP / ENOBUS"] --> Kernel["Kernel"]
    Kernel --> WAL["WAL"]
    WAL --> LSM["ENOBLK v2 LSM"]
    Kernel --> Files["ENOFIL v2 Packs"]
    LSM -.-> Remote["Peers / R2"]
    Files -.-> Remote
```

### Event Store

Live and backfill lanes feed a single-token group-commit WAL backed by `fsync` and directory syncs. Background workers seal rotated logs into immutable columnar `.eblk` segments (`ENOBLK v2`) arranged in a 2D LSM tree: `L0` by ingest order, `L1` merged, and `L2`/`L3` sharded across 256 stream buckets.

Each segment stores independent compressed columns, a hot-tail metadata layout with detached cold filters, and CRC-verified Golomb-Rice and multi-granularity indexes for full-text trigrams, senders, parents, sequence maps, and ingest time. Reads prune segments in memory through a lock-free bit-sliced catalog with Binary Fuse8 and blocked Bloom filters, then decode only the matching columns on demand.

### File Store (`files`)

Blobs are content-addressed by SHA-256 in `ENOFIL v2`. Small objects pack sequentially into 1 GiB `.pack` files; large assets stream in 4 MiB chunks with constant memory. Locations live in 256 sorted `.idx` shard tables with guarded interpolation search and per-shard Bloom filters so cold startup skips pack scanning and missing hashes reject without disk I/O.

### Relay and Replication (`mesh`)

Nodes sync over `ENOBUS v1`, a multiplexed binary protocol with credit-based flow control and pinned Ed25519 mTLS 1.3. Edge nodes spool offline and push pipelined batches to hubs, which deduplicate retries via per-origin high-water marks and semantic `DedupKey` windows. Sealed segments, packs, and signed snapshots replicate to Rendezvous-selected storage peers and Cloudflare R2 with hedged remote reads into a 16-slab CLOCK local NVMe cache.

### Scope

| Built For | Out of Scope |
| --- | --- |
| High-volume chat, audit, and telemetry archives | SQL joins and multi-table relational queries |
| Embedded Rust apps and single-binary servers | In-place row updates or physical deletes |
| Offline edge collectors and stateless remote readers (`mesh`) | Multi-master Raft or Paxos consensus |

## Cargo Features

| Feature | Crate(s) | Enables |
| --- | --- | --- |
| `default` | `enola`, `store`, `codec` | Core `ENOBLK v2` event store, `zstd`/`raw` codecs, search, aggregations, lineage, streaming, rules, retention, branching, HTTP `/v1` API, `--data` and `--url` CLI |
| `files` | `enola`, `store` | `ENOFIL v2` content-addressed file packs, `/v1/files` HTTP endpoints, `put-file` and `get-file` |
| `mesh` | `enola`, `store` | `ENOBUS v1` Unix/mTLS server and CLI (`--socket`, `--connect`), relay, peer replication, R2, cold-offload tiering, snapshot publish/sync, stateless remote reader, and scatter-gather (implies `files`) |
| `chat-codecs` | `enola`, `codec` | Static `chat-1` and dictionary-trained `chat-2` text codecs plus `enola train-dict` |
| `full` | `enola` | Standard optional features (`files`, `mesh`, `chat-codecs`) |
| `export-parquet` | `enola`, `store` | Opt-in streaming Apache Parquet export (`enola export`); excluded from `default` and `full` |

Media and image codecs (`still-1`, `photo-1`, `photo-2`) are maintained in the standalone sibling [mycroft](https://github.com/bitanxious/mycroft) workspace and can be wired into `kernel::Codecs` via a thin codec adapter when needed.

## Benchmarks

Recorded in `--release` on an AMD Ryzen 9 9950X (16 cores / 32 threads, 123 GiB RAM, Ubuntu 24.04, NVMe, `rustc 1.94.0`) with `fsync`, `sync_dir`, and SQLite `FULL` durability enabled.

### Query Latency

100,000 events across 500 streams (217 live L2/L3 segments, 8.88 MiB blocks, 10.40 MiB total on disk, 5.67 ms cold boot).

| Operation | Warm (us) | Cold (us) |
| --- | ---: | ---: |
| `latest` (50 rows) | 3.66 | 126.44 |
| `find` (Stream and Key) | 0.23 | 13.59 |
| Full-Text Search (English) | 18.04 | 1,850.00 |
| Full-Text Search (Cyrillic) | 17.45 | 97.85 |
| Full-Text Search (CJK) | 16.93 | 34.62 |
| Sender Index (202 hits) | 702.15 | 20,810.00 |
| Provenance (`parent`) | 15.09 | 68.50 |
| Ingested Time Window | 347.71 | 648.38 |
| `FileStore::exists` (10,000 files) | 0.03 | 14.17 |
| Evicted Blob Read (32 KiB) | 4.82 | 181.10 |

Zero-allocation visitor queries complete warm `visit_latest` (50 rows) in 1.23 us, `visit_find` in 0.18 us, and `newest_of` (20 keys) in 0.69 us.

### Capabilities Latency

Measured on the same 100,000-event compacted store (99,012 deduplicated rows across 217 live L2/L3 segments).

| Operation | Warm (us) | Cold (us) |
| --- | ---: | ---: |
| Pushdown `COUNT(*)` | 5.60 | 9.04 |
| Pushdown `TimeHistogram` (1d) | 79.79 | 94.74 |
| Pushdown `GROUP BY stream` (500 groups) | 144.93 | 2,500.00 |
| Pushdown `GROUP BY sender` (500 groups) | 1,460.00 | 2,140.00 |
| Boolean and Regex `FilterExpr` (50 rows) | 169.74 | 2,190.00 |
| Context `grep -C 5` (6 windows, 137 rows) | 50.30 | 103.77 |
| Bi-Temporal `FINAL` (50 rows) | 21.54 | 39.73 |

Zero-copy `Store::branch_to` hardlinks all 217 segments in 46.53 ms with 0 bytes copied, and opt-in Zstd Parquet export streams 99,012 rows in 64.29 ms (1,539,977 rows/s, 3.28 MiB).

### Throughput

| Workload | Events | Duration (ms) | Throughput (events/s) |
| --- | ---: | ---: | ---: |
| WAL Append (Batches of 500) | 100,000 | 491.60 | 203,416 |
| Replay (`SegmentOrder`) | 99,012 | 13.25 | 7,469,964 |
| Replay (`StrictSequence`) | 10,000 | 5.88 | 1,700,987 |
| Parquet Export (Zstd, `export-parquet`) | 99,012 | 64.29 | 1,539,977 |
| Edge to Hub Relay (mTLS 1.3) | 5,000 | 84.25 | 59,345 |
| Pipelined Relay (mTLS 1.3, Depth 8) | 5,000 | 14.60 | 342,583 |

Media pack ingest sustains 32,724 blobs/s across 10,000 objects (82.46 us cold boot). Chunked 64 MiB streaming runs at 862 MiB/s with 492.18 us random 64 KiB seeks. On the bundled `./scripts/bench.sh` comparison against SQLite FTS5 (100,000 events, 500 streams), Enola H. ingests at 201,077 events/s (5.55x SQLite), uses 2.64 MiB on disk (27.73 B/event, 19.07x smaller than SQLite's 50.34 MiB), boots cold in 2.92 ms, and beats SQLite across all 8 warm query workloads (1.26x to 14.36x faster).

### 1B Event Benchmark

1,000,000,000 events across 4,096 streams and 4 kinds with all indexes enabled (8 producers, 8,192-event fsynced batches), recorded on an AMD Ryzen 9 7950X3D (16 cores / 32 threads, 124 GiB RAM, Ubuntu 24.04, NVMe, `rustc 1.94.0`).

| Metric | Value |
| --- | ---: |
| Ingest and WAL Seal Throughput (events/s) | 1,350,789 |
| Ingest and WAL Seal Duration (s) | 740.31 |
| Final Compaction Drain Duration (s) | 21.93 |
| End-to-End with Full 2D Compaction (s) | 762.26 |
| End-to-End Sustained Rate (events/s) | 1,311,888 |
| Peak Memory RSS (GiB) | 12.23 |
| Raw Payload Size (GiB) | 86.72 |
| On-Disk Footprint (GiB) | 26.61 |
| Bytes per Indexed Event (B) | 28.44 |
| Cold Boot Across 1,569 Segments (ms) | 8.93 |
| Cryptographic `enola verify` Duration (s) | 12.29 |
| Zero-Copy `Store::branch_to` (ms) | 529.22 |

| Operation | Warm (ms) | Cold (ms) |
| --- | ---: | ---: |
| `latest` (50 rows) | 0.006 | 0.060 |
| Pushdown `COUNT(*)` (1B rows) | 0.012 | 0.054 |
| `find` (Stream and Key) | 0.053 | 0.576 |
| Ingested Time Window (100 rows) | 0.349 | 1.305 |
| Kind Filter (`peer_change`, 100 rows) | 0.669 | 0.928 |
| Time Window (1 min, 100 rows) | 0.833 | 3.160 |
| Full-Text Search (CJK, 50 hits) | 3.870 | 4.284 |
| Provenance (`parent`, 25 hits) | 4.817 | 2.520 |
| Full-Text Search (English, 50 hits) | 6.967 | 61.018 |
| Full-Text Search (Cyrillic, 50 hits) | 7.049 | 4.476 |
| Sender Index (250 hits) | 14.304 | 15.632 |
| Pushdown `GROUP BY sender` (65,536 groups) | 4,921.704 | 4,911.975 |
| Pushdown `GROUP BY kind` (4 groups) | 6,949.442 | 7,007.753 |

### Codecs

Text corpus: 1,089,840 B across 16 blocks of 512 lines (`chat-2` 5,907 B dictionary trained in 49.30 ms).

| Codec | Packed Size (B) | Ratio (x) | Encode (MiB/s) | Decode (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| `zstd` | 84,765 | 12.86 | 1,456.7 | 4,503.6 |
| `chat-1` | 71,238 | 15.30 | 7.3 | 3,264.2 |
| `chat-1` (Fast) | 90,778 | 12.01 | 186.2 | 2,248.0 |
| `chat-2` | 34,229 | 31.84 | 8.6 | 3,459.7 |
| `chat-2` (Fast) | 60,501 | 18.01 | 127.0 | 2,739.2 |

### Reproduce Locally

Run the benchmark and bounded-resource soak harness against bundled SQLite FTS5 on local hardware:

```bash
./scripts/bench.sh
./scripts/bench.sh --events 1000000
./scripts/bench.sh --soak-secs 30
```

## Workspace

| Crate | Path | Role |
| --- | --- | --- |
| `kernel` | `src/kernel` | Runtime, event types, provenance, filter and aggregate types, live ring, and module traits |
| `store-simd` | `src/store/simd` | Audited NEON and AVX2 substring, varint, prefix-sum, and bounds kernels |
| `store` | `src/store` | `ENOBLK v2` LSM store, query and aggregation engine, retention, branching, optional `ENOFIL v2` packs (`files`), replication/tiering (`mesh`), and Parquet export (`export-parquet`) |
| `codec` | `src/codec` | `zstd` block codec plus optional `chat-1` and `chat-2` text codecs (`chat-codecs`) |
| `bus` | `src/bus` | `ENOBUS v1` framing, Unix IPC, mTLS 1.3, multi-node relay, and static-shard scatter-gather |
| `enola` | `src/enola` | Daemon (`serve`), config, HTTP API, SSE/NDJSON stream, rules, client, metrics, and CLI |

## Build and Test

Requires Rust 1.94+ (Edition 2024).

```bash
cargo build --release
cargo build --release -p enola --features full
cargo build --release -p enola --features export-parquet
cargo test
cargo test --workspace --all-features
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
```

## Documentation

- [Engineering Guarantees](docs/guarantees.md)
- [Operations and API](docs/operations.md)
- [Codecs and Tiering](docs/codecs.md)
- [Security Policy](SECURITY.md)
