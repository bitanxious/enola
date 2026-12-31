<div align="center">
  <p align="center">
    <img src="media/enola.png" alt="Enola H." width="156" height="156" />
  </p>
  <h1 align="center">Enola H.</h1>
  <p align="center">
    <em>Embeddable and single-binary Rust columnar archive for structured events and messages.</em>
  </p>
  <p align="center">
    <a href="https://github.com/bitanxious/enola/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/bitanxious/enola/ci.yml?branch=main&style=flat-square&label=ci&color=111111" alt="ci" /></a>
    <img src="https://img.shields.io/badge/rust-2024-111111?style=flat-square" alt="rust 2024" />
    <img src="https://img.shields.io/badge/unsafe-forbidden%20in%20core-111111?style=flat-square" alt="unsafe forbidden in core" />
    <img src="https://img.shields.io/badge/license-mit-111111?style=flat-square" alt="license mit" />
  </p>
  <p align="center">
    <a href="#quickstart">Quickstart</a> |
    <a href="#how-it-works">How It Works</a> |
    <a href="#benchmarks">Benchmarks</a> |
    <a href="#build-and-test">Build and Test</a> |
    <a href="docs/operations.md">Operations</a>
  </p>
</div>

Enola H. is an append-only Rust columnar archive for high-volume event and message timelines. It runs embedded in a Rust application or as a single binary with an HTTP API, compact indexed storage, and zero external database or cluster dependencies.

Every event records source time, node ingest time, origin, and an optional parent origin so derived events trace back to the record that produced them.

## Quickstart

Start a local server storing segments in `./data`:

```bash
cargo run --release -p enola -- serve --data ./data
```

Ingest and query events from another terminal:

```bash
printf '{"stream":"chat-1","kind":"message","key":"m-1","payload":{"body":"hello enola"}}\n' \
  | cargo run --release -p enola -- ingest --source app

cargo run --release -p enola -- query --text "hello enola"
```

Or embed the store directly in Rust:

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

## How It Works

A single binary runs as a standalone event store, an edge collector, a query hub, a storage peer, or a read-only remote reader depending on configuration.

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

Writes land in a group-commit write-ahead log backed by fsync and directory syncs. Background workers seal rotated logs into immutable columnar segments arranged in a two-dimensional LSM tree sharded across stream buckets.

Each segment stores independent compressed columns and CRC-verified indexes for full-text trigrams, regex anchors, senders, parents, sequence maps, and ingest time. The query engine supports Boolean and regex search, context windows, columnar pushdown aggregations, bi-temporal views, provenance traversal, live HTTP streaming, declarative rules, epoch retention, zero-copy branching, and signed snapshots.

### Optional Extensions

Optional Cargo features extend the core without bloating default builds. Image codecs live in the sibling [mycroft](https://github.com/bitanxious/mycroft) workspace.

| Feature | Enables |
| --- | --- |
| `files` | Content-addressed SHA-256 file packs, chunked streaming, and file HTTP endpoints |
| `mesh` | Binary Unix and mTLS relay, peer and R2 replication, cold tiering, remote readers, and scatter-gather |
| `chat-codecs` | Static and dictionary-trained chat text codecs and dictionary training CLI |
| `full` | Standard optional features (files, mesh, and chat codecs) |
| `export-parquet` | Streaming Apache Parquet export CLI (excluded from default and full builds) |

## Benchmarks

One billion events across 4,096 streams with all indexes and full durability enabled, recorded in release mode on an AMD Ryzen 9 7950X3D (16 cores, 124 GiB RAM, Ubuntu 24.04, NVMe, Rust 1.94.0).

| Metric | Value |
| --- | ---: |
| End-to-End Sustained Rate (events/s) | 1,311,888 |
| End-to-End with Full Compaction (s) | 762.26 |
| Final Compaction Drain (s) | 21.93 |
| Peak Memory RSS (GiB) | 12.23 |
| On-Disk Footprint (GiB) | 26.61 |
| Bytes per Indexed Event (B) | 28.44 |
| Cold Boot Across 1,569 Segments (ms) | 8.93 |
| Cryptographic Verify (s) | 12.29 |

| Operation | Warm (ms) | Cold (ms) |
| --- | ---: | ---: |
| Latest (50 rows) | 0.006 | 0.060 |
| Pushdown Count | 0.012 | 0.054 |
| Stream and Key Lookup | 0.053 | 0.576 |
| Ingested Time Window (100 rows) | 0.349 | 1.305 |
| Full-Text Search (CJK, 50 hits) | 3.870 | 4.284 |
| Provenance Lookup (25 hits) | 4.817 | 2.520 |
| Full-Text Search (English, 50 hits) | 6.967 | 61.018 |

Full 1B, 100k, capabilities, throughput, SQLite FTS5, and codec results live in [Benchmarks](docs/benchmarks.md). Run `./scripts/bench.sh` to reproduce locally.

## Workspace

| Crate | Path | Role |
| --- | --- | --- |
| `kernel` | `src/kernel` | Event types, provenance, filters, aggregates, live ring, and module traits |
| `store-simd` | `src/store/simd` | Audited NEON and AVX2 substring, varint, prefix-sum, and bounds kernels |
| `store` | `src/store` | Columnar LSM store, query and aggregation engine, file packs, replication, and Parquet export |
| `codec` | `src/codec` | Zstd block codec and optional chat text codecs |
| `bus` | `src/bus` | Binary framing, Unix IPC, mTLS 1.3, relay, and scatter-gather |
| `enola` | `src/enola` | Daemon, config, HTTP API, live stream, rules, metrics, and CLI |

## Build and Test

Requires Rust 1.94 or newer (Edition 2024):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features
```

## Documentation

- [Benchmarks](docs/benchmarks.md)
- [Engineering Guarantees](docs/guarantees.md)
- [Operations and API](docs/operations.md)
- [Codecs and Tiering](docs/codecs.md)
- [Security Policy](SECURITY.md)

## License

[MIT](LICENSE).
