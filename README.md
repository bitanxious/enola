<div align="center">
  <p align="center">
    <img src="media/enola.png" alt="Enola H." width="156" height="156" />
  </p>
  <h1 align="center">Enola H.</h1>
  <p align="center">
    <em>Columnar event store, content-addressed media engine, and binary mesh core in Rust.</em>
  </p>
  <p align="center">
    <a href="https://github.com/bitanxious/enola/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/bitanxious/enola/ci.yml?branch=main&style=flat-square&label=ci&color=111111" alt="ci" /></a>
    <img src="https://img.shields.io/badge/rust-2024-111111?style=flat-square" alt="rust 2024" />
    <img src="https://img.shields.io/badge/unsafe-forbidden%20in%20core-111111?style=flat-square" alt="unsafe forbidden in core" />
    <img src="https://img.shields.io/badge/license-mit-111111?style=flat-square" alt="license mit" />
  </p>
  <p align="center">
    <a href="#how-it-works">How It Works</a> |
    <a href="#benchmarks">Benchmarks</a> |
    <a href="#build-and-test">Build and Test</a> |
    <a href="docs/operations.md">Operations</a>
  </p>
</div>

Enola H. is a single-binary storage and relay core for archiving high-volume event streams and media assets. Collector and processor modules attach in-process or over the binary `ENOBUS` protocol without tying the core to any specific upstream source.

Every event records source time (`at`), node ingest time (`ingested_at`), origin (`NodeId`, `Sequence`), and an optional `parent` origin so derived events trace back to the raw record that produced them.

## How It Works

A single `enola` binary runs as an edge collector, a query hub, a storage peer, or any mix via `enola.toml`.

```mermaid
flowchart LR
    Modules["Modules / HTTP / ENOBUS"] --> Kernel["Kernel"]
    Kernel --> WAL["WAL"]
    WAL --> LSM["ENOBLK v2 LSM"]
    Kernel --> Media["ENOFIL v2 Packs"]
    LSM -.-> Remote["Peers / R2"]
    Media -.-> Remote
```

### Event Store

Live and backfill lanes feed a group-commit WAL backed by `fsync` and directory syncs. Background workers seal rotated logs into immutable columnar `.eblk` segments (`ENOBLK v2`) arranged in a 2D LSM tree: `L0` by ingest order, `L1` merged, and `L2`/`L3` sharded across 256 stream buckets.

Each segment stores independent compressed columns and CRC-verified indexes for full-text trigrams, senders, parents, sequence maps, and ingest time. Reads prune segments in memory through a lock-free bit-sliced catalog with Binary Fuse8 filters, then decode only the matching columns on demand.

### Media Store

Blobs are content-addressed by SHA-256 in `ENOFIL v2`. Small objects pack sequentially into 1 GiB `.pack` files; large assets stream in 4 MiB chunks with constant memory. Locations live in 256 sorted `.idx` shard tables with per-shard Bloom filters so cold startup skips pack scanning and missing hashes reject without disk I/O.

### Relay and Replication

Nodes sync over `ENOBUS v1`, a multiplexed binary protocol with credit-based flow control and pinned Ed25519 mTLS 1.3. Edge nodes spool offline and push pipelined batches to hubs, which deduplicate retries via per-origin high-water marks and semantic `DedupKey` windows. Sealed segments and packs replicate to Rendezvous-selected storage peers and Cloudflare R2 with hedged remote reads into a local NVMe cache.

## Benchmarks

Recorded in `--release` on an AMD Ryzen Threadripper 9960X (24 cores / 48 threads, 125 GiB RAM, Ubuntu 24.04, NVMe, `rustc 1.94.0`) with `fsync`, `sync_dir`, and SQLite `FULL` durability enabled.

### Query Latency

100,000 events across 500 streams (217 live L2/L3 segments, 9.84 MiB blocks, 11.60 MiB total on disk, 3.12 ms cold boot).

| Operation | Warm (us) | Cold (us) |
| --- | ---: | ---: |
| `latest` (50 rows) | 3.49 | 117.70 |
| `find` (Stream and Key) | 0.24 | 13.33 |
| Full-Text Search (English) | 9.81 | 100.76 |
| Full-Text Search (Cyrillic) | 10.26 | 127.82 |
| Full-Text Search (CJK) | 9.66 | 12.23 |
| Sender Index (202 hits) | 66.77 | 18,980.00 |
| Provenance (`parent`) | 7.68 | 62.98 |
| Ingested Time Window | 15.55 | 494.04 |
| `FileStore::exists` (10,000 files) | 0.03 | 12.65 |
| Evicted Blob Read (32 KiB) | 6.86 | 195.26 |

### Throughput

| Workload | Events | Duration (ms) | Throughput (events/s) |
| --- | ---: | ---: | ---: |
| WAL Append (Batches of 500) | 100,000 | 58.27 | 1,716,055 |
| Replay (`SegmentOrder`) | 99,012 | 15.05 | 6,576,889 |
| Replay (`StrictSequence`) | 10,000 | 9.30 | 1,074,943 |
| Edge to Hub Relay (mTLS 1.3) | 5,000 | 10.80 | 462,986 |
| Pipelined Relay (mTLS 1.3, Depth 8) | 5,000 | 4.02 | 1,245,041 |

Media pack ingest sustains 141,723 blobs/s across 10,000 objects (1.40 ms cold boot). Chunked 64 MiB streaming runs at 908 MiB/s with 386.42 us random 64 KiB seeks.

### 1B Event Benchmark

1,000,000,000 events across 4,096 streams and 4 kinds with all indexes enabled (8 producers, 8,192-event fsynced batches).

| Metric | Value |
| --- | ---: |
| Ingest and WAL Seal Throughput (events/s) | 5,527,549 |
| Ingest and WAL Seal Duration (s) | 180.91 |
| End-to-End with Full 2D Compaction (s) | 1,370.35 |
| Peak Memory RSS (GiB) | 27.17 |
| Raw Payload Size (GiB) | 86.72 |
| On-Disk Footprint (GiB) | 29.40 |
| Bytes per Indexed Event (B) | 31.27 |
| Cold Boot Across 1,792 Segments (ms) | 109.86 |
| Cryptographic `enola verify` Duration (s) | 13 |

| Operation | Warm (ms) | Cold (ms) |
| --- | ---: | ---: |
| `latest` (50 rows) | 0.004 | 0.024 |
| `find` (Stream and Key) | 0.089 | 0.515 |
| Ingested Time Window (100 rows) | 0.041 | 0.422 |
| Kind Filter (`peer_change`, 100 rows) | 0.293 | 0.903 |
| Provenance (`parent`, 25 hits) | 2.387 | 9.459 |
| Full-Text Search (English, 50 hits) | 3.852 | 49.660 |
| Full-Text Search (Cyrillic, 50 hits) | 26.201 | 34.878 |

### Codecs

Text corpus: 1,089,840 B across 16 blocks of 512 lines (`chat-2` 16 KiB dictionary trained in 18.14 ms).

| Codec | Packed Size (B) | Ratio (x) | Encode (MiB/s) | Decode (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| `zstd` | 84,765 | 12.86 | 1,394.5 | 3,264.6 |
| `chat-1` | 71,238 | 15.30 | 6.4 | 3,050.8 |
| `chat-1` (Fast) | 90,768 | 12.01 | 152.7 | 1,953.9 |
| `chat-2` | 56,548 | 19.27 | 5.7 | 2,904.7 |
| `chat-2` (Fast) | 61,710 | 17.66 | 123.5 | 2,635.5 |

Lossless JPEG recompression (`photo-1` and SIMD/parallel-strip `photo-2`):

| Image | Raw Size (B) | `photo-1` Size (B) | `photo-2` Size (B) | `photo-1` Decode (ms) | `photo-2` Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `portrait.jpg` | 4,598 | 2,780 | 2,785 | 11.17 | 11.03 |
| `standard.jpg` | 8,958 | 6,284 | 6,289 | 19.25 | 19.26 |
| `wide.jpg` | 2,625 | 1,748 | 1,753 | 6.39 | 6.35 |

## Workspace

| Crate | Path | Role |
| --- | --- | --- |
| `kernel` | `src/kernel` | Runtime, event types, provenance, live ring, and module traits |
| `bus` | `src/bus` | `ENOBUS v1` framing, Unix IPC, mTLS 1.3, and multi-node relay |
| `store` | `src/store` | `ENOBLK v2` LSM store, query engine, `ENOFIL v2` packs, and tiering |
| `codec` | `src/codec` | `chat-1`, `chat-2`, `photo-1`, `photo-2`, and `src/codec/simd` |
| `media` | `src/media` | `still-1` AV1 intra still codec (`media`, `mixing`, `still`, `rav1d`) |
| `enola` | `src/enola` | Daemon, config, HTTP API, metrics, and CLI |

## Build and Test

Requires Rust 1.94+ (Edition 2024).

```bash
cargo build --workspace --release
cargo test --workspace
cargo test -p codec --no-default-features
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
```

## Documentation

- [Operations and API](docs/operations.md)
- [Codecs and Tiering](docs/codecs.md)
- [Security Policy](SECURITY.md)
