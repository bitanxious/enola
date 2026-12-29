<div align="center">
  <p align="center">
    <img src="media/enola.png" alt="Enola H." width="156" height="156" />
  </p>
  <h1 align="center">Enola H.</h1>
  <p align="center">
    <em>Platform-agnostic event store, distributed media engine, and binary mesh core built in Rust.</em>
  </p>
  <p align="center">
    <img src="https://img.shields.io/badge/rust-2024-111111?style=flat-square" alt="rust 2024" />
    <img src="https://img.shields.io/badge/core%20unsafe-forbidden-111111?style=flat-square" alt="core unsafe forbidden" />
    <img src="https://img.shields.io/badge/transport-mtls%201.3-111111?style=flat-square" alt="transport mtls 1.3" />
    <img src="https://img.shields.io/badge/storage-enoblk%20v2%20%2B%20enofil%20v2-111111?style=flat-square" alt="storage enoblk v2 and enofil v2" />
    <img src="https://img.shields.io/badge/tests-225%20passing-111111?style=flat-square" alt="tests 225 passing" />
  </p>
  <p align="center">
    <a href="#how-it-works">How It Works</a> |
    <a href="#benchmarks">Benchmarks</a> |
    <a href="docs/operations.md">Operations</a> |
    <a href="#build-and-test">Build and Test</a>
  </p>
</div>

## Overview

Enola H. is a modular, single-binary core for high-throughput event archival, content-addressed media storage, and multi-node relay over untrusted networks. The repository contains only the platform-agnostic infrastructure layer, allowing collector and processor modules to attach in-process or externally over the binary `ENOBUS` protocol.

Every stored event carries both its source timestamp (`at`) and node collection timestamp (`ingested_at`), alongside cryptographic origin stamping (`NodeId` plus local `Sequence`) and optional causal lineage (`parent`). Derived intelligence emitted by downstream processors links directly back to the exact raw event that produced it.

## How It Works

A single `enola` binary can operate as an edge ingest node, a hub query node, a stateless storage peer, or any combination configured through `enola.toml`. Internally, the runtime separates ingestion fairness, durable storage, indexing, and remote replication into isolated layers.

```mermaid
flowchart LR
    Ingest["Modules and ENOBUS"] --> Kernel["Kernel Ingress (Live / Backfill)"]
    Kernel --> WAL["Group-Commit WAL"]
    WAL --> LSM["2D LSM (.eblk L0 -> L1 -> L2/L3)"]
    LSM --> Query["Bit-Sliced Catalog and Posting Index"]
    Ingest --> Media["ENOFIL v2 Packs and 256-Shard .idx"]
    LSM -.-> Remote["Rendezvous Peers and Cloudflare R2"]
    Media -.-> Remote
```

### Event Storage Engine

Events enter through separate live and backfill queues so historical imports cannot starve live traffic. The writer batches concurrent callers via group commit into a checksummed write-ahead log (`WAL`) backed by `fsync` and parent directory syncs.

As WAL files rotate, background compaction seals them into immutable columnar `ENOBLK v2` segments (`.eblk`) organized in a two-dimensional LSM tree (`L0` by time, `L1` merged, `L2` and `L3` sharded across 256 stream buckets). Each segment stores independent columns for metadata, payloads, extracted text spans, and CRC-verified posting lists for full-text trigrams, senders, parents, sequence maps, and ingestion time windows.

Queries resolve against an in-memory bit-sliced segment catalog (`ArcSwap`) that prunes irrelevant segments before touching disk. Cold lookups read only the required posting pages and column blocks, while warm lookups serve directly from sharded caches and an in-memory live ring buffer.

### Distributed Media Store

Binary assets are content-addressed by SHA-256 inside `ENOFIL v2`. Small and medium blobs pack sequentially into immutable `.pack` archives (1 GiB target), while large files stream in constant-memory 4 MiB chunks without buffering whole objects in RAM.

To scale past billions of objects within a fixed memory budget, blob locations live in 256 sorted shard index tables (`.idx`) paired with per-shard Bloom filters rather than a monolithic SQLite table. Non-existent lookups reject in nanoseconds via the shard Bloom filter, and cold startups open in milliseconds without scanning pack files.

### Multi-Node Relay and Placement

Multiple nodes synchronize across WAN links using `ENOBUS v1`, a multiplexed binary framing protocol with credit-based flow control and pinned Ed25519 mTLS 1.3.

```mermaid
flowchart LR
    EdgeA["Edge Node A (Local Spool)"] -->|"ENOBUS mTLS 1.3"| Hub["Core Hub (Dedup + Store + manifest.db)"]
    EdgeB["Edge Node B (Local Spool)"] -->|"ENOBUS mTLS 1.3"| Hub
    Hub -->|"Rendezvous Placement"| Peer1["Storage Peer VPS 1"]
    Hub -->|"Rendezvous Placement"| Peer2["Storage Peer VPS 2"]
    Hub -->|"Cold / Shared Tier"| R2["Cloudflare R2"]
```

Edge nodes spool events locally during network outages and push pipelined batches through `RelaySender` with optional bandwidth pacing and automatic hub failover. Hubs deduplicate retries and cross-edge duplicates using persisted per-origin high-water marks and semantic `DedupKey` windows while verifying that referenced media blobs are present before accepting events.

Sealed segments and media packs replicate asynchronously (`LocalThenAsync`) or synchronously (`SyncRemote`) to Rendezvous-selected storage peers and Cloudflare R2. Remote reads race hedged requests across replicas and hydrate into a bounded local NVMe read cache.

## Benchmarks

All measurements were recorded in `--release` mode on an AMD Ryzen Threadripper 9960X (24 cores / 48 threads, 125 GiB RAM, Ubuntu 24.04 Linux, local NVMe, `rustc 1.94.0`) with full `fsync`, `sync_dir`, and SQLite `FULL` durability enabled. The standard event dataset consists of 100,000 events across 500 streams (989 cross-edge duplicate pairs folded during compaction, 217 live L2/L3 segments, 9.84 MiB blocks and 11.60 MiB total on disk including all columns and indexes, 3.12 ms cold boot).

### Query and Lookup Latency

| Operation | Warm (us) | Cold (us) |
| --- | ---: | ---: |
| `latest` (50 rows) | 3.49 | 117.70 |
| `find` (Stream and Key) | 0.24 | 13.33 |
| Full-Text Search (English) | 9.81 | 100.76 |
| Full-Text Search (Cyrillic) | 10.26 | 127.82 |
| Full-Text Search (CJK) | 9.66 | 12.23 |
| Sender Index (202 hits) | 66.77 | 18,980.00 |
| Provenance Lookup (`parent`) | 7.68 | 62.98 |
| Ingested Time Window | 15.55 | 494.04 |
| `FileStore::exists` (10,000 files) | 0.03 | 12.65 |
| Evicted Blob Read (32 KiB) | 6.86 | 195.26 |

Zero-allocation visitor paths (`visit_latest` for 50 rows and `visit_find` for 1 row) complete in 2.40 us and 0.22 us warm. For evicted blob reads, **Warm** reflects the local NVMe read cache and **Cold** reflects an authenticated remote range fetch over mTLS 1.3.

### Ingest, Replay, and Relay Throughput

| Workload | Events | Duration (ms) | Throughput (events/s) |
| --- | ---: | ---: | ---: |
| WAL Append (Fsynced Batches of 500) | 100,000 | 58.27 | 1,716,055 |
| Replay (`SegmentOrder`) | 99,012 | 15.05 | 6,576,889 |
| Replay (`StrictSequence`) | 10,000 | 9.30 | 1,074,943 |
| Live Edge to Hub Relay (mTLS 1.3) | 5,000 | 10.80 | 462,986 |
| Pipelined Relay (mTLS 1.3, Depth 8) | 5,000 | 4.02 | 1,245,041 |

For media storage, packing and sealing 10,000 blobs with 256-shard `.idx` and Bloom generation runs at 141,723 blobs/s (1.40 ms cold boot). Streaming a 64 MiB binary asset in 4 MiB chunks sustains 908 MiB/s with random 64 KiB seeks completing in 386.42 us.

### One-Billion-Event Scale Benchmark

Recorded on the same Threadripper 9960X host across 1,000,000,000 multi-kind events and 4,096 streams with full FTS, sender, key, time, ingested-time, and provenance indexing enabled (8 producers writing fsynced 8,192-event batches). Ingestion and WAL sealing completed in 180.91 s (5,527,549 events/s), with full 2D compaction draining to 1,792 L2/L3 segments in 1,370.35 s end-to-end (729,739 events/s, 27.17 GiB peak RSS). Total on-disk footprint is 29.40 GiB (31.27 B/event versus 86.72 GiB of raw payloads), cold boot in a fresh process takes 109.86 ms (157.0 MiB RSS), and cryptographic `enola verify` validates all 1,792 segments with zero errors in 13 s.

| Operation (1,000,000,000 Events) | Warm (ms) | Cold (ms) |
| --- | ---: | ---: |
| `latest` (50 rows) | 0.004 | 0.024 |
| `find` (Stream and Key) | 0.089 | 0.515 |
| Ingested Time Window (100 rows) | 0.041 | 0.422 |
| Kind Filter (`peer_change`, 100 rows) | 0.293 | 0.903 |
| Provenance Lookup (`parent`, 25 hits) | 2.387 | 9.459 |
| Full-Text Search (English, 50 hits) | 3.852 | 49.660 |
| Full-Text Search (Cyrillic, 50 hits) | 26.201 | 34.878 |

### Compression and Codec Performance

Text benchmarks measure a 1,089,840 B chat corpus across 16 blocks of 512 lines (`chat-2` uses a 16 KiB corpus-trained dictionary built in 18.14 ms).

| Codec | Packed Size (B) | Ratio (x) | Encode (MiB/s) | Decode (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| `zstd` | 84,765 | 12.86 | 1,394.5 | 3,264.6 |
| `chat-1` | 71,238 | 15.30 | 6.4 | 3,050.8 |
| `chat-1` (Fast) | 90,768 | 12.01 | 152.7 | 1,953.9 |
| `chat-2` | 56,548 | 19.27 | 5.7 | 2,904.7 |
| `chat-2` (Fast) | 61,710 | 17.66 | 123.5 | 2,635.5 |

Lossless JPEG recompression restores bit-exact original files. `photo-2` pairs an audited NEON/AVX2 SIMD kernel (`src/codec/simd`) with 16-MCU-row parallel strips to accelerate high-resolution decoding across multi-strip images while preserving bit-exact output.

| Image | Raw Size (B) | `photo-1` Size (B) | `photo-2` Size (B) | `photo-1` Decode (ms) | `photo-2` Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `portrait.jpg` | 4,598 | 2,780 | 2,785 | 11.17 | 11.03 |
| `standard.jpg` | 8,958 | 6,284 | 6,289 | 19.25 | 19.26 |
| `wide.jpg` | 2,625 | 1,748 | 1,753 | 6.39 | 6.35 |

## Workspace Layout

| Crate | Path | Responsibility |
| --- | --- | --- |
| `kernel` | `src/kernel` | Composable runtime, provenance event model, supervisor, live ring, and trait boundaries |
| `bus` | `src/bus` | `ENOBUS v1` wire framing, Unix IPC, pinned Ed25519 mTLS 1.3, and multi-node relay |
| `store` | `src/store` | `ENOBLK v2` 2D LSM store, native query engine, `ENOFIL v2` packs, VPS/R2 placement, and tiering |
| `codec` | `src/codec` | `chat-1`, `chat-2`, `photo-1`, `photo-2`, dictionary store, and `src/codec/simd` kernels |
| `media` | `src/media` | `still-1` AV1 intra still codec (`media`, `mixing`, `still`, `rav1d`) |
| `enola` | `src/enola` | Node daemon, `enola.toml` config, maintenance runner, `/metrics` server, and operations CLI |

## Build and Test

Requires Rust 1.94+ (Edition 2024).

```bash
# Build the workspace in release mode
cargo build --workspace --release

# Run all unit, integration, and golden compatibility tests
cargo test --workspace

# Verify chat-1 builds and passes without the embedded dictionary feature
cargo test -p codec --no-default-features

# Run formatting and strict lint checks
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
```

## Documentation

- [Operations and API](docs/operations.md)
- [Codecs and Tiering](docs/codecs.md)
- [Security Policy](SECURITY.md)
