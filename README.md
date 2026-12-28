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
    <img src="https://img.shields.io/badge/tests-132%20passing-111111?style=flat-square" alt="tests 132 passing" />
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

All measurements were recorded in `--release` mode on an AMD Ryzen Threadripper 7960X (24 cores / 48 threads, 125 GiB RAM, Ubuntu 24.04 Linux, local NVMe, `rustc 1.94.0`) with full `fsync`, `sync_dir`, and SQLite `FULL` durability enabled. The event dataset consists of 100,000 events across 500 streams (989 cross-edge duplicate pairs folded during compaction, 217 live L2/L3 segments, 10.33 MiB total on disk including all columns and indexes, 6.86 ms cold boot).

### Query and Lookup Latency

| Operation | Warm (us) | Cold (us) |
| --- | ---: | ---: |
| `latest` (50 rows) | 1.03 | 97.94 |
| `find` (Stream and Key) | 0.16 | 8.47 |
| Full-Text Search (English) | 82.19 | 157.11 |
| Full-Text Search (Cyrillic) | 80.63 | 186.97 |
| Full-Text Search (CJK) | 80.13 | 80.67 |
| Sender Index (202 hits) | 121.48 | 20,370.00 |
| Provenance Lookup (`parent`) | 80.56 | 159.38 |
| Ingested Time Window | 261.77 | 1,330.00 |
| `FileStore::exists` (10,000 files) | 0.02 | 22.36 |
| Evicted Blob Read (32 KiB) | 17.24 | 654.68 |

Zero-allocation visitor paths (`visit_latest` for 50 rows and `visit_find` for 1 row) complete in 0.15 us and 0.14 us warm. For evicted blob reads, **Warm** reflects the local NVMe read cache and **Cold** reflects an authenticated remote range fetch over mTLS 1.3.

### Ingest, Replay, and Relay Throughput

| Workload | Events | Duration (ms) | Throughput (events/s) |
| --- | ---: | ---: | ---: |
| WAL Append (Fsynced Batches of 500) | 100,000 | 271.15 | 368,797 |
| Replay (`SegmentOrder`) | 99,012 | 22.82 | 4,338,022 |
| Replay (`StrictSequence`) | 10,000 | 7.78 | 1,285,491 |
| Live Edge to Hub Relay (mTLS 1.3) | 5,000 | 53.78 | 92,973 |
| Pipelined Relay (mTLS 1.3, Depth 8) | 5,000 | 11.81 | 423,336 |

For media storage, packing and sealing 10,000 blobs with 256-shard `.idx` and Bloom generation runs at 14,027 blobs/s (2.87 ms cold boot). Streaming a 64 MiB binary asset in 4 MiB chunks sustains 929 MiB/s with random 64 KiB seeks completing in 416.53 us.

### Compression and Codec Performance

Text benchmarks measure a 1,089,840 B chat corpus across 16 blocks of 512 lines (`chat-2` uses a 16 KiB corpus-trained dictionary built in 21.16 ms).

| Codec | Packed Size (B) | Ratio (x) | Encode (MiB/s) | Decode (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| `zstd` | 84,765 | 12.86 | 1,004.9 | 2,875.3 |
| `chat-1` | 66,493 | 16.39 | 1.8 | 3,055.7 |
| `chat-2` | 56,004 | 19.46 | 1.8 | 2,972.4 |

Lossless JPEG recompression restores bit-exact original files. `photo-2` pairs an audited NEON/AVX2 SIMD kernel (`src/codec/simd`) with 16-MCU-row parallel strips to accelerate high-resolution decoding across multi-strip images while preserving bit-exact output.

| Image | Raw Size (B) | `photo-1` Size (B) | `photo-2` Size (B) | `photo-1` Decode (ms) | `photo-2` Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `portrait.jpg` | 4,598 | 2,780 | 2,785 | 10.25 | 10.70 |
| `standard.jpg` | 8,958 | 6,284 | 6,289 | 18.53 | 18.41 |
| `wide.jpg` | 2,625 | 1,748 | 1,753 | 5.81 | 5.79 |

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
