# Benchmarks

All benchmarks were built in `--release` (`rustc 1.94.0`) with `fsync`, `sync_dir`, and SQLite `FULL` durability enabled.

## 1B Event Archive

1,000,000,000 events across 4,096 streams and 4 kinds with all indexes enabled (8 producers, 8,192-event fsynced batches), recorded on an AMD Ryzen 9 7950X3D (16 cores / 32 threads, 124 GiB RAM, Ubuntu 24.04, NVMe).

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

### 1B Query Latency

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

## 100k Store and Capabilities

Recorded on an AMD Ryzen 9 9950X (16 cores / 32 threads, 123 GiB RAM, Ubuntu 24.04, NVMe) across 100,000 events and 500 streams (99,012 deduplicated rows, 217 live L2/L3 segments, 8.88 MiB blocks, 10.40 MiB total on disk, 5.67 ms cold boot).

### Query and Analytics Latency

| Operation | Warm (us) | Cold (us) |
| --- | ---: | ---: |
| `FileStore::exists` (10,000 files) | 0.03 | 14.17 |
| `find` (Stream and Key) | 0.23 | 13.59 |
| `latest` (50 rows) | 3.66 | 126.44 |
| Evicted Blob Read (32 KiB) | 4.82 | 181.10 |
| Pushdown `COUNT(*)` | 5.60 | 9.04 |
| Provenance (`parent`) | 15.09 | 68.50 |
| Full-Text Search (CJK) | 16.93 | 34.62 |
| Full-Text Search (Cyrillic) | 17.45 | 97.85 |
| Full-Text Search (English) | 18.04 | 1,850.00 |
| Bi-Temporal `FINAL` (50 rows) | 21.54 | 39.73 |
| Context `grep -C 5` (6 windows, 137 rows) | 50.30 | 103.77 |
| Pushdown `TimeHistogram` (1d) | 79.79 | 94.74 |
| Pushdown `GROUP BY stream` (500 groups) | 144.93 | 2,500.00 |
| Boolean and Regex `FilterExpr` (50 rows) | 169.74 | 2,190.00 |
| Ingested Time Window | 347.71 | 648.38 |
| Sender Index (202 hits) | 702.15 | 20,810.00 |
| Pushdown `GROUP BY sender` (500 groups) | 1,460.00 | 2,140.00 |

Zero-allocation visitor queries complete warm `visit_latest` (50 rows) in 1.23 us, `visit_find` in 0.18 us, and `newest_of` (20 keys) in 0.69 us. Zero-copy `Store::branch_to` hardlinks all 217 segments in 46.53 ms with 0 bytes copied.

### Throughput

| Workload | Events | Duration (ms) | Throughput (events/s) |
| --- | ---: | ---: | ---: |
| WAL Append (Batches of 500) | 100,000 | 491.60 | 203,416 |
| Replay (`SegmentOrder`) | 99,012 | 13.25 | 7,469,964 |
| Replay (`StrictSequence`) | 10,000 | 5.88 | 1,700,987 |
| Parquet Export (Zstd, `export-parquet`) | 99,012 | 64.29 | 1,539,977 |
| Edge to Hub Relay (mTLS 1.3) | 5,000 | 84.25 | 59,345 |
| Pipelined Relay (mTLS 1.3, Depth 8) | 5,000 | 14.60 | 342,583 |

Media pack ingest sustains 32,724 blobs/s across 10,000 objects (82.46 us cold boot), and 64 MiB chunked streaming runs at 862 MiB/s with 492.18 us random 64 KiB seeks.

### SQLite FTS5 Comparison

On `./scripts/bench.sh --events 100000 --streams 500` (Ryzen 9 9950X): Enola H. ingests at 201,077 events/s (5.55x SQLite's 36,200), uses 2.64 MiB on disk (27.73 B/event, 19.07x smaller than SQLite's 50.34 MiB), boots cold in 2.92 ms, and beats SQLite across all 8 warm query workloads (1.26x to 14.36x faster).

## Codecs

Text corpus: 1,089,840 B across 16 blocks of 512 lines (`chat-2` 5,907 B dictionary trained in 49.30 ms, Ryzen 9 9950X).

| Codec | Packed Size (B) | Ratio (x) | Encode (MiB/s) | Decode (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| `zstd` | 84,765 | 12.86 | 1,456.7 | 4,503.6 |
| `chat-1` | 71,238 | 15.30 | 7.3 | 3,264.2 |
| `chat-1` (Fast) | 90,778 | 12.01 | 186.2 | 2,248.0 |
| `chat-2` | 34,229 | 31.84 | 8.6 | 3,459.7 |
| `chat-2` (Fast) | 60,501 | 18.01 | 127.0 | 2,739.2 |

## Reproduce Locally

```bash
./scripts/bench.sh
./scripts/bench.sh --events 1000000
./scripts/bench.sh --soak-secs 30
```
