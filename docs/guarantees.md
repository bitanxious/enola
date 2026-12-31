# Engineering Guarantees

This document defines what Enola H. guarantees for durability, crash recovery, concurrency, resource bounds, security, and on-disk compatibility, along with explicit non-goals.

## Durability

| Subsystem | Format | Sync Path | Integrity Check |
| --- | --- | --- | --- |
| Write-Ahead Log | `ENOLOG v2` | `sync_data` per committed batch; atomic rotation with `sync_dir` | Per-frame CRC32C (`16 MiB` group cap, `64 MiB` frame cap) |
| Manifest (`manifest.db`) | SQLite WAL (v6) | `PRAGMA synchronous = FULL`, `IMMEDIATE` transactions | Monotonic `writer_epoch` fencing; full-file SHA-256 per segment; pack reference and remote delete tracking |
| State (`state.db`) | SQLite WAL (v1) | `PRAGMA synchronous = FULL`, group-committed `IMMEDIATE` writes | Dedicated `query_only` WAL reader connection |
| Segments (`.eblk`) | `ENOBLK v2` | Temp file, `sync_all`, atomic `rename`, `sync_dir`, manifest commit | Per-column, per-page, directory, and trailer CRC32C |
| File Store (`files`) | `ENOFIL v2` / `ENOIDX v2` | Active pack `sync_data` per blob (`syncPerBlob = true`); atomic seal and `.idx` | 60-byte header + payload CRC32C; full-pack SHA-256 on seal |
| Replication (`mesh`) | `ENOBUS v1` / R2 | `LocalThenAsync` or `SyncRemote` (`minSyncReplicas >= 1`) | Remote SHA-256 verification before local cold-offload eviction |

On Unix (`macos` and `linux`), `sync_dir` fsyncs the parent directory descriptor after atomic renames; on non-Unix platforms it is a no-op. Durability assumes the operating system and storage controller honor `fsync` and `F_FULLFSYNC`.

## Crash Recovery

### Write-Ahead Log

On startup, only the final active `.elog` file permits tail truncation when encountering a short header (`< 8 B`), a truncated frame body, a zero-filled tail, or an empty file. Truncated tails are shortened and synced via `set_len` and `sync_all`. Any CRC32C mismatch on a complete frame or any truncation on a rotated non-final `.elog` returns `WalError::Corrupt` rather than silently dropping records.

### Segments and Compaction

`Store::open` records `clean_shutdown = 0`, increments `boot_gen`, and reserves a 1,024-ID segment window (`seg_id_floor`) before accepting writes. A clean `Store::drop` flushes pending purges and writes `clean_shutdown = 1`.

After an unclean shutdown, `Store::open` synchronously removes `live = 0` retired files, skips WAL files already committed in `wal_sealed`, and runs a cancellable background sweep removing temporary files from earlier boot generations and uncommitted `.eblk` files below `seg_id_floor` not present in the live manifest.

### File Packs and Bit-Rot

Under `--features files`, active pack recovery truncates torn headers (`< 60 B`), zero tails, and incomplete payloads, promotes already-sealed packs, and fails with `PackError::Corrupt` on header or payload CRC32C mismatches.

Every read of a segment column, posting page, pack record, or shard index checks CRC32C. With `mesh` replicas configured, corrupt local or remote range reads fail over to healthy replicas without caching bad bytes in `DiskReadCache`. Without remote replicas, corruption fails loudly and offline cryptographic audits run via `enola verify --data <DIR>`.

## Concurrency and Locking

The `enola` daemon and CLI commands acquire an exclusive OS advisory lock at `<data>/LOCK`. Embedded Rust callers using `Store::open` directly do not acquire `LOCK` and must ensure single-process ownership of a data directory.

Inside a process, queries read immutable `ArcSwap<LiveCatalog>` snapshots without blocking writers, hold reference-counted `LeaseTable` leases so compaction never unlinks an in-use segment, and probe caches lock-free. WAL appends, sealing, compaction, and catalog updates are serialized internally.

`Kernel::Writer` isolates WAL commits onto a dedicated `enola-wal-writer` OS thread. `enola serve` sizes Tokio `max_blocking_threads` to `(maxThreads * 4).clamp(64, 256)` and clamps HTTP and `ENOBUS` upload concurrency below `blocking_cap - 16` so slow uploads cannot starve ingest or queries.

## Memory and Protocol Limits

### Store Cache Budgets

All five read caches use 8-way CLOCK with ghost admission, exact per-slot byte tracking, giant-entry bypass (`> maxBytes / 8`), and O(1) eviction:

| Cache | Default Entries | Default Budget |
| --- | ---: | ---: |
| Segment Readers | 4,096 | 128 MiB |
| Decoded Blocks | 8,192 | 256 MiB |
| Posting Pages | 8,192 | 64 MiB |
| Ingested Pages | 4,096 | 32 MiB |
| Key Filters | 4,096 | 32 MiB |

Transient overshoot under parallel inserts is bounded by concurrent readers times entry size. Unsealed WAL buffers hold up to `walRotateBytes` (`16 MiB` default). Optional caches bound `hydratedCache` and `readCache` to `512 MiB` each (`mesh`) and `DictStore` to 32 dictionaries of at most `32 MiB` (`chat-codecs`).

### Protocol and Runtime Caps

| Boundary | Default | Hard Cap |
| --- | ---: | ---: |
| Worker Threads (`maxThreads`) | CPU count | 256 (compaction workers capped at 128) |
| HTTP Connections | 128 | 4,096 |
| HTTP Stream Connections (`/v1/stream`) | 256 | Isolated permit pool, 100k replay lag cap, 24h TTL |
| HTTP Concurrent Uploads (`files`) | 16 | 256 (further clamped to blocking-pool headroom) |
| HTTP Events Request Body | 64 MiB | 512 MiB |
| HTTP File Upload (`files`) | 2,048 MiB | 16,384 MiB |
| HTTP Query Limit | 100 | 10,000 rows per request |
| HTTP Request Head | - | 8 KiB line, 64 headers, 32 KiB total |
| JSON Shape Extraction Depth | - | 32 levels |
| `ENOBUS v1` Frame / Streams (`mesh`) | 64 credits/stream | 8 MiB frame, 1,024 conns, 128 streams/conn |

## Security

### HTTP Authentication and TLS

Unauthenticated requests are allowed only on loopback binds (`127.0.0.1`, `::1`) when no `[[api.tokens]]` are configured. Binding off loopback unconditionally requires `[[api.tokens]]` (`>= 16` bytes, stored as SHA-256 digests and verified in constant time with `subtle`, scoped by capabilities and `allowedSources`) and requires TLS unless `allowInsecureNonLoopback = true` is explicitly enabled. Both checks run in config validation and inside `ApiServerHandle::start`.

Builds without `--features files` return `501 Not Implemented` for `/v1/files` and `/v1/files/{sha256}`.

### Transport, Filesystem, and Memory Safety

- `ENOBUS` WAN uses pinned Ed25519 certificates over TLS 1.3 (`rustls` and `ring`) with role isolation and live revocation.
- `node.key`, Unix IPC sockets (plus peer UID verification), and API `tokenFile` enforce `0600` permissions on Unix.
- Snapshot restores enforce prefix allowlists (`blocks/`, `files/packs/`, `dicts/`), reject path traversal and drive prefixes, require regular source files via `symlink_metadata`, and traverse target directories without following symlinks.
- Core crates (`kernel`, `codec`, `store`, `bus`, `enola`) enforce `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "deny"`. Audited NEON and AVX2 substring kernels live solely in `src/store/simd`.

## Format Compatibility

| Artifact | Magic / Version | Compatibility Policy |
| --- | --- | --- |
| Columnar Segments | `ENOBLK\0\x02` | Permanent v2 reader; verified by golden CI fixtures |
| Write-Ahead Log | `ENOLOG\0\x02` | Permanent v2 reader; verified by golden CI fixtures |
| File Packs / Shards / Chunks | `ENOFIL\0\x02`, `ENOIDX\0\x02`, `ENOCHK\0\x02` | Permanent v2 reader (`files`); verified by golden CI fixtures |
| Chat Dictionaries | `ENODCT\0\x02` | Permanent v2 reader (`chat-codecs`); verified by golden CI fixtures |
| Manifest Database | SQLite `user_version = 6` | Atomic idempotent v4/v5 to v6 migration; rejects `> 6` |
| Wire Protocol | `ENOBUS\0\x01` | Permanent v1 framing (`mesh`) |

Permanent codec IDs (`0` `raw`, `1` `zstd`, `2` `chat-1`, `5` `chat-2`; `3`, `4`, `6` reserved for sibling `mycroft`) are never reassigned.

`ENOBLK v2` readers remain 100% backward-compatible with older v2 archives (verified by golden fixtures), while segments written with new optional column or metadata flags require an up-to-date reader.

## Non-Goals

| Out of Scope | Reason |
| --- | --- |
| Multi-process concurrent writes to one directory | Single-writer architecture enforced via `LOCK` |
| In-place row updates or physical deletes | Append-only LSM; logical edits use overlay keys |
| SQL joins or multi-master consensus | No relational planner, Raft, or Paxos layer |
| Built-in at-rest disk encryption | Delegate to LUKS, FileVault, or encrypted volumes |
| Silent local bit-rot repair without replicas | Corrupt reads fail loudly unless a remote replica exists |
