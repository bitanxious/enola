# Operations and API

The `enola` binary ships with zero-config local startup (`enola serve`), a typed `enola.toml` configuration loader, exclusive data-directory locking, background maintenance scheduling (WAL sealing, compaction, epoch retention, pack GC, and optional pack sealing, scrubbing, and tiering), declarative `[[rules]]` pipelines, structured pretty or JSON logging, and an OpenMetrics HTTP server exposing `/metrics`, `/healthz`, and `/readyz`.

## Server Startup and Security Modes

Running `enola serve` with no config file stores data in `./data`, creates a local `node.id` (no `node.key` or `ENOBUS` socket), and binds the HTTP API on `127.0.0.1:8080`:

```bash
# Zero-config local server (loopback dev mode on 127.0.0.1:8080)
enola serve --data ./data

# Override HTTP bind address, run in memory, or disable HTTP
enola serve --data ./data --http 127.0.0.1:9090
enola serve --memory
enola serve --config enola.toml --no-http --metrics-listen 127.0.0.1:9100

# Stateless read-only HTTP server backed directly by a remote R2 snapshot (--features mesh)
enola serve --config enola.toml --remote-snapshot snapshots/latest.json --remote-poll-secs 30
```

| Mode / Setting | Condition | Behavior |
| --- | --- | --- |
| Loopback Dev Mode | `[api].listen` on `127.0.0.1` or `::1` with empty `[[api.tokens]]` | Logs a startup warning and permits unauthenticated local requests |
| Non-Loopback Auth | `[api].listen` bound off loopback | Always requires at least one `[[api.tokens]]` entry (even with `allowInsecureNonLoopback = true`) |
| Non-Loopback TLS | `[api].listen` bound off loopback | Requires `tlsCert` and `tlsKey` unless `allowInsecureNonLoopback = true` (behind a TLS-terminating reverse proxy) |
| Stateless Remote Reader (`mesh`) | `serve --remote-snapshot <KEY>` | Polls signed R2 snapshots with range-cached reads and rejects mutating endpoints |
| Existing `chat-1` Archives | Opening or extending `chat-1` datasets | Build with `--features chat-codecs` (or `full`) and set `textCodec = "chat-1"` under `[storage]` |

See [examples/enola.toml](../examples/enola.toml) for a minimal single-node config and [examples/enola-cluster.toml](../examples/enola-cluster.toml) for full cluster, `files`, `mesh`, R2, and `chat-codecs` options (`--features full`).

## Unified CLI Transport

Data commands (`ingest`, `query`, `aggregate`, `lineage`, `streams`, `latest`, `find`, `status`, plus `put-file` and `get-file` with `--features files`) accept one mutually exclusive target transport:

| Transport Flag | Feature | Behavior |
| --- | --- | --- |
| `--url <URL>` (default `http://127.0.0.1:8080`) | Default | Connects over HTTP/1.1 or HTTPS (`webpki-roots`, optional `--ca-cert <PEM>`); sends `Authorization: Bearer` when `--token`, `--token-env`, or `ENOLA_API_TOKEN` is set |
| `--data <DIR>` | Default | Operates directly on a local data directory without a running server, acquiring `LOCK` and sealing the WAL on ingest exit (omit `--data` or pass `--url` if `enola serve` holds `LOCK`) |
| `--socket <PATH>` or `--connect <ADDR> --client-key <PATH> --server-key <HEX>` | `mesh` | Connects over `ENOBUS v1` Unix IPC or pinned mTLS 1.3 |

## Node Lifecycle and Maintenance

```bash
# Ingest, query, aggregate, and trace provenance against a running local server
enola ingest --source app --file events.jsonl
enola query --source app --text hello -C 3
enola query --source app --regex "err-[0-9]+" --final --as-of-ingested 2026-01-01T00:00:00Z
enola aggregate --op group-by --field stream
enola lineage <32-hex-node>:<seq> --direction both --max-depth 4
enola streams
enola latest --source app --stream chat-1 --limit 20
enola find --source app --stream chat-1 --key m-1
enola status

# Operate directly offline on a local data directory
enola ingest --data ./data --source app --file events.jsonl
enola query --data ./data --source app --text hello

# File storage commands (requires --features files)
enola put-file ./asset.bin --hint document
enola get-file <sha256> --output ./restored.bin

# Offline maintenance, verification, branching, signed snapshots, and disaster recovery
enola compact --data ./data --config enola.toml
enola verify --data ./data
enola branch --source ./data --target ./branch-data
enola snapshot create --data ./data --output ./snap-v1 --sign-key ./snap.key
enola snapshot verify --bundle ./snap-v1 --public-key <hex>
enola restore --snapshot ./snap-v1/manifest.json --data ./restored --source-dir ./backup

# Optional feature commands: export-parquet, chat-codecs, and mesh
enola export --data ./data --output ./events.parquet --final
enola train-dict --input ./corpus --output ./data/dicts/chat2.dict
enola node-key --path ./data/node.key
enola snapshot publish --data ./data --config enola.toml --sign-key ./snap.key
enola sync --target ./mirror --config enola.toml --remote-snapshot snapshots/latest.json
enola tier --data ./data --config enola.toml --dry-run
```

## HTTP Endpoints

| Method | Path | Feature | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/events` | Default | Batch ingest JSON or NDJSON events with source and lane defaults |
| `GET` | `/v1/events` | Default | Query events by source, stream, kind, sender, text, regex, parent, time range, `as_of_ingested`, `final`, or context (`before`, `after`, `context`) |
| `POST` | `/v1/events/search` | Default | Execute structured `FilterExpr` Boolean and regex search queries with optional context windows |
| `GET` / `POST` | `/v1/events/aggregate` | Default | Run columnar pushdown `COUNT(*)`, `GROUP BY`, `TimeHistogram`, `TopK`, and `CountDistinct` rollups |
| `GET` | `/v1/lineage/{origin}` | Default | Traverse bounded ancestor and descendant provenance DAGs from `<node>:<seq>` |
| `GET` | `/v1/stream` | Default | Tail live matching events over SSE or NDJSON with replay catch-up, heartbeats, and periodic token re-checks |
| `GET` | `/v1/streams` | Default | List indexed streams visible to the caller's token scope |
| `GET` | `/v1/streams/{source}/{stream}/latest` | Default | Fetch newest events in a stream with cursor pagination |
| `GET` | `/v1/streams/{source}/{stream}/keys/{key}` | Default | Look up an exact stream and key |
| `GET` | `/v1/status` | Default | Return node, writer, store health, and module status |
| `POST` | `/v1/files` | `files` | Stream and store a content-addressed file with optional SHA-256 verification (`501` without `files`) |
| `HEAD` / `GET` | `/v1/files/{sha256}` | `files` | Inspect metadata or download a stored file with `Range` support (`501` without `files`) |
| `GET` | `/metrics`, `/healthz`, `/readyz` | Default | OpenMetrics telemetry, liveness, and readiness probes (on `metricsListen`) |

## Automation and Lifecycle Config

| Config Section | Feature | Purpose |
| --- | --- | --- |
| `[[rules]]` | Default | Subscribes to live or historical events matching a `FilterExpr`, emits derived events with `parent` provenance, or posts live-only SSRF-hardened webhooks with rate limits, circuit breakers, and bounded DLQ |
| `[storage.retention]` | Default | Retires expired sealed segments in O(1) via `manifest.db` epoch cuts, protects referenced packs (`files`), and schedules remote deletions after a grace period (`mesh`) |
| `[cluster.scatter]` | `mesh` | Fans out queries and aggregations over `ENOBUS` across static shard routes with configurable timeout and partial-failure policies |
