# Operations and API

The `enola` binary ships with zero-config local startup (`enola serve`), a typed `enola.toml` configuration loader, exclusive data-directory locking, background maintenance scheduling (WAL sealing, compaction, and optional pack sealing, scrubbing, and tiering), structured pretty or JSON logging, and an OpenMetrics HTTP server exposing `/metrics`, `/healthz`, and `/readyz`.

## Server Startup and Security Modes

Running `enola serve` with no config file stores data in `./data`, creates a local `node.id` (no `node.key` or `ENOBUS` socket), and binds the HTTP API on `127.0.0.1:8080`:

```bash
# Zero-config local server (loopback dev mode on 127.0.0.1:8080)
enola serve --data ./data

# Override HTTP bind address, run in memory, or disable HTTP
enola serve --data ./data --http 127.0.0.1:9090
enola serve --memory
enola serve --config enola.toml --no-http --metrics-listen 127.0.0.1:9100
```

| Mode / Setting | Condition | Behavior |
| --- | --- | --- |
| Loopback Dev Mode | `[api].listen` on `127.0.0.1` or `::1` with empty `[[api.tokens]]` | Logs a startup warning and permits unauthenticated local requests |
| Non-Loopback Auth | `[api].listen` bound off loopback | Always requires at least one `[[api.tokens]]` entry (even with `allowInsecureNonLoopback = true`) |
| Non-Loopback TLS | `[api].listen` bound off loopback | Requires `tlsCert` and `tlsKey` unless `allowInsecureNonLoopback = true` (behind a TLS-terminating reverse proxy) |
| Existing `chat-1` Archives | Opening or extending `chat-1` datasets | Build with `--features chat-codecs` (or `full`) and set `textCodec = "chat-1"` under `[storage]` |

See [examples/enola.toml](../examples/enola.toml) for a minimal single-node config and [examples/enola-cluster.toml](../examples/enola-cluster.toml) for full cluster, `files`, `mesh`, R2, and `chat-codecs` options (`--features full`).

## Unified CLI Transport

Data commands (`ingest`, `query`, `streams`, `latest`, `find`, `status`, plus `put-file` and `get-file` with `--features files`) accept one mutually exclusive target transport:

| Transport Flag | Feature | Behavior |
| --- | --- | --- |
| `--url <URL>` (default `http://127.0.0.1:8080`) | Default | Connects over HTTP/1.1 or HTTPS (`webpki-roots`, optional `--ca-cert <PEM>`); sends `Authorization: Bearer` when `--token`, `--token-env`, or `ENOLA_API_TOKEN` is set |
| `--data <DIR>` | Default | Operates directly on a local data directory without a running server, acquiring `LOCK` and sealing the WAL on ingest exit (omit `--data` or pass `--url` if `enola serve` holds `LOCK`) |
| `--socket <PATH>` or `--connect <ADDR> --client-key <PATH> --server-key <HEX>` | `mesh` | Connects over `ENOBUS v1` Unix IPC or pinned mTLS 1.3 |

## Node Lifecycle and Maintenance

```bash
# Ingest and query against a running local server (defaults to http://127.0.0.1:8080)
enola ingest --source app --file events.jsonl
enola query --source app --text hello
enola streams
enola latest --source app --stream chat-1 --limit 20
enola find --source app --stream chat-1 --key m-1
enola status

# Or operate directly offline on a local data directory
enola ingest --data ./data --source app --file events.jsonl
enola query --data ./data --source app --text hello

# File storage commands (requires --features files)
enola put-file ./asset.bin --hint document
enola get-file <sha256> --output ./restored.bin

# Offline maintenance, verification, and disaster recovery
enola compact --data ./data --config enola.toml
enola verify --data ./data
enola snapshot --data ./data --output snapshot.json
enola restore --snapshot snapshot.json --data ./restored --source-dir ./backup

# Optional feature commands: chat-codecs (`train-dict`) and mesh (`node-key`, `tier`, `command`)
enola train-dict --input ./corpus --output ./data/dicts/chat2.dict
enola node-key --path ./data/node.key
enola tier --data ./data --config enola.toml --dry-run
```

## HTTP Endpoints

| Method | Path | Feature | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/events` | Default | Batch ingest JSON or NDJSON events with source and lane defaults |
| `GET` | `/v1/events` | Default | Query events by source, stream, kind, sender, text, parent, or time range |
| `GET` | `/v1/streams` | Default | List indexed streams visible to the caller's token scope |
| `GET` | `/v1/streams/{source}/{stream}/latest` | Default | Fetch newest events in a stream with cursor pagination |
| `GET` | `/v1/streams/{source}/{stream}/keys/{key}` | Default | Look up an exact stream and key |
| `GET` | `/v1/status` | Default | Return node, writer, store health, and module status |
| `POST` | `/v1/files` | `files` | Stream and store a content-addressed file with optional SHA-256 verification (`501` without `files`) |
| `HEAD` / `GET` | `/v1/files/{sha256}` | `files` | Inspect metadata or download a stored file with `Range` support (`501` without `files`) |
| `GET` | `/metrics`, `/healthz`, `/readyz` | Default | OpenMetrics telemetry, liveness, and readiness probes (on `metricsListen`) |
