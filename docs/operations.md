# Operations and API

The `enola` binary ships with a typed `enola.toml` configuration loader, exclusive data-directory locking, background maintenance scheduling (WAL sealing, compaction, pack sealing, scrubbing, and tiering), structured pretty or JSON logging, and an OpenMetrics HTTP server exposing `/metrics`, `/healthz`, and `/readyz`.

## Node Lifecycle and Maintenance

```bash
# Generate or inspect a node Ed25519 identity
enola node-key --path ./data/node.key

# Start a node with configuration and metrics enabled
enola run --config enola.toml --metrics-listen 127.0.0.1:9100

# Inspect live kernel and writer status over Unix socket or mTLS
enola status --socket ./data/enola.sock

# Run offline compaction across WAL and LSM levels
enola compact --data ./data --config enola.toml

# Verify all segments, packs, shard indexes, and dictionaries on disk
enola verify --data ./data

# Export a point-in-time manifest snapshot and restore into a fresh directory
enola snapshot --data ./data --output snapshot.json
enola restore --snapshot snapshot.json --data ./restored --source-dir ./backup

# Train a chat-2 dictionary or run a dry-run tiering pass
enola train-dict --input ./corpus --output ./data/dicts/chat2.dict
enola tier --data ./data --config enola.toml --dry-run
```

## Ingest and Query API

Enable the optional `[api]` gateway in [examples/enola.toml](../examples/enola.toml) to ingest events and media over HTTP/1.1 (with optional TLS and scoped Bearer tokens) or directly from the CLI over `ENOBUS`:

```bash
# Start a node with the authenticated HTTP API enabled
export ENOLA_API_TOKEN="replace-with-a-long-random-secret-token"
enola run --config examples/enola.toml

# Ingest NDJSON events over HTTP or via the CLI
curl -sS -X POST "http://127.0.0.1:8080/v1/events?source=friend" \
  -H "Authorization: Bearer $ENOLA_API_TOKEN" \
  -H "Content-Type: application/x-ndjson" \
  --data-binary $'{"stream":"chat-1","kind":"message","key":"m-1","payload":{"body":"hello","sender_id":42}}\n'

enola ingest --socket ./data/enola.sock --source friend --file events.jsonl

# Query events, list streams, and upload or fetch media
curl -sS "http://127.0.0.1:8080/v1/events?source=friend&text=hello&format=ndjson" \
  -H "Authorization: Bearer $ENOLA_API_TOKEN"

enola query --socket ./data/enola.sock --source friend --text hello
enola put-file --socket ./data/enola.sock ./photo.jpg --hint photo
enola get-file --socket ./data/enola.sock <sha256> --output ./restored.jpg
```

## HTTP Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/events` | Batch ingest NDJSON events with source and lane defaults |
| `GET` | `/v1/events` | Query events by source, stream, kind, sender, text, parent, or time range |
| `GET` | `/v1/streams` | List indexed streams visible to the caller's token scope |
| `GET` | `/v1/streams/{source}/{stream}/latest` | Fetch newest events in a stream with cursor pagination |
| `GET` | `/v1/streams/{source}/{stream}/keys/{key}` | Look up an exact stream and key |
| `POST` | `/v1/files` | Stream and store a content-addressed file with optional SHA-256 verification |
| `HEAD` / `GET` | `/v1/files/{sha256}` | Inspect metadata or download a stored file (supports `Range` requests) |
| `GET` | `/metrics`, `/healthz`, `/readyz` | OpenMetrics telemetry, liveness, and readiness probes (on `metricsListen`) |
