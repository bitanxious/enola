# Codecs and Tiering

Permanent codec identifiers guarantee that historical archives remain readable across upgrades.

## Registered Codecs

| ID | Name | Mode | Location / Feature | Purpose |
| ---: | --- | --- | --- | --- |
| 0 | `raw` | Exact | Always enabled (`kernel`) | Uncompressed passthrough |
| 1 | `zstd` | Exact | Default (`codec`, `store`) | General-purpose block compression (default `textCodec`) |
| 2 | `chat-1` | Exact | `--features chat-codecs` (`codec`) | Embedded static phrase-table chat codec |
| 3 | `photo-1` | Exact | Sibling `mycroft` workspace | Lossless JPEG entropy recompression |
| 4 | `still-1` | Close | Sibling `mycroft` workspace | Near-lossless AV1 intra still image codec |
| 5 | `chat-2` | Exact | `--features chat-codecs` (`codec`) | External dictionary-trained multi-tile text codec |
| 6 | `photo-2` | Exact | Sibling `mycroft` workspace | SIMD and parallel-strip lossless JPEG codec |

### Migrating Existing `chat-1` Datasets

New stores default to `textCodec = "zstd"` for fast single-node ingest and zero-decode compaction. Existing archives that contain `chat-1` or `chat-2` segments remain 100% readable when built with `--features chat-codecs` (or `--features full`).

To continue writing `chat-1` blocks on an existing archive, set `textCodec = "chat-1"` under `[storage]` in `enola.toml`:

```toml
[storage]
textCodec = "chat-1"
```

### `chat-2` Dictionaries (`--features chat-codecs`)

`chat-2` trains domain-specific phrase dictionaries with `enola train-dict` and identifies each dictionary by the first 8 bytes of its SHA-256 digest (`<hex16>.dict` under `<data>/dicts/`).

When `activeChat2Dict` is set in `enola.toml`, `enola serve`, `enola compact`, and `enola tier` validate the file checksum, pin its metadata in `manifest.db`, and replicate it to configured remote storage (when `--features mesh` is enabled) so verification, snapshots, and disaster recovery include the dictionary automatically.

### Image and Media Codecs (`mycroft`)

The image codecs `photo-1`, `photo-2`, and `still-1` (along with photo SIMD kernels and AV1 intra tooling) live in the standalone sibling `mycroft` workspace. Reading blobs encoded with IDs `3`, `4`, or `6` requires registering the `mycroft` codecs in the host application's `Codecs` registry.

Missing-codec errors report the required codec ID and point directly to `mycroft` (or `--features chat-codecs` for IDs `2` and `5`).

## Policy-Driven Tiering (`--features mesh`)

`TierEngine` executes cold-offload lifecycle policies across sealed segments and file packs without breaking active readers or content hashes.

| Policy | Scope | Behavior |
| --- | --- | --- |
| Cold Offload | Aged packs and segments | Replicates to remote storage, verifies a genuine non-local replica, updates fenced manifests, and frees local NVMe capacity within configured budgets |

Run dry runs or scheduled passes with:

```bash
enola tier --data ./data --config enola.toml --dry-run
```
