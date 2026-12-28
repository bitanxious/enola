# Codecs and Tiering

Permanent codec identifiers guarantee that historical archives remain readable across upgrades.

## Registered Codecs

| ID | Name | Mode | Purpose |
| ---: | --- | --- | --- |
| 0 | `raw` | Exact | Uncompressed passthrough |
| 1 | `zstd` | Exact | General-purpose block compression |
| 2 | `chat-1` | Exact | Embedded static phrase-table chat codec |
| 3 | `photo-1` | Exact | Lossless JPEG entropy recompression |
| 4 | `still-1` | Close | Near-lossless AV1 intra still image codec |
| 5 | `chat-2` | Exact | External dictionary-trained multi-tile text codec |
| 6 | `photo-2` | Exact | SIMD and parallel-strip lossless JPEG codec |

### `chat-2` Dictionaries

`chat-2` trains domain-specific phrase dictionaries with `enola train-dict` and identifies each dictionary by the first 8 bytes of its SHA-256 digest (`<hex16>.dict` under `<data>/dicts/`). When `activeChat2Dict` is set in `enola.toml`, `enola run`, `enola compact`, and `enola tier` validate the file checksum, pin its metadata in `manifest.db`, and replicate it to configured remote storage so verification, snapshots, and disaster recovery include the dictionary automatically.

### `photo-2` Acceleration

Lossless JPEG recompression restores bit-exact original files. `photo-2` pairs an audited NEON/AVX2 SIMD kernel (`src/codec/simd`) with 16-MCU-row parallel strips to accelerate high-resolution decoding while maintaining full bit-exactness with `photo-1`.

## Policy-Driven Tiering

`TierEngine` executes lifecycle policies across sealed segments and media packs without breaking active readers or content hashes:

- **Media Re-Encoding:** Converts aged lossless photos to `still-1` (achieving a 57.7% further size reduction on sample JPEG packs) while preserving the original SHA-256 identity and active read leases. Irreversible transitions require explicit `confirm_irreversible = true` opt-in.
- **Cold Offload:** Replicates aged packs and segments to remote storage, verifies a genuine non-local replica, updates fenced manifests, and frees local NVMe capacity to stay within configured disk budgets.
