# Contributing to Enola H.

## Scope

Enola H. contains only the platform-agnostic core infrastructure (`kernel`, `store`, `store-simd`, `codec`, `bus`, and `enola`). Image and media codecs (`still-1`, `photo-1`, `photo-2`) live in the sibling `mycroft` workspace, and platform-specific collector modules belong outside this repository.

## Engineering Standards

- **Rust Toolchain:** Requires Rust 1.94+ (Edition 2024).
- **Memory Safety:** `#![forbid(unsafe_code)]` applies to `kernel`, `bus`, `store`, `enola`, and `codec`. Audited SIMD kernels live strictly inside `src/store/simd` (`store-simd`) and must remain differential-tested bit-for-bit against scalar equivalents.
- **Error Handling:** Never use `unwrap()`, `expect()`, or `panic!()` in production code paths. Use `thiserror` for library errors and `anyhow` for binary errors.
- **Permanent Format Compatibility:** Never break existing decoders or golden tests for `ENOBLK v2`, `ENOLOG v2`, `ENOFIL v2`, `manifest.db` (schema v4), or codec IDs `raw` (`0`), `zstd` (`1`), `chat-1` (`2`), and `chat-2` (`5`).
- **Lean Replacements:** Prefer replacing flawed paths cleanly over layering legacy shims or keeping dead code behind.

## Verification Checklist

Run all checks locally before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy -p kernel -p store-simd -p codec -p store -p enola --all-targets -- -D warnings
cargo test -p kernel -p store-simd -p codec -p store -p enola
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features
```
