# Contributing to Enola H.

## Scope

Enola H. contains only the platform-agnostic core infrastructure (`kernel`, `bus`, `store`, `codec`, `media`, and `enola`). Platform-specific collector modules belong outside this repository.

## Engineering Standards

- **Rust Toolchain:** Requires Rust 1.94+ (Edition 2024).
- **Memory Safety:** `#![forbid(unsafe_code)]` applies to `kernel`, `bus`, `store`, `enola`, `codec`, and `media`. Audited SIMD kernels live strictly inside `src/codec/simd` and must remain differential-tested bit-for-bit against scalar equivalents.
- **Error Handling:** Never use `unwrap()`, `expect()`, or `panic!()` in production code paths. Use `thiserror` for library errors and `anyhow` for binary errors.
- **Permanent Format Compatibility:** Never break existing decoders or golden tests for `raw` (`0`), `zstd` (`1`), `chat-1` (`2`), `photo-1` (`3`), or `still-1` (`4`).
- **Lean Replacements:** Prefer replacing flawed paths cleanly over layering legacy shims or keeping dead code behind.

## Verification Checklist

Run all checks locally before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p codec --no-default-features
```
