#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
else
    GIT_SHA="unknown"
fi

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if command -v nproc >/dev/null 2>&1; then
    CPU_CORES="$(nproc)"
elif command -v sysctl >/dev/null 2>&1; then
    CPU_CORES="$(sysctl -n hw.ncpu 2>/dev/null || echo unknown)"
else
    CPU_CORES="unknown"
fi
RUSTC_VERSION="$(rustc --version)"

JSON_MODE=0
for arg in "$@"; do
    if [[ "$arg" == "--json" ]]; then
        JSON_MODE=1
        break
    fi
done

if [[ "$JSON_MODE" -eq 1 ]]; then
    printf 'git=%s os=%s arch=%s cores=%s rustc="%s"\n' \
        "$GIT_SHA" "$OS_NAME" "$ARCH_NAME" "$CPU_CORES" "$RUSTC_VERSION" >&2
else
    printf 'Environment: git=%s os=%s arch=%s cores=%s rustc="%s"\n\n' \
        "$GIT_SHA" "$OS_NAME" "$ARCH_NAME" "$CPU_CORES" "$RUSTC_VERSION"
fi

exec cargo run --release -p store --example bench -- "$@"
