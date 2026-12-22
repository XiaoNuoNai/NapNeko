#!/usr/bin/env bash
set -euo pipefail

# Build the Linux-only QQ/NapCat environment compatibility shim.
# The resulting .so files are copied into Shell dist via vite-plugin-cp
# (packages/napcat-native/ is copied to dist/native/).

if [ "$(uname -s 2>/dev/null || echo unknown)" != "Linux" ]; then
  echo "[linux-shim] non-Linux host, skip"
  exit 0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/packages/napcat-native/linux-shim/env-shim.c"
OUT_DIR="$ROOT/packages/napcat-native/linux-shim"
mkdir -p "$OUT_DIR"

if [ ! -f "$SRC" ]; then
  echo "[linux-shim] missing source: $SRC" >&2
  exit 1
fi

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  x86_64|amd64) HOST="x64" ;;
  aarch64|arm64) HOST="arm64" ;;
  *) HOST="$HOST_ARCH" ;;
esac

build_arch() {
  local arch="$1"
  local compiler="$2"
  local out="$OUT_DIR/libqq-compat.linux.${arch}.so"

  if [ -z "$compiler" ] || ! command -v "$compiler" >/dev/null 2>&1; then
    return 1
  fi

  echo "[linux-shim] building $arch with $compiler"
  "$compiler" -shared -fPIC -O2 -Wall -Wextra -pthread \
    -o "$out" "$SRC" -ldl
}

built=0

for arch in x64 arm64; do
  if [ "$arch" = "$HOST" ]; then
    if build_arch "$arch" "${CC:-cc}"; then
      built=1
      continue
    fi
  fi

  case "$arch" in
    x64) candidate="${X64_CC:-x86_64-linux-gnu-gcc}" ;;
    arm64) candidate="${ARM64_CC:-aarch64-linux-gnu-gcc}" ;;
  esac

  if build_arch "$arch" "$candidate"; then
    built=1
  else
    echo "[linux-shim] skip $arch (compiler not found: $candidate)" >&2
  fi
done

if [ "$built" -ne 1 ]; then
  echo "[linux-shim] no usable C compiler found" >&2
  exit 1
fi

ls -l "$OUT_DIR"/libqq-compat.linux.*.so
