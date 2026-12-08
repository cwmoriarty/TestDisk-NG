#!/usr/bin/env bash
# Sync embedded apple-explorer C11 library from cwmoriarty/apple-explorer.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPLE_EXPLORER_REF="${1:-v0.4.0}"
APPLE_EXPLORER_V040_SHA256="c02b2d637e0ec254be3d5fc617258d97658d77e7630760dee80595756c62cbc0"
EXPECTED_SHA256="${2:-${APPLE_EXPLORER_SHA256:-}}"

TMP_WORK="$(mktemp -d /tmp/sync_apple_explorer_XXXXXX)"
trap 'rm -rf "$TMP_WORK"' EXIT

ARCHIVE="$TMP_WORK/apple-explorer.tar.gz"
SRC_DIR="$TMP_WORK/src_extract"
mkdir -p "$SRC_DIR"

if [ "$APPLE_EXPLORER_REF" = "v0.4.0" ]; then
    APPLE_EXPLORER_URL="https://github.com/cwmoriarty/apple-explorer/archive/refs/tags/v0.4.0.tar.gz"
    EXPECTED_SHA256="$APPLE_EXPLORER_V040_SHA256"
else
    if [ -z "$EXPECTED_SHA256" ]; then
        echo "Error: SHA-256 is required for custom ref '${APPLE_EXPLORER_REF}'." >&2
        echo "Usage: $0 <ref> <sha256>  (or set APPLE_EXPLORER_SHA256)" >&2
        exit 1
    fi
    APPLE_EXPLORER_URL="https://github.com/cwmoriarty/apple-explorer/archive/${APPLE_EXPLORER_REF}.tar.gz"
fi
curl -fsSL -o "$ARCHIVE" "$APPLE_EXPLORER_URL"
echo "${EXPECTED_SHA256}  ${ARCHIVE}" | shasum -a 256 -c - >/dev/null

tar -xzf "$ARCHIVE" --strip-components=1 -C "$SRC_DIR"

DEST_DIR="$HERE/third_party/apple_explorer"
mkdir -p "$DEST_DIR/include" "$DEST_DIR/src"

cp -p "$SRC_DIR/LICENSE" "$DEST_DIR/LICENSE"
cp -p "$SRC_DIR/README.md" "$DEST_DIR/README.md"
cp -p "$SRC_DIR/include/apple_explorer.h" "$DEST_DIR/include/apple_explorer.h"
cp -p "$SRC_DIR/src/aex_internal.h" "$DEST_DIR/src/aex_internal.h"
for f in crypto_compress.c container.c fs_hfs.c fs_apfs.c; do
    cp -p "$SRC_DIR/src/$f" "$DEST_DIR/src/$f"
done

echo "Synced cwmoriarty/apple-explorer ${APPLE_EXPLORER_REF} into third_party/apple_explorer"
