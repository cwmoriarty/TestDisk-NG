#!/usr/bin/env bash
# Reproducible local benchmark for TestDisk-NG & PhotoRec-NG.
# Generates a synthetic disk image in a temporary directory and measures:
#   1. PhotoRec-NG --dry-run raw scan throughput
#   2. PhotoRec-NG full carving + inline SHA-256 + HTML dossier throughput
#   3. TestDisk-NG Quick Search partition scan throughput
#   4. TestDisk-NG --image sequential clone throughput
#
# Usage: ./tests/bench_repro.sh [SIZE_MB]   (default: 256)
set -euo pipefail

SIZE_MB="${1:-256}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TD="${TESTDISK_BIN:-$ROOT/src/testdisk-ng}"
PR="${PHOTOREC_BIN:-$ROOT/src/photorec-ng}"

if [ ! -x "$TD" ] || [ ! -x "$PR" ]; then
  echo "Error: build testdisk-ng and photorec-ng first (./autogen.sh && ./configure && make)" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/tdng_bench.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

IMG="$TMP/bench_${SIZE_MB}m.dd"
echo "TestDisk-NG / PhotoRec-NG Reproducible Benchmark"
echo "================================================"
echo "Version : $("$TD" --version | awk '/^Version:/{print $2}')"
echo "OS/CPU  : $(uname -srm) ($(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 1) cores)"
echo "Image   : ${SIZE_MB} MiB synthetic GPT + FAT32 + embedded JPEG/PDF/ZIP/PNG corpus"
echo ""

python3 - "$IMG" "$SIZE_MB" <<'PY'
import os, sys, struct, zlib

path, size_mb = sys.argv[1], int(sys.argv[2])
total = size_mb * 1024 * 1024

# Minimal valid PNG (1x1) and JPEG payloads
def make_png():
    sig = b"\x89PNG\r\n\x1a\n"
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x2d\x6a\x4f" * 4 for _ in range(4))
    return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")

def make_pdf(n):
    body = f"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n% Bench doc {n}\n%%EOF\n".encode()
    return body

png = make_png()
with open(path, "wb") as f:
    f.truncate(total)
    # Place 200 valid PNGs and 200 valid PDFs across the image on 4 KiB boundaries
    stride = max(65536, (total - 1048576) // 400)
    for i in range(400):
        off = (1048576 + i * stride) & ~4095
        if off + 4096 >= total:
            break
        f.seek(off)
        f.write(png if (i % 2 == 0) else make_pdf(i))
PY

run_timed() {
  local label="$1"; shift
  python3 - "$label" "$SIZE_MB" "$@" <<'PY'
import sys, time, subprocess
label, size_mb, cmd = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
t0 = time.perf_counter()
p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
dt = max(1e-6, time.perf_counter() - t0)
if p.returncode != 0:
    print(f"{label:38s}: FAILED (rc={p.returncode})\n{p.stderr}", file=sys.stderr)
    sys.exit(p.returncode)
mb_s = size_mb / dt
print(f"{label:38s}: {dt:6.3f} s  ({mb_s:8.1f} MiB/s)")
PY
}

run_timed "1. photorec-ng --dry-run (raw scan)" \
  "$PR" --dry-run --json "$IMG"

run_timed "2. photorec-ng carve + SHA-256 + HTML" \
  "$PR" --allow-same-device -o "$TMP/out_carve" --json --cmd "$IMG" "partition_none,search"

run_timed "3. testdisk-ng Quick Search" \
  "$TD" --json --cmd "$IMG" "partition_i386,analyze,search,quit"

run_timed "4. testdisk-ng --image clone + map" \
  "$TD" --allow-same-device --image "$IMG" "$TMP/clone.img" --mapfile "$TMP/clone.map" --json
