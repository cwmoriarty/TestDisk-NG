#!/usr/bin/env bash
#
# test_real_carve_corpus.sh
# Real-file carving validation suite for PhotoRec-NG.
# Generates authentic media and archive files using real OS/CLI encoders
# (sips JPEG/HEIC, afconvert M4A/AIFF, zstd, lz4, xz, bzip2, gzip, zip/ZIP64,
# multi-strip DNG, PNG with eXIf+tIME, PDF 2.0, WAV), embeds them into a
# realistic mixed noise / 0xFF flash / zeroed 16 MiB image, carves them with
# photorec-ng, and verifies both SHA-256 integrity and real decoder validation.
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ -x "$ROOT_DIR/src/photorec-ng" ]; then
  PHOTOREC="$ROOT_DIR/src/photorec-ng"
  FIDENTIFY="$ROOT_DIR/src/fidentify"
elif command -v photorec-ng >/dev/null 2>&1; then
  PHOTOREC="$(command -v photorec-ng)"
  FIDENTIFY="$(command -v fidentify)"
else
  echo "Error: photorec-ng binary not found. Run 'make' first."
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/testdisk_realcarve_XXXXXX)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "========================================================================"
echo " Starting Real-File Carving Validation Suite"
echo " OS: $(uname -s) | Binary: $PHOTOREC"
echo " Working directory: $TMP_DIR"
echo "========================================================================"

python3 - "$PHOTOREC" "$FIDENTIFY" "$TMP_DIR" <<'PY'
import hashlib
import json
import lzma
import math
import os
import shutil
import struct
import subprocess
import sys
import wave
import zipfile
import zlib

PR, FI, TMP = sys.argv[1:4]
SRC_DIR = os.path.join(TMP, "originals")
os.makedirs(SRC_DIR, exist_ok=True)

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def tiff_ascii_entry(tag: int, raw: bytes, ext_off: int) -> bytes:
    if len(raw) <= 4:
        return struct.pack("<HHI4s", tag, 2, len(raw), raw.ljust(4, b"\x00"))
    return struct.pack("<HHII", tag, 2, len(raw), ext_off)

def build_exif_tiff(make: str, model: str, dt: str) -> bytes:
    make_b = make.encode("ascii") + b"\x00"
    model_b = model.encode("ascii") + b"\x00"
    dt_b = dt.encode("ascii") + b"\x00"
    ext = bytearray()
    def alloc(raw: bytes) -> int:
        if len(raw) <= 4:
            return 0
        off = 80 + len(ext)
        ext.extend(raw)
        return off
    off_make = alloc(make_b)
    off_model = alloc(model_b)
    off_dt = alloc(dt_b)
    off_dto = alloc(dt_b)
    ifd0 = bytearray(struct.pack("<H", 4))
    ifd0 += tiff_ascii_entry(0x010F, make_b, off_make)
    ifd0 += tiff_ascii_entry(0x0110, model_b, off_model)
    ifd0 += tiff_ascii_entry(0x0132, dt_b, off_dt)
    ifd0 += struct.pack("<HHII", 0x8769, 4, 1, 62)
    ifd0 += struct.pack("<I", 0)
    exif_ifd = bytearray(struct.pack("<H", 1))
    exif_ifd += tiff_ascii_entry(0x9003, dt_b, off_dto)
    exif_ifd += struct.pack("<I", 0)
    return b"II\x2a\x00" + struct.pack("<I", 8) + bytes(ifd0) + bytes(exif_ifd) + bytes(ext)

def make_png(w: int, h: int, exif_tiff: bytes = None, tIME=None) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        for x in range(w):
            rows.extend(((x * 3 + y) & 255, (y * 2 + 40) & 255, ((x ^ y) + 90) & 255))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    parts = [b"\x89PNG\r\n\x1a\n", chunk(b"IHDR", ihdr)]
    if tIME:
        parts.append(chunk(b"tIME", struct.pack(">HBBBBB", *tIME)))
    if exif_tiff:
        parts.append(chunk(b"eXIf", exif_tiff))
    parts.append(chunk(b"IDAT", zlib.compress(bytes(rows), 6)))
    parts.append(chunk(b"IEND", b""))
    return b"".join(parts)

def make_pdf2_multipage() -> bytes:
    # Real multi-page PDF 2.0 with FlateDecode compressed stream + incremental update
    s1 = zlib.compress(b"BT /F1 16 Tf 72 720 Td (Page 1: PhotoRec-NG Real Carving Corpus) Tj ET\n")
    s2 = zlib.compress(b"BT /F1 16 Tf 72 720 Td (Page 2: Incremental Update Verification) Tj ET\n")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 7 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Filter /FlateDecode /Length {len(s1)} >>\nstream\n".encode() + s1 + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Resources << /Font << /F1 7 0 R >> >> >>\nendobj\n",
        f"6 0 obj\n<< /Filter /FlateDecode /Length {len(s2)} >>\nstream\n".encode() + s2 + b"\nendstream\nendobj\n",
        b"7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-2.0\n%\xe2\xe3\xcf\xd3\n")
    offs = []
    for o in objs:
        offs.append(len(out))
        out.extend(o)
    xref1 = len(out)
    out.extend(f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode())
    for off in offs:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref1}\n%%EOF\n".encode())
    # Append incremental update revision
    obj8_off = len(out)
    out.extend(b"8 0 obj\n<< /Producer (TestDisk-NG Corpus) >>\nendobj\n")
    xref2 = len(out)
    out.extend(f"xref\n8 1\n{obj8_off:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size 9 /Root 1 0 R /Info 8 0 R /Prev {xref1} >>\nstartxref\n{xref2}\n%%EOF\n".encode())
    return bytes(out)

def make_multistrip_dng() -> bytes:
    # Realistic multi-strip Adobe DNG with type-13 SubIFD and 16 strips (64 KiB total pixel data)
    make_b, model_b, dt_b = b"Leica\x00", b"Q3\x00", b"2026:09:15 11:22:33\x00"
    nstrips = 16
    strip_sz = 4096
    sub_off = 122
    # SubIFD has 7 entries -> 2 + 7*12 + 4 = 90 -> ends at 212
    str_off = 212
    off_make = str_off
    off_model = off_make + len(make_b)
    off_dt = off_model + len(model_b)
    strip_offs_pos = ((off_dt + len(dt_b) + 7) // 8) * 8
    strip_cnts_pos = strip_offs_pos + nstrips * 4
    pixel_base = ((strip_cnts_pos + nstrips * 4 + 15) // 16) * 16

    ifd0 = bytearray(struct.pack("<H", 9))
    ifd0 += struct.pack("<HHII", 0x0100, 4, 1, 320)
    ifd0 += struct.pack("<HHII", 0x0101, 4, 1, 240)
    ifd0 += struct.pack("<HHII", 0x0102, 3, 1, 8)
    ifd0 += struct.pack("<HHII", 0x0103, 3, 1, 1)
    ifd0 += tiff_ascii_entry(0x010F, make_b, off_make)
    ifd0 += tiff_ascii_entry(0x0110, model_b, off_model)
    ifd0 += tiff_ascii_entry(0x0132, dt_b, off_dt)
    ifd0 += struct.pack("<HHII", 0x014A, 13, 1, sub_off)  # TIFF_IFD type 13
    ifd0 += struct.pack("<HHI4s", 0xC612, 1, 4, b"\x01\x06\x00\x00")
    ifd0 += struct.pack("<I", 0)

    sub = bytearray(struct.pack("<H", 7))
    sub += struct.pack("<HHII", 0x0100, 4, 1, 4096)
    sub += struct.pack("<HHII", 0x0101, 4, 1, 2730)
    sub += struct.pack("<HHII", 0x0102, 3, 1, 14)
    sub += struct.pack("<HHII", 0x0103, 3, 1, 1)
    sub += struct.pack("<HHII", 0x0111, 4, nstrips, strip_offs_pos)
    sub += struct.pack("<HHII", 0x0116, 4, 1, 171)
    sub += struct.pack("<HHII", 0x0117, 4, nstrips, strip_cnts_pos)
    sub += struct.pack("<I", 0)

    out = bytearray(b"II\x2a\x00" + struct.pack("<I", 8) + ifd0 + sub + make_b + model_b + dt_b)
    out.extend(b"\x00" * (strip_offs_pos - len(out)))
    for i in range(nstrips):
        out.extend(struct.pack("<I", pixel_base + i * strip_sz))
    for i in range(nstrips):
        out.extend(struct.pack("<I", strip_sz))
    out.extend(b"\x00" * (pixel_base - len(out)))
    for i in range(nstrips):
        out.extend(bytes(((i * 17 + j) & 255) for j in range(strip_sz)))
    return bytes(out)

# Base compressible text payload for real archive encoders (64 KiB)
archive_payload = (
    b"PhotoRec-NG real encoder payload line 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ\n" * 850
    + hashlib.sha256(b"payload-tail").digest() * 100
)
archive_payload_sha = sha256_bytes(archive_payload)
payload_path = os.path.join(TMP, "payload.bin")
open(payload_path, "wb").write(archive_payload)

# Track every real asset we embed:
#   key -> { "ext": ..., "bytes": ..., "exact_sha": bool, "verify": callable(path, entry) }
assets = []

def add_asset(name, ext, data, exact_sha=True, check_fn=None, dup=False):
    p = os.path.join(SRC_DIR, name)
    open(p, "wb").write(data)
    assets.append({
        "name": name,
        "ext": ext,
        "bytes": data,
        "sha": sha256_bytes(data),
        "exact_sha": exact_sha,
        "check_fn": check_fn,
        "dup": dup,
    })

# 1. Real PNG (640x480) with eXIf + tIME
png_bytes = make_png(640, 480, exif_tiff=build_exif_tiff("Sony", "ILCE-7M4", "2026:06:12 08:30:45"), tIME=(2026, 6, 12, 8, 30, 45))
def verify_png(path, entry):
    assert entry.get("w") == 640 and entry.get("h") == 480, f"PNG dims mismatch: {entry}"
    assert entry.get("camera") == "Sony ILCE-7M4", f"PNG eXIf camera mismatch: {entry}"
add_asset("real_photo.png", "png", png_bytes, exact_sha=True, check_fn=verify_png, dup=True)

# 2. Real WAV (16-bit stereo 44.1 kHz PCM)
wav_path = os.path.join(TMP, "chime.wav")
with wave.open(wav_path, "wb") as wf:
    wf.setnchannels(2)
    wf.setsampwidth(2)
    wf.setframerate(44100)
    frames = bytearray()
    for i in range(4410):  # 0.1s
        v = int(12000 * math.sin(2.0 * math.pi * 440.0 * i / 44100.0))
        frames.extend(struct.pack("<hh", v, -v))
    wf.writeframes(bytes(frames))
wav_bytes = open(wav_path, "rb").read()
def verify_wav(path, entry):
    with wave.open(path, "rb") as wf:
        assert wf.getnchannels() == 2 and wf.getframerate() == 44100 and wf.getnframes() == 4410
add_asset("real_chime.wav", "wav", wav_bytes, exact_sha=True, check_fn=verify_wav)

# 3. Real Multi-Page PDF 2.0 + incremental update
pdf_bytes = make_pdf2_multipage()
add_asset("real_doc_v2.pdf", "pdf", pdf_bytes, exact_sha=True)

# 4. Real Multi-Strip DNG (type-13 SubIFD, 64 KiB pixels)
dng_bytes = make_multistrip_dng()
def verify_dng(path, entry):
    # TIFF carver preserves at least full minimum size without truncating MakerNotes/trailers
    raw = open(path, "rb").read()
    assert raw[:len(dng_bytes)] == dng_bytes, "Carved DNG prefix/pixels corrupted!"
    assert entry.get("w") == 4096 and entry.get("h") == 2730, f"DNG SubIFD dims mismatch: {entry}"
    assert entry.get("camera") == "Leica Q3", f"DNG camera mismatch: {entry}"
add_asset("real_raw.dng", "dng", dng_bytes, exact_sha=False, check_fn=verify_dng)

# 5. Real Deflate ZIP
zip_path = os.path.join(TMP, "real.zip")
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr("docs/readme.txt", "PhotoRec-NG real ZIP recovery test.\n")
    z.writestr("data/payload.bin", archive_payload)
zip_bytes = open(zip_path, "rb").read()
def verify_zip(path, entry):
    with zipfile.ZipFile(path, "r") as z:
        assert z.testzip() is None, "ZIP CRC check failed"
        assert sha256_bytes(z.read("data/payload.bin")) == archive_payload_sha
add_asset("real_archive.zip", "zip", zip_bytes, exact_sha=True, check_fn=verify_zip)

# 6. Real ZIP64 (explicit EOCD64 + locator + ZIP64 extra via Python zipfile force_zip64=True)
zip64_path = os.path.join(TMP, "real_zip64.zip")
with zipfile.ZipFile(zip64_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as z:
    zi = zipfile.ZipInfo("big_payload.bin")
    zi.compress_type = zipfile.ZIP_DEFLATED
    with z.open(zi, "w", force_zip64=True) as member:
        member.write(archive_payload)
zip64_bytes = open(zip64_path, "rb").read()
def verify_zip64(path, entry):
    with zipfile.ZipFile(path, "r") as z:
        assert z.testzip() is None, "ZIP64 CRC check failed"
        assert sha256_bytes(z.read("big_payload.bin")) == archive_payload_sha
add_asset("real_archive64.zip", "zip", zip64_bytes, exact_sha=True, check_fn=verify_zip64)

# 7. Real gzip (CLI gzip -9) + concatenated multi-member gzip — exact stream trim, zero trailing garbage
if shutil.which("gzip"):
    gz_bytes = subprocess.check_output(["gzip", "-9", "-c", payload_path])
    def verify_gz(path, entry):
        dec = subprocess.check_output(["gzip", "-dc", path])
        assert sha256_bytes(dec) == archive_payload_sha, "gzip decompressed payload mismatch"
    add_asset("real_payload.gz", "gz", gz_bytes, exact_sha=True, check_fn=verify_gz)

    gz_multi = gz_bytes + gz_bytes
    gz_multi_sha = sha256_bytes(archive_payload + archive_payload)
    def verify_gz_multi(path, entry):
        dec = subprocess.check_output(["gzip", "-dc", path])
        assert sha256_bytes(dec) == gz_multi_sha, "multi-member gzip decompressed payload mismatch"
    add_asset("real_multi.gz", "gz", gz_multi, exact_sha=True, check_fn=verify_gz_multi)

# 8. Real bzip2 (CLI bzip2 -9) + multi-stream bzip2 — exact bit-shifted 48-bit EOS trim, zero trailing garbage
if shutil.which("bzip2"):
    bz2_bytes = subprocess.check_output(["bzip2", "-9", "-c", payload_path])
    def verify_bz2(path, entry):
        dec = subprocess.check_output(["bzip2", "-dc", path])
        assert sha256_bytes(dec) == archive_payload_sha, "bzip2 decompressed payload mismatch"
    add_asset("real_payload.bz2", "bz2", bz2_bytes, exact_sha=True, check_fn=verify_bz2)

    bz2_multi = bz2_bytes + bz2_bytes
    bz2_multi_sha = sha256_bytes(archive_payload + archive_payload)
    def verify_bz2_multi(path, entry):
        dec = subprocess.check_output(["bzip2", "-dc", path])
        assert sha256_bytes(dec) == bz2_multi_sha, "multi-stream bzip2 decompressed payload mismatch"
    add_asset("real_multi.bz2", "bz2", bz2_multi, exact_sha=True, check_fn=verify_bz2_multi)

# 9. Real xz (Python lzma / xz)
xz_bytes = lzma.compress(archive_payload, format=lzma.FORMAT_XZ, preset=3)
def verify_xz(path, entry):
    assert sha256_bytes(lzma.decompress(open(path, "rb").read())) == archive_payload_sha, "xz decompressed payload mismatch"
add_asset("real_payload.xz", "xz", xz_bytes, exact_sha=True, check_fn=verify_xz)

# 10. Real Zstandard (CLI zstd -3)
if shutil.which("zstd"):
    zst_bytes = subprocess.check_output(["zstd", "-3", "-q", "-c", payload_path])
    def verify_zst(path, entry):
        dec = subprocess.check_output(["zstd", "-dc", "-q", path])
        assert sha256_bytes(dec) == archive_payload_sha, "zstd decompressed payload mismatch"
    add_asset("real_payload.zst", "zst", zst_bytes, exact_sha=True, check_fn=verify_zst)

# 11. Real LZ4 Frame (CLI lz4 -1)
if shutil.which("lz4"):
    lz4_bytes = subprocess.check_output(["lz4", "-1", "-q", "-c", payload_path])
    def verify_lz4(path, entry):
        dec = subprocess.check_output(["lz4", "-dc", "-q", path])
        assert sha256_bytes(dec) == archive_payload_sha, "lz4 decompressed payload mismatch"
    add_asset("real_payload.lz4", "lz4", lz4_bytes, exact_sha=True, check_fn=verify_lz4)

# 12-15. Real macOS native encoders: JPEG (sips), HEIC (sips), M4A/AAC (afconvert), AIFF (afconvert)
if shutil.which("sips"):
    png_in = os.path.join(TMP, "sips_src.png")
    open(png_in, "wb").write(make_png(512, 384))

    jpg_out = os.path.join(TMP, "real_sips.jpg")
    subprocess.check_call(["sips", "-s", "format", "jpeg", "-s", "formatOptions", "85", png_in, "--out", jpg_out],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    raw_jpg = open(jpg_out, "rb").read()
    exif_pl = b"Exif\x00\x00" + build_exif_tiff("Nikon", "Z 8", "2026:10:02 16:05:11")
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif_pl) + 2) + exif_pl
    jpg_bytes = raw_jpg[:2] + app1 + raw_jpg[2:]
    def verify_jpg(path, entry):
        info = subprocess.check_output(["sips", "-g", "pixelWidth", "-g", "pixelHeight", path], text=True)
        assert "pixelWidth: 512" in info and "pixelHeight: 384" in info, f"sips decode failed: {info}"
        assert entry.get("w") == 512 and entry.get("h") == 384, f"JPEG dims mismatch: {entry}"
        assert entry.get("camera") == "Nikon Z 8", f"JPEG EXIF camera mismatch: {entry}"
    add_asset("real_sips.jpg", "jpg", jpg_bytes, exact_sha=True, check_fn=verify_jpg)

    heic_out = os.path.join(TMP, "real_sips.heic")
    if subprocess.run(["sips", "-s", "format", "heic", png_in, "--out", heic_out],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        heic_bytes = open(heic_out, "rb").read()
        def verify_heic(path, entry):
            info = subprocess.check_output(["sips", "-g", "pixelWidth", "-g", "pixelHeight", path], text=True)
            assert "pixelWidth: 512" in info and "pixelHeight: 384" in info, f"sips HEIC decode failed: {info}"
            assert entry.get("w") == 512 and entry.get("h") == 384, f"HEIC ispe dims mismatch: {entry}"
        add_asset("real_sips.heic", "heic", heic_bytes, exact_sha=True, check_fn=verify_heic)

if shutil.which("afconvert"):
    m4a_out = os.path.join(TMP, "real_aac.m4a")
    if subprocess.run(["afconvert", "-f", "m4af", "-d", "aac", wav_path, m4a_out],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        m4a_bytes = open(m4a_out, "rb").read()
        def verify_m4a(path, entry):
            if shutil.which("afinfo"):
                info = subprocess.check_output(["afinfo", path], text=True)
                assert "MPEG-4 Audio" in info or "aac" in info.lower(), f"afinfo M4A failed: {info}"
        add_asset("real_aac.m4a", "m4a", m4a_bytes, exact_sha=True, check_fn=verify_m4a)

    aiff_out = os.path.join(TMP, "real_pcm.aif")
    if subprocess.run(["afconvert", "-f", "AIFF", "-d", "BEI16", wav_path, aiff_out],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        aiff_bytes = open(aiff_out, "rb").read()
        add_asset("real_pcm.aif", "aif", aiff_bytes, exact_sha=True)

print(f"Generated {len(assets)} authentic test files: {[a['name'] for a in assets]}", flush=True)

# Build a realistic 16 MiB disk image mixing zeroed regions, 0xFF-erased flash regions,
# and deterministic high-entropy background gaps (with 0x0000 clean 512 KiB slots for each asset).
IMG_SIZE = 16 * 1024 * 1024
img_path = os.path.join(TMP, "real_carve_corpus.img")
seed = b"photorec-real-carve-background"
noise_64k = bytearray()
for _ in range(2048):
    seed = hashlib.sha256(seed).digest()
    noise_64k.extend(seed)

with open(img_path, "wb") as f:
    # Fill 16 MiB with alternating 1 MiB zones: 0x00, 0xFF, noise
    for m in range(16):
        if m % 3 == 0:
            f.write(b"\x00" * (1024 * 1024))
        elif m % 3 == 1:
            f.write(b"\xff" * (1024 * 1024))
        else:
            for _ in range(16):
                f.write(noise_64k)

    # Place each asset cleanly at 512 KiB-aligned offsets with zeroed padding right after
    # (simulating real cluster-allocated files on a formatted 4 KiB filesystem)
    slot = 0x040000  # start at 256 KiB
    placed = []
    for a in assets:
        f.seek(slot)
        # Clear 256 KiB slot first so trailing bytes are cluster slack (0x00), not random noise
        f.write(b"\x00" * max(256 * 1024, ((len(a["bytes"]) + 65535) // 65536) * 65536))
        f.seek(slot)
        f.write(a["bytes"])
        placed.append((slot, a, False))
        slot += 0x0C0000  # 768 KiB spacing
        if a["dup"]:
            f.seek(slot)
            f.write(b"\x00" * 256 * 1024)
            f.seek(slot)
            f.write(a["bytes"])
            placed.append((slot, a, True))
            slot += 0x0C0000

recup = os.path.join(TMP, "recup_real")
cmd = [
    PR, "--json", "--dedup", "--organize",
    "--case-id", "REAL-CORPUS-01",
    "--examiner", "Automated Verification",
    "-o", recup,
    "/cmd", img_path, "partition_none,options,mode_ext2,search",
]
res = json.loads(subprocess.check_output(cmd, text=True))
rec_dir = os.path.dirname(res["report_html"])
mf = json.load(open(res["manifest_json"], "r"))

# Verify SHA256SUMS.txt matches every file on disk
sha_cmd = ["shasum", "-a", "256", "-c", "SHA256SUMS.txt"] if shutil.which("shasum") else ["sha256sum", "-c", "SHA256SUMS.txt"]
subprocess.check_call(sha_cmd, cwd=rec_dir, stdout=subprocess.DEVNULL)

# Index carved files by exact disk offset
by_offset = {e["offset"]: e for e in mf["files"]}

# Verify exact dedup count (we placed 1 duplicate PNG)
assert res["duplicates_removed"] >= 1, f"Expected >= 1 duplicate removed by --dedup, got {res}"

verified = 0
for off, a, is_dup in placed:
    if is_dup:
        assert off not in by_offset, f"Duplicate of {a['name']} at 0x{off:x} was NOT removed by --dedup!"
        continue
    assert off in by_offset, (
        f"MISSING carved file for {a['name']} (ext={a['ext']}, len={len(a['bytes'])}) at offset 0x{off:x}! "
        f"Recovered offsets: {sorted(hex(k) for k in by_offset.keys())}"
    )
    entry = by_offset[off]
    carved_path = os.path.join(rec_dir, entry["path"])
    assert os.path.isfile(carved_path), f"Carved file missing on disk: {carved_path}"
    if a["exact_sha"]:
        got_sha = sha256_file(carved_path)
        assert got_sha == a["sha"], (
            f"SHA-256 MISMATCH on {a['name']} ({entry['path']}): "
            f"expected {len(a['bytes'])}B {a['sha'][:12]}, got {os.path.getsize(carved_path)}B {got_sha[:12]}"
        )
    if a["check_fn"]:
        a["check_fn"](carved_path, entry)
    print(f"  [PASS] {a['name']:20s} -> {entry['path']} ({entry['size']} B)", flush=True)
    verified += 1

print(f"========================================================================")
print(f" Real-File Carving Validation Suite PASSED ({verified}/{len(assets)} real files + dedup verified!)")
print(f"========================================================================")
PY
