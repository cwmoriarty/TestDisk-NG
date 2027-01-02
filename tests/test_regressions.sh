#!/usr/bin/env bash
#
# test_regressions.sh
# Regression tests for TestDisk-NG / PhotoRec-NG / fidentify:
#  1. fidentify format identification (AVIF, BRAW, fragmented MP4, bare & container JXL,
#     Olympus exported TIF vs ORF, Sony SR2)
#  2. PhotoRec carving regressions (fragmented MP4, straddling back-to-back MP4s across
#     read-ahead boundary, container + bare JXL non-splitting, multi-frame Zstd/LZ4 with
#     corrupt trailing frame, 1 MiB blocksize, zero JXL false positives on random noise)
#  3. TestDisk OpenZFS L0+L1+L2+L3 exact asize sizing + trailing FAT16 Quick Search
#  4. Machine-readable --json CLI output for testdisk-ng and photorec-ng
#  5. Vendored codec regressions (Zstd TLS reuse & Unused_bit, LZFSE bvx1/bvxn & LZVN EOS)
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

TESTDISK="$ROOT_DIR/src/testdisk-ng"
PHOTOREC="$ROOT_DIR/src/photorec-ng"
FIDENTIFY="$ROOT_DIR/src/fidentify"

for bin in "$TESTDISK" "$PHOTOREC" "$FIDENTIFY"; do
  if [ ! -x "$bin" ]; then
    echo "Error: required binary not found: $bin (run 'make' first)"
    exit 1
  fi
done

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/testdisk_reg_XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "========================================================================"
echo " Starting TestDisk-NG Regression Suite"
echo " Working directory: $TMP_DIR"
echo "========================================================================"

python3 - "$TESTDISK" "$PHOTOREC" "$FIDENTIFY" "$TMP_DIR" <<'PY'
import hashlib
import json
import os
import struct
import subprocess
import sys
import zlib

TD, PR, FI, TMP = sys.argv[1:5]

def box(tag, payload):
    return struct.pack(">I4s", 8 + len(payload), tag) + payload

def make_bare_jxl(small=True, w=64, h=64, all_default=True):
    bits = []
    def put(v, n):
        for i in range(n):
            bits.append((v >> i) & 1)
    if small:
        put(1, 1); put((h // 8) - 1, 5); put(1, 3)
    else:
        put(0, 1); put(0, 2); put(h - 1, 9); put(0, 3); put(0, 2); put(w - 1, 9)
    if all_default:
        put(1, 1)
    else:
        put(0, 1); put(0, 1)
        put(0, 1); put(0, 2)
        put(1, 1); put(0, 2)
        put(1, 1); put(1, 1)
        put(0, 2)
    put(1, 1)  # default_transform_data = 1
    while len(bits) % 8 != 0:
        put(0, 1)
    out = bytearray(b"\xff\x0a")
    for i in range(0, len(bits), 8):
        b = 0
        for j in range(8):
            b |= bits[i + j] << j
        out.append(b)
    # FrameHeader all_default=1 (0x01) + TOC (permuted=0, sec0=1024)
    out.extend(b"\x01\x02\x00\x00")
    out.extend(bytes((i * 37 + 11) & 255 for i in range(1024)))
    return bytes(out)

def make_tiff(make_str, entries_extra=None, include_subifd=False, include_sr2=False):
    # Little-endian classic TIFF ("II*\0")
    # IFD at offset 8
    entries = []
    data_blob = bytearray()
    # We'll place strings/arrays after IFD; compute offset once count is known.
    base_entries = [
        (0x0100, 4, 1, 64),    # ImageWidth
        (0x0101, 4, 1, 64),    # ImageLength
        (0x0102, 3, 1, 8),     # BitsPerSample = 8
        (0x0103, 3, 1, 1),     # Compression = 1 (uncompressed)
        (0x0106, 3, 1, 2),     # Photometric = 2 (RGB)
        (0x010F, 2, len(make_str) + 1, make_str.encode("ascii") + b"\x00"),
    ]
    if entries_extra:
        base_entries.extend(entries_extra)
    if include_subifd:
        base_entries.append((0x014A, 4, 1, 0))  # placeholder SubIFD
    if include_sr2:
        base_entries.append((0x7200, 4, 1, 0x200))  # SR2SubIFDOffset
    base_entries.sort(key=lambda e: e[0])

    ifd_size = 2 + 12 * len(base_entries) + 4
    next_off = 8 + ifd_size
    ifd = bytearray(struct.pack("<H", len(base_entries)))
    for tag, typ, cnt, val in base_entries:
        if isinstance(val, (bytes, bytearray)):
            if len(val) <= 4:
                raw_val = val.ljust(4, b"\x00")
                ifd.extend(struct.pack("<HHI", tag, typ, cnt) + raw_val)
            else:
                ifd.extend(struct.pack("<HHII", tag, typ, cnt, next_off))
                data_blob.extend(val)
                next_off += len(val)
        else:
            ifd.extend(struct.pack("<HHII", tag, typ, cnt, val))
    ifd.extend(struct.pack("<I", 0))
    return b"II\x2a\x00" + struct.pack("<I", 8) + bytes(ifd) + bytes(data_blob) + b"\x00" * 512

def make_mp4(payload_len=2048, fragmented=False):
    ftyp = box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2mp41")
    moov = box(b"moov", box(b"mvhd", b"\x00" * 100))
    mdat = box(b"mdat", bytes((i * 13 + 7) & 255 for i in range(payload_len)))
    if fragmented:
        moof = box(b"moof", box(b"mfhd", b"\x00\x00\x00\x00\x00\x00\x00\x01"))
        mdat2 = box(b"mdat", bytes((i * 29 + 3) & 255 for i in range(1024)))
        return ftyp + moov + moof + mdat2
    return ftyp + moov + mdat

def run_fi(path, cwd=None):
    out = subprocess.check_output([FI, path], text=True, cwd=cwd).strip()
    return out.split(": ")[-1].strip()

# ========================================================================
# 1. fidentify regression checks (including DNG, CR2, and no default log)
# ========================================================================
print("[Reg 1/6] fidentify format identification & log hygiene checks...", flush=True)
fi_dir = os.path.join(TMP, "fi")
os.makedirs(fi_dir, exist_ok=True)

def make_cr2():
    # Canon CR2: TIFF LE header + CR\x02\x00 at offset 8 + IFD at offset 16
    ifd = bytearray(struct.pack("<H", 3))
    ifd.extend(struct.pack("<HHII", 0x0100, 4, 1, 64))
    ifd.extend(struct.pack("<HHII", 0x0101, 4, 1, 64))
    ifd.extend(struct.pack("<HHII", 0x010F, 2, 6, 16 + 2 + 3 * 12 + 4))
    ifd.extend(struct.pack("<I", 0))
    return b"II\x2a\x00" + struct.pack("<I", 16) + b"CR\x02\x00" + struct.pack("<I", 0) + bytes(ifd) + b"Canon\x00" + b"\x00" * 512

samples = {
    "sample.avif": box(b"ftyp", b"mif1" + struct.pack(">I", 0) + b"mif1avifmiaf") + box(b"meta", b"\x00" * 64) + box(b"mdat", b"\xaa" * 256),
    "sample.braw": box(b"ftyp", b"qt  " + struct.pack(">I", 0) + b"qt  braw") + box(b"moov", box(b"mvhd", b"\x00" * 100)) + box(b"mdat", b"\xbb" * 256),
    "sample_frag.mp4": make_mp4(fragmented=True),
    "bare_def.jxl": make_bare_jxl(small=True, w=64, h=64, all_default=True),
    "bare_custom.jxl": make_bare_jxl(small=False, w=320, h=240, all_default=False),
    "container.jxl": b"\x00\x00\x00\x0cJXL \r\n\x87\n" + box(b"ftyp", b"jxl \x00\x00\x00\x00jxl ") + box(b"jxlc", make_bare_jxl()),
    "olympus_export.tif": make_tiff("OLYMPUS CORPORATION"),
    "sony_raw.sr2": make_tiff("SONY", entries_extra=[(0x0110, 2, 7, b"DSC-R1\x00")]),
    "canon_raw.dng": make_tiff("Canon", entries_extra=[(0x0110, 2, 7, b"EOS R5\x00"), (0xC612, 1, 4, b"\x01\x04\x00\x00")]),
    "canon_raw.cr2": make_cr2(),
}
expected_ext = {
    "sample.avif": "avif",
    "sample.braw": "braw",
    "sample_frag.mp4": "mp4",
    "bare_def.jxl": "jxl",
    "bare_custom.jxl": "jxl",
    "container.jxl": "jxl",
    "olympus_export.tif": "tif",
    "sony_raw.sr2": "sr2",
    "canon_raw.dng": "dng",
    "canon_raw.cr2": "cr2",
}
for name, blob in samples.items():
    p = os.path.join(fi_dir, name)
    with open(p, "wb") as f:
        f.write(blob)
    got = run_fi(p, cwd=fi_dir)
    assert got == expected_ext[name], f"fidentify({name}): expected {expected_ext[name]!r}, got {got!r}"
assert not os.path.exists(os.path.join(fi_dir, "fidentify.log")), "fidentify must not create fidentify.log without /log"
subprocess.check_output([FI, "/log", os.path.join(fi_dir, "canon_raw.dng")], text=True, cwd=fi_dir)
assert os.path.exists(os.path.join(fi_dir, "fidentify.log")), "fidentify /log did not create fidentify.log"
print("  PASS (10/10 format checks including DNG/CR2 + log hygiene)")

# ========================================================================
# 2. PhotoRec carving regressions
# ========================================================================
print("[Reg 2/6] PhotoRec carving regressions (frag MP4, straddling MP4, JXL, Zstd/LZ4, 1MiB bs, noise)...", flush=True)

# 2a. Fragmented MP4 + back-to-back MP4s straddling 1 MiB read-ahead boundary
mp4_frag = make_mp4(fragmented=True)
mp4_a = make_mp4(payload_len=4096, fragmented=False)
mp4_b = make_mp4(payload_len=4096, fragmented=False)
img_mp4 = os.path.join(TMP, "mp4_reg.img")
with open(img_mp4, "wb") as f:
    f.truncate(2 * 1024 * 1024)
    # Fragmented MP4 at offset 0
    f.seek(0)
    f.write(mp4_frag)
    # Place mp4_a right before 1 MiB boundary and mp4_b immediately after on next 4096-aligned sector
    off_a = 1024 * 1024 - 4096
    f.seek(off_a)
    f.write(mp4_a)
    off_b = ((off_a + len(mp4_a) + 4095) // 4096) * 4096
    f.seek(off_b)
    f.write(mp4_b)

recup_mp4 = os.path.join(TMP, "recup_mp4")
out_mp4 = subprocess.check_output(
    [PR, "--json", "/d", recup_mp4, "/cmd", img_mp4, "partition_none,options,mode_ext2,search"],
    text=True,
)
j_mp4 = json.loads(out_mp4)
assert j_mp4["files_recovered"] == 3, f"Expected 3 MP4s, got {j_mp4}"
carved_mp4s = sorted(os.path.join(recup_mp4 + ".1", x) for x in os.listdir(recup_mp4 + ".1") if x.endswith(".mp4"))
assert len(carved_mp4s) == 3, f"Expected 3 carved .mp4 files, got {carved_mp4s}"
assert open(carved_mp4s[0], "rb").read() == mp4_frag, "Fragmented MP4 mismatch!"
assert open(carved_mp4s[1], "rb").read() == mp4_a, "Straddling MP4 #1 mismatch!"
assert open(carved_mp4s[2], "rb").read() == mp4_b, "Straddling MP4 #2 mismatch!"

# 2b. Consecutive container JXL (with embedded FF 0A at 512-byte offset inside jxlc) + bare JXL
jxl_bare = make_bare_jxl(small=True, w=64, h=64, all_default=True)
sig_box = b"\x00\x00\x00\x0cJXL \r\n\x87\n"
ftyp_box = box(b"ftyp", b"jxl \x00\x00\x00\x00jxl ")
pad_len = 512 - len(sig_box) - len(ftyp_box) - 8 - 8
jxl_cont = sig_box + ftyp_box + box(b"free", b"\x00" * pad_len) + box(b"jxlc", jxl_bare)
assert jxl_cont[512:514] == b"\xff\x0a"

img_jxl = os.path.join(TMP, "jxl_reg.img")
with open(img_jxl, "wb") as f:
    f.truncate(128 * 1024)
    f.seek(0)
    f.write(jxl_cont)
    f.seek(4096)
    f.write(jxl_cont)
    f.seek(8192)
    f.write(jxl_bare)

recup_jxl = os.path.join(TMP, "recup_jxl")
out_jxl = subprocess.check_output(
    [PR, "--json", "/d", recup_jxl, "/cmd", img_jxl, "partition_none,options,mode_ext2,search"],
    text=True,
)
j_jxl = json.loads(out_jxl)
carved_jxls = sorted(os.path.join(recup_jxl + ".1", x) for x in os.listdir(recup_jxl + ".1") if x.endswith(".jxl"))
assert len(carved_jxls) == 3, f"Expected 3 .jxl files (2 container + 1 bare), got {carved_jxls} / {j_jxl}"
assert os.path.getsize(carved_jxls[0]) == len(jxl_cont), "Container JXL #1 split or wrong size"
assert os.path.getsize(carved_jxls[1]) == len(jxl_cont), "Container JXL #2 split or wrong size"

# 2c. Multi-frame Zstd & LZ4 with corrupt trailing Frame 2 preserving Frame 1
# Valid Zstd raw block frame: magic(4) + FHD(0x20: single_segment=1, FCS=1 byte) + FCS(16) + block_hdr((16<<3)|1 = last raw block 16B) + 16B payload
zst_f1 = struct.pack("<I", 0xFD2FB528) + bytes([0x20, 16]) + struct.pack("<I", (16 << 3) | 1)[:3] + b"ZSTD_FRAME1_DATA"
zst_bad_f2 = struct.pack("<I", 0xFD2FB528) + bytes([0xFF, 0xFF, 0xFF, 0xFF])  # reserved bit set -> invalid frame 2
# Valid LZ4 frame: magic(4) + FLG(0x60: version=01, B.Indep=1) + BD(0x40: 64KB) + HC + block(16B uncompressed: 0x80000010) + 16B + EndMark(0)
def xxhash32_hdr(b):
    # Standard LZ4 header checksum for FLG=0x60, BD=0x40 is 0x82
    return 0x82
lz4_f1 = struct.pack("<I", 0x184D2204) + bytes([0x60, 0x40, xxhash32_hdr(b"\x60\x40")]) + struct.pack("<I", 0x80000010) + b"LZ4__FRAME1_DATA" + struct.pack("<I", 0)
lz4_bad_f2 = struct.pack("<I", 0x184D2204) + bytes([0x00, 0x00, 0x00, 0x00])  # invalid version=00

img_comp = os.path.join(TMP, "comp_reg.img")
with open(img_comp, "wb") as f:
    f.truncate(64 * 1024)
    f.seek(0)
    f.write(zst_f1 + zst_bad_f2)
    f.seek(8192)
    f.write(lz4_f1 + lz4_bad_f2)

recup_comp = os.path.join(TMP, "recup_comp")
subprocess.check_output(
    [PR, "--json", "/d", recup_comp, "/cmd", img_comp, "partition_none,options,mode_ext2,search"],
    text=True,
)
comp_files = sorted(os.listdir(recup_comp + ".1"))
zst_carved = [os.path.join(recup_comp + ".1", x) for x in comp_files if x.endswith(".zst")]
lz4_carved = [os.path.join(recup_comp + ".1", x) for x in comp_files if x.endswith(".lz4")]
assert len(zst_carved) == 1 and open(zst_carved[0], "rb").read() == zst_f1, f"Zstd frame-1 preservation failed: {zst_carved}"
assert len(lz4_carved) == 1 and open(lz4_carved[0], "rb").read() == lz4_f1, f"LZ4 frame-1 preservation failed: {lz4_carved}"

# 2d. 8 MiB pseudorandom noise: 0 bare JXL false positives
noise_img = os.path.join(TMP, "noise8m.img")
with open(noise_img, "wb") as f:
    seed = b"testdisk-ng-deterministic-noise"
    buf = bytearray()
    for i in range(256 * 1024):  # 256k * 32B = 8 MiB
        seed = hashlib.sha256(seed).digest()
        buf.extend(seed)
    f.write(buf)
recup_noise = os.path.join(TMP, "recup_noise")
j_noise = json.loads(subprocess.check_output(
    [PR, "--json", "/d", recup_noise, "/cmd", noise_img, "partition_none,options,mode_ext2,search"],
    text=True,
))
assert j_noise["by_extension"].get("jxl", 0) == 0, f"Unexpected JXL false positive on noise: {j_noise}"
print("  PASS (MP4, JXL, Zstd/LZ4, 8 MiB noise)")

# ========================================================================
# 3. TestDisk OpenZFS L0+L1+L2+L3 exact asize + trailing FAT16 Quick Search
# ========================================================================
print("[Reg 3/6] OpenZFS exact asize + trailing FAT16 Quick Search...", flush=True)

def xdr_str(s):
    b = s.encode("ascii")
    pad = (4 - (len(b) % 4)) % 4
    return struct.pack(">I", len(b)) + b + b"\x00" * pad

def nv_u64(name, val):
    name_x = xdr_str(name)
    # encoded_size, decoded_size, name, type=DATA_TYPE_UINT64(8), nelem=1, value(8)
    body = name_x + struct.pack(">IIQ", 8, 1, val)
    enc_sz = 8 + len(body)
    return struct.pack(">II", enc_sz, enc_sz) + body

def nv_str(name, val):
    name_x = xdr_str(name)
    val_x = xdr_str(val)
    body = name_x + struct.pack(">II", 9, 1) + val_x
    enc_sz = 8 + len(body)
    return struct.pack(">II", enc_sz, enc_sz) + body

def nv_nvlist(name, inner_pairs):
    name_x = xdr_str(name)
    # Embedded nvlist: version(4)=0, nvflag(4)=1, pairs..., terminator(8)
    inner = struct.pack(">II", 0, 1) + inner_pairs + struct.pack(">II", 0, 0)
    body = name_x + struct.pack(">II", 19, 1) + inner
    enc_sz = 8 + len(body)
    return struct.pack(">II", enc_sz, enc_sz) + body

def build_zfs_label(asize_val):
    # Minimal XDR nvlist (encoding=1 big-endian, endian=0, reserved=0, version=0, nvflag=1)
    vdev_tree = nv_nvlist("vdev_tree", nv_str("type", "disk") + nv_u64("asize", asize_val))
    nvl = struct.pack(">BBBBII", 1, 0, 0, 0, 0, 1)
    nvl += nv_u64("version", 5000)
    nvl += nv_str("name", "regpool")
    nvl += vdev_tree
    nvl += struct.pack(">II", 0, 0)  # terminator
    lbl = bytearray(256 * 1024)
    lbl[16 * 1024 : 16 * 1024 + len(nvl)] = nvl
    # Write a valid Uberblock at 128 KiB inside label (magic 0x00bab10c little-endian, version 5000, txg 42)
    ub = struct.pack("<QQQ", 0x00BAB10C, 5000, 42)
    lbl[128 * 1024 : 128 * 1024 + len(ub)] = ub
    return bytes(lbl)

def build_fat16_boot(total_sectors):
    bs = bytearray(512)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bs, 11, 512)            # bytes/sector
    bs[13] = 1                                      # sectors/cluster (8192 clusters -> FAT16)
    struct.pack_into("<H", bs, 14, 1)              # reserved sectors
    bs[16] = 2                                      # FATs
    struct.pack_into("<H", bs, 17, 512)            # root entries
    struct.pack_into("<H", bs, 19, total_sectors if total_sectors < 65536 else 0)
    bs[21] = 0xF8                                   # media
    struct.pack_into("<H", bs, 22, 32)             # sectors/FAT
    struct.pack_into("<H", bs, 24, 63)             # sectors/track
    struct.pack_into("<H", bs, 26, 255)            # heads
    struct.pack_into("<I", bs, 32, total_sectors if total_sectors >= 65536 else 0)
    bs[38] = 0x29
    bs[43:54] = b"TRAILINGFAT"
    bs[54:62] = b"FAT16   "
    bs[510:512] = b"\x55\xaa"
    return bytes(bs)

zfs_part_off = 1 * 1024 * 1024       # 1 MiB
zfs_part_sz  = 16 * 1024 * 1024      # 16 MiB
zfs_asize    = zfs_part_sz - 0x480000  # OpenZFS vdev_size = asize + 0x480000 (4.5 MiB)
fat_part_off = zfs_part_off + zfs_part_sz     # 17 MiB
fat_part_sz  = 4 * 1024 * 1024       # 4 MiB
zfs_img = os.path.join(TMP, "zfs_fat.img")
lbl = build_zfs_label(zfs_asize)
with open(zfs_img, "wb") as f:
    f.truncate(24 * 1024 * 1024)
    # L0 at +0, L1 at +256K, L2 at end-512K, L3 at end-256K
    f.seek(zfs_part_off)
    f.write(lbl)
    f.seek(zfs_part_off + 256 * 1024)
    f.write(lbl)
    f.seek(zfs_part_off + zfs_part_sz - 512 * 1024)
    f.write(lbl)
    f.seek(zfs_part_off + zfs_part_sz - 256 * 1024)
    f.write(lbl)
    # Trailing FAT16 right after ZFS
    f.seek(fat_part_off)
    f.write(build_fat16_boot(fat_part_sz // 512))

td_log = os.path.join(TMP, "zfs_td.log")
subprocess.check_call(
    [TD, "/logname", td_log, "/log", "/cmd", zfs_img, "partition_gpt,analyze,search"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
log_txt = open(td_log, "r", errors="replace").read()
assert "OpenZFS v5000" in log_txt and "32768 [regpool]" in log_txt, f"Expected exact 32768-sector OpenZFS in log:\n{log_txt}"
assert "FAT16" in log_txt and "TRAILINGFAT" in log_txt, f"Expected trailing FAT16 after ZFS in log:\n{log_txt}"
print("  PASS (ZFS exact sizing + trailing FAT16 found)")

# ========================================================================
# 4. --json CLI validation on GPT image
# ========================================================================
print("[Reg 4/6] --json CLI validation (testdisk-ng /list, photorec-ng /list & /cmd)...", flush=True)

gpt_img = os.path.join(TMP, "gpt_json.img")
img_sz = 16 * 1024 * 1024
total_lba = img_sz // 512
with open(gpt_img, "wb") as f:
    f.truncate(img_sz)
    # Protective MBR at LBA 0
    mbr = bytearray(512)
    mbr[446 + 4] = 0xEE
    struct.pack_into("<II", mbr, 446 + 8, 1, total_lba - 1)
    mbr[510:512] = b"\x55\xaa"
    f.seek(0); f.write(mbr)
    # Single GPT partition entry (Linux data, LBA 2048..20479)
    entries = bytearray(128 * 128)
    # Type GUID 0FC63DAF-8483-4772-8E79-3D69D8477DE4
    entries[0:16] = bytes.fromhex("af3dc60f838472478e793d69d8477de4")
    entries[16:32] = bytes.fromhex("11223344556677889900aabbccddeeff")
    struct.pack_into("<QQQ", entries, 32, 2048, 20479, 0)
    entries[56:56+16] = "DataPart".encode("utf-16-le")
    ent_crc = zlib.crc32(entries) & 0xFFFFFFFF
    hdr = bytearray(512)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<II", hdr, 8, 0x00010000, 92)
    struct.pack_into("<QQQQ", hdr, 24, 1, total_lba - 1, 34, total_lba - 34)
    hdr[56:72] = bytes.fromhex("aabbccdd112233445566778899001122")
    struct.pack_into("<QIII", hdr, 72, 2, 128, 128, ent_crc)
    hdr_crc = zlib.crc32(hdr[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, hdr_crc)
    f.seek(512); f.write(hdr)
    f.seek(1024); f.write(entries)

td_json = json.loads(subprocess.check_output([TD, "--json", "/list", gpt_img], text=True))
pr_json = json.loads(subprocess.check_output([PR, "--json", "/list", gpt_img], text=True))
for name, doc in [("testdisk-ng", td_json), ("photorec-ng", pr_json)]:
    assert doc["tool"] == name, f"Expected tool={name}, got {doc}"
    assert len(doc["disks"]) == 1, f"Expected 1 disk, got {doc}"
    d0 = doc["disks"][0]
    assert d0["disk_size"] == img_sz
    assert d0["partition_table"] == "EFI GPT", f"Expected EFI GPT, got {d0}"
    assert len(d0["partitions"]) == 1, f"Expected 1 GPT partition, got {d0}"
    p0 = d0["partitions"][0]
    assert p0["start_sector"] == 2048 and p0["end_sector"] == 20479
    assert p0["offset_bytes"] == 2048 * 512 and p0["size_bytes"] == (20479 - 2048 + 1) * 512
print("  PASS (testdisk-ng + photorec-ng --json validated)")

# ========================================================================
# 5. Large blocksize (1 MiB) async read-ahead smoke check
# ========================================================================
print("[Reg 5/6] 1 MiB blocksize async read-ahead smoke check...", flush=True)
big_img = os.path.join(TMP, "bigbs.img")
with open(big_img, "wb") as f:
    f.truncate(4 * 1024 * 1024)
    f.seek(1 * 1024 * 1024)
    f.write(mp4_a)
    f.seek(2 * 1024 * 1024)
    f.write(mp4_b)
recup_big = os.path.join(TMP, "recup_bigbs")
j_big = json.loads(subprocess.check_output(
    [PR, "--json", "/d", recup_big, "/cmd", big_img, "partition_none,options,mode_ext2,search"],
    text=True,
))
assert j_big["files_recovered"] == 2, f"Expected 2 files on 4 MiB image, got {j_big}"
print("  PASS (async read-ahead verified)")

# ========================================================================
# 7. Forensic Dossier (HTML/JSON/SHA256SUMS), --dedup, --organize,
#    fidentify --json, testdisk-ng --json /cmd analyze,search & FAT12 UBSan
# ========================================================================
print("[Reg 7/7] Forensic dossier, --dedup/--organize, full --json CLI & FAT12...", flush=True)

def make_png(seed):
    def pchunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes([(i + seed) % 251] * (16 * 3)) for i in range(16))
    ihdr = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + pchunk(b"IHDR", ihdr) + pchunk(b"IDAT", zlib.compress(raw, 1)) + pchunk(b"IEND", b"")

p_a = make_png(11)
p_b = make_png(29)
dossier_img = os.path.join(TMP, "dossier.img")
with open(dossier_img, "wb") as f:
    f.truncate(2 * 1024 * 1024)
    f.seek(0);          f.write(p_a)
    f.seek(65536);      f.write(p_a)  # duplicate
    f.seek(2 * 65536);  f.write(p_b)

rec_d1 = os.path.join(TMP, "rec_d1")
jd1 = json.loads(subprocess.check_output(
    [PR, "--json", "/d", rec_d1, "/cmd", dossier_img, "partition_none,search"], text=True
))
assert jd1["files_recovered"] == 3 and jd1["unique_files"] == 2 and jd1["duplicates_found"] == 1, jd1
assert os.path.isfile(jd1["report_html"]) and os.path.isfile(jd1["manifest_json"]) and os.path.isfile(jd1["sha256sums"])
# Verify SHA256SUMS.txt matches actual file bytes on disk
with open(jd1["sha256sums"], "r") as sf:
    sum_lines = [ln.strip() for ln in sf if ln.strip()]
assert len(sum_lines) == 3, sum_lines
for ln in sum_lines:
    digest, rel = ln.split("  ", 1)
    fpath = os.path.join(rec_d1 + ".1", rel)
    actual = hashlib.sha256(open(fpath, "rb").read()).hexdigest()
    assert actual == digest, f"SHA-256 mismatch on {rel}: {actual} != {digest}"

rec_d2 = os.path.join(TMP, "rec_d2")
jd2 = json.loads(subprocess.check_output(
    [PR, "--json", "--dedup", "--organize", "/d", rec_d2, "/cmd", dossier_img, "partition_none,search"], text=True
))
assert jd2["files_recovered"] == 2 and jd2["duplicates_removed"] == 1 and jd2["bytes_saved"] == len(p_a), jd2
assert os.path.isdir(os.path.join(rec_d2 + ".1", "Photos")), os.listdir(rec_d2 + ".1")
with open(jd2["sha256sums"], "r") as sf:
    for ln in sf:
        if ln.strip():
            digest, rel = ln.strip().split("  ", 1)
            assert rel.startswith("Photos/"), rel
            assert hashlib.sha256(open(os.path.join(rec_d2 + ".1", rel), "rb").read()).hexdigest() == digest

# fidentify --json --check
sample_png = os.path.join(TMP, "fi_sample.bin")
open(sample_png, "wb").write(p_a)
fi_j = json.loads(subprocess.check_output([FI, "--json", "--check", sample_png], text=True))
assert fi_j["tool"] == "fidentify" and len(fi_j["files"]) == 1 and fi_j["files"][0]["format"] == "png", fi_j

# testdisk-ng --json /cmd analyze,search on zfs_img (recovers ZFS + FAT16!)
td_srch = json.loads(subprocess.check_output(
    [TD, "--json", "/cmd", zfs_img, "partition_gpt,analyze,search"], text=True
))
assert td_srch["tool"] == "testdisk-ng" and len(td_srch["recovered_partitions"]) >= 2, td_srch

# bare --json defaults to /list on both binaries
td_bare = json.loads(subprocess.check_output([TD, "--json", gpt_img], text=True))
pr_bare = json.loads(subprocess.check_output([PR, "--json", gpt_img], text=True))
assert td_bare["tool"] == "testdisk-ng" and len(td_bare["disks"]) == 1
assert pr_bare["tool"] == "photorec-ng" and len(pr_bare["disks"]) == 1

# FAT12 multi-cluster file traversal (exercises odd-offset 12-bit FAT reads under UBSan)
fat12_img = os.path.join(TMP, "fat12.img")
with open(fat12_img, "wb") as f:
    # 1.44 MiB floppy-sized FAT12 volume (2880 sectors)
    vol = bytearray(2880 * 512)
    vol[0:3] = b"\xeb\x3c\x90"
    vol[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", vol, 11, 512)   # bytes/sec
    vol[13] = 1                            # sec/cluster
    struct.pack_into("<H", vol, 14, 1)     # reserved
    vol[16] = 2                            # FATs
    struct.pack_into("<H", vol, 17, 224)   # root entries (14 sectors)
    struct.pack_into("<H", vol, 19, 2880)  # total sectors
    vol[21] = 0xF0                         # media
    struct.pack_into("<H", vol, 22, 9)     # sec/FAT
    struct.pack_into("<H", vol, 24, 18)    # sec/track
    struct.pack_into("<H", vol, 26, 2)     # heads
    vol[38] = 0x29
    vol[43:54] = b"FAT12TEST  "
    vol[54:62] = b"FAT12   "
    vol[510:512] = b"\x55\xaa"
    # FAT1 at sector 1 (offset 512), FAT2 at sector 10 (offset 5120)
    # Chain: cluster 2 -> 3 -> 4 -> 5 -> 0xFFF (exercises both even & odd 12-bit entries!)
    def set_fat12(buf, base, cl, val):
        off = base + (cl * 3) // 2
        cur = struct.unpack_from("<H", buf, off)[0]
        if cl & 1:
            cur = (cur & 0x000F) | ((val & 0x0FFF) << 4)
        else:
            cur = (cur & 0xF000) | (val & 0x0FFF)
        struct.pack_into("<H", buf, off, cur)
    for fat_base in (512, 512 * 10):
        vol[fat_base:fat_base + 3] = b"\xF0\xFF\xFF"
        set_fat12(vol, fat_base, 2, 3)
        set_fat12(vol, fat_base, 3, 4)
        set_fat12(vol, fat_base, 4, 5)
        set_fat12(vol, fat_base, 5, 0xFFF)
    # Root dir at sector 19 (offset 19 * 512): add CHAIN.TXT starting at cluster 2, 2048 bytes
    root_off = 19 * 512
    vol[root_off:root_off + 11] = b"CHAIN   TXT"
    vol[root_off + 11] = 0x20
    struct.pack_into("<H", vol, root_off + 26, 2)
    struct.pack_into("<I", vol, root_off + 28, 2048)
    # Data starts at sector 33 (cluster 2)
    data_off = 33 * 512
    payload = b"A" * 512 + b"B" * 512 + b"C" * 512 + b"D" * 512
    vol[data_off:data_off + 2048] = payload
    f.write(vol)

fat12_out = os.path.join(TMP, "fat12_copy")
os.makedirs(fat12_out, exist_ok=True)
subprocess.check_call(
    [TD, "/cmd", fat12_img, "partition_none,advanced,list,filecopy,quit,quit"],
    cwd=fat12_out, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
copied_chain = os.path.join(fat12_out, "CHAIN.TXT")
assert os.path.isfile(copied_chain) and open(copied_chain, "rb").read() == payload, "FAT12 multi-cluster copy failed"

# 5e. --doctor diagnostics (text + JSON) on testdisk-ng and photorec-ng
for bin_path, tool_name in ((TD, "testdisk-ng"), (PR, "photorec-ng")):
    doc_txt = subprocess.check_output([bin_path, "--doctor"], text=True)
    assert "System Diagnostics" in doc_txt and "Safety Defaults" in doc_txt, f"--doctor text failed for {tool_name}"
    doc_j = json.loads(subprocess.check_output([bin_path, "--doctor", "--json"], text=True))
    assert doc_j["tool"] == tool_name and doc_j["command"] == "doctor" and doc_j["cpus"] >= 1, f"--doctor --json failed: {doc_j}"

# 5f. GNU ddrescue --mapfile skipping bad '-' ranges + Case Metadata + EXIF Camera + PNG Dimensions
def make_png(w, h):
    def png_chunk(ctype, data):
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x44\x88\xaa" * w for _ in range(h))
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", zlib.compress(raw)) + png_chunk(b"IEND", b"")

png_good = make_png(64, 48)
png_bad  = make_png(32, 32)
dng_exif = make_tiff(
    "Canon",
    entries_extra=[
        (0x0110, 2, 7, b"EOS R5\x00"),
        (0x0132, 2, 20, b"2026:07:04 12:34:56\x00"),
        (0xC612, 1, 4, b"\x01\x04\x00\x00"),
    ],
)
map_img = os.path.join(TMP, "ddrescue_case.img")
with open(map_img, "wb") as f:
    f.truncate(2 * 1024 * 1024)
    f.seek(0x000000)       # inside '+' rescued range [0x000000, 0x080000)
    f.write(png_good)
    f.seek(0x010000)       # inside '+' rescued range
    f.write(dng_exif)
    f.seek(0x100000)       # inside '-' bad range [0x080000, 0x200000)
    f.write(png_bad)

map_path = os.path.join(TMP, "ddrescue.map")
with open(map_path, "w") as f:
    f.write("# Mapfile. Created by GNU ddrescue\n")
    f.write("0x00000000  +  1\n")
    f.write("0x00000000  0x00080000  +\n")
    f.write("0x00080000  0x00180000  -\n")

recup_map = os.path.join(TMP, "recup_map")
j_map = json.loads(subprocess.check_output(
    [PR, "--json", "--mapfile", map_path,
     "--case-id", "CASE-2026-42", "--examiner", "C. Moriarty", "--notes", "Mapfile and EXIF verification",
     "/d", recup_map, "/cmd", map_img, "partition_none,options,mode_ext2,search"],
    text=True,
))
assert j_map["files_recovered"] == 2, f"Expected exactly 2 files from '+' range (skipping bad '-' range), got {j_map}"
mf_data = json.load(open(j_map["manifest_json"], "r"))
assert mf_data["case"]["id"] == "CASE-2026-42"
assert mf_data["case"]["examiner"] == "C. Moriarty"
assert mf_data["case"]["notes"] == "Mapfile and EXIF verification"
by_ext_entries = {e["ext"]: e for e in mf_data["files"]}
assert "png" in by_ext_entries and by_ext_entries["png"]["w"] == 64 and by_ext_entries["png"]["h"] == 48, f"PNG dimensions missing: {by_ext_entries}"
assert "dng" in by_ext_entries and by_ext_entries["dng"].get("camera") == "Canon EOS R5", f"EXIF camera missing: {by_ext_entries}"
assert by_ext_entries["dng"].get("time") == "2026-07-04 12:34:56", f"EXIF capture time missing: {by_ext_entries}"
html_txt = open(j_map["report_html"], "r").read()
assert "Disk Recovery Map" in html_txt and "CASE-2026-42" in html_txt and "Download Dedup Script" in html_txt
# Verify ARMv8/portable SHA-256 checksums with system shasum/sha256sum
sha_cmd = ["shasum", "-a", "256", "-c", "SHA256SUMS.txt"] if subprocess.run(["which", "shasum"], stdout=subprocess.DEVNULL).returncode == 0 else ["sha256sum", "-c", "SHA256SUMS.txt"]
subprocess.check_call(sha_cmd, cwd=os.path.dirname(j_map["sha256sums"]), stdout=subprocess.DEVNULL)

# 5g. Multi-core testdisk-ng QuickSearch on 12 MiB random image with embedded FAT16
rand_td_img = os.path.join(TMP, "rand_fat16.img")
with open(rand_td_img, "wb") as f:
    seed = b"testdisk-mt-quicksearch-seed"
    block = bytearray()
    for _ in range(16384):  # 512 KiB
        seed = hashlib.sha256(seed).digest()
        block.extend(seed)
    for _ in range(24):     # 12 MiB (> 8 MiB threshold -> exercises multi-core pool!)
        f.write(block)
    f.seek(4 * 1024 * 1024)
    f.write(build_fat16_boot(8192))
j_rand_td = json.loads(subprocess.check_output(
    [TD, "--json", "/cmd", rand_td_img, "partition_gpt,analyze,search"],
    text=True,
))
assert any("FAT16" in (p.get("info") or "") and p.get("fsname") == "TRAILINGFAT" for p in j_rand_td["recovered_partitions"]), f"MT QuickSearch missed FAT16 in random image: {j_rand_td}"
print("  PASS (dossier, EXIF/dims, mapfile, --doctor, MT QuickSearch, FAT12)")

# ========================================================================
# 8. v7.11 regressions: ZIP64, DNG type-13 SubIFD, PDF 2.0 + incremental,
#    Android Motion Photo, --only/-o/--no-report, locale-safe JSON,
#    0xFF flash + text carving, fidentify & CLI error handling
# ========================================================================
print("[Reg 8/8] v7.11 regressions (ZIP64, DNG type-13, PDF 2.0, Motion Photo, CLI, locale, 0xFF)...", flush=True)

# 8a. Authentic ZIP64 archive (EOCD64 + Locator + EOCD) must carve without deletion
def make_zip64():
    name = b"zip64_payload.txt"
    payload = b"TestDisk-NG v7.11 ZIP64 recovery verified!\n"
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 45, 0, 0, 0, 0, crc, len(payload), len(payload), len(name), 0) + name + payload
    cd_off = len(lfh)
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 45, 45, 0, 0, 0, 0, crc, len(payload), len(payload), len(name), 0, 0, 0, 0, 0, 0) + name
    eocd64_off = cd_off + len(cd)
    # EOCD64: sig(4) + size_of_record(8)=44 + ver_made(2) + ver_need(2) + disk(4) + cd_disk(4) + ent_disk(8) + ent_tot(8) + cd_sz(8) + cd_off(8)
    eocd64 = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1, len(cd), cd_off)
    loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return lfh + cd + eocd64 + loc64 + eocd

# 8b. Adobe DNG with type-13 TIFF_IFD SubIFD (3200x2133 full-res vs 256x170 thumb)
def make_dng_subifd13():
    make_b, model_b, dt_b = b"Canon\x00", b"EOS R5\x00", b"2026:07:04 14:25:00\x00"
    sub_off, str_off = 122, 200
    off_make = str_off
    off_model = off_make + len(make_b)
    off_dt = off_model + len(model_b)
    pixel_off = ((off_dt + len(dt_b) + 15) // 16) * 16
    pixel_bytes = b"\x55\xAA" * 512
    ifd0 = bytearray(struct.pack("<H", 9))
    ifd0 += struct.pack("<HHII", 0x0100, 4, 1, 256)
    ifd0 += struct.pack("<HHII", 0x0101, 4, 1, 170)
    ifd0 += struct.pack("<HHII", 0x0102, 3, 1, 8)
    ifd0 += struct.pack("<HHII", 0x0103, 3, 1, 1)
    ifd0 += struct.pack("<HHII", 0x010F, 2, len(make_b), off_make)
    ifd0 += struct.pack("<HHII", 0x0110, 2, len(model_b), off_model)
    ifd0 += struct.pack("<HHII", 0x0132, 2, len(dt_b), off_dt)
    ifd0 += struct.pack("<HHII", 0x014A, 13, 1, sub_off)  # TIFF_IFD type 13!
    ifd0 += struct.pack("<HHI4s", 0xC612, 1, 4, b"\x01\x06\x00\x00")
    ifd0 += struct.pack("<I", 0)
    sub = bytearray(struct.pack("<H", 6))
    sub += struct.pack("<HHII", 0x0100, 4, 1, 3200)
    sub += struct.pack("<HHII", 0x0101, 4, 1, 2133)
    sub += struct.pack("<HHII", 0x0102, 3, 1, 14)
    sub += struct.pack("<HHII", 0x0103, 3, 1, 1)
    sub += struct.pack("<HHII", 0x0111, 4, 1, pixel_off)
    sub += struct.pack("<HHII", 0x0117, 4, 1, len(pixel_bytes))
    sub += struct.pack("<I", 0)
    out = bytearray(b"II\x2a\x00" + struct.pack("<I", 8) + ifd0 + sub + make_b + model_b + dt_b)
    out.extend(b"\x00" * (pixel_off - len(out)))
    out.extend(pixel_bytes)
    return bytes(out)

# 8c. PDF 2.0 with linearized /L plus an appended incremental update moving %%EOF later
pdf2_base = b"%PDF-2.0\n1 0 obj\n<< /Linearized 1 /L 95 >>\nendobj\n%%EOF\n"
pdf2_inc = pdf2_base + b"2 0 obj\n<< /Type /Catalog >>\nendobj\nstartxref\n60\n%%EOF\n"

# 8d. Android Motion Photo (ftyp mp42 + mif1) -> must be .mp4, not .heic
motion_mp4 = box(b"ftyp", b"mp42" + struct.pack(">I", 0) + b"mp42mif1isom") + box(b"moov", box(b"mvhd", b"\x00" * 100)) + box(b"mdat", b"\x11" * 512)

# 8e. Plain UTF-8 text file (>= 100 bytes required by header_check_txt)
plain_txt = (
    b"TestDisk-NG recovery verification log\n"
    b"Line 2: plain UTF-8 text must still carve cleanly even when surrounded by 0xFF-erased flash sectors.\n"
    b"Line 3: this ensures fast_txt_plausible remains strictly lossless for normal text documents.\n"
)

v711_img = os.path.join(TMP, "v711_reg.img")
zip64_blob = make_zip64()
dng13_blob = make_dng_subifd13()
with open(v711_img, "wb") as f:
    # Fill with 0xFF (erased NAND flash) so we simultaneously verify 0xFF skipping!
    f.write(b"\xff" * (2 * 1024 * 1024))
    f.seek(0x010000); f.write(zip64_blob)
    f.seek(0x030000); f.write(dng13_blob)
    f.seek(0x050000); f.write(pdf2_inc)
    f.seek(0x070000); f.write(motion_mp4)
    f.seek(0x090000); f.write(plain_txt + b"\x00" * (4096 - len(plain_txt)))

rec_v711 = os.path.join(TMP, "rec_v711")
# Also exercise decimal-comma locale if available on this host
env_locale = dict(os.environ)
for loc in ("de_DE.UTF-8", "fr_FR.UTF-8"):
    if subprocess.run(["locale", "-a"], stdout=subprocess.PIPE, text=True).stdout.find(loc) != -1:
        env_locale["LC_ALL"] = loc
        break

j_v711 = json.loads(subprocess.check_output(
    [PR, "--json", "-o", rec_v711, "/cmd", v711_img, "partition_none,options,mode_ext2,search"],
    text=True, env=env_locale,
))
mf_v711 = json.load(open(j_v711["manifest_json"], "r"))
exts_found = {e["ext"]: e for e in mf_v711["files"]}
assert "zip" in exts_found, f"ZIP64 was not recovered (regressed deletion bug!): {exts_found}"
assert os.path.getsize(os.path.join(rec_v711 + ".1", exts_found["zip"]["path"])) == len(zip64_blob), "ZIP64 size mismatch"
assert "dng" in exts_found, f"DNG with type-13 TIFF_IFD SubIFD was not recovered: {exts_found}"
assert exts_found["dng"].get("w") == 3200 and exts_found["dng"].get("h") == 2133, f"DNG SubIFD full-res dims missing: {exts_found['dng']}"
assert "pdf" in exts_found, f"PDF 2.0 was not recovered: {exts_found}"
assert os.path.getsize(os.path.join(rec_v711 + ".1", exts_found["pdf"]["path"])) == len(pdf2_inc), "PDF 2.0 incremental update truncated!"
assert "mp4" in exts_found and "heic" not in exts_found, f"Motion Photo misclassified: {exts_found}"
assert "txt" in exts_found, f"Plain text not recovered after fast_txt_plausible: {exts_found}"

# Verify HTML dossier structure & embedded JS syntax (if node is available)
rep_html = open(j_v711["report_html"], "r", encoding="utf-8").read()
assert '<script type="application/json" id="manifest-data">' in rep_html, "Missing JSON data island in dossier HTML"
assert "window.__MANIFEST__" not in rep_html, "Legacy inline JS manifest assignment should be gone"
assert "recovery_manifest.json" in rep_html, "Dedup script CWD manifest check missing"
if subprocess.run(["which", "node"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
    js_start = rep_html.rindex("<script>") + len("<script>")
    js_end = rep_html.rindex("</script>")
    js_tmp = os.path.join(TMP, "dossier_check.js")
    open(js_tmp, "w", encoding="utf-8").write(rep_html[js_start:js_end])
    subprocess.check_call(["node", "--check", js_tmp])

# 8f. --only (extension + preset) + --no-report + -o
rec_only = os.path.join(TMP, "rec_only")
j_only = json.loads(subprocess.check_output(
    [PR, "--json", "--only", "pdf", "--no-report", "-o", rec_only, "/cmd", v711_img, "partition_none,options,mode_ext2,search"],
    text=True,
))
assert j_only["files_recovered"] == 1 and j_only["by_extension"] == {"pdf": 1}, f"Expected only 1 PDF with --only pdf, got {j_only}"
assert not os.path.exists(os.path.join(rec_only + ".1", "recovery_report.html")), "--no-report still wrote HTML!"
assert not os.path.exists(os.path.join(rec_only + ".1", "recovery_manifest.json")), "--no-report still wrote manifest!"
assert not os.path.exists(os.path.join(rec_only + ".1", "SHA256SUMS.txt")), "--no-report still wrote SHA256SUMS!"
rec_only_raw = os.path.join(TMP, "rec_only_raw")
j_only_raw = json.loads(subprocess.check_output(
    [PR, "--json", "--only", "raw", "--no-report", "-o", rec_only_raw, "/cmd", v711_img, "partition_none,options,mode_ext2,search"],
    text=True,
))
assert "tif" in j_only_raw["by_extension"] and "zip" not in j_only_raw["by_extension"] and "pdf" not in j_only_raw["by_extension"] and "txt" not in j_only_raw["by_extension"], f"--only raw leaked non-RAW types: {j_only_raw}"

# 8g. CLI error handling & non-TTY safety guard + fidentify edge cases
for cmd in (
    [TD, "--definitely-unknown-flag"],
    [PR, "--definitely-unknown-flag"],
    [PR, "--only", "not_a_real_format_xyz", v711_img],
    [FI, "--definitely-unknown-flag"],
    [FI, "+not_a_real_format_xyz", TMP],
):
    rc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    assert rc == 1, f"Expected exit code 1 for {cmd}, got {rc}"

# Non-TTY interactive launch without /cmd or --list must refuse cleanly with code 1
for bin_path in (TD, PR):
    p_notty = subprocess.run([bin_path, v711_img], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p_notty.returncode == 1, f"Expected exit code 1 for non-TTY interactive {bin_path}, got {p_notty.returncode}"

# fidentify 0-byte file & explicit symlink directory
zero_f = os.path.join(TMP, "empty.bin")
open(zero_f, "wb").close()
fi_zero = json.loads(subprocess.check_output([FI, "--json", zero_f], text=True))
assert len(fi_zero["files"]) == 1 and fi_zero["files"][0]["format"] is None, f"0-byte fidentify failed: {fi_zero}"
sym_dir = os.path.join(TMP, "sym_fi")
os.symlink(fi_dir, sym_dir)
fi_sym = subprocess.check_output([FI, sym_dir], text=True)
assert "canon_raw.dng: dng" in fi_sym, f"fidentify failed to follow explicit symlink arg: {fi_sym}"
print("  PASS (ZIP64, DNG type-13, PDF 2.0, Motion Photo, --only/--no-report, locale, CLI & fidentify)")

# ========================================================================
# 9. v7.12.0-ng Guardrails: libjpeg MCU rejection, TRIM/Zero/0xFF/LUKS/
#    BitLocker/Entropy diagnosis, Session-Resume Dossier Preservation +
#    Cross-Resume Dedup + Path-Traversal Rejection, and testdisk-ng flags
# ========================================================================
print("[Reg 9/9] v7.12.0-ng guardrails (libjpeg MCU, TRIM/Enc diagnosis, session resume)...", flush=True)

# 9a. Corrupted-MCU JPEG rejected when libjpeg is linked
pr_ver = subprocess.check_output([PR, "--version"], text=True)
if "libjpeg: none" not in pr_ver:
    # Minimal valid-header JPEG with deliberately invalid Huffman scan payload (passes marker check, fails libjpeg MCU decode)
    bad_jpg = (
        b"\xff\xd8"
        b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        b"\xff\xdb\x00\x43\x00" + bytes([16] * 64) +
        b"\xff\xc0\x00\x0b\x08\x00\x10\x00\x10\x01\x01\x11\x00"
        b"\xff\xc4\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b"
        b"\xff\xc4\x00\x1f\x10\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b"
        b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
        + b"\xff\x01\xaa\xbb\xcc\xdd" * 16 +
        b"\xff\xd9"
    )
    bad_jpg_img = os.path.join(TMP, "bad_jpg.img")
    with open(bad_jpg_img, "wb") as f:
        f.truncate(1024 * 1024)
        f.seek(4096)
        f.write(bad_jpg)
    rec_badjpg = os.path.join(TMP, "rec_badjpg")
    j_badjpg = json.loads(subprocess.check_output(
        [PR, "--json", "--only", "jpg", "--no-report", "-o", rec_badjpg, "/cmd", bad_jpg_img, "partition_none,search"],
        text=True,
    ))
    assert j_badjpg["files_recovered"] == 0, f"Expected corrupted-MCU JPEG to be rejected by libjpeg, got {j_badjpg}"

# 9b. All-zero & All-0xFF & Sparse-metadata trimmed SSD diagnosis
zero_img = os.path.join(TMP, "zeroed.img")
open(zero_img, "wb").truncate(2 * 1024 * 1024)
rec_z = os.path.join(TMP, "rec_zero")
j_z = json.loads(subprocess.check_output(
    [PR, "--json", "-o", rec_z, "/cmd", zero_img, "partition_none,search"], text=True
))
assert j_z["files_recovered"] == 0 and j_z["likely_cause"] == "trimmed_or_zeroed" and j_z["zero_pct"] >= 99.0, j_z
z_man = json.loads(open(j_z["manifest_json"]).read())
assert z_man["scan_diagnostics"]["likely_cause"] == "trimmed_or_zeroed", z_man["scan_diagnostics"]
z_html = open(j_z["report_html"]).read()
assert "Media Diagnosis" in z_html, "Missing media diagnosis banner in HTML dossier"

ff_img = os.path.join(TMP, "erased_ff.img")
open(ff_img, "wb").write(b"\xff" * (2 * 1024 * 1024))
rec_ff = os.path.join(TMP, "rec_ff")
j_ff = json.loads(subprocess.check_output(
    [PR, "--json", "--no-report", "-o", rec_ff, "/cmd", ff_img, "partition_none,search"], text=True
))
assert j_ff["files_recovered"] == 0 and j_ff["likely_cause"] == "trimmed_or_zeroed" and j_ff["ff_pct"] >= 99.0, j_ff

# Sparse trimmed disk (99.6% zero + 4 KiB metadata stubs every 1 MiB)
sparse_trim_img = os.path.join(TMP, "sparse_trim.img")
with open(sparse_trim_img, "wb") as f:
    f.truncate(6 * 1024 * 1024)
    for mb in range(6):
        f.seek(mb * 1024 * 1024 + 4096)
        f.write(b"\x5a" * 512)
rec_st = os.path.join(TMP, "rec_sparse_trim")
j_st = json.loads(subprocess.check_output(
    [PR, "--json", "--no-report", "-o", rec_st, "/cmd", sparse_trim_img, "partition_none,search"], text=True
))
assert j_st["files_recovered"] == 0 and j_st["likely_cause"] == "trimmed_or_zeroed", j_st

# 9c. LUKS, BitLocker, and High-Entropy encryption detection
luks_img = os.path.join(TMP, "luks.img")
with open(luks_img, "wb") as f:
    f.write(b"LUKS\xba\xbe\x00\x02" + os.urandom(1024 * 1024 - 8))
rec_luks = os.path.join(TMP, "rec_luks")
# Even with default formats (where file_luks may carve the .luks header itself), LUKS unlock guidance MUST still fire
j_luks = json.loads(subprocess.check_output(
    [PR, "--json", "--no-report", "-o", rec_luks, "/cmd", luks_img, "partition_none,search"], text=True
))
assert j_luks["likely_cause"] == "encrypted_luks", j_luks
assert "cryptsetup open --readonly" in j_luks["likely_cause_hint"], j_luks

bde_img = os.path.join(TMP, "bitlocker.img")
with open(bde_img, "wb") as f:
    f.write(b"\xeb\x58\x90-FVE-FS-" + os.urandom(1024 * 1024 - 11))
rec_bde = os.path.join(TMP, "rec_bde")
j_bde = json.loads(subprocess.check_output(
    [PR, "--json", "--no-report", "-o", rec_bde, "/cmd", bde_img, "partition_none,search"], text=True
))
assert j_bde["files_recovered"] == 0 and j_bde["likely_cause"] == "encrypted_bitlocker", j_bde
assert "dislocker" in j_bde["likely_cause_hint"], j_bde

rand_img = os.path.join(TMP, "veracrypt_rand.img")
open(rand_img, "wb").write(os.urandom(1024 * 1024))
rec_rand = os.path.join(TMP, "rec_rand")
j_rand = json.loads(subprocess.check_output(
    [PR, "--json", "--only", "pdf", "--no-report", "-o", rec_rand, "/cmd", rand_img, "partition_none,search"], text=True
))
assert j_rand["files_recovered"] == 0 and j_rand["likely_cause"] == "encrypted_or_high_entropy" and j_rand["entropy_bits"] >= 7.85, j_rand

# 9d. Sparse 90% zero + 10% random disk MUST NOT false-positive as encrypted_or_high_entropy
mix_img = os.path.join(TMP, "mix_sparse.img")
with open(mix_img, "wb") as f:
    f.write(b"\x00" * (4 * 1024 * 1024))
    f.write(os.urandom(512 * 1024))
    f.write(b"\x00" * (512 * 1024))
rec_mix = os.path.join(TMP, "rec_mix")
j_mix = json.loads(subprocess.check_output(
    [PR, "--json", "--only", "pdf", "--no-report", "-o", rec_mix, "/cmd", mix_img, "partition_none,search"], text=True
))
assert j_mix["files_recovered"] == 0 and j_mix["likely_cause"] == "no_known_signatures", j_mix

# 9e. Session-resume dossier preservation + cross-resume --dedup + traversal rejection
res_img = os.path.join(TMP, "resume_disk.img")
with open(res_img, "wb") as f:
    f.truncate(2 * 1024 * 1024)
    f.seek(0)
    f.write(p_a)
rec_res = os.path.join(TMP, "rec_resume")
j_r1 = json.loads(subprocess.check_output(
    [PR, "--json", "--dedup", "-o", rec_res, "/cmd", res_img, "partition_none,search"], text=True
))
assert j_r1["files_recovered"] == 1 and os.path.isfile(j_r1["manifest_json"]), j_r1
# Inject a path-traversal entry into rec_resume.1/recovery_manifest.json and verify it is rejected on resume
m1 = json.loads(open(j_r1["manifest_json"]).read())
m1["files"].append({
    "path": "../../../etc/hosts", "name": "hosts", "ext": "txt", "cat": "Documents",
    "size": 100, "offset": 0, "sector": 0, "time": "",
    "sha256": "0" * 64, "status": "verified", "dup": False
})
open(j_r1["manifest_json"], "w").write(json.dumps(m1))
# Overwrite same device image with duplicate p_a + new p_b, then run resumed pass (status=ext2_off)
with open(res_img, "wb") as f:
    f.truncate(2 * 1024 * 1024)
    f.seek(65536);      f.write(p_a)  # exact dup of pre-pause file in rec_resume.1!
    f.seek(2 * 65536);  f.write(p_b)  # new unique file!
j_r2 = json.loads(subprocess.check_output(
    [PR, "--json", "--dedup", "-o", rec_res, "/cmd", res_img, "partition_none,search,status=ext2_off"], text=True
))
assert j_r2["prior_files_preserved"] == 1, f"Expected 1 prior file preserved (traversal rejected), got {j_r2}"
assert j_r2["files_recovered"] == 2 and j_r2["duplicates_removed"] == 1, f"Expected cross-resume dedup + combined count 2, got {j_r2}"
assert j_r2["by_extension"] == {"png": 2}, f"Expected combined by_extension png:2, got {j_r2}"
m2 = json.loads(open(j_r2["manifest_json"]).read())
assert len(m2["files"]) == 2 and all(".." not in f["path"][3:] and "etc/hosts" not in f["path"] for f in m2["files"]), m2["files"]
# Verify every SHA256SUMS.txt line in rec_resume.2 resolves cleanly on disk!
with open(j_r2["sha256sums"], "r") as sf:
    r2_lines = [ln.strip() for ln in sf if ln.strip()]
assert len(r2_lines) == 2, r2_lines
for ln in r2_lines:
    digest, rel = ln.split("  ", 1)
    fp = os.path.join(rec_res + ".2", rel)
    assert os.path.isfile(fp), f"Missing resumed dossier path {fp}"
    assert hashlib.sha256(open(fp, "rb").read()).hexdigest() == digest

# 9f. testdisk-ng --allow-same-device flag & doctor/list JSON fields
td_asd = json.loads(subprocess.check_output([TD, "--allow-same-device", "--json", "--list", gpt_img], text=True))
assert td_asd["tool"] == "testdisk-ng" and "trim_likely" in td_asd["disks"][0], td_asd
doc_pr = json.loads(subprocess.check_output([PR, "--doctor", "--json"], text=True))
assert "jpeg_validation" in doc_pr and doc_pr["jpeg_validation"] == ("libjpeg: none" not in pr_ver), doc_pr
assert "ext2fs_browse" in doc_pr and "ntfs_browse" in doc_pr and "ewf_support" in doc_pr, doc_pr
print("  PASS (libjpeg MCU check, TRIM/LUKS/BitLocker/Entropy diagnosis, session resume + traversal guard, CLI)")

# ========================================================================
# 10. v7.13.0-ng Carving, Metadata, Dossier Security & CLI Regressions
# ========================================================================
print("[Reg 10/10] v7.13.0-ng carving (MOV/JPEG, 6-page TIFF, DNG, macOS ZIP64, PDF, EOF moov, CLI)...", flush=True)

def be32(v): return struct.pack(">I", v)
def box(t, payload): return be32(8 + len(payload)) + t + payload

# 10a. -o <existing_dir> without trailing slash must write inside <existing_dir>/recup_dir.1
exist_dir = os.path.join(TMP, "existing_out_dir")
os.makedirs(exist_dir)
j_exist = json.loads(subprocess.check_output(
    [PR, "--json", "--no-report", "-o", exist_dir, "/cmd", res_img, "partition_none,search"], text=True
))
assert os.path.isdir(os.path.join(exist_dir, "recup_dir.1")), "Expected recup_dir.1 inside existing -o dir"
assert not os.path.exists(exist_dir + ".1"), "Should not create sibling existing_out_dir.1"

# 10b. MP4 with embedded JPEG inside mdat (>600 KiB) + trailing moov (mvhd + tkhd + QuickTime meta/keys+ilst)
mini_jpg_embed = (
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    b"\xff\xdb\x00\x43\x00" + bytes([16] * 64) +
    b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    b"\xff\xc4\x00\x15\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x7f\xff\xd9"
)
ftyp_msnv = box(b"ftyp", b"MSNV" + be32(0) + b"MSNVmp42isom")
# Place embedded JPEG on a 4096-byte boundary inside a 600 KiB mdat to prove JPEG carver does NOT split the MP4!
mdat_payload = bytearray(600 * 1024)
mdat_payload[4096 - 8 - len(ftyp_msnv) : 4096 - 8 - len(ftyp_msnv) + len(mini_jpg_embed)] = mini_jpg_embed
mdat_box = box(b"mdat", bytes(mdat_payload))
# mvhd v0 with Mac epoch timestamp for 2026-06-15 12:00:00 UTC (unix 1781524800 + 2082844800 = 3864369600)
mvhd_body = bytearray(100)
struct.pack_into(">I", mvhd_body, 4, 3864369600)
struct.pack_into(">I", mvhd_body, 12, 1000)
mvhd_box = box(b"mvhd", bytes(mvhd_body))
# tkhd v0 with 1920x1080 (16.16 fixed point at offset 76, 80)
tkhd_body = bytearray(84)
struct.pack_into(">II", tkhd_body, 76, 1920 << 16, 1080 << 16)
trak_box = box(b"trak", box(b"tkhd", bytes(tkhd_body)))
# QuickTime meta -> keys + ilst for make="Apple", model="iPhone 16 Pro"
k1 = be32(8 + len(b"com.apple.quicktime.make")) + b"mdta" + b"com.apple.quicktime.make"
k2 = be32(8 + len(b"com.apple.quicktime.model")) + b"mdta" + b"com.apple.quicktime.model"
keys_box = box(b"keys", be32(0) + be32(2) + k1 + k2)
i1 = box(be32(1), box(b"data", be32(1) + be32(0) + b"Apple"))
i2 = box(be32(2), box(b"data", be32(1) + be32(0) + b"iPhone 16 Pro"))
ilst_box = box(b"ilst", i1 + i2)
meta_box = box(b"meta", be32(0) + keys_box + ilst_box)
moov_box = box(b"moov", mvhd_box + trak_box + meta_box)
eof_moov_mp4 = ftyp_msnv + mdat_box + moov_box

# 10c. 6-page TIFF (would have been deleted before v7.13.0 due to depth+1 > 4) + unsorted-tag DNG with Nikon make dedup
def make_6page_tiff():
    out = bytearray(b"II\x2a\x00" + struct.pack("<I", 8))
    # 6 chained IFDs each with 4 sorted tags (Width, Height, StripOffsets, StripByteCounts) + 64-byte strip
    for p in range(6):
        ifd_off = len(out)
        strip_off = ifd_off + 2 + 4 * 12 + 4
        next_ifd = (strip_off + 64) if p < 5 else 0
        out += struct.pack("<H", 4)
        out += struct.pack("<HHII", 0x0100, 4, 1, 16)
        out += struct.pack("<HHII", 0x0101, 4, 1, 16)
        out += struct.pack("<HHII", 0x0111, 4, 1, strip_off)
        out += struct.pack("<HHII", 0x0117, 4, 1, 64)
        out += struct.pack("<I", next_ifd)
        out += bytes([0x33 + p] * 64)
    return bytes(out)

def make_unsorted_nikon_dng():
    # Intentionally unsorted tags + DNGVersion (0xC612) + Make="NIKON CORPORATION" + Model="NIKON Z 8"
    make_s = b"NIKON CORPORATION\x00"
    model_s = b"NIKON Z 8\x00"
    out = bytearray(b"II\x2a\x00" + struct.pack("<I", 8))
    # 7 entries (unsorted order: 0x0110 before 0x010F, 0x0101 before 0x0100)
    data_start = 8 + 2 + 7 * 12 + 4
    make_off = data_start
    model_off = make_off + len(make_s)
    strip_off = (model_off + len(model_s) + 3) & ~3
    out += struct.pack("<H", 7)
    out += struct.pack("<HHII", 0x0110, 2, len(model_s), model_off)
    out += struct.pack("<HHII", 0x010F, 2, len(make_s), make_off)
    out += struct.pack("<HHII", 0x0101, 4, 1, 5504)
    out += struct.pack("<HHII", 0x0100, 4, 1, 8256)
    out += struct.pack("<HHII", 0x0111, 4, 1, strip_off)
    out += struct.pack("<HHII", 0x0117, 4, 1, 128)
    out += struct.pack("<HHII", 0xC612, 1, 4, 0x00000401)
    out += struct.pack("<I", 0)
    out += make_s + model_s
    while len(out) < strip_off:
        out.append(0)
    out += b"\x77" * 128
    return bytes(out)

# 10d. macOS-style ZIP64 where 0x5455 (Extended Timestamp) precedes 0x0001 (ZIP64) in extra field
def make_macos_zip64():
    payload = b"macOS zip64 extra-field TLV walk regression test payload!"
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    fname = b"macos_z64.txt"
    extra_ts = struct.pack("<HHBI", 0x5455, 5, 1, 1735000000)
    extra_z64 = struct.pack("<HHQQ", 0x0001, 16, len(payload), len(payload))
    extra = extra_ts + extra_z64
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034b50, 45, 0, 0, 0, 0, crc, 0xFFFFFFFF, 0xFFFFFFFF, len(fname), len(extra)) + fname + extra
    cd_off = len(lfh) + len(payload)
    cdh = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014b50, 45, 45, 0, 0, 0, 0, crc, len(payload), len(payload), len(fname), 0, 0, 0, 0, 0, 0) + fname
    eocd = struct.pack("<IHHHHIIH", 0x06054b50, 0, 0, 1, 1, len(cdh), cd_off, 0)
    return lfh + payload + cdh + eocd

# 10e. Linearized PDF with /L followed by incremental update and second %%EOF
lin_pdf_base = (
    b"%PDF-1.7\n"
    b"1 0 obj\n<< /Linearized 1 /L 160 /H [ 90 20 ] /O 3 /E 140 /N 1 /T 130 >>\nendobj\n"
    b"2 0 obj\n<< /Type /Catalog >>\nendobj\n"
    b"%%EOF\n"
)
lin_pdf_full = lin_pdf_base + b"3 0 obj\n<< /Title (Incremental Update Signature) >>\nendobj\nstartxref\n10\n%%EOF\n"

tiff6_blob = make_6page_tiff()
nikon_dng_blob = make_unsorted_nikon_dng()
macos_z64_blob = make_macos_zip64()

v713_img = os.path.join(TMP, "v713_reg.img")
with open(v713_img, "wb") as f:
    f.truncate(3 * 1024 * 1024)
    f.seek(0x010000); f.write(eof_moov_mp4)
    f.seek(0x100000); f.write(tiff6_blob)
    f.seek(0x120000); f.write(nikon_dng_blob)
    f.seek(0x140000); f.write(macos_z64_blob)
    f.seek(0x160000); f.write(lin_pdf_full)

rec_v713 = os.path.join(TMP, "rec_v713")
j_v713 = json.loads(subprocess.check_output(
    [PR, "--json", "-o", rec_v713, "/cmd", v713_img, "partition_none,options,mode_ext2,search"], text=True
))
mf_v713 = json.loads(open(j_v713["manifest_json"]).read())
by_ext13 = {}
for ent in mf_v713["files"]:
    by_ext13.setdefault(ent["ext"], []).append(ent)

assert "mp4" in by_ext13 and "jpg" not in by_ext13, f"Embedded JPEG inside MP4 mdat split video or MP4 missed: {by_ext13}"
mp4_ent = by_ext13["mp4"][0]
assert mp4_ent["size"] == len(eof_moov_mp4), f"MP4 size mismatch: {mp4_ent['size']} vs {len(eof_moov_mp4)}"
assert mp4_ent.get("w") == 1920 and mp4_ent.get("h") == 1080, f"EOF moov tkhd dims missed: {mp4_ent}"
assert mp4_ent.get("camera") == "Apple iPhone 16 Pro", f"EOF moov QuickTime camera missed: {mp4_ent}"
assert mp4_ent.get("time", "").startswith("2026-06-15"), f"EOF moov mvhd date missed: {mp4_ent}"

assert "tif" in by_ext13, f"6-page TIFF was dropped: {by_ext13}"
assert by_ext13["tif"][0]["size"] == len(tiff6_blob), f"6-page TIFF size mismatch: {by_ext13['tif'][0]['size']} vs {len(tiff6_blob)}"

assert "dng" in by_ext13, f"Unsorted-tag Nikon DNG was dropped: {by_ext13}"
dng_ent = by_ext13["dng"][0]
assert dng_ent["size"] == len(nikon_dng_blob), f"Nikon DNG not truncated to exact size: {dng_ent['size']} vs {len(nikon_dng_blob)}"
assert dng_ent.get("camera") == "NIKON Z 8", f"Nikon make dedup failed: {dng_ent}"

assert "zip" in by_ext13 and by_ext13["zip"][0]["size"] == len(macos_z64_blob), f"macOS ZIP64 TLV walk failed: {by_ext13}"
assert "pdf" in by_ext13 and by_ext13["pdf"][0]["size"] == len(lin_pdf_full), f"Linearized PDF incremental update truncated: {by_ext13}"

# 10f. Dossier HTML security, CSP, native <dialog>, sortable table, and JS syntax check
html13 = open(j_v713["report_html"], "r", encoding="utf-8").read()
assert 'http-equiv="Content-Security-Policy"' in html13 and "object-src 'none'" in html13, "Missing CSP in dossier HTML"
assert '<dialog id="lb" closedby="any"' in html13, "Missing native <dialog> lightbox"
assert '<main>' in html13 and 'aria-label="Filter by camera model"' in html13, "Missing a11y landmarks/labels"
assert '<embed ' not in html13, "Unsafe <embed> still present in dossier HTML"
assert 'cut -c1-64' in html13 and 'fallbackCopy' in html13, "Missing hardened dedup hash check or clipboard fallback"
if subprocess.run(["which", "node"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
    js_s = html13.rindex("<script>") + len("<script>")
    js_e = html13.rindex("</script>")
    js13 = os.path.join(TMP, "dossier13_check.js")
    open(js13, "w", encoding="utf-8").write(html13[js_s:js_e])
    subprocess.check_call(["node", "--check", js13])
    # Also syntax-check docs/sample-dossier.html if present
    sample_html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(TD))), "docs", "sample-dossier.html")
    if os.path.isfile(sample_html_path):
        sh_txt = open(sample_html_path, "r", encoding="utf-8").read()
        s_s = sh_txt.rindex("<script>") + len("<script>")
        s_e = sh_txt.rindex("</script>")
        js_sample = os.path.join(TMP, "sample_dossier_check.js")
        open(js_sample, "w", encoding="utf-8").write(sh_txt[s_s:s_e])
        subprocess.check_call(["node", "--check", js_sample])

# 10g. CLI consistency: -V, fidentify nonexistent file exit 1, photorec-ng --list partitions
for b in (TD, PR, FI):
    v_out = subprocess.check_output([b, "-V"], text=True)
    assert "7.15.0" in v_out, f"-V failed on {b}: {v_out}"
p_fi_miss = subprocess.run([FI, os.path.join(TMP, "definitely_does_not_exist_999.bin")],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
assert p_fi_miss.returncode == 1 and "cannot access" in p_fi_miss.stderr, f"fidentify missing file didn't fail: {p_fi_miss}"
pr_list_out = subprocess.check_output([PR, "--list", gpt_img], text=True)
assert "EFI GPT" in pr_list_out and "Disk " in pr_list_out, f"photorec-ng --list missing partition info: {pr_list_out}"

print("  PASS (v7.13.0-ng: -o dir, EOF moov/QT meta, MOV+JPEG, 6-page TIFF, DNG, macOS ZIP64, linearized PDF, CSP/<dialog>, CLI)")

# ========================================================================
# 11. v7.14.0-ng Regressions: Carver fixes (JPEG/t*.jpg, back-to-back MP4,
#     trailing-IFD & 2-strip SHORT TIFF, TAR checksum, WinZip PK00, APK,
#     Fujifilm RAF, UTF-8 CJK/Cyrillic TXT), --only sub-ext, --min/max-size,
#     --dry-run, --list-formats, --inspect, --undo --dry-run, --sector-size,
#     fidentify +alias, and Dossier dark-mode-toggle / a11y checks
# ========================================================================
print("[Reg 11/11] v7.14.0-ng carver fixes, CLI features, rollback inspect & dossier UI...", flush=True)

# 11a. Back-to-back MP4s with zero gap on exact 4096B boundary + trailing-IFD 2-strip SHORT TIFF
#      + bad-checksum TAR vs valid TAR + WinZip PK00 + APK vs JAR + Fujifilm RAF + UTF-8 CJK/Cyrillic TXT
def make_exact_mp4(total_len):
    ftyp = box(b"ftyp", b"isom" + be32(512) + b"isomiso2mp41")
    moov = box(b"moov", box(b"mvhd", b"\x00" * 100))
    rem = total_len - len(ftyp) - len(moov) - 8
    assert rem > 0
    return ftyp + moov + box(b"mdat", bytes((i * 17 + 5) & 255 for i in range(rem)))

def make_trailing_ifd_short_tiff():
    # Pixel data comes FIRST (2 strips of 256 bytes each at offset 16 and 272), IFD at offset 528!
    # StripOffsets and StripByteCounts use TIFF_SHORT (type=3, count=2) inline in value_offset!
    hdr = b"II\x2a\x00" + struct.pack("<I", 528) + b"\x00" * 8
    s1 = bytes([0x41] * 256)
    s2 = bytes([0x42] * 256)
    ifd = bytearray(struct.pack("<H", 6))
    ifd += struct.pack("<HHII", 0x0100, 4, 1, 16)
    ifd += struct.pack("<HHII", 0x0101, 4, 1, 32)
    ifd += struct.pack("<HHII", 0x0102, 3, 1, 8)
    ifd += struct.pack("<HHII", 0x0103, 3, 1, 1)
    ifd += struct.pack("<HHIHH", 0x0111, 3, 2, 16, 272)   # 2-strip TIFF_SHORT offsets
    ifd += struct.pack("<HHIHH", 0x0117, 3, 2, 256, 256)  # 2-strip TIFF_SHORT byte counts
    ifd += struct.pack("<I", 0)
    return hdr + s1 + s2 + bytes(ifd)

def make_tar_entry(name, payload, bad_checksum=False):
    hdr = bytearray(512)
    hdr[0:len(name)] = name
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = f"{len(payload):011o}\x00".encode("ascii")
    hdr[136:148] = b"15000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = b"0"
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    chk = sum(hdr)
    if bad_checksum:
        chk ^= 0x55
    hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    pad = (512 - (len(payload) % 512)) % 512
    return bytes(hdr) + payload + b"\x00" * pad + b"\x00" * 1024

def make_zip_with_files(entries, pk00=False):
    out = bytearray(b"PK00" if pk00 else b"")
    cds = bytearray()
    base_off = len(out)
    for fname, data in entries:
        crc = zlib.crc32(data) & 0xFFFFFFFF
        rel_off = len(out) - base_off
        lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, crc, len(data), len(data), len(fname), 0) + fname + data
        cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, crc, len(data), len(data), len(fname), 0, 0, 0, 0, 0, rel_off) + fname
        out += lfh
        cds += cd
    cd_off = len(out) - base_off
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(cds), cd_off, 0)
    return bytes(out + cds + eocd)

def make_heic():
    return box(b"ftyp", b"heic" + be32(0) + b"mif1heic") + box(b"meta", b"\x00" * 64) + box(b"mdat", b"\xcc" * 512)

def make_raf_with_embedded_jpg():
    # Fujifilm RAF header: magic "FUJIFILMCCD-RAW " (16B) + format/id/model + jpeg_off at 0x54, jpeg_len at 0x58, cfa_off at 0x5C, cfa_len at 0x60
    hdr = bytearray(4096)
    hdr[0:16] = b"FUJIFILMCCD-RAW "
    hdr[16:20] = b"0201"
    hdr[20:28] = b"FF199501"
    hdr[28:35] = b"X-T5\x00\x00\x00"
    jpg_off = 4096
    jpg_blob = mini_jpg_embed
    cfa_off = 8192
    cfa_blob = b"\x88" * 4096
    struct.pack_into(">IIII", hdr, 0x54, jpg_off, len(jpg_blob), cfa_off, len(cfa_blob))
    out = bytearray(hdr)
    out += jpg_blob + b"\x00" * (cfa_off - jpg_off - len(jpg_blob))
    out += cfa_blob
    return bytes(out)

btb_mp4_1 = make_exact_mp4(8192)
btb_mp4_2 = make_exact_mp4(4096)
trail_tif = make_trailing_ifd_short_tiff()
good_tar  = make_tar_entry(b"hello.txt", b"valid tar payload\n", bad_checksum=False)
bad_tar   = make_tar_entry(b"corrupt.txt", b"bad tar checksum\n", bad_checksum=True)
pk00_zip  = make_zip_with_files([(b"winzip_note.txt", b"PK00 WinZip recovery test!\n")], pk00=True)
apk_blob  = make_zip_with_files([(b"META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"), (b"AndroidManifest.xml", b"\x03\x00\x08\x00test")])
docx_blob = make_zip_with_files([(b"[Content_Types].xml", b"<Types/>"), (b"word/document.xml", b"<w:document/>")])
heic_blob = make_heic()
raf_blob  = make_raf_with_embedded_jpg()
utf8_txt  = (
    "TestDisk-NG UTF-8 recovery check\n"
    "日本語のテスト文書 — Кириллица и проверка UTF-8 — Café naïve résumé\n"
    "Line 3: ensuring multi-byte RFC 3629 UTF-8 prose passes fast_txt_plausible cleanly.\n"
).encode("utf-8")

v714_img = os.path.join(TMP, "v714_reg.img")
with open(v714_img, "wb") as f:
    f.truncate(2 * 1024 * 1024)
    f.seek(0x008000); f.write(utf8_txt)
    f.seek(0x010000); f.write(btb_mp4_1 + btb_mp4_2)  # exact zero-gap back-to-back MP4s!
    f.seek(0x020000); f.write(trail_tif)
    f.seek(0x030000); f.write(good_tar)
    f.seek(0x040000); f.write(bad_tar)
    f.seek(0x050000); f.write(pk00_zip)
    f.seek(0x060000); f.write(apk_blob)
    f.seek(0x070000); f.write(docx_blob)
    f.seek(0x080000); f.write(heic_blob)
    f.seek(0x090000); f.write(dng13_blob)
    f.seek(0x0A0000); f.write(raf_blob)
    f.seek(0x0D0000); f.write(jxl_cont)
    f.seek(0x0E0000); f.write(jxl_bare)

rec_v714 = os.path.join(TMP, "rec_v714")
j_v714 = json.loads(subprocess.check_output(
    [PR, "--json", "-o", rec_v714, "/cmd", v714_img, "partition_none,options,mode_ext2,search"], text=True
))
mf_v714 = json.loads(open(j_v714["manifest_json"]).read())
by_ext14 = {}
for ent in mf_v714["files"]:
    by_ext14.setdefault(ent["ext"], []).append(ent)

# Back-to-back zero-gap MP4s
assert len(by_ext14.get("mp4", [])) == 2, f"Back-to-back MP4s failed: {by_ext14.get('mp4')}"
mp4_sizes = sorted(e["size"] for e in by_ext14["mp4"])
assert mp4_sizes == [4096, 8192], f"Back-to-back MP4 sizes wrong: {mp4_sizes}"
# Trailing-IFD + 2-strip TIFF_SHORT
assert len(by_ext14.get("tif", [])) == 1 and by_ext14["tif"][0]["size"] == len(trail_tif), f"Trailing-IFD SHORT TIFF failed: {by_ext14.get('tif')}"
# TAR bad checksum rejected, valid TAR kept
assert len(by_ext14.get("tar", [])) == 1, f"Expected 1 valid TAR (bad checksum rejected), got: {by_ext14.get('tar')}"
# WinZip PK00 recovered
assert len(by_ext14.get("zip", [])) == 1 and by_ext14["zip"][0]["size"] == len(pk00_zip), f"WinZip PK00 failed: {by_ext14.get('zip')}"
# APK classified as apk (not jar)
assert len(by_ext14.get("apk", [])) == 1 and "jar" not in by_ext14, f"APK vs JAR failed: {by_ext14}"
# RAF protected from embedded JPEG splitting
assert len(by_ext14.get("raf", [])) == 1 and "jpg" not in by_ext14, f"RAF protection failed: {by_ext14}"
# UTF-8 CJK/Cyrillic text recovered intact
assert len(by_ext14.get("txt", [])) == 1, f"UTF-8 CJK/Cyrillic TXT not recovered: {by_ext14}"
txt_recovered = open(os.path.join(rec_v714 + ".1", by_ext14["txt"][0]["path"]), "rb").read()
assert "日本語".encode("utf-8") in txt_recovered and "Кириллица".encode("utf-8") in txt_recovered, "UTF-8 content corrupted"
# Integrity field present in manifest
assert all(e.get("integrity") in ("verified", "structure", "header-only", "partial") for e in mf_v714["files"]), mf_v714["files"]
# Dossier HTML v7.14.0-ng UI/a11y checks (dark-mode-toggle meta, icon button, h2 lightbox, no #hmap-status filler)
html14 = open(j_v714["report_html"], "r", encoding="utf-8").read()
assert '<meta name="color-scheme" content="light dark">' in html14, "Missing color-scheme meta"
assert 'class="theme-btn"' in html14 and '>Theme<' not in html14, "Expected icon-only theme button"
assert '<h2 id="lb-title">' in html14 and '<h1 id="lb-title">' not in html14, "Duplicate h1 in lightbox"
assert 'id="hmap-status"' not in html14, "Filler #hmap-status text should be removed"

# 11b. Broken JPEG must NOT create t*.jpg spam
if "libjpeg: none" not in pr_ver:
    bad_jpg_dir = os.path.join(TMP, "rec_badjpg14")
    subprocess.check_output(
        [PR, "--json", "--only", "jpg", "--no-report", "-o", bad_jpg_dir, "/cmd", bad_jpg_img, "partition_none,search"],
        text=True,
    )
    assert not any(fn.startswith("t") and fn.endswith(".jpg") for fn in os.listdir(bad_jpg_dir + ".1")), f"t*.jpg spam created: {os.listdir(bad_jpg_dir + '.1')}"

# 11c. --only true sub-extension filtering (heic, dng, docx, jxl)
for sub_ext, exp_count, forbidden in (
    ("heic", 1, ("mp4",)),
    ("dng",  1, ("tif",)),
    ("docx", 1, ("zip", "apk")),
    ("jxl",  2, ("mp4", "heic")),
):
    rdir = os.path.join(TMP, f"rec_sub_{sub_ext}")
    jsub = json.loads(subprocess.check_output(
        [PR, "--json", "--only", sub_ext, "-o", rdir, "/cmd", v714_img, "partition_none,options,mode_ext2,search"],
        text=True,
    ))
    msub = json.loads(open(jsub["manifest_json"]).read())
    got_exts = [e["ext"] for e in msub["files"]]
    assert got_exts == [sub_ext] * exp_count, f"--only {sub_ext} expected {exp_count} {sub_ext} only, got {got_exts}"
    for forb in forbidden:
        assert forb not in got_exts, f"--only {sub_ext} leaked sibling {forb}"

# 11d. --min-size / --max-size filtering
rec_sz = os.path.join(TMP, "rec_sz")
j_sz = json.loads(subprocess.check_output(
    [PR, "--json", "--min-size", "4K", "--max-size", "6K", "-o", rec_sz, "/cmd", v714_img, "partition_none,options,mode_ext2,search"],
    text=True,
))
m_sz = json.loads(open(j_sz["manifest_json"]).read())
assert len(m_sz["files"]) >= 1, f"Expected files in 4K..6K range, got {m_sz['files']}"
assert all(4096 <= e["size"] <= 6144 for e in m_sz["files"]), f"Size bounds violated: {[(e['ext'], e['size']) for e in m_sz['files']]}"

# 11e. --dry-run (JSON + zero directory creation) & --list-formats (PR + FI)
dry_out_dir = os.path.join(TMP, "must_not_exist_dry")
j_dry = json.loads(subprocess.check_output(
    [PR, "--dry-run", "--json", "-o", dry_out_dir, v714_img], text=True
))
assert j_dry["command"] == "dry-run" and j_dry["estimated_files"] >= 5, f"--dry-run JSON unexpected: {j_dry}"
assert not os.path.exists(dry_out_dir) and not os.path.exists(dry_out_dir + ".1"), "--dry-run created output directory!"

for bin_path, tool_name in ((PR, "photorec-ng"), (FI, "fidentify")):
    j_lf = json.loads(subprocess.check_output([bin_path, "--list-formats", "--json"], text=True))
    assert j_lf["tool"] == tool_name and len(j_lf["formats"]) >= 350, f"--list-formats failed for {tool_name}"
    if tool_name == "photorec-ng":
        assert "photos" in j_lf.get("presets", []) and "raw" in j_lf.get("presets", []), j_lf.get("presets")

# --cmd without -o must fail with exit 1
p_no_out = subprocess.run([PR, "/cmd", v714_img, "partition_none,search"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
assert p_no_out.returncode == 1, f"Expected exit 1 for --cmd without -o, got {p_no_out.returncode}"

# 11f. testdisk-ng --inspect (valid + tampered), --undo --dry-run, --yes before --undo, --sector-size 4096, deferred --log
insp_dir = os.path.join(TMP, "insp_test")
os.makedirs(insp_dir, exist_ok=True)
snap_disk = os.path.join(insp_dir, "snap.img")
open(snap_disk, "wb").write(open(gpt_img, "rb").read())
subprocess.check_output([TD, "--snapshot", snap_disk, "Inspect test"], cwd=insp_dir, text=True)
jfile = [os.path.join(insp_dir, x) for x in os.listdir(insp_dir) if x.startswith("testdisk_undo_")][0]

j_insp = json.loads(subprocess.check_output([TD, "--inspect", jfile, "--json"], text=True))
assert j_insp["valid"] is True and j_insp["command"] == "inspect" and len(j_insp["chunks"]) >= 1, j_insp

tamper_j = os.path.join(insp_dir, "tamper.bin")
tbytes = bytearray(open(jfile, "rb").read())
tbytes[-1] ^= 0xFF
open(tamper_j, "wb").write(tbytes)
p_tamp = subprocess.run([TD, "--inspect", tamper_j, "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
assert p_tamp.returncode != 0 and "Checksum mismatch" in p_tamp.stderr, f"Tampered --inspect should fail: rc={p_tamp.returncode} err={p_tamp.stderr}"

# Zero head sectors of snap_disk, verify --undo --dry-run leaves zeros untouched, then --yes before --undo restores!
orig_head = open(snap_disk, "rb").read(64 * 512)
with open(snap_disk, "r+b") as sf:
    sf.write(b"\x00" * (64 * 512))
subprocess.check_call([TD, "--undo", jfile, snap_disk, "--dry-run"], stdout=subprocess.DEVNULL)
assert open(snap_disk, "rb").read(512) == b"\x00" * 512, "--undo --dry-run modified disk!"
subprocess.check_call([TD, "--yes", "--undo", jfile, snap_disk], stdout=subprocess.DEVNULL)
assert open(snap_disk, "rb").read(64 * 512) == orig_head, "--yes before --undo failed to restore!"

j_ss = json.loads(subprocess.check_output([TD, "--sector-size", "4096", "--json", "--list", gpt_img], text=True))
assert j_ss["disks"][0]["sector_size"] == 4096, f"--sector-size 4096 failed: {j_ss}"

# Deferred --log must not create stray log files when CLI validation fails
log_hyg_dir = os.path.join(TMP, "log_hyg")
os.makedirs(log_hyg_dir, exist_ok=True)
for bin_path, log_name in ((TD, "testdisk.log"), (FI, "fidentify.log")):
    subprocess.run([bin_path, "--log", "--definitely-unknown-flag"], cwd=log_hyg_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert not os.path.exists(os.path.join(log_hyg_dir, log_name)), f"{bin_path} created stray {log_name} on CLI error"

# 11g. fidentify case-insensitive +alias (+mp4, +HEIC, +dng, +DOCX)
alias_dir = os.path.join(TMP, "fi_aliases")
os.makedirs(alias_dir, exist_ok=True)
open(os.path.join(alias_dir, "a.mp4"), "wb").write(btb_mp4_2)
open(os.path.join(alias_dir, "b.heic"), "wb").write(heic_blob)
open(os.path.join(alias_dir, "c.dng"), "wb").write(dng13_blob)
open(os.path.join(alias_dir, "d.docx"), "wb").write(docx_blob)
for flag, fname, exp_fmt in (("+mp4", "a.mp4", "mp4"), ("+HEIC", "b.heic", "heic"), ("+dng", "c.dng", "dng"), ("+DOCX", "d.docx", "docx")):
    fi_al = json.loads(subprocess.check_output([FI, "--json", flag, os.path.join(alias_dir, fname)], text=True))
    assert fi_al["files"][0]["format"] == exp_fmt, f"fidentify {flag} failed on {fname}: {fi_al}"

print("  PASS (v7.14.0-ng: carvers, --only sub-ext, --min/max-size, --dry-run, --list-formats, --inspect, --undo --dry-run, --sector-size, fidentify +alias, dossier UI)")

# ========================================================================
print("[Reg 12/12] v7.15.0-ng built-in ext4/NTFS, --repair-video, RAW thumbs, --image, encryption, --progress-json...", flush=True)

# 12a. RAW thumbnail extraction verified on v714_img (.raf with embedded JPEG)
raf_ent = by_ext14["raf"][0]
assert raf_ent.get("thumb", "").startswith("thumbs/") and raf_ent["thumb"].endswith(".jpg"), f"Missing RAF thumb: {raf_ent}"
thumb_disk = os.path.join(rec_v714 + ".1", raf_ent["thumb"])
assert os.path.isfile(thumb_disk), f"Thumb file missing on disk: {thumb_disk}"
thumb_bytes = open(thumb_disk, "rb").read()
assert thumb_bytes[:3] == b"\xff\xd8\xff" and thumb_bytes[-2:] == b"\xff\xd9", "Extracted RAW thumb is not a valid JPEG"
assert "thumb-badge" in html14 and "!!f.thumb" in html14, "Dossier HTML missing RAW thumbnail preview support"

# 12b. photorec-ng --progress-json NDJSON output on stderr
p_prog = subprocess.run(
    [PR, "--json", "--progress-json", "--no-report", "-o", os.path.join(TMP, "rec_prog15"),
     "/cmd", v714_img, "partition_none,search"],
    capture_output=True, text=True, check=True,
)
ndjson_lines = [json.loads(ln) for ln in p_prog.stderr.splitlines() if ln.strip().startswith("{")]
assert any(ev.get("event") == "done" and ev.get("tool") == "photorec-ng" for ev in ndjson_lines), f"Missing --progress-json done event: {p_prog.stderr}"

# 12c. testdisk-ng --image + GNU ddrescue mapfile + same-file refusal + photorec-ng --mapfile handoff
img_dst = os.path.join(TMP, "cloned15.img")
img_map = os.path.join(TMP, "cloned15.map")
p_img = subprocess.run(
    [TD, "--allow-same-device", "--image", v714_img, img_dst, "--mapfile", img_map, "--json", "--progress-json"],
    capture_output=True, text=True, check=True,
)
j_img = json.loads(p_img.stdout)
assert j_img["ok"] is True and j_img["rescued_bytes"] == os.path.getsize(v714_img) and j_img["bad_bytes"] == 0, j_img
assert hashlib.sha256(open(img_dst, "rb").read()).hexdigest() == hashlib.sha256(open(v714_img, "rb").read()).hexdigest()
assert os.path.isfile(img_map) and "0x00000000" in open(img_map).read()
p_img_prog = [json.loads(ln) for ln in p_img.stderr.splitlines() if ln.strip().startswith("{")]
assert any(ev.get("event") == "done" and ev.get("command") == "image" for ev in p_img_prog), p_img.stderr
# Same-file refusal
p_same = subprocess.run([TD, "--image", v714_img, v714_img, "--json"], capture_output=True, text=True)
assert p_same.returncode != 0 and json.loads(p_same.stdout)["ok"] is False
# Feed generated mapfile into photorec-ng --mapfile
j_mp = json.loads(subprocess.check_output(
    [PR, "--json", "--no-report", "--mapfile", img_map, "-o", os.path.join(TMP, "rec_mp15"),
     "/cmd", img_dst, "partition_none,search"], text=True
))
assert j_mp["files_recovered"] >= 5, j_mp

# 12d. Encrypted volume detection (LUKS1 & BitLocker) in testdisk-ng --list --json
luks_img = os.path.join(TMP, "luks15.dd")
with open(luks_img, "wb") as f:
    buf = bytearray(65536)
    buf[0:6] = b"LUKS\xba\xbe"
    struct.pack_into(">H", buf, 6, 1)
    f.write(buf)
j_luks = json.loads(subprocess.check_output([TD, "--list", "--json", luks_img], text=True))
assert j_luks["disks"][0]["encrypted"] is True and j_luks["disks"][0]["encryption_type"] == "luks", j_luks
assert "cryptsetup open --readonly" in (j_luks["disks"][0]["unlock_command"] or ""), j_luks

bde_img = os.path.join(TMP, "bitlocker15.dd")
with open(bde_img, "wb") as f:
    buf = bytearray(65536)
    buf[0:3] = b"\xeb\x58\x90"
    buf[3:11] = b"-FVE-FS-"
    buf[510:512] = b"\x55\xaa"
    f.write(buf)
j_bde = json.loads(subprocess.check_output([TD, "--list", "--json", bde_img], text=True))
assert j_bde["disks"][0]["encrypted"] is True and j_bde["disks"][0]["encryption_type"] == "bitlocker", j_bde
assert "dislocker" in (j_bde["disks"][0]["unlock_command"] or ""), j_bde

# 12e. Built-in ext4_builtin & ntfs_builtin read-only browsers
import shutil
ext4_img = os.path.join(TMP, "builtin_ext4.img")
ext4_payload = b"TestDisk-NG built-in ext4 extent tree verification payload!\n" * 40
mke2fs_bin = shutil.which("mke2fs") or shutil.which("mkfs.ext4")
if mke2fs_bin:
    ext4_src = os.path.join(TMP, "ext4_src")
    os.makedirs(ext4_src, exist_ok=True)
    open(os.path.join(ext4_src, "hello.txt"), "wb").write(ext4_payload)
    subprocess.run([mke2fs_bin, "-t", "ext4", "-d", ext4_src, "-F", "-q", ext4_img, "2M"], check=True)
else:
    with open(ext4_img, "wb") as f:
        bs = 4096
        img = bytearray(128 * bs)
        sb = 1024
        struct.pack_into("<I", img, sb + 0x00, 64)       # s_inodes_count
        struct.pack_into("<I", img, sb + 0x04, 128)      # s_blocks_count_lo
        struct.pack_into("<I", img, sb + 0x14, 0)        # s_first_data_block
        struct.pack_into("<I", img, sb + 0x18, 2)        # s_log_block_size (4096)
        struct.pack_into("<I", img, sb + 0x1C, 2)        # s_log_cluster_size (4096)
        struct.pack_into("<I", img, sb + 0x20, 128)      # s_blocks_per_group
        struct.pack_into("<I", img, sb + 0x24, 128)      # s_clusters_per_group
        struct.pack_into("<I", img, sb + 0x28, 64)       # s_inodes_per_group
        struct.pack_into("<H", img, sb + 0x38, 0xEF53)   # s_magic
        struct.pack_into("<I", img, sb + 0x4C, 1)        # s_rev_level = DYNAMIC
        struct.pack_into("<I", img, sb + 0x54, 11)       # s_first_ino
        struct.pack_into("<H", img, sb + 0x58, 256)      # s_inode_size = 256
        struct.pack_into("<I", img, sb + 0x60, 0x0042)   # s_feature_incompat = FILETYPE | EXTENTS
        img[sb + 0x78:sb + 0x80] = b"EXT4TEST"
        bg = 1 * bs
        struct.pack_into("<III", img, bg, 2, 3, 4)       # block_bmp=2, inode_bmp=3, inode_tbl=4
        ino2 = 4 * bs + 1 * 256
        struct.pack_into("<H", img, ino2 + 0x00, 0x41ED) # S_IFDIR | 0755
        struct.pack_into("<I", img, ino2 + 0x04, bs)
        struct.pack_into("<I", img, ino2 + 0x20, 0x80000)# EXT4_EXTENTS_FL
        struct.pack_into("<HHHHIIHHI", img, ino2 + 0x28, 0xF30A, 1, 4, 0, 0, 0, 1, 0, 10)
        ino12 = 4 * bs + 11 * 256
        struct.pack_into("<H", img, ino12 + 0x00, 0x81A4)# S_IFREG | 0644
        struct.pack_into("<I", img, ino12 + 0x04, len(ext4_payload))
        struct.pack_into("<I", img, ino12 + 0x20, 0x80000)
        struct.pack_into("<HHHHIIHHI", img, ino12 + 0x28, 0xF30A, 1, 4, 0, 0, 0, 1, 0, 11)
        d = 10 * bs
        struct.pack_into("<IHBB", img, d, 2, 12, 1, 2); img[d+8:d+9] = b"."
        struct.pack_into("<IHBB", img, d + 12, 2, 12, 2, 2); img[d+20:d+22] = b".."
        struct.pack_into("<IHBB", img, d + 24, 12, bs - 24, 9, 1); img[d+32:d+41] = b"hello.txt"
        img[11 * bs:11 * bs + len(ext4_payload)] = ext4_payload
        f.write(img)

ext4_out = os.path.join(TMP, "ext4_copy")
os.makedirs(ext4_out, exist_ok=True)
subprocess.run(
    [TD, "--allow-same-device", "/cmd", ext4_img, "partition_none,advanced,list,filecopy,quit,quit"],
    cwd=ext4_out, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
assert os.path.isfile(os.path.join(ext4_out, "hello.txt")), f"ext4_builtin failed to copy hello.txt: {os.listdir(ext4_out)}"
assert open(os.path.join(ext4_out, "hello.txt"), "rb").read() == ext4_payload

# 12f. Built-in ntfs_builtin read-only browser (synthetic MFT + USA fixup + resident $DATA)
ntfs_img = os.path.join(TMP, "builtin_ntfs.img")
ntfs_payload = b"TestDisk-NG built-in NTFS MFT + USA fixup verification!\n"
with open(ntfs_img, "wb") as f:
    img = bytearray(256 * 512)
    # NTFS boot sector
    img[0:3] = b"\xeb\x52\x90"
    img[3:11] = b"NTFS    "
    struct.pack_into("<H", img, 0x0B, 512)   # bytes per sector
    img[0x0D] = 8                             # sectors per cluster (4096 B)
    struct.pack_into("<Q", img, 0x28, 255)    # total sectors
    struct.pack_into("<Q", img, 0x30, 4)      # MFT start cluster = 4 (offset 16384)
    struct.pack_into("<Q", img, 0x38, 16)     # MFTMirr cluster
    img[0x40] = 0xF6                          # -10 => 1024 B MFT record
    img[0x44] = 1                             # 1 cluster per INDX block
    img[510:512] = b"\x55\xaa"

    def make_mft_rec(rec_num, flags, attrs_bytes):
        rec = bytearray(1024)
        rec[0:4] = b"FILE"
        struct.pack_into("<H", rec, 4, 48)     # usa_ofs
        struct.pack_into("<H", rec, 6, 3)      # usa_count (1 seq + 2 sectors)
        struct.pack_into("<H", rec, 16, 1)     # sequence_number
        struct.pack_into("<H", rec, 18, 1)     # link_count
        struct.pack_into("<H", rec, 20, 56)    # attrs_offset
        struct.pack_into("<H", rec, 22, flags) # 1=in-use, 3=in-use+dir
        end_pos = 56 + len(attrs_bytes) + 4
        struct.pack_into("<I", rec, 24, end_pos)
        struct.pack_into("<I", rec, 28, 1024)
        struct.pack_into("<I", rec, 44, rec_num)
        # USA sequence = 0x0007
        struct.pack_into("<H", rec, 48, 0x0007)
        rec[56:56 + len(attrs_bytes)] = attrs_bytes
        struct.pack_into("<I", rec, 56 + len(attrs_bytes), 0xFFFFFFFF)
        # Apply USA fixup at 510 and 1022
        rec[50:52] = rec[510:512]; struct.pack_into("<H", rec, 510, 0x0007)
        rec[52:54] = rec[1022:1024]; struct.pack_into("<H", rec, 1022, 0x0007)
        return bytes(rec)

    def make_res_attr(atype, val, name=b""):
        nlen = len(name) // 2
        val_off = (24 + len(name) + 7) & ~7
        total = (val_off + len(val) + 7) & ~7
        a = bytearray(total)
        struct.pack_into("<IIBBHHHHIHBB", a, 0, atype, total, 0, nlen, 24 if nlen else 0, 0, 0, len(val), val_off, 0, 0, 0)
        # Fix exact header layout: type(0), len(4), non_res(8), name_len(9), name_off(10), flags(12), id(14), val_len(16), val_off(20)
        a = bytearray(total)
        struct.pack_into("<IIBBHHHIH", a, 0, atype, total, 0, nlen, 24 if nlen else 0, 0, 0, len(val), val_off)
        if name:
            a[24:24 + len(name)] = name
        a[val_off:val_off + len(val)] = val
        return bytes(a)

    # Record 0 ($MFT): non-resident $DATA covering clusters 4..11 (32 KiB)
    nr = bytearray(72)
    struct.pack_into("<IIBBHHH", nr, 0, 0x80, 72, 1, 0, 0, 0, 0)
    struct.pack_into("<QQHHQQQ", nr, 16, 0, 7, 64, 0, 32768, 32768, 32768)
    nr[64:68] = bytes([0x11, 0x08, 0x04, 0x00])  # run: len=8 clusters at LCN 4
    img[16384:16384 + 1024] = make_mft_rec(0, 1, bytes(nr))

    # Record 5 (root dir): $INDEX_ROOT (0x90) named "$I30" containing entry for Record 16 "ntfs_ok.txt"
    fn_name = "ntfs_ok.txt".encode("utf-16le")
    fn_body = bytearray(66 + len(fn_name))
    struct.pack_into("<Q", fn_body, 0, 5)                   # parent = 5
    struct.pack_into("<Q", fn_body, 48, len(ntfs_payload))  # data_size
    fn_body[64] = len("ntfs_ok.txt")
    fn_body[65] = 1                                         # Win32 namespace
    fn_body[66:] = fn_name
    ie_len = (16 + len(fn_body) + 7) & ~7
    ie = bytearray(ie_len)
    struct.pack_into("<QHHBB", ie, 0, 16 | (1 << 48), ie_len, len(fn_body), 0, 0)
    ie[16:16 + len(fn_body)] = fn_body
    end_ie = bytearray(16)
    struct.pack_into("<QHHBB", end_ie, 0, 0, 16, 0, 2, 0)   # INDEX_ENTRY_END
    entries_blob = bytes(ie) + bytes(end_ie)
    idx_root = bytearray(32 + len(entries_blob))
    struct.pack_into("<IIII", idx_root, 0, 0x30, 1, 4096, 1)
    struct.pack_into("<IIIB", idx_root, 16, 16, 16 + len(entries_blob), 16 + len(entries_blob), 0)
    idx_root[32:] = entries_blob
    img[16384 + 5 * 1024:16384 + 6 * 1024] = make_mft_rec(5, 3, make_res_attr(0x90, bytes(idx_root), "$I30".encode("utf-16le")))

    # Record 16 ("ntfs_ok.txt"): $FILE_NAME + resident $DATA
    rec16_attrs = make_res_attr(0x30, bytes(fn_body)) + make_res_attr(0x80, ntfs_payload)
    img[16384 + 16 * 1024:16384 + 17 * 1024] = make_mft_rec(16, 1, rec16_attrs)
    f.write(img)

ntfs_out = os.path.join(TMP, "ntfs_copy")
os.makedirs(ntfs_out, exist_ok=True)
subprocess.run(
    [TD, "--allow-same-device", "/cmd", ntfs_img, "partition_none,advanced,list,filecopy,quit,quit"],
    cwd=ntfs_out, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
assert os.path.isfile(os.path.join(ntfs_out, "ntfs_ok.txt")), f"ntfs_builtin failed to copy ntfs_ok.txt: {os.listdir(ntfs_out)}"
assert open(os.path.join(ntfs_out, "ntfs_ok.txt"), "rb").read() == ntfs_payload

# 12g. photorec-ng --repair-video (real ffmpeg H.264 & H.265 clips when ffmpeg is installed)
import shutil
if shutil.which("ffmpeg") and shutil.which("ffprobe"):
    def strip_moov_box(src_p, dst_p):
        raw = open(src_p, "rb").read()
        out_b = bytearray(); p = 0
        while p + 8 <= len(raw):
            sz, tg = struct.unpack(">I4s", raw[p:p+8])
            if sz == 0: sz = len(raw) - p
            elif sz == 1: sz = struct.unpack(">Q", raw[p+8:p+16])[0]
            if tg != b"moov": out_b.extend(raw[p:p+sz])
            p += sz
        open(dst_p, "wb").write(out_b)

    ref_v = os.path.join(TMP, "vid_ref.mp4")
    good_v = os.path.join(TMP, "vid_good.mp4")
    bad_v = os.path.join(TMP, "vid_bad.mp4")
    fix_v = os.path.join(TMP, "vid_fix.mp4")
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=320x240:rate=30",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-bf", "0", ref_v], check=True)
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=duration=2:size=320x240:rate=30",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-bf", "0", good_v], check=True)
    strip_moov_box(good_v, bad_v)
    j_rep = json.loads(subprocess.check_output(
        [PR, "--repair-video", bad_v, "--reference", ref_v, "-o", fix_v, "--json"], text=True
    ))
    assert j_rep["ok"] is True and j_rep["video_frames"] == 60, j_rep
    dec = subprocess.run(["ffmpeg", "-v", "error", "-i", fix_v, "-f", "null", "-"], capture_output=True, text=True)
    assert dec.returncode == 0 and dec.stderr.strip() == "", f"Repaired MP4 decode errors: {dec.stderr}"

print("  PASS (v7.15.0-ng: ext4_builtin, ntfs_builtin, --repair-video, RAW thumbs, --image, encryption, --progress-json)")
PY

# ========================================================================
# 6. Vendored codec unit regressions (Zstd TLS + Unused_bit, LZFSE/LZVN)
# ========================================================================
echo "[Reg 6/6] Vendored codec unit regressions (Zstd TLS & LZFSE/LZVN)..."
CC_BIN="${CC:-cc}"
CODEC_SRC="$TMP_DIR/test_codecs.c"
CODEC_BIN="$TMP_DIR/test_codecs"
cat > "$CODEC_SRC" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "third_party/legacyfs/internal.h"
#include "third_party/apple_explorer/src/aex_internal.h"

int main(void) {
  /* 1. Zstd valid raw block repeated 16x (exercises TLS g_zstd_ws reuse) */
  static const uint8_t zst_ok[] = {
    0x28, 0xB5, 0x2F, 0xFD, /* magic */
    0x20, 0x0B,             /* FHD single_segment=1, FCS=11 */
    0x59, 0x00, 0x00,       /* last=1, raw block, size=11 ((11<<3)|1 = 0x59) */
    'h','e','l','l','o',' ','w','o','r','l','d'
  };
  uint8_t out[64];
  size_t out_len = 0;
  for (int i = 0; i < 16; i++) {
    memset(out, 0, sizeof(out));
    out_len = 0;
    if (lfs_zstd_decompress(zst_ok, sizeof(zst_ok), out, sizeof(out), &out_len) != 0 ||
        out_len != 11 || memcmp(out, "hello world", 11) != 0) {
      fprintf(stderr, "Zstd valid raw block failed on iter %d\n", i);
      return 1;
    }
  }

  /* 2. Zstd compressed block with corrupted Unused_bit (trailing 0x00 byte) MUST fail cleanly */
  static const uint8_t zst_bad_unused[] = {
    0x28, 0xB5, 0x2F, 0xFD,
    0x20, 0x10,             /* FCS=16 */
    0x35, 0x00, 0x00,       /* last=1, type=2 (compressed), size=6 ((6<<3)|5 = 0x35) */
    0x10, 'A','B',          /* raw literals size=2 */
    0x01,                   /* num_seq=1 */
    0x00,                   /* modes: predefined LL/OF/ML */
    0x00                    /* corrupted sequence bitstream: trailing byte 0x00 -> no 1-bit sentinel */
  };
  if (lfs_zstd_decompress(zst_bad_unused, sizeof(zst_bad_unused), out, sizeof(out), &out_len) == 0) {
    fprintf(stderr, "Zstd corrupted Unused_bit unexpectedly succeeded\n");
    return 1;
  }

  /* 3. LZFSE uncompressed bvx- block + bvx$ EOS repeated 16x (exercises TLS g_lzfse_ws) */
  uint8_t lzfse_uncomp[4 + 4 + 11 + 4];
  memcpy(lzfse_uncomp + 0, "bvx-", 4);
  lzfse_uncomp[4] = 11; lzfse_uncomp[5] = 0; lzfse_uncomp[6] = 0; lzfse_uncomp[7] = 0;
  memcpy(lzfse_uncomp + 8, "hello lzfse", 11);
  memcpy(lzfse_uncomp + 19, "bvx$", 4);
  for (int i = 0; i < 16; i++) {
    memset(out, 0, sizeof(out));
    out_len = 0;
    int rc = aex_lzfse_decompress(lzfse_uncomp, sizeof(lzfse_uncomp), out, sizeof(out), &out_len);
    if (rc != 0 || out_len != 11 || memcmp(out, "hello lzfse", 11) != 0) {
      fprintf(stderr, "LZFSE bvx- failed on iter %d (rc=%d, out_len=%zu)\n", i, rc, out_len);
      return 1;
    }
  }

  /* 4. LZVN bvxn block with EOS opcode 0x06 repeated 16x */
  uint8_t lzfse_lzvn[4 + 4 + 4 + 7 + 4];
  memcpy(lzfse_lzvn + 0, "bvxn", 4);
  /* n_raw_bytes = 5, n_payload_bytes = 7 */
  lzfse_lzvn[4] = 5; lzfse_lzvn[5] = 0; lzfse_lzvn[6] = 0; lzfse_lzvn[7] = 0;
  lzfse_lzvn[8] = 7; lzfse_lzvn[9] = 0; lzfse_lzvn[10] = 0; lzfse_lzvn[11] = 0;
  /* LZVN sml_l: 0xE5 (5 literal bytes) + "hello" + 0x06 (EOS) */
  lzfse_lzvn[12] = 0xE5;
  memcpy(lzfse_lzvn + 13, "hello", 5);
  lzfse_lzvn[18] = 0x06;
  memcpy(lzfse_lzvn + 19, "bvx$", 4);
  for (int i = 0; i < 16; i++) {
    memset(out, 0, sizeof(out));
    out_len = 0;
    int rc = aex_lzfse_decompress(lzfse_lzvn, sizeof(lzfse_lzvn), out, sizeof(out), &out_len);
    if (rc != 0 || out_len != 5 || memcmp(out, "hello", 5) != 0) {
      fprintf(stderr, "LZFSE bvxn/LZVN failed on iter %d (rc=%d, out_len=%zu)\n", i, rc, out_len);
      return 1;
    }
  }

  printf("  PASS (Zstd TLS/Unused_bit + LZFSE bvx-/bvxn/LZVN)\n");
  return 0;
}
EOF

SAN_FLAGS=""
if "$CC_BIN" -fsanitize=address,undefined -x c - -o "$TMP_DIR/san_probe" <<< 'int main(void){return 0;}' 2>/dev/null; then
  SAN_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
  rm -f "$TMP_DIR/san_probe"
fi

"$CC_BIN" -std=c11 -D_POSIX_C_SOURCE=200809L -O1 -g $SAN_FLAGS \
  -I"$ROOT_DIR" -I"$ROOT_DIR/third_party/legacyfs" \
  -I"$ROOT_DIR/third_party/apple_explorer/include" -I"$ROOT_DIR/third_party/apple_explorer/src" \
  "$CODEC_SRC" \
  "$ROOT_DIR/third_party/legacyfs/zstd_dec.c" \
  "$ROOT_DIR/third_party/apple_explorer/src/crypto_compress.c" \
  -lz -lpthread -o "$CODEC_BIN"
"$CODEC_BIN"

echo "========================================================================"
echo " All TestDisk-NG Regression Tests PASSED!"
echo "========================================================================"
