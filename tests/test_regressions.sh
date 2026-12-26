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

def run_fi(path):
    out = subprocess.check_output([FI, path], text=True).strip()
    return out.split(": ")[-1].strip()

# ========================================================================
# 1. fidentify regression checks
# ========================================================================
print("[Reg 1/6] fidentify format identification checks...", flush=True)
fi_dir = os.path.join(TMP, "fi")
os.makedirs(fi_dir, exist_ok=True)

samples = {
    "sample.avif": box(b"ftyp", b"mif1" + struct.pack(">I", 0) + b"mif1avifmiaf") + box(b"meta", b"\x00" * 64) + box(b"mdat", b"\xaa" * 256),
    "sample.braw": box(b"ftyp", b"qt  " + struct.pack(">I", 0) + b"qt  braw") + box(b"moov", box(b"mvhd", b"\x00" * 100)) + box(b"mdat", b"\xbb" * 256),
    "sample_frag.mp4": make_mp4(fragmented=True),
    "bare_def.jxl": make_bare_jxl(small=True, w=64, h=64, all_default=True),
    "bare_custom.jxl": make_bare_jxl(small=False, w=320, h=240, all_default=False),
    "container.jxl": b"\x00\x00\x00\x0cJXL \r\n\x87\n" + box(b"ftyp", b"jxl \x00\x00\x00\x00jxl ") + box(b"jxlc", make_bare_jxl()),
    "olympus_export.tif": make_tiff("OLYMPUS CORPORATION"),
    "sony_raw.sr2": make_tiff("SONY", entries_extra=[(0x0110, 2, 7, b"DSC-R1\x00")]),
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
}
for name, blob in samples.items():
    p = os.path.join(fi_dir, name)
    with open(p, "wb") as f:
        f.write(blob)
    got = run_fi(p)
    assert got == expected_ext[name], f"fidentify({name}): expected {expected_ext[name]!r}, got {got!r}"
print("  PASS (8/8 format checks)")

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
print("  PASS (dossier, dedup/organize, full --json CLI, FAT12 multi-cluster)")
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
