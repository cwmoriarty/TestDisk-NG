#!/usr/bin/env bash
#
# test_real_fs_corpus.sh
# Real OS-formatted filesystem verification suite for TestDisk-NG.
# Creates genuine filesystem images using native OS formatters (macOS hdiutil/ditto
# and Linux mkfs.*/mksquashfs/mkfs.erofs/xorriso/zpool), extracts files read-only
# via testdisk-ng, and verifies byte-for-byte SHA-256 parity on every file.
#

set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ -x "$ROOT_DIR/src/testdisk-ng" ]; then
  TESTDISK="$ROOT_DIR/src/testdisk-ng"
elif command -v testdisk-ng >/dev/null 2>&1; then
  TESTDISK="$(command -v testdisk-ng)"
else
  echo "Error: testdisk-ng binary not found. Run 'make' first."
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/testdisk_realfs_XXXXXX)"
ATTACHED_DEVS=()
MOUNTED_DIRS=()

cleanup() {
  for d in "${MOUNTED_DIRS[@]:-}"; do
    [ -n "$d" ] && sudo umount "$d" >/dev/null 2>&1 || true
  done
  for dev in "${ATTACHED_DEVS[@]:-}"; do
    [ -n "$dev" ] && hdiutil detach -force "$dev" >/dev/null 2>&1 || true
  done
  chmod -R u+w "$TMP_DIR" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Build a realistic source corpus: nested folders, multi-block high-entropy binary,
# highly compressible text (to exercise FS compression), tiny file, 0-byte file, and UTF-8 names.
CORPUS_DIR="$TMP_DIR/corpus"
mkdir -p "$CORPUS_DIR/nested/deep/level3" "$CORPUS_DIR/binary" "$CORPUS_DIR/text" "$CORPUS_DIR/utf8" "$CORPUS_DIR/many"

python3 - "$CORPUS_DIR" <<'PY'
import hashlib, os, sys
root = sys.argv[1]

# 1. High-entropy 600 KiB binary (crosses ~150 4KiB blocks / multiple extents)
seed = b"testdisk-ng-real-fs-corpus-seed-2026"
blob = bytearray()
for _ in range(19200):  # 19200 * 32 = 614,400 bytes (600 KiB)
    seed = hashlib.sha256(seed).digest()
    blob.extend(seed)
open(os.path.join(root, "binary/rand_600k.bin"), "wb").write(blob)

# 2. Highly compressible 256 KiB text (triggers zlib/zstd/lzfse/decmpfs compression)
line = b"TestDisk-NG real filesystem verification line 0123456789 abcdefghijklmnopqrstuvwxyz\n"
open(os.path.join(root, "text/compressible_256k.txt"), "wb").write(line * 3200)

# 3. Nested deep file
open(os.path.join(root, "nested/deep/level3/ledger.csv"), "wb").write(
    b"id,status,amount\n1,verified,100.50\n2,verified,250.75\n3,verified,999.00\n"
)

# 4. Small inline-candidate file (19 bytes)
open(os.path.join(root, "tiny.txt"), "wb").write(b"hello-real-fs-test\n")

# 5. Zero-byte file
open(os.path.join(root, "empty.dat"), "wb").close()

# 6. UTF-8 accented & CJK filenames
open(os.path.join(root, "utf8/cafe_notes.txt"), "wb").write("UTF-8 payload: café naïve résumé 日本語\n".encode("utf-8"))
open(os.path.join(root, "utf8/café_résumé.txt"), "wb").write("Accented filename payload verified.\n".encode("utf-8"))

# 7. 140 files in one directory to force real multi-node B-tree / directory-block splits (> 4 KiB)
for idx in range(140):
    open(os.path.join(root, f"many/entry_{idx:03d}.txt"), "wb").write(f"btree-split-item-{idx:03d}\n".encode("ascii"))
PY

# Helper: verify extracted directory contains every expected file with identical SHA-256.
# Optional args:
#   --ascii-only : skip non-ASCII filenames (e.g. plain ISO9660/FAT short names if needed)
#   --ci-names   : match paths case-insensitively (e.g. FAT/ISO uppercase)
#   --extra-file <rel>:<sha256> : also verify an extra file (e.g. ditto --hfsCompression file)
verify_extract() {
  local label="$1"
  local expected_root="$2"
  local actual_root="$3"
  shift 3
  python3 - "$label" "$expected_root" "$actual_root" "$@" <<'PY'
import hashlib, os, sys, unicodedata

label, exp_root, act_root = sys.argv[1:4]
opts = sys.argv[4:]
ascii_only = "--ascii-only" in opts
ci_names = "--ci-names" in opts
extras = []
for i, o in enumerate(opts):
    if o == "--extra-file" and i + 1 < len(opts):
        rel, digest = opts[i + 1].split(":", 1)
        extras.append((rel, digest))

def norm_rel(p):
    p = unicodedata.normalize("NFC", p)
    return p.lower() if ci_names else p

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

# Build map of extracted files (normalized relative path -> actual full path)
act_map = {}
for root, _, files in os.walk(act_root):
    for fn in files:
        if fn == "testdisk.log" and root == act_root:
            continue
        full = os.path.join(root, fn)
        rel = os.path.relpath(full, act_root).replace("\\", "/")
        act_map[norm_rel(rel)] = full

checked = 0
for root, _, files in os.walk(exp_root):
    for fn in files:
        full = os.path.join(root, fn)
        rel = os.path.relpath(full, exp_root).replace("\\", "/")
        if ascii_only and not all(ord(c) < 128 for c in rel):
            continue
        key = norm_rel(rel)
        if key not in act_map:
            print(f"FAILED [{label}]: missing extracted file '{rel}' (extracted keys: {sorted(act_map.keys())[:20]})", file=sys.stderr)
            sys.exit(1)
        exp_h = sha256_file(full)
        act_h = sha256_file(act_map[key])
        if exp_h != act_h:
            exp_sz = os.path.getsize(full)
            act_sz = os.path.getsize(act_map[key])
            print(f"FAILED [{label}]: SHA-256 mismatch on '{rel}' (expected {exp_sz}B {exp_h[:12]}, got {act_sz}B {act_h[:12]})", file=sys.stderr)
            sys.exit(1)
        checked += 1

for rel, exp_h in extras:
    key = norm_rel(rel)
    if key not in act_map:
        print(f"FAILED [{label}]: missing extra file '{rel}' (extracted keys: {sorted(act_map.keys())[:20]})", file=sys.stderr)
        sys.exit(1)
    act_h = sha256_file(act_map[key])
    if exp_h != act_h:
        print(f"FAILED [{label}]: SHA-256 mismatch on extra file '{rel}' (expected {exp_h[:12]}, got {act_h[:12]})", file=sys.stderr)
        sys.exit(1)
    checked += 1

print(f"PASSED ({checked} files SHA-256 verified)")
PY
}

# Helper: wrap a raw partition image inside an MBR partition table (starts at LBA 2048)
wrap_mbr() {
  local raw_part="$1"
  local mbr_img="$2"
  local part_type="$3"
  python3 - "$raw_part" "$mbr_img" "$part_type" <<'PY'
import os, struct, sys
raw_p, out_p, ptype_s = sys.argv[1:4]
ptype = int(ptype_s, 0)
part_sz = os.path.getsize(raw_p)
part_secs = (part_sz + 511) // 512
lead = 2048 * 512
with open(out_p, "wb") as out:
    mbr = bytearray(lead)
    struct.pack_into("<BBBBBBBBII", mbr, 446, 0x80, 0, 1, 0, ptype, 0xFE, 0xFF, 0xFF, 2048, part_secs)
    mbr[510:512] = b"\x55\xAA"
    out.write(mbr)
    with open(raw_p, "rb") as src:
        while True:
            buf = src.read(1024 * 1024)
            if not buf:
                break
            out.write(buf)
    rem = part_secs * 512 - part_sz
    if rem:
        out.write(b"\x00" * rem)
PY
}

run_testdisk_extract() {
  local img="$1"
  local out_dir="$2"
  local cmd_seq="$3"
  mkdir -p "$out_dir"
  (cd "$out_dir" && TERM=xterm "$TESTDISK" /log /cmd "$img" "$cmd_seq" >/dev/null 2>&1) || {
    echo "FAILED: testdisk-ng exited non-zero on $img ($cmd_seq)" >&2
    tail -n 40 "$out_dir/testdisk.log" >&2 || true
    return 1
  }
}

echo "========================================================================"
echo " Starting Real OS-Formatted Filesystem Corpus Suite"
echo " OS: $(uname -s) | Binary: $TESTDISK"
echo " Working directory: $TMP_DIR"
echo "========================================================================"

TESTED_COUNT=0
FAILED_COUNT=0
FAILED_LABELS=()

record_check() {
  local label="$1"
  shift
  if "$@"; then
    TESTED_COUNT=$((TESTED_COUNT + 1))
  else
    FAILED_COUNT=$((FAILED_COUNT + 1))
    FAILED_LABELS+=("$label")
  fi
}

extract_and_verify() {
  local label="$1"
  local img="$2"
  local out_dir="$3"
  local cmd_seq="$4"
  shift 4
  if ! run_testdisk_extract "$img" "$out_dir" "$cmd_seq"; then
    return 1
  fi
  verify_extract "$label" "$CORPUS_DIR" "$out_dir" "$@"
}

# ========================================================================
# macOS native real filesystem tests (hdiutil + ditto --hfsCompression)
# ========================================================================
if [ "$(uname -s)" = "Darwin" ]; then
  if ! command -v hdiutil >/dev/null 2>&1; then
    echo "ERROR: hdiutil required on macOS"
    exit 1
  fi

  hdi_detach() {
    local dev="$1"
    for _ in 1 2 3; do
      if hdiutil detach "$dev" >/dev/null 2>&1; then
        return 0
      fi
      sleep 0.5
    done
    hdiutil detach -force "$dev" >/dev/null 2>&1 || true
  }

  hdi_create_retry() {
    for _ in 1 2 3; do
      if hdiutil "$@" >/dev/null 2>&1; then
        return 0
      fi
      sleep 0.5
    done
    hdiutil "$@" >/dev/null
  }

  # Helper for APFS / APFSX / HFS+ / HFSX with real Apple kernel decmpfs compression
  test_macos_apple_fs() {
    local label="$1"
    local fs_arg="$2"
    local volname="$3"
    local dmg="$TMP_DIR/${volname}.dmg"
    local mnt="$TMP_DIR/mnt_${volname}"
    local out_dir="$TMP_DIR/out_${volname}"

    echo -n "[RealFS] macOS $label (hdiutil + ditto --hfsCompression)... "
    hdi_create_retry create -size 32m -layout GPTSPUD -fs "$fs_arg" -volname "$volname" -type UDIF -ov "$dmg"

    # Attach read-write with -nobrowse, populate corpus, and add a real kernel-compressed decmpfs file
    local extra_args=()
    mkdir -p "$mnt"
    local dev_node
    dev_node="$(hdiutil attach -nobrowse -mountpoint "$mnt" "$dmg" 2>/dev/null | awk 'NR==1{print $1}')"
    if [ -z "$dev_node" ]; then
      echo "FAILED: unable to attach $dmg" >&2
      exit 1
    fi
    ATTACHED_DEVS+=("$dev_node")
    cp -R "$CORPUS_DIR"/. "$mnt"/
    local comp_src="$CORPUS_DIR/text/compressible_256k.txt"
    local comp_sha
    comp_sha="$(shasum -a 256 "$comp_src" | awk '{print $1}')"
    mkdir -p "$mnt/compressed"
    if ditto --hfsCompression "$comp_src" "$mnt/compressed/decmpfs_256k.txt" 2>/dev/null; then
      local cflags
      cflags="$(stat -f %f "$mnt/compressed/decmpfs_256k.txt" 2>/dev/null || echo 0)"
      if [ $((cflags & 32)) -eq 0 ]; then
        echo "FAILED: ditto --hfsCompression did not set UF_COMPRESSED on $label (flags=$cflags)" >&2
        exit 1
      fi
      extra_args=(--extra-file "compressed/decmpfs_256k.txt:$comp_sha")
    fi
    sync
    hdi_detach "$dev_node"

    run_testdisk_extract "$dmg" "$out_dir" "advanced,list,recursive,filecopy,quit,quit"
    verify_extract "$label" "$CORPUS_DIR" "$out_dir" "${extra_args[@]}"
    TESTED_COUNT=$((TESTED_COUNT + 1))
  }

  test_macos_apple_fs "APFS" "APFS" "RealAPFS"
  test_macos_apple_fs "APFS Case-Sensitive" "Case-sensitive APFS" "RealAPFSX"
  test_macos_apple_fs "HFS+" "HFS+" "RealHFSP"
  test_macos_apple_fs "HFSX Case-Sensitive" "Case-sensitive HFS+" "RealHFSX"

  # Real macOS FAT32 (MBR)
  echo -n "[RealFS] macOS FAT32 (hdiutil MS-DOS)... "
  FAT_DMG="$TMP_DIR/real_fat32.dmg"
  FAT_OUT="$TMP_DIR/out_fat32"
  hdi_create_retry create -size 40m -layout MBRSPUD -fs MS-DOS -volname REALFAT32 -srcfolder "$CORPUS_DIR" -format UDRW -ov "$FAT_DMG"
  run_testdisk_extract "$FAT_DMG" "$FAT_OUT" "advanced,list,recursive,filecopy,quit,quit"
  verify_extract "macOS FAT32" "$CORPUS_DIR" "$FAT_OUT" --ci-names
  TESTED_COUNT=$((TESTED_COUNT + 1))

  # Real macOS ExFAT (MBR)
  echo -n "[RealFS] macOS ExFAT (hdiutil ExFAT)... "
  EXFAT_DMG="$TMP_DIR/real_exfat.dmg"
  EXFAT_OUT="$TMP_DIR/out_exfat"
  hdi_create_retry create -size 32m -layout MBRSPUD -fs ExFAT -volname REALEXFAT -srcfolder "$CORPUS_DIR" -format UDRW -ov "$EXFAT_DMG"
  run_testdisk_extract "$EXFAT_DMG" "$EXFAT_OUT" "advanced,list,recursive,filecopy,quit,quit"
  verify_extract "macOS ExFAT" "$CORPUS_DIR" "$EXFAT_OUT"
  TESTED_COUNT=$((TESTED_COUNT + 1))

  # Real macOS UDF (hdiutil makehybrid -udf)
  echo -n "[RealFS] macOS UDF (hdiutil makehybrid -udf)... "
  UDF_RAW="$TMP_DIR/real_udf.iso"
  UDF_MBR="$TMP_DIR/real_udf_mbr.img"
  UDF_OUT="$TMP_DIR/out_udf"
  hdi_create_retry makehybrid -udf -default-volume-name REALUDF -o "$UDF_RAW" "$CORPUS_DIR"
  wrap_mbr "$UDF_RAW" "$UDF_MBR" 0x07
  run_testdisk_extract "$UDF_MBR" "$UDF_OUT" "advanced,list,recursive,filecopy,quit,quit"
  verify_extract "macOS UDF" "$CORPUS_DIR" "$UDF_OUT"
  TESTED_COUNT=$((TESTED_COUNT + 1))

  # Real macOS ISO9660 + Joliet (hdiutil makehybrid -iso -joliet)
  echo -n "[RealFS] macOS ISO9660/Joliet (hdiutil makehybrid -iso -joliet)... "
  ISO_RAW="$TMP_DIR/real_iso.iso"
  ISO_OUT="$TMP_DIR/out_iso"
  hdi_create_retry makehybrid -iso -joliet -default-volume-name REALISO -o "$ISO_RAW" "$CORPUS_DIR"
  run_testdisk_extract "$ISO_RAW" "$ISO_OUT" "partition_none,advanced,list,recursive,filecopy,quit,quit"
  verify_extract "macOS ISO9660/Joliet" "$CORPUS_DIR" "$ISO_OUT"
  TESTED_COUNT=$((TESTED_COUNT + 1))
fi

# ========================================================================
# Linux native real filesystem tests (mkfs.*, mksquashfs, mkfs.erofs, xorriso, loop mounts)
# ========================================================================
if [ "$(uname -s)" = "Linux" ]; then
  CAN_SUDO_MOUNT=0
  if sudo -n true 2>/dev/null; then
    CAN_SUDO_MOUNT=1
  fi

  # 1. ext4 (mkfs.ext4 -d — requires libext2fs compiled into testdisk-ng)
  if command -v mkfs.ext4 >/dev/null 2>&1; then
    echo -n "[RealFS] Linux ext4 (mkfs.ext4 -d)... "
    if "$TESTDISK" --version 2>/dev/null | grep -q "ext2fs lib: none"; then
      echo "SKIPPED (testdisk-ng built without libext2fs)"
    else
      EXT4_RAW="$TMP_DIR/ext4.part"
      EXT4_MBR="$TMP_DIR/ext4_mbr.img"
      EXT4_OUT="$TMP_DIR/out_ext4"
      truncate -s 32M "$EXT4_RAW"
      mkfs.ext4 -q -F -L REALEXT4 -d "$CORPUS_DIR" "$EXT4_RAW" >/dev/null
      wrap_mbr "$EXT4_RAW" "$EXT4_MBR" 0x83
      record_check "Linux ext4" extract_and_verify "Linux ext4" "$EXT4_MBR" "$EXT4_OUT" "advanced,list,recursive,filecopy,quit,quit"
    fi
  fi

  # 2. SquashFS (zlib & zstd — no root needed!)
  if command -v mksquashfs >/dev/null 2>&1; then
    for comp in gzip zstd; do
      echo -n "[RealFS] Linux SquashFS ($comp)... "
      SQ_RAW="$TMP_DIR/sq_${comp}.part"
      SQ_MBR="$TMP_DIR/sq_${comp}_mbr.img"
      SQ_OUT="$TMP_DIR/out_sq_${comp}"
      if mksquashfs "$CORPUS_DIR" "$SQ_RAW" -comp "$comp" -noappend -quiet >/dev/null 2>&1; then
        wrap_mbr "$SQ_RAW" "$SQ_MBR" 0x83
        record_check "Linux SquashFS ($comp)" extract_and_verify "Linux SquashFS ($comp)" "$SQ_MBR" "$SQ_OUT" "advanced,list,recursive,filecopy,quit,quit"
      else
        echo "SKIPPED ($comp unsupported by mksquashfs)"
      fi
    done
  fi

  # 3. EROFS (mkfs.erofs — no root needed!)
  if command -v mkfs.erofs >/dev/null 2>&1; then
    echo -n "[RealFS] Linux EROFS (mkfs.erofs)... "
    EROFS_RAW="$TMP_DIR/erofs.part"
    EROFS_MBR="$TMP_DIR/erofs_mbr.img"
    EROFS_OUT="$TMP_DIR/out_erofs"
    if ! mkfs.erofs -L REALEROFS "$EROFS_RAW" "$CORPUS_DIR" >/dev/null 2>&1; then
      mkfs.erofs "$EROFS_RAW" "$CORPUS_DIR" >/dev/null 2>&1
    fi
    wrap_mbr "$EROFS_RAW" "$EROFS_MBR" 0x83
    record_check "Linux EROFS" extract_and_verify "Linux EROFS" "$EROFS_MBR" "$EROFS_OUT" "advanced,list,recursive,filecopy,quit,quit"
  fi

  # 4. ISO9660 + Rock Ridge + Joliet (xorriso — no root needed!)
  if command -v xorriso >/dev/null 2>&1; then
    echo -n "[RealFS] Linux ISO9660/RockRidge/Joliet (xorriso)... "
    ISO_RAW="$TMP_DIR/linux_iso.iso"
    ISO_OUT="$TMP_DIR/out_iso"
    xorriso -as mkisofs -R -J -V REALISO -o "$ISO_RAW" "$CORPUS_DIR" >/dev/null 2>&1
    record_check "Linux ISO9660" extract_and_verify "Linux ISO9660" "$ISO_RAW" "$ISO_OUT" "partition_none,advanced,list,recursive,filecopy,quit,quit"
  fi

  # 5. Btrfs (mkfs.btrfs -r, plus loop-mounted zlib & zstd compression if sudo available!)
  if command -v mkfs.btrfs >/dev/null 2>&1; then
    echo -n "[RealFS] Linux Btrfs (mkfs.btrfs -r)... "
    BTR_RAW="$TMP_DIR/btrfs.part"
    BTR_MBR="$TMP_DIR/btrfs_mbr.img"
    BTR_OUT="$TMP_DIR/out_btrfs"
    truncate -s 128M "$BTR_RAW"
    mkfs.btrfs -q -f -L REALBTRFS -r "$CORPUS_DIR" "$BTR_RAW" >/dev/null
    wrap_mbr "$BTR_RAW" "$BTR_MBR" 0x83
    record_check "Linux Btrfs" extract_and_verify "Linux Btrfs" "$BTR_MBR" "$BTR_OUT" "advanced,list,recursive,filecopy,quit,quit"

    if [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
      for bcomp in zlib zstd; do
        echo -n "[RealFS] Linux Btrfs (kernel mount -o compress-force=$bcomp)... "
        BC_RAW="$TMP_DIR/btrfs_${bcomp}.part"
        BC_MBR="$TMP_DIR/btrfs_${bcomp}_mbr.img"
        BC_MNT="$TMP_DIR/mnt_btrfs_${bcomp}"
        BC_OUT="$TMP_DIR/out_btrfs_${bcomp}"
        truncate -s 128M "$BC_RAW"
        mkfs.btrfs -q -f -L "BTR_${bcomp}" "$BC_RAW" >/dev/null
        mkdir -p "$BC_MNT"
        if sudo mount -o "loop,compress-force=$bcomp" "$BC_RAW" "$BC_MNT" 2>/dev/null; then
          MOUNTED_DIRS+=("$BC_MNT")
          sudo cp -a "$CORPUS_DIR"/. "$BC_MNT"/
          sync
          sudo umount "$BC_MNT"
          wrap_mbr "$BC_RAW" "$BC_MBR" 0x83
          record_check "Linux Btrfs ($bcomp)" extract_and_verify "Linux Btrfs ($bcomp)" "$BC_MBR" "$BC_OUT" "advanced,list,recursive,filecopy,quit,quit"
        else
          echo "SKIPPED (loop mount unavailable)"
        fi
      done
    fi
  fi

  # 6. XFS v5 (kernel loop mount with sudo)
  if command -v mkfs.xfs >/dev/null 2>&1 && [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
    echo -n "[RealFS] Linux XFS v5 (mkfs.xfs + kernel mount)... "
    XFS_RAW="$TMP_DIR/xfs.part"
    XFS_MBR="$TMP_DIR/xfs_mbr.img"
    XFS_MNT="$TMP_DIR/mnt_xfs"
    XFS_OUT="$TMP_DIR/out_xfs"
    truncate -s 320M "$XFS_RAW"
    mkfs.xfs -q -f -L REALXFS "$XFS_RAW" >/dev/null
    mkdir -p "$XFS_MNT"
    if sudo mount -o loop "$XFS_RAW" "$XFS_MNT" 2>/dev/null; then
      MOUNTED_DIRS+=("$XFS_MNT")
      sudo cp -a "$CORPUS_DIR"/. "$XFS_MNT"/
      sync
      sudo umount "$XFS_MNT"
      wrap_mbr "$XFS_RAW" "$XFS_MBR" 0x83
      record_check "Linux XFS v5" extract_and_verify "Linux XFS v5" "$XFS_MBR" "$XFS_OUT" "advanced,list,recursive,filecopy,quit,quit"
    else
      echo "SKIPPED (loop mount unavailable)"
    fi
  fi

  # 7. F2FS (mkfs.f2fs + kernel loop mount with sudo)
  if command -v mkfs.f2fs >/dev/null 2>&1 && [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
    echo -n "[RealFS] Linux F2FS (mkfs.f2fs + kernel mount)... "
    F2_RAW="$TMP_DIR/f2fs.part"
    F2_MBR="$TMP_DIR/f2fs_mbr.img"
    F2_MNT="$TMP_DIR/mnt_f2fs"
    F2_OUT="$TMP_DIR/out_f2fs"
    truncate -s 128M "$F2_RAW"
    mkfs.f2fs -q -f -l REALF2FS "$F2_RAW" >/dev/null
    mkdir -p "$F2_MNT"
    if sudo mount -o loop "$F2_RAW" "$F2_MNT" 2>/dev/null; then
      MOUNTED_DIRS+=("$F2_MNT")
      sudo cp -a "$CORPUS_DIR"/. "$F2_MNT"/
      sync
      sudo umount "$F2_MNT"
      wrap_mbr "$F2_RAW" "$F2_MBR" 0x83
      record_check "Linux F2FS" extract_and_verify "Linux F2FS" "$F2_MBR" "$F2_OUT" "advanced,list,recursive,filecopy,quit,quit"
    else
      echo "SKIPPED (loop mount unavailable)"
    fi
  fi

  # 8. UDF (mkfs.udf + kernel loop mount with sudo)
  if command -v mkfs.udf >/dev/null 2>&1 && [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
    echo -n "[RealFS] Linux UDF (mkfs.udf + kernel mount)... "
    UDF_RAW="$TMP_DIR/udf.part"
    UDF_MBR="$TMP_DIR/udf_mbr.img"
    UDF_MNT="$TMP_DIR/mnt_udf"
    UDF_OUT="$TMP_DIR/out_udf"
    truncate -s 32M "$UDF_RAW"
    mkfs.udf -b 2048 -l REALUDF "$UDF_RAW" >/dev/null 2>&1
    mkdir -p "$UDF_MNT"
    if sudo mount -o loop "$UDF_RAW" "$UDF_MNT" 2>/dev/null; then
      MOUNTED_DIRS+=("$UDF_MNT")
      sudo cp -a "$CORPUS_DIR"/. "$UDF_MNT"/
      sync
      sudo umount "$UDF_MNT"
      wrap_mbr "$UDF_RAW" "$UDF_MBR" 0x07
      record_check "Linux UDF" extract_and_verify "Linux UDF" "$UDF_MBR" "$UDF_OUT" "advanced,list,recursive,filecopy,quit,quit"
    else
      echo "SKIPPED (loop mount unavailable)"
    fi
  fi

  # 9. Minix v3 (mkfs.minix + kernel loop mount with sudo)
  if command -v mkfs.minix >/dev/null 2>&1 && [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
    echo -n "[RealFS] Linux Minix v3 (mkfs.minix -3 + kernel mount)... "
    MNX_RAW="$TMP_DIR/minix.part"
    MNX_MBR="$TMP_DIR/minix_mbr.img"
    MNX_MNT="$TMP_DIR/mnt_minix"
    MNX_OUT="$TMP_DIR/out_minix"
    truncate -s 16M "$MNX_RAW"
    mkfs.minix -3 "$MNX_RAW" >/dev/null
    mkdir -p "$MNX_MNT"
    if sudo mount -t minix -o loop "$MNX_RAW" "$MNX_MNT" 2>/dev/null; then
      MOUNTED_DIRS+=("$MNX_MNT")
      sudo cp -a "$CORPUS_DIR"/. "$MNX_MNT"/
      sync
      sudo umount "$MNX_MNT"
      wrap_mbr "$MNX_RAW" "$MNX_MBR" 0x81
      record_check "Linux Minix v3" extract_and_verify "Linux Minix v3" "$MNX_MBR" "$MNX_OUT" "advanced,list,recursive,filecopy,quit,quit"
    else
      echo "SKIPPED (minix kernel mount unavailable)"
    fi
  fi

  # 10. FAT32 & ExFAT (mkfs.vfat / mkfs.exfat + loop mount)
  if command -v mkfs.vfat >/dev/null 2>&1 && [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
    echo -n "[RealFS] Linux FAT32 (mkfs.vfat + kernel mount)... "
    FAT_RAW="$TMP_DIR/fat32.part"
    FAT_MBR="$TMP_DIR/fat32_mbr.img"
    FAT_MNT="$TMP_DIR/mnt_fat32"
    FAT_OUT="$TMP_DIR/out_fat32"
    truncate -s 40M "$FAT_RAW"
    mkfs.vfat -F 32 -n REALFAT32 "$FAT_RAW" >/dev/null
    mkdir -p "$FAT_MNT"
    if sudo mount -o loop,utf8=1 "$FAT_RAW" "$FAT_MNT" 2>/dev/null; then
      MOUNTED_DIRS+=("$FAT_MNT")
      sudo cp -r "$CORPUS_DIR"/. "$FAT_MNT"/
      sync
      sudo umount "$FAT_MNT"
      wrap_mbr "$FAT_RAW" "$FAT_MBR" 0x0C
      record_check "Linux FAT32" extract_and_verify "Linux FAT32" "$FAT_MBR" "$FAT_OUT" "advanced,list,recursive,filecopy,quit,quit" --ci-names
    else
      echo "SKIPPED (loop mount unavailable)"
    fi
  fi

  if command -v mkfs.exfat >/dev/null 2>&1 && [ "$CAN_SUDO_MOUNT" -eq 1 ]; then
    echo -n "[RealFS] Linux ExFAT (mkfs.exfat + kernel mount)... "
    EX_RAW="$TMP_DIR/exfat.part"
    EX_MBR="$TMP_DIR/exfat_mbr.img"
    EX_MNT="$TMP_DIR/mnt_exfat"
    EX_OUT="$TMP_DIR/out_exfat"
    truncate -s 32M "$EX_RAW"
    mkfs.exfat -L REALEXFAT "$EX_RAW" >/dev/null 2>&1
    mkdir -p "$EX_MNT"
    if sudo mount -o loop "$EX_RAW" "$EX_MNT" 2>/dev/null; then
      MOUNTED_DIRS+=("$EX_MNT")
      sudo cp -r "$CORPUS_DIR"/. "$EX_MNT"/
      sync
      sudo umount "$EX_MNT"
      wrap_mbr "$EX_RAW" "$EX_MBR" 0x07
      record_check "Linux ExFAT" extract_and_verify "Linux ExFAT" "$EX_MBR" "$EX_OUT" "advanced,list,recursive,filecopy,quit,quit"
    else
      echo "SKIPPED (loop mount unavailable)"
    fi
  fi
fi

if [ "$FAILED_COUNT" -gt 0 ]; then
  echo "========================================================================"
  echo " Real OS Filesystem Corpus Suite FAILED ($FAILED_COUNT failed, $TESTED_COUNT passed)"
  echo " Failed filesystems: ${FAILED_LABELS[*]}"
  echo "========================================================================"
  exit 1
fi

if [ "$TESTED_COUNT" -lt 1 ]; then
  echo "ERROR: No real OS filesystems were tested on $(uname -s)!"
  exit 1
fi

echo "========================================================================"
echo " Real OS Filesystem Corpus Suite PASSED ($TESTED_COUNT real filesystems verified!)"
echo "========================================================================"
