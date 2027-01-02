# TestDisk-NG and PhotoRec-NG

[![Build and Release](https://github.com/cwmoriarty/TestDisk-NG/actions/workflows/build.yml/badge.svg)](https://github.com/cwmoriarty/TestDisk-NG/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/cwmoriarty/TestDisk-NG?label=release)](https://github.com/cwmoriarty/TestDisk-NG/releases/latest)
[![License: GPL v2+](https://img.shields.io/badge/License-GPL_v2%2B-blue.svg)](COPYING)

Recover lost partitions, browse damaged drives, and carve deleted files from the terminal on **macOS** and **Linux**, with automatic undo snapshots before any disk write.

**Homepage:** [https://cwmoriarty.github.io/TestDisk-NG/](https://cwmoriarty.github.io/TestDisk-NG/) · [Live Sample Dossier](https://cwmoriarty.github.io/TestDisk-NG/sample-dossier.html)

Built on Christophe Grenier's TestDisk/PhotoRec foundation, with an updated terminal UI, automatic safety rollback (`--undo`), S.M.A.R.T. health checks, bad-sector timeouts, and built-in Apple and Linux filesystem browsing via [apple-explorer](https://github.com/cwmoriarty/apple-explorer) and [legacyfs](https://github.com/cwmoriarty/legacyfs).

## Quick Start

### Homebrew (macOS and Linux)
```bash
brew install cwmoriarty/tap/testdisk-ng
```

> [!NOTE]
> If Homebrew says `Refusing to load formula ... from untrusted tap`, trust the tap once, then install again:
> ```bash
> brew trust cwmoriarty/tap
> ```

### Prebuilt Binaries
Download the archive for **macOS 13+ (`arm64`)**, **Linux (`x86_64`, glibc 2.35+)**, or **Linux (`arm64`)** from [Releases](https://github.com/cwmoriarty/TestDisk-NG/releases/latest) (Intel Macs are supported via Homebrew or building from source):
```bash
shasum -a 256 -c testdisk-ng-v7.15.0-ng-macos-arm64.tar.gz.sha256
tar -xzf testdisk-ng-v7.15.0-ng-macos-arm64.tar.gz
# macOS only: clear Gatekeeper quarantine if unsigned
xattr -dr com.apple.quarantine ./bin
sudo ./bin/testdisk-ng
```

### Everyday Recovery Steps
1. Run `sudo testdisk-ng --doctor` first to check permissions, macOS Full Disk Access, and available disk space.
2. On macOS, unmount external disks before writing partition tables: `diskutil unmountDisk /dev/diskN` (if macOS reports `Operation not permitted`, enable **System Settings -> Privacy & Security -> Full Disk Access** for your Terminal app, then quit with **Cmd+Q** and reopen Terminal).
3. Run `sudo testdisk-ng` (or `sudo photorec-ng` for raw file carving).
4. Select your drive or disk image and scan partitions.
5. Press **`[P]` List Files** to browse folders and **`[C]` Copy** to copy files to a safe destination on another drive.
6. Before TestDisk-NG writes any partition table change, it automatically saves a portable CRC32-verified backup snapshot (`testdisk_undo_disk2_<timestamp>.bin`, `TDUNDO02` format) that you can restore with `--undo`.

## What It Recovers

- **Apple Drives & Time Machine (`apple-explorer` v0.4.4):** Browse and copy files from Classic HFS, HFS+/HFSX (including `Backups.backupdb` and Alternate Volume Header recovery), and APFS volumes (with cached OMAP/B-tree lookups, `/Snapshots` and `/Backups` timelines using per-snapshot OMAP trees, preserved POSIX permissions, stream-backed `decmpfs`, and LZFSE decompression).
- **Linux, BSD, Flash & Pool Drives (`legacyfs` v0.7.1):** Browse and copy files from `Bcachefs`, `F2FS`, `OpenZFS` (with recursive child datasets, Zstd, and RAID-Z2 Q-parity), multi-device `Btrfs` pools (including subvolumes and snapshots), `XFS` (with multi-block directories), `ReiserFS`, `UFS/UFS2`, `JFS`, `UDF`, `SquashFS`, `EROFS`, `ISO9660`, `CramFS`, `ROMFS`, `Minix`, and `SysV` partitions.
- **Standard Partitions, Built-In ext4/NTFS, Video Repair & Forensic Reports:** Built-in read-only `[P] List Files` for `ext2/ext3/ext4` (64-bit, extent trees, deleted entries), `NTFS` (MFT, INDX, LZNT1, deleted entries), `FAT`, `exFAT`, Apple, and Unix filesystems with zero external filesystem library dependencies on macOS and Linux; `testdisk-ng --image` 3-phase read-only bad-sector cloner with resumable GNU `ddrescue` mapfiles; multi-core partition Quick Search; plus `photorec-ng` carving across 355+ file families (420+ extensions) with `--wizard` (guided 4-step TUI), `--repair-video --reference` (H.264/H.265 MP4/MOV `moov` reconstruction), `--dry-run`, `--only`, `--min-size`/`--max-size`, `--mapfile`, `--dedup`, `--organize`, `--open`, and `--progress-json`. Every recovery run streams inline SHA-256 hashes, extracts embedded JPEG previews for RAW photos (`thumbs/*.jpg`), and atomically writes `recovery_report.html`, `recovery_manifest.json`, and `SHA256SUMS.txt`.
- **Built-In Safety Guardrails & Encryption Detection:** Same-physical-device destination blocking (including macOS APFS containers and Linux LVM/Btrfs), upfront destination free-space checks, bad-sector sub-chunk isolation, `--sector-size` override, offline rollback journal verification (`--inspect`) and dry-run (`--undo --dry-run`), SSD/TRIM advisories, and upfront LUKS/BitLocker/FileVault detection with exact read-only unlock commands in `--list --json` and the TUI Media Inspector.

## Common Commands

```bash
# Check permissions, Full Disk Access, and free space
testdisk-ng --doctor

# Start interactive recovery
sudo testdisk-ng

# List disks and partitions or run a headless partition scan as JSON
sudo testdisk-ng --list
sudo testdisk-ng --json --list
testdisk-ng --json --cmd disk.img analyze,search

# Estimate recoverable files without writing anything to disk
photorec-ng --dry-run --only photos,raw disk.img
photorec-ng --dry-run --json disk.img

# Carve only specific sub-extensions or presets with size bounds, dedup, and date sorting
sudo photorec-ng --only heic,dng,cr2 --min-size 64K --max-size 250M -o ./recovered --dedup --organize --case-id CASE-01 --examiner "Your Name"

# List all supported carving formats or identify file types as JSON
photorec-ng --list-formats --json
fidentify --json --check +mp4 ./recovered/

# Skip bad/unrescued sectors using a GNU ddrescue mapfile
photorec-ng --mapfile disk.map --dedup -o ./recovered disk.img

# Save, verify offline, dry-run, or apply a partition table rollback snapshot
sudo testdisk-ng --snapshot /dev/rdisk2 "Pre-repair backup"
testdisk-ng --inspect testdisk_undo_disk2_<timestamp>.bin
sudo testdisk-ng --undo testdisk_undo_disk2_<timestamp>.bin /dev/rdisk2 --dry-run
sudo testdisk-ng --undo testdisk_undo_disk2_<timestamp>.bin /dev/rdisk2

# Clone a failing drive read-only with a resumable GNU ddrescue mapfile
sudo testdisk-ng --image /dev/rdisk2 ./disk2.img --mapfile ./disk2.map --progress-json

# Launch the guided 4-step TUI recovery wizard
photorec-ng --wizard ./disk2.img

# Repair an unfinalized MP4/MOV clip using a working reference clip from the same camera
photorec-ng --repair-video ./corrupt.mp4 --reference ./good.mp4 -o ./repaired.mp4

# Reproduce local throughput benchmarks on your hardware
./tests/bench_repro.sh 256

# Copy files non-interactively from a disk image
testdisk-ng --log --cmd disk.img advanced,list,recursive,filecopy,quit,quit
```

<details>
<summary>Build from Source</summary>

Install build tools first:
- **macOS:** `brew install autoconf automake pkgconf jpeg-turbo`
- **Ubuntu/Debian:** `sudo apt-get install -y autoconf automake pkg-config libncurses-dev libncursesw5-dev uuid-dev zlib1g-dev libjpeg-dev libext2fs-dev`
- **Fedora/RHEL:** `sudo dnf install -y autoconf automake pkgconf ncurses-devel libuuid-devel zlib-devel libjpeg-turbo-devel e2fsprogs-devel`

Compile and install:
```bash
git clone https://github.com/cwmoriarty/TestDisk-NG.git
cd TestDisk-NG
./autogen.sh
# On macOS (links Homebrew jpeg-turbo for strict JPEG validation):
./configure --without-ewf --without-ntfs3g --disable-qt \
  --with-jpeg-lib="$(brew --prefix jpeg-turbo)/lib" \
  --with-jpeg-includes="$(brew --prefix jpeg-turbo)/include"
# On Linux:
# ./configure --without-ewf --without-ntfs3g --disable-qt
make -j$(nproc 2>/dev/null || sysctl -n hw.ncpu)
sudo make install
```

</details>

## Limitations

Software recovery cannot work around physical or cryptographic data erasure:
- **Full-disk encryption:** FileVault (APFS), BitLocker, and LUKS encrypt sectors at rest. Unlock or decrypt the volume before scanning; raw carving cannot recover ciphertext without keys.
- **SSD TRIM:** Deleting files on modern internal NVMe/SATA SSDs with TRIM enabled typically zeroes blocks quickly. Unmount and image the drive immediately if recovery is needed.
- **Fragmented files:** Signature carving (`photorec-ng`) works best on contiguous files (such as SD cards and external drives). Severely fragmented large files may recover only partially if filesystem metadata is gone.
- **Failing hardware:** If a drive clicks, disconnects, or hangs on reads, image it first with GNU `ddrescue` (then pass `--mapfile` to `photorec-ng`), or send it to a hardware recovery lab.

## License & Notices

GNU General Public License v2 or later (`GPL-2.0-or-later`). Vendored `legacyfs` and `apple-explorer` libraries are MIT-licensed; see [COPYING](COPYING), [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt), and [SECURITY.md](SECURITY.md).

TestDisk-NG is an independent fork of CGSecurity's TestDisk/PhotoRec and is not affiliated with CGSecurity. Provided "AS IS" without warranty; always work from a disk image when possible and never write recovered files back to the source drive.
