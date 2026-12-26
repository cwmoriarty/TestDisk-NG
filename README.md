# TestDisk-NG and PhotoRec-NG

[![Build and Release](https://github.com/cwmoriarty/TestDisk-NG/actions/workflows/build.yml/badge.svg)](https://github.com/cwmoriarty/TestDisk-NG/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/cwmoriarty/TestDisk-NG?label=release)](https://github.com/cwmoriarty/TestDisk-NG/releases/latest)
[![License: GPL v2+](https://img.shields.io/badge/License-GPL_v2%2B-blue.svg)](COPYING)

Recover lost partitions, browse damaged drives, and carve deleted files from the terminal on **macOS** and **Linux**, with automatic undo snapshots before any disk write.

**Homepage:** [https://cwmoriarty.github.io/TestDisk-NG/](https://cwmoriarty.github.io/TestDisk-NG/)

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
Download the archive for macOS (`arm64`) or Linux (`x86_64`) from [Releases](https://github.com/cwmoriarty/TestDisk-NG/releases/latest):
```bash
tar -xzf testdisk-ng-v7.9.0-ng-macos-arm64.tar.gz
sudo ./bin/testdisk-ng
```

### Everyday Recovery Steps
1. Run `sudo testdisk-ng` (or `sudo photorec-ng` for raw file carving).
2. Select your drive or disk image and scan partitions.
3. Press **`[P]` List Files** to browse folders and **`[C]` Copy** to copy files to a safe destination.
4. Before TestDisk-NG writes any partition table change, it automatically saves a reversible backup snapshot (`testdisk_undo_<disk>_<timestamp>.bin`) that you can restore with `--undo`.

## What It Recovers

- **Apple Drives & Time Machine (`apple-explorer` v0.4.4):** Browse and copy files from Classic HFS, HFS+/HFSX (including `Backups.backupdb` and Alternate Volume Header recovery), and APFS volumes (with cached OMAP/B-tree lookups, `/Snapshots` and `/Backups` timelines, stream-backed `decmpfs`, and LZFSE decompression).
- **Linux, BSD, Flash & Pool Drives (`legacyfs` v0.7.1):** Browse and copy files from `Bcachefs`, `F2FS`, `OpenZFS` (with Zstd and RAID-Z2 Q-parity), multi-device `Btrfs` pools, `XFS`, `ReiserFS`, `UFS/UFS2`, `JFS`, `UDF`, `SquashFS`, `EROFS`, `ISO9660`, `CramFS`, `ROMFS`, `Minix`, and `SysV` partitions.
- **Standard Partitions, Fast Carving & Forensic Reports:** `ext2/3/4`, `FAT`, `exFAT`, `NTFS`, plus multi-core `photorec-ng` carving across 480+ formats including `.dng`, `.cr2`, `.cr3`, `.braw`, `.avif`, `.jxl`, `.ivf`, `.zst`, and `.lz4`. Every recovery run writes an offline HTML recovery report (`recovery_report.html`), JSON inventory (`recovery_manifest.json`), and `SHA256SUMS.txt` checksums, with optional `--dedup` and `--organize`.

## Common Commands

```bash
# Start interactive recovery
sudo testdisk-ng

# List disks and partitions or run a headless partition scan as JSON
sudo testdisk-ng /list
sudo testdisk-ng --json /list
testdisk-ng --json /cmd disk.img analyze,search

# Carve deleted files with SHA-256 deduplication and category/date folders
sudo photorec-ng --dedup --organize

# Identify file types in a folder as JSON
fidentify --json --check ./recovered/

# Save a manual safety snapshot before making changes
sudo testdisk-ng --snapshot /dev/rdisk2 "Pre-repair backup"

# Roll back a partition table write from a saved snapshot
sudo testdisk-ng --undo testdisk_undo_rdisk2_<timestamp>.bin /dev/rdisk2

# Copy files non-interactively from a disk image
testdisk-ng /log /cmd disk.img advanced,list,recursive,filecopy,quit,quit
```

<details>
<summary>Build from Source</summary>

Install build tools first:
- **macOS:** `brew install autoconf automake libtool pkg-config ncurses`
- **Ubuntu/Debian:** `sudo apt-get install -y autoconf automake libtool pkg-config libncurses-dev libncursesw5-dev uuid-dev zlib1g-dev libjpeg-dev`
- **Fedora/RHEL:** `sudo dnf install -y autoconf automake libtool pkgconfig ncurses-devel libuuid-devel zlib-devel libjpeg-turbo-devel`

Compile and install:
```bash
git clone https://github.com/cwmoriarty/TestDisk-NG.git
cd TestDisk-NG
./autogen.sh
./configure --without-ewf --without-ntfs3g
make -j$(nproc 2>/dev/null || sysctl -n hw.ncpu)
sudo make install
```

</details>

## License

GNU General Public License v2 or later (GPL-2.0-or-later).
