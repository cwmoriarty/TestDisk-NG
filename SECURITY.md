# Security Policy

## Supported Versions

Security and safety fixes are applied to the latest `v7.x-ng` release on the `main` branch.

| Version | Supported |
| ------- | --------- |
| `7.10.x-ng` (latest) | Yes |
| `< 7.10.0-ng` | Upgrade to latest |

## Safety & Defensive Design

TestDisk-NG parses untrusted raw disk images, damaged partition tables, and corrupted file headers:

- **Read-only by default**: Disk scanning, partition discovery, filesystem browsing, and PhotoRec-NG file carving never modify the source media unless the user explicitly writes a partition table in TestDisk-NG.
- **Pre-write rollback journals**: Partition table writes support `--snapshot`, `--auto-snapshot`, and `--undo` to restore original sectors before any write.
- **Same-device write guard**: PhotoRec-NG checks whether the output directory resides on the same physical block device as the source media and warns before writing.
- **Sandboxed HTML dossier previews**: Recovered HTML/text files previewed in `recovery_report.html` are rendered inside an empty-sandbox `<iframe>` with JSON/HTML escaping applied to all file paths and metadata.
- **Continuous sanitizer & fuzz testing**: Every commit and release runs the full test suite and malformed-image fuzz corpus under AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) with `halt_on_error=1`.

## Reporting a Vulnerability

If you discover a memory safety issue, crash on crafted disk images, path traversal, or privilege issue:

1. Use [GitHub Security Advisories](https://github.com/cwmoriarty/TestDisk-NG/security/advisories/new) on this repository (preferred), or
2. Email **oss@cwmoriarty.com** with a minimal reproducing disk image or file header, command line flags, and build version (`testdisk-ng /version`).

Please avoid posting unpatched exploits for crafted-image memory corruption publicly before a fix is released.
