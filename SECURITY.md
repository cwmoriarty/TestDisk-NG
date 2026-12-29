# Security Policy

## Supported Versions

Security and safety fixes are applied to the latest `v7.x-ng` release on the `main` branch.

| Version | Supported |
| ------- | --------- |
| `7.13.x-ng` (latest) | Yes |
| `< 7.13.0-ng` | Upgrade to latest |

## Safety & Defensive Design

TestDisk-NG parses untrusted raw disk images, damaged partition tables, and corrupted file headers:

- **Read-only by default**: Disk scanning, partition discovery, filesystem browsing, and PhotoRec-NG file carving never modify the source media unless the user explicitly writes a partition table in TestDisk-NG.
- **Pre-write rollback journals**: Partition table writes support `--snapshot`, `--auto-snapshot`, and `--undo` using atomic `fsync` + `rename` writes to restore original sectors before any write.
- **Same-device write guard & symlink defense**: PhotoRec-NG and TestDisk-NG file extraction check whether the output directory resides on the same physical block device as the source media, reject `../` path traversal, and write output and report files with `O_NOFOLLOW` to prevent symlink overwrite attacks.
- **Hardened HTML dossier previews**: `recovery_report.html` enforces a restrictive Content-Security-Policy (`object-src 'none'`), downloads active document formats (`html`, `svg`, `xml`, `pdf`) instead of executing them, previews plain text inside an empty-sandbox `<iframe>`, and verifies SHA-256 hashes before removing duplicates in generated scripts.
- **Continuous sanitizer, static analysis & fuzz testing**: Releases are verified under AddressSanitizer (ASan), UndefinedBehaviorSanitizer (UBSan), ThreadSanitizer (TSan), Clang Static Analyzer, and coverage-guided libFuzzer harnesses.

## Reporting a Vulnerability

If you discover a memory safety issue, crash on crafted disk images, path traversal, or privilege issue:

1. Use [GitHub Security Advisories](https://github.com/cwmoriarty/TestDisk-NG/security/advisories/new) on this repository (preferred), or
2. Email **oss@cwmoriarty.com** with a minimal reproducing disk image or file header, command line flags, and build version (`testdisk-ng --version`).

Please avoid posting unpatched exploits for crafted-image memory corruption publicly before a fix is released.
