# Releasing & macOS Code Signing

GitHub Actions (`.github/workflows/build.yml`) builds and packages release tarballs for:

- `macos-arm64` (Apple Silicon, macOS 13+)
- `linux-x86_64` (glibc 2.35+, static `libjpeg`)
- `linux-arm64` (static `libjpeg`)

## Enabling Apple Developer ID Signing & Notarization

By default, CI builds run without Apple signing secrets and skip Gatekeeper signing cleanly. To automatically sign and notarize every macOS release binary (`testdisk-ng`, `photorec-ng`, `fidentify`), add these 6 repository secrets under **GitHub -> Settings -> Secrets and variables -> Actions**:

| Secret | Value |
| --- | --- |
| `APPLE_SIGNING_CERT_P12` | Base64-encoded `.p12` export of your **Developer ID Application** certificate (`base64 -i devid.p12 \| pbcopy`) |
| `APPLE_SIGNING_CERT_PASSWORD` | Password set when exporting `devid.p12` from Keychain Access |
| `APPLE_SIGNING_IDENTITY` | Exact identity string, e.g. `Developer ID Application: Your Name (TEAMID)` |
| `APPLE_NOTARY_KEY_P8` | Base64-encoded App Store Connect API private key (`.p8`) with Developer access |
| `APPLE_NOTARY_KEY_ID` | 10-character Key ID from App Store Connect -> Users and Access -> Integrations -> Keys |
| `APPLE_NOTARY_ISSUER_ID` | Issuer UUID from the same App Store Connect Keys page |

### 3-Step Setup

1. Create a **Developer ID Application** certificate in Apple Developer -> Certificates, download and double-click to add it to Keychain Access, then export the certificate + private key as `devid.p12`.
2. Create an App Store Connect API key (`.p8`) and note its **Key ID** and **Issuer ID**.
3. Add all 6 secrets to the GitHub repository and push a `v*` tag (e.g. `git tag v7.15.0-ng && git push origin v7.15.0-ng`).

CI imports the certificate into a temporary keychain, signs each Mach-O binary with `--options runtime --timestamp`, verifies with `codesign --verify --strict --verbose=2`, submits to Apple via `xcrun notarytool submit --wait`, and deletes the temporary keychain before exiting.
