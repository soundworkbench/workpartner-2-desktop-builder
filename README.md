# Desktop Builder

Public GitHub Actions packaging shell for building macOS (`arm64`) and Windows (`x64`) desktop installers from a private source repository with end-to-end encrypted artifacts.

## Security Model

- **Manual trigger only**: `.github/workflows/desktop-build.yml` runs strictly on `workflow_dispatch` with top-level `permissions: contents: read` and a protected `release` environment.
- **Pinned Actions**: Every third-party action is pinned to an immutable 40-character commit SHA; `actions/checkout` uses `persist-credentials: false`.
- **Isolated private checkout**: Only SSH repository URLs are accepted. The private repository is shallow-fetched into `$RUNNER_TEMP/private-desktop-src` (`0700`, verified outside `$GITHUB_WORKSPACE`), and the read-only deploy key is deleted immediately after fetch.
- **Redacted subprocess execution**: Child processes run with `DESKTOP_*`, `MAC_*`, `APPLE_*`, and `GIT_SSH_COMMAND` stripped, stdout/stderr suppressed, and failures mapped to fixed phase codes.
- **Mandatory encryption**: Every uploaded artifact is packed with `SHA256SUMS.txt` into a tar archive and authenticated-encrypted (`WPDENC01`: `scrypt` + `AES-256-GCM` with header AAD) before deleting all plaintext build files.
- **Unconditional cleanup**: An `if: always()` step destroys any temporary macOS Keychain, temporary certificates/keys, private checkout, and plaintext staging files.

## Environment Secrets (`release`)

Configure these secrets in the protected GitHub Environment named `release`:

| Secret | Required | Purpose |
| --- | --- | --- |
| `DESKTOP_SOURCE_REPO` | Yes | SSH clone URL of the private source repository |
| `DESKTOP_SOURCE_DEPLOY_KEY` | Yes | Read-only SSH deploy key for the private source repository |
| `DESKTOP_ARTIFACT_PASSPHRASE` | Yes | Strong passphrase for encrypting build artifacts |
| `DESKTOP_SOURCE_SUBDIR` | Optional | Default relative desktop app subdirectory inside the private repository (e.g. `apps/desktop`) |
| `MAC_CERT_P12_BASE64` | Optional / `require_notary` | Base64-encoded Developer ID Application `.p12` certificate |
| `MAC_CERT_PASSWORD` | Optional / `require_notary` | Password for the `.p12` certificate |
| `APPLE_API_KEY_P8_BASE64` | Optional (Notary Option A) | Base64-encoded App Store Connect API private key (`.p8`) |
| `APPLE_API_KEY_ID` | Optional (Notary Option A) | App Store Connect API Key ID |
| `APPLE_API_ISSUER_ID` | Optional (Notary Option A) | App Store Connect Issuer ID |
| `APPLE_ID` | Optional (Notary Option B) | Apple ID for `notarytool` |
| `APPLE_TEAM_ID` | Optional (Notary Option B) | Apple Developer Team ID |
| `APPLE_APP_PASSWORD` | Optional (Notary Option B) | App-specific password for `notarytool` |

## Workflow Inputs

| Input | Default | Description |
| --- | --- | --- |
| `target` | `both` | `both`, `mac`, or `win` |
| `source_ref` | `main` | Branch, tag, or commit SHA in the private source repository |
| `source_subdir` | `''` | Optional relative subdirectory override; falls back to `DESKTOP_SOURCE_SUBDIR` secret or repository root |
| `mac_sign_mode` | `auto` | `auto` (sign/notarize when secrets exist), `require_notary` (fail-closed if signing or notarization secrets are missing or stapling fails), or `unsigned` (ad-hoc build with notarization skipped) |

## Decrypting Artifacts

Requires Node.js 22+. Export `DESKTOP_ARTIFACT_PASSPHRASE` via your secret manager (never pass it as a CLI argument):

```sh
node scripts/artifact-crypto.mjs decrypt desktop-mac-arm64.tar.enc desktop-mac-arm64.tar
tar -xf desktop-mac-arm64.tar
shasum -a 256 -c SHA256SUMS.txt
```

For Windows artifacts, replace `desktop-mac-arm64` with `desktop-win-x64`.

## Local Tests

```sh
node --test test/*.test.mjs
```
