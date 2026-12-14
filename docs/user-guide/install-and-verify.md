# Install and verify

English · [简体中文](../zh-CN/user-guide/install-and-verify.md)

OwnMesh is self-hosted: there is no central OwnMesh account, store listing, or download
server. You use an instance that you (or an operator you trust) host, and you receive the
first connection details from that instance as a bootstrap bundle (see
[First run](first-run.md)).

## Release status (as of this documentation update)

- **No release artifacts exist yet.** `VERSION` holds the `1.0.0` design baseline,
  `CHANGELOG.md` lists `1.0.0` as TBD, and the release key registry
  [`security/release-keys.json`](../../security/release-keys.json) has no keys yet. The public
  release key (`security/release-key.pub`) has not been published
  ([security/README.md](../../security/README.md)).
- **No download links are given here on purpose.** There is no signed installer, APK, HAP,
  container image, or `meshctl` release to download. When the first release candidate exists,
  its artifacts, checksums, signatures, and release notes will be published together and
  pinned in the release manifest.
- **Building from source is a developer path, not a supported end-user install.** The web
  console source builds with Vite, but the desktop app (Tauri 2 shell sources exist but are
  not packaged or verified), Android native engines, and HarmonyOS HAP are not packaged yet;
  see [Building](../development/building.md) for exactly what can and cannot be built today.
  Treat any locally built artifact as an **unsigned build** unless it carries a verified
  platform signature.

## Unsigned builds

OwnMesh release policy ([ADR-0010](../adr/0010-release-signing-custody.md), [design 10
§5.1](../design/10-deployment-and-operations.md)) separates building from signing:

- CI build jobs produce unsigned artifacts with hashes, SBOM, and provenance; the offline
  signing environment signs the release manifest and platform packages.
- An official build is signed. An unsigned build is allowed only when it is clearly labelled
  **unsigned** / 未签名版本 in release notes, artifact names or metadata, and in the app's
  About or release info.
- The About / release information in clients shows "Unsigned build" when that applies. If a
  build does not state its signing status, or claims to be official without a verifiable
  manifest signature and platform signature, treat it as unsigned and do not trust it with
  credentials or an existing enrollment.
- `--require-platform-signatures` (release tooling, not yet shipped) is intended to enforce
  platform signatures for official signed releases.

## How a future release will be verified

The verification flow is defined in [security/README.md](../../security/README.md) and
[design 10 §2.4](../design/10-deployment-and-operations.md). It is described here so you can
recognise the real procedure; it cannot be run today because the release key and artifacts
are not published.

1. **Fetch from the release page.** A release ships `meshctl.pyz`, `SHA256SUMS`,
   `SHA256SUMS.sig`, `release-key.pub`, the signed release manifest, and platform packages.
2. **Check the release key fingerprint through an independent channel.** Compute
   `sha256sum release-key.pub` and compare it with the fingerprint announced on the project
   site or in the release announcement — not with a copy shipped in the same download.
3. **Verify the checksum signature before running anything.** With `minisign`:
   `minisign -Vm SHA256SUMS -p release-key.pub`. With OpenSSL and the Ed25519 key in PEM form:
   `openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig`.
4. **Verify artifact hashes.** `sha256sum -c --ignore-missing SHA256SUMS`.
5. **Verify the release manifest and image digests.** The manifest pins every image by digest
   and lists hashes; `meshctl upgrade` (planned, not implemented in the current CLI skeleton)
   verifies the manifest signature and artifact hashes before applying anything.
6. **Verify platform package signatures where present** (Windows Authenticode, APK signing,
   HAP signing). Platform signing and release-tag HAP builds are release gates, not part of
   ordinary CI; missing evidence blocks the release rather than being waived.
7. **Never continue past a mismatch.** There is no "trust anyway" path for fingerprints,
   release keys, TLS pins, or host keys. If a check fails, stop and ask the operator for a
   freshly issued bundle or artifact.

For the bootstrap-bundle fingerprint check (a different key and flow), see
[First run](first-run.md).

## Platform availability today

| Platform | Can you install it today? | Notes |
|---|---|---|
| Web console | No packaged release | Source is under `apps/web`; in the target deployment it is served on the overlay-only `admin.<domain>` origin through Caddy. The browser host must be enrolled in the overlay and use the signed DNS rules |
| Desktop (Windows, Linux) | Not as a verified package | Rust core crates, patched noVNC, and Tauri 2 shell sources/tests exist under `apps/desktop`; OS vault live backends fail closed, and packaging/E2E are not verified |
| Android | Not as a release | JVM unit tests and an unsigned debug APK build from source per [README](../../apps/android/README.md); native VPN/remote libraries are not bundled, so those paths fail closed |
| HarmonyOS | No | ArkTS app shell and tests exist ([README](../../apps/harmony/README.md)); native engine and VPN kernel are not linked; HAP is not built |
| Managed host agent | No signed package | Go binary can be built and tested by developers; no installer/service integration yet |
| Server | No | Compose files and `meshctl` bootstrap tooling exist as an M0.5 skeleton; images are not built |

Until a release exists, use the [development guide](../development/README.md) to build and
test components. Development builds use synthetic configuration (`example.test`,
`100.64.0.x`) and test-only keys; never reuse those in a real deployment.

## Safety rules for obtaining builds

- Get artifacts only from the official release page or by building from this repository
  yourself. Do not use third-party mirrors or repackaged installers.
- Never send a bootstrap locator, QR code, bundle JSON, subscription URL, admin password, or
  verification code through chat, email, or a paste service. A bundle or locator is a
  credential.
- Do not disable certificate validation, SPKI pin checks, host-key pinning, or the
  fingerprint confirmation to "make it work". Those checks are the product's trust model.
- Report suspected vulnerabilities through the private channels in
  [`SECURITY.md`](../../SECURITY.md), not in public issues.
