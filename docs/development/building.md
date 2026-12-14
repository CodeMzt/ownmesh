# Building

English · [简体中文](../zh-CN/development/building.md)

This page describes how each artifact is built and, just as importantly, what cannot be built
from this repository yet. Release artifacts are produced by CI plus the offline signing
environment ([ADR-0010](../adr/0010-release-signing-custody.md),
[design 13 §6](../design/13-open-source-governance.md)); there are **no release artifacts
today**.

## Status matrix

| Artifact | Build status | How to build what exists |
|---|---|---|
| Web console | Source builds with Vite and passes the measured bundle budget per [README](../../apps/web/README.md); no packaged release | `cd apps/web && npm ci && npm run build` → `apps/web/dist` (no end-user deployment bundle yet) |
| Desktop app | Rust core crates build/test; patched noVNC reproduces; Tauri 2 shell sources and tests exist under `src-tauri/`; **no verified installer/package** | `cd apps/desktop && cargo test --workspace`; `cd apps/desktop/third_party/novnc && node build.mjs --check` |
| Android app | Gradle project, JVM unit tests, and an unsigned debug APK per [README](../../apps/android/README.md); **native engines not bundled, no release APK** | `cd apps/android && ./gradlew --no-daemon testDebugUnitTest assembleDebug` (JDK 17+ / 21, Android SDK Platform 36) |
| HarmonyOS app | ArkTS sources, Node logic tests (14 pass per [README](../../apps/harmony/README.md)), and 13 project checks; **native bridge/VPN kernel unlinked, no HAP** | `cd apps/harmony/tests && npm test && npm run check`; HAP via `apps/harmony/tools/build-hap.ps1` on a DevEco toolchain |
| `meshctl` | Runs from source; `meshctl.pyz` zipapp not packaged/published | `pip install -r tools/meshctl/requirements.txt`; `PYTHONPATH=tools/meshctl python -m meshctl --help` |
| Control-plane image | Dockerfile exists; **not built** (entrypoint stubs; needs the app copied/installed) | `deploy/images/control-plane/Dockerfile` — requires Docker; unverified |
| Caddy image | Dockerfile exists; **not built** (needs Docker + pinned `rfc2136` module build-arg) | `deploy/images/caddy/Dockerfile` — module field names unverified |
| Egress image | **Stub** — placeholder entrypoints exit 70; Hysteria 2/GOST binaries not vendored | See [deploy/images/egress/README.md](../../deploy/images/egress/README.md) for the pinned-binary vendoring step |
| Overlay-client image | Dockerfile exists; **not built / join injection pending** | `deploy/images/overlay-client/Dockerfile` |
| Containers (all) | No image published; image lock digests are synthetic placeholders | Replace `deploy/images.lock.example.toml` with the signed release lock |

## Web console

```sh
cd apps/web
npm ci
npm run dev        # local development server
npm run build      # prebuild token + i18n generation, tsc -b, vite build, bundle-size check
npm run preview    # preview the built output on port 4173
npm run lint       # eslint + stylelint
npm run typecheck
npm test           # vitest run
npm run verify:contracts   # generated tokens / brand copies / i18n catalogs in sync
npm run check:visual       # headless Edge + playwright-core screenshots (mock backend)
```

`prebuild` runs `node scripts/generate-tokens.mjs` and `node scripts/merge-i18n.mjs`; generated
tokens and i18n files are validated by `npm run verify:contracts` and the bundle-size budget is
checked by `npm run check:bundle` (target: first-load JS ≤ 110 KiB gzip, see
[design 11](../design/11-performance-engineering.md)). The [web README](../../apps/web/README.md)
records a measured build of **107.54 KiB gzip** first-load JS (budget 110 KiB), **7.95 KiB**
first-load CSS (budget 16 KiB), and a **36-screenshot** visual self-check against a synthetic
mock backend. The web build never registers remote desktop/files routes; those are desktop-only
surfaces. Tests use `src/tests/fixtures/mockBackend.ts`; real control-plane/SSE E2E was not run.
In a deployment the built assets are served through Caddy on the overlay-only `admin.<domain>`
origin; no production bundle has been packaged or verified.

## Desktop (Windows, Linux)

What exists in `apps/desktop`:

- Rust workspace crates: `ownmesh-trust` (canonical JSON, signed trust documents, pins, lease),
  `ownmesh-rfb` (VncAuth credential derivation, RFB 3.8 validation, loopback WebSocket bridge),
  `ownmesh-ssh` (russh client, P-256 signer trait, fixed channel allowlist), `ownmesh-journal`
  (encrypted locator journal, root registry).
- Pinned noVNC 1.7.0 plus a first-party narrow patch under `apps/desktop/third_party/novnc`
  with `build.mjs` verification and Node behavior tests.
- A Tauri 2 shell crate, `ownmesh-desktop`, under `apps/desktop/src-tauri/` (now a workspace
  member): commands/core/http/logging/remote/validate/vault modules, capabilities, CSP
  configuration (`frontendDist` points at `../../web/dist`), and integration tests
  (`core_flows`, `http_hardening`, `journal_roots`, `remote_flow`, `session_api`).

What is **not** verified or still missing: live OS vault backends (Windows CNG/Linux Secret
Service fail closed with `VaultUnavailable`), transfer/file-op protocol payloads on the Rust
side, real host-agent/VNC E2E, a release Tauri WebView with production CSP running the patched
noVNC, and packaging/updater/Windows code signing. The `apps/desktop/README.md` "test results"
summary covers only the four core crates (78 tests) and still lists `src-tauri/` as a follow-up;
run `cargo test --workspace` to include the shell crate's tests. There is no verified
installable desktop package yet.

## Mobile

### Android

- Kotlin/Compose app with domain logic (bootstrap bundle/locator, inventory trust, permissions,
  device actions, step-up auth, profile validation, transfer queue) and unit tests; see
  [apps/android/README.md](../../apps/android/README.md).
- `compileSdk`/`targetSdk` 36, `minSdk` 26, JDK 17+ (JDK 21 used), Android SDK Platform 36 /
  Build-Tools 36.0.0, Gradle 8.14.3 wrapper with a pinned distribution SHA-256.
- README documents `./gradlew --no-daemon testDebugUnitTest assembleDebug` producing an
  installable **unsigned debug APK**. **No native libraries are bundled**: the sing-box `libbox`
  AAR and `libmeshremote.so` are not built or linked, so VPN/remote/transfer paths fail closed
  with explicit unavailable states. The `applicationId` is the neutral default
  `test.ownmesh.app`; release packaging/R8 and signing are not verified. No emulator, device, or
  VPN acceptance was run.
- Native engine build requires the Android NDK and the `packages/remote-go` C ABI build
  (`cabi/build-linux.sh`), which was not compiled here.

### HarmonyOS

- ArkUI/ArkTS app with pages, onboarding, API client, i18n, and Node-hosted tests for core
  logic (`apps/harmony/tests`: `npm test`, `npm run check`).
- [apps/harmony/README.md](../../apps/harmony/README.md) records **14 tests, 14 pass**
  (`node --import ./tests/register.mjs --test tests/core.test.mjs`) and **13 project checks
  passed** (`node tests/check-project.mjs`) using the frozen contract vectors.
- The native engine boundary (`entry/src/main/cpp/README.md`) and the sing-box VPN kernel are
  **not linked**: `NotLinkedNativeBridge` fails closed with `native_not_linked` and
  `UnlinkedVpnController` fails closed with `vpn_kernel_not_linked`.
- HAP build requires the DevEco Studio toolchain (`apps/harmony/tools/build-hap.ps1`); no HAP
  was produced or verified. Release-tag HAP builds are mandatory on the protected self-hosted
  Windows build machine in the release process ([design 10 §5.1](../design/10-deployment-and-operations.md));
  PR checks are static only.

## `meshctl` and container images

- `meshctl` runs from source with Python 3.12 (`tools/meshctl/README.md`). The design ships it
  as a `meshctl.pyz` zipapp plus a wheel for Linux x86_64/arm64; that packaging and the release
  verification flow are not implemented yet.
- Dockerfiles exist under `deploy/images/` for control-plane, Caddy, egress, and overlay-client.
  **None has been built** in this repository: control-plane needs the app copied/installed and
  real entrypoints; Caddy needs Docker plus the pinned DNS module build-arg; egress is a stub
  that requires vendoring pinned Hysteria 2 `app/v2.14.0` and GOST `v3.3.3` binaries with
  SHA-256 verification; overlay-client needs join injection. All base images and binaries must
  be digest/tag-pinned at release time; never use `:latest` or download mutable tags at build
  time.
- After images exist, `.env` must reference them by digest via a real image lock; the current
  `deploy/images.lock.example.toml` is synthetic (`resolved = false`, `CFG092`).

## Release artifacts and signing

- There are no release artifacts, no published `release-key.pub`, and no keys in
  `security/release-keys.json`.
- The target release process: CI build jobs create unsigned artifacts with hashes, SBOM, and
  provenance; the offline/HSM signing environment signs the release manifest and platform
  packages (Authenticode, APK, HAP); the protected release job only verifies signatures and
  publishes. `meshctl` and clients pin the release key and accept old and new keys during
  overlap.
- Unsigned builds must be labelled **unsigned / 未签名版本** in release notes, artifact
  metadata, and About; missing platform signature evidence blocks an official release. Never
  state that a build is signed or that a release exists when it does not.

## Related reading

- [Design 12 · Quality, testing, and release](../design/12-quality-testing-release.md)
- [Design 13 · Open-source governance and release engineering](../design/13-open-source-governance.md)
- [ADR-0010 · Release signing custody](../adr/0010-release-signing-custody.md)
- [security/README.md](../../security/README.md)
