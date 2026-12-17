# Building

English · [简体中文](../zh-CN/development/building.md)

This page describes how each artifact is built and which outputs are **unsigned engineering
builds** rather than signed release artifacts. Release artifacts are produced by CI plus the
offline signing environment ([ADR-0010](../adr/0010-release-signing-custody.md),
[design 13 §6](../design/13-open-source-governance.md)); there are **no signed or published
release artifacts today**. Unsigned debug/release APKs, an unsigned HAP, web/desktop builds,
and disposable Linux test images exist as engineering outputs.

## Status matrix

| Artifact | Current status | How to build / evidence |
|---|---|---|
| Web console | Vite production build with token/i18n generation, TypeScript, and bundle-budget checks; CI job `web` runs it; no signed or published end-user package | `cd apps/web && npm ci && npm run build` → `apps/web/dist` |
| Desktop app | Rust workspace and Tauri 2 shell build/test; patched noVNC pin check/tests pass; Linux CI also runs headless WebView checks and real Go host-agent/TigerVNC cases (segmented). **No verified signed installer/package**; live OS vault backends, installed-app flow, updater, and Windows signing remain unverified | `cd apps/desktop && cargo test --workspace --locked -j 1`; `cd apps/desktop/third_party/novnc && node build.mjs --check`; desktop UI tests via `npm --prefix apps/desktop ci && npm --prefix apps/desktop test` |
| Android app | Gradle project with JNI `remote-go` and pinned sing-box `libbox` in opt-in native builds; latest local Linux run passed 157 JVM tests with 0 skipped and `assembleDebug`; CI builds and checks **unsigned debug and unsigned release APKs** (native ABIs, ELF segments, ZIP alignment, release size). No production signature or published release APK; routed-VPN, device, network-switch, power, and 16 KiB kernel acceptance remain open | Local Gradle via [apps/android/README.md](../../apps/android/README.md); native setup `python tools/native.py remote`, `python tools/libbox.py`, then Gradle with `-PownmeshNative=remote` or `full` |
| HarmonyOS app | ArkTS/ArkUI project; latest local result passed 59 Node tests, 13 static project checks, i18n 595 logical strings, and a real **unsigned HAP build** via the DevEco script. HAP proves unsigned compilation/packaging only (not release signing); production ArkTS/TS runtime trust wiring, native bridge/VPN integration, and device execution are not complete | `cd apps/harmony && node --import ./tests/register.mjs --test "tests/*.test.mjs" && node tests/check-project.mjs && node tools/gen-i18n.mjs --check && node tools/gen-tokens.mjs --check`; HAP via `apps/harmony/tools/build-hap.ps1` with DevEco; tag-only self-hosted gate `.github/workflows/harmony-hap.yml` |
| `meshctl` | Runs from source; `meshctl.pyz` zipapp/wheel distribution is not packaged or published | `pip install -r tools/meshctl/requirements.txt`; `PYTHONPATH=tools/meshctl python -m meshctl --help` |
| Control-plane image | Dockerfile installs the control-plane app and entrypoints; built and run in the isolated Linux Docker reports. Not published or release-signed; the checked-in image lock is synthetic | `docker build -t ownmesh-local/control:dev -f deploy/images/control-plane/Dockerfile .` (reproduction in [Linux report 4](../reviews/linux-integration-report-4.md)) |
| Caddy image | Builds Caddy 2.10.2 with the pinned `github.com/caddy-dns/rfc2136` module; built and used with an internal CA in the isolated Linux reports. Public ACME issuance is not verified; not published or release-signed | `docker build -t ownmesh-local/caddy:dev -f deploy/images/caddy/Dockerfile .` |
| Egress image | Real Go `egress-ctl`/`egress-proxy` images; the data-plane build fetches/verifies pinned Hysteria 2 `app/v2.14.0` and GOST `v3.3.3-ownmesh.1` with SHA-256 and patch checks; the probe image is test-only. Built and run in [Linux report 4](../reviews/linux-integration-report-4.md); not published or release-signed | `docker build -t ownmesh-local/egress:core -f deploy/images/egress/Dockerfile .`; data-plane build `-f deploy/images/egress/Dockerfile.dataplane`; see [deploy/images/egress/README.md](../../deploy/images/egress/README.md) |
| Overlay-client image | Dockerfile wrapper with pinned base; the isolated Linux smoke uses test overlay containers instead of this production wrapper, and production join injection/packaging is unverified | `deploy/images/overlay-client/Dockerfile` |
| Container release set | No published images; `deploy/images.lock.example.toml` remains a synthetic unresolved example. Release manifest digests, SBOMs, provenance, and image signatures are not present | Replace the example lock with digests from the signed release manifest when release engineering creates it |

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
npm run check:visual       # headless browser screenshots (mock backend)
```

`prebuild` runs `node scripts/generate-tokens.mjs` and `node scripts/merge-i18n.mjs`; generated
tokens and i18n files are validated by `npm run verify:contracts`, and the bundle-size budget is
checked by `npm run check:bundle` (budget: first-load JS ≤ 110 KiB gzip; see
[design 11](../design/11-performance-engineering.md)). CI job `web` runs the generated API
type/wire checks, Vitest with the real loopback control-plane/SSE fixture, and the production
build with the budget check. The visual check uses a synthetic mock backend; a full
installed/Caddy/TLS end-to-end UI acceptance run is not recorded. In deployment the built assets
are served through Caddy on the overlay-only `admin.<domain>` origin; no production package has
been published or signed.

## Desktop (Windows, Linux)

`apps/desktop` contains:

- Rust workspace crates: `ownmesh-trust` (canonical JSON, signed trust documents, pins, lease),
  `ownmesh-rfb` (VncAuth credential derivation, RFB 3.8 validation, loopback WebSocket bridge),
  `ownmesh-ssh` (russh client, P-256 signer trait, fixed channel allowlist), and
  `ownmesh-journal` (encrypted locator journal, root registry).
- Pinned noVNC 1.7.0 plus a first-party narrow patch under `apps/desktop/third_party/novnc`
  with `build.mjs` verification and Node behavior tests.
- Tauri 2 shell crate `ownmesh-desktop` under `apps/desktop/src-tauri/`: commands/core/http/
  logging/remote/validate/vault modules, capabilities, CSP configuration (`frontendDist` points
  at `../../web/dist`), and integration tests (`core_flows`, `http_hardening`, `journal_roots`,
  `remote_flow`, `session_api`).

CI `desktop-rust` tests the four core crates plus pinned noVNC; Linux `desktop-tauri` builds
the web/desktop assets, runs desktop UI tests, headless WebView checks, shell tests, a real Go
host-agent loopback SSH/SFTP/policy/RFB/revocation test, and a separate disposable TigerVNC
test. Those real Go/TigerVNC cases are segmented evidence, not one end-to-end packaged-noVNC
trace.

What is **not** verified: live OS vault backends (Windows CNG/Linux Secret Service fail closed
with `VaultUnavailable`), native dialogs, OS clipboard integration, updater behavior, a signed
installer/package, Windows code signing, and production WebView2/GTK acceptance. There is no
verified installable desktop release yet.

## Mobile

### Android

- Kotlin/Compose app with domain logic (bootstrap bundle/locator, inventory trust, permissions,
  device actions, step-up auth, profile validation, transfer queue) and JVM tests; see
  [apps/android/README.md](../../apps/android/README.md).
- `compileSdk`/`targetSdk` 36, `minSdk` 26, JDK 17+ (JDK 21 used), Android SDK Platform 36 /
  Build-Tools 36.0.0, Gradle 8.14.3 wrapper with a pinned distribution SHA-256.
- Latest local Linux check passed 157 JVM unit tests with no skips and `assembleDebug`.
- Build modes: default `none` omits native engines and fails closed; `remote` compiles/links
  `remote-go` JNI libraries; `full` also links the pinned sing-box 1.14.3 `libbox` AAR. CI job
  `android` builds remote/JNI and full variants, runs JVM tests, builds unsigned debug,
  instrumented-test, and unsigned release APKs, and checks ABIs, ELF segments, ZIP 16 KiB
  alignment, and release size. The `applicationId` is the neutral default `test.ownmesh.app`.
- Unsigned **release** APK (R8/resource shrinking, arm64-v8a) exists as a build output and is
  checked in CI; it is **not signed or published**. Production signing, physical-device and
  routed-VPN acceptance, network switching, power, and 16 KiB kernel behavior remain
  unverified. The disposable emulator/libbox probe evidence is recorded in the Android README
  and is not a device/router acceptance claim.

### HarmonyOS

- ArkUI/ArkTS app with pages, onboarding, API client, i18n, and Node-hosted tests for pure core
  logic (`apps/harmony/tests`: `npm test`, `npm run check`).
- [apps/harmony/README.md](../../apps/harmony/README.md) documents Node/TS tests against frozen
  contract vectors, 13 project checks, i18n/token drift checks, and an **unsigned HAP** built
  with the DevEco toolchain (`entry-default-unsigned.hap`). CI `harmony-static` runs the Node,
  project, i18n, token, native-source, and profile compatibility checks without DevEco; the
  tag-only self-hosted `.github/workflows/harmony-hap.yml` is the release-tag gate for building
  and recording an unsigned HAP when its runner is available. Latest local result: 59 Node
  tests, 13 static project checks, i18n 595 logical strings, and a real unsigned HAP build
  passed.
- HAP compilation proves **unsigned packaging only**. The Node/TS-only signed-inventory checks
  are not wired into the production ArkTS/TS runtime/trust state; HUKS/native bridge and the
  sing-box VPN kernel remain unlinked or disabled, and real-device/emulator execution and
  production signing are not performed. Do not treat the compiled HAP as runtime or release
  acceptance.

## `meshctl` and container images

- `meshctl` runs from source with Python 3.12 ([tools/meshctl/README.md](../../tools/meshctl/README.md)).
  The design ships it as a `meshctl.pyz` zipapp plus wheels; that packaging and release
  verification are not implemented yet.
- Dockerfiles under `deploy/images/` cover control-plane, Caddy, egress, and overlay-client.
  Isolated Linux Docker evidence in [Linux report 3](../reviews/linux-integration-report-3.md),
  [Linux report 4](../reviews/linux-integration-report-4.md), and the
  [restore drill](../reviews/restore-drill.md) records real builds/runs of the control-plane,
  Caddy (with the pinned DNS module), egress core/data-plane/probe, and test meshctl images,
  along with real Headscale 0.27.0/Tailscale 1.88.1 clients. These are disposable test images,
  not published release images. The overlay-client wrapper was not the production path in
  those isolated runs.
- Production host networking/systemd, public ACME/DNS/routing, cross-host egress, failover,
  live certificate rotation, IPv6 data forwarding, and 24 h soak remain unverified. Base image
  tags in the Dockerfiles are development defaults; release images must be pinned by digest in
  a real image lock. The checked-in `deploy/images.lock.example.toml` is still synthetic
  (`resolved = false`, `CFG092`) and must be replaced by digests from the signed release
  manifest.

## Release artifacts and signing

- There are no signed or published release artifacts, no published `release-key.pub`, and no
  keys in `security/release-keys.json`. The unsigned engineering outputs (web `dist`, unsigned
  Android debug/release APKs, unsigned HarmonyOS HAP, desktop builds, disposable test images)
  are not release packages.
- The target release process: CI build jobs create unsigned artifacts with hashes, SBOM, and
  provenance; the offline/HSM signing environment signs the release manifest and platform
  packages (Authenticode, APK, HAP); the protected release job verifies signatures and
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
