# Testing

English · [简体中文](../zh-CN/development/testing.md)

Tests live beside each component and are normally run from that component's directory. This
page lists the commands to run, the CI jobs that execute them, and the recorded evidence and
remaining boundaries. CI workflow definitions and component READMEs are authoritative. The
commit-scoped results below are point-in-time evidence, not permanent test totals; re-run the
relevant command on the revision being verified.

## Current recorded baselines

- Recorded control-plane snapshot at commit `5df6307`: 332 tests passed (including the Fresh
  matrix and process-exit test); Ruff passed; structured logging in `app/logging.py` uses
  real dynamic route templates with no raw path/query/header/body/exception text. Public
  latest `80901e8` adds an injectable egress metrics adapter (`HttpEgressMetricsAdapter` /
  `FakeEgressMetricsAdapter` in `Runtime`) and a sanitized synthetic legacy traffic replay
  fixture reconstructed from old test cases (not historical user traffic); cached 304
  conditional traffic API behavior is covered. A real Linux isolated
  V4.0 tool snapshot run as UID `10001:10001` in `--network none --read-only --cap-drop ALL
  --security-opt no-new-privileges` with only `/tmp` tmpfs (Python 3.12.16) passed the
  scrypt-upgrade/restart and actual write-failure 503 tests; pairing exact-byte/related
  checks passed (17 items). Actual upstream Caddy 2.10.2 Linux binary loopback TLS/routing
  test passed; public CI wiring is committed in `80901e8` (no CI pass result claimed here).
- Android latest local Linux result: 157 JVM unit tests passed with no skips and
  `assembleDebug` passed. HarmonyOS latest local result: 59 Node tests, 13 static project
  checks, i18n 595 logical strings, and a real unsigned HAP build passed; HAP remains
  unsigned packaging only (not release signing), and production ArkTS/TS runtime trust
  wiring is not complete. Kotlin/ArkTS add client-role host-policy 8 and desktop-password
  ticket 5 exact-vector/tamper/cross-domain tests; these do not claim a mobile host
  policy/pin state machine. Go `remote-go` at `3ee9a08` passed `test` + `vet`; the Rust
  workspace at `3ee9a08` passed 128 tests with 1 ignored. TypeScript trust vectors pass
  7 tests / 4,029 assertions (inventory 13, history 9 steps, host-policy 8,
  desktop-password 5, target-certificate 2, bootstrap 2 bundles / 25 locators).
- Historical GitHub CI at commit `3d8fef1` passed all 13 job instances: `contracts`,
  `python-control-plane`, `python-meshctl`, `python-guards`, `go-host-agent` (Ubuntu and
  Windows), `go-egress-agent`, `go-remote-go`, `web`, `desktop-rust`, `harmony-static`,
  `android`, and `desktop-tauri`.
- Current public CI run `49569782713` is 12/13: only the new real WebKitGTK `driver_targets`
  step still fails (desktop/client follow-up; does not reopen the satisfied #5/#7 evidence
  or add a new M0.5 condition).
- Guard CI at commit `4143495`: the dual-stack guards fixture passed IPv4 and IPv6 on Linux
  `7.0.0-1020-azure` with nftables `1.0.6`, blocking at +0.25 s and supervisor teardown at
  +3.17 s.
- Isolated Linux Docker evidence is recorded in [Linux report 3](../reviews/linux-integration-report-3.md),
  [Linux report 4](../reviews/linux-integration-report-4.md), and the
  [restore drill](../reviews/restore-drill.md). GitHub CI does not run these Compose/real-runtime
  checks; they are separate recorded runs on a disposable Linux Docker host.
- Real isolated Linux split restore passed on the `17b5f52`-stage 188-file manifest
  `23970608a28b5afe` (includes this round's restore workspace; not a clean new HEAD) with
  `OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1
  OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=35`: real Headscale stop/restart, split
  snapshots/composite verification, quarantine restore, clone restart, fault re-entry
  markers locked/released once/cleared, and token/registration quarantine rejection. This
  is split backup/restore, not split fresh-machine deployment.
- Public latest `80901e8` recorded an isolated Ubuntu 22.04 real-network run with real
  Headscale 0.27.0, three TUN Tailscale 1.88.1 clients and Caddy HTTPS on a real-time
  3600 s clock: stable A/B 241 polls each, 240 conditional requests each, 236 304s each
  (472/482 total), 5 issuances each, `max_gap=15.0`; grant/revoke phases A/B each 2 polls
  with target changed and non-target unchanged; PASS. It is separate from the Windows ASGI
  and 3601 s dual-TUN restore runs and is not a 24 h soak.

## Commands and evidence

| Area | Commands | CI and recorded evidence |
|---|---|---|
| Contracts and repository hygiene | From the repository root with `tools/requirements.txt` installed: `python tools/vectors/build_vectors.py --check`; `python tools/check_contracts.py`; `python tools/check_repo.py` | CI job `contracts`; report the exact command output in the PR or release ticket rather than copying totals into docs |
| Control plane | In `services/control-plane` after installing `requirements-dev.txt`: `python -m ruff check app tests`; `python ../../tools/export_openapi.py --check`; `python -m pytest` | CI job `python-control-plane` runs Ruff, offline OpenAPI drift, pytest, the offline inventory smoke tests, and a real UID `10001` read-only-rootfs verifier test. Coverage includes Alembic/SQLite durability, auth/Fresh (19 sensitive routes × two negative matrices = 42 checks), bundles/portal, device/idempotency, signed inventory/revocation, host policy, egress/ops, routing/quarantine/restore, and CLI. Recorded `5df6307` suite passed (332 tests); Ruff passed. Public `80901e8` adds injectable egress metrics adapters and sanitized synthetic legacy-traffic replay (not historical user traffic), plus cached conditional 304 coverage. Real Linux isolated V4.0 snapshot passed scrypt-upgrade/restart and actual write-failure 503 tests plus 17 pairing exact-byte/related checks |
| `meshctl` | In `tools/meshctl` after installing `requirements.txt` and `../../services/control-plane/requirements.txt`, with Go 1.24.5 on `PATH`: `OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest` | CI job `python-meshctl`, including the Alembic recovery drill. Windows skips POSIX-mode assertions; use Linux for ownership/firewall evidence. Real isolated freeze/thaw and restore are recorded in [Linux report 4](../reviews/linux-integration-report-4.md) and the [restore drill](../reviews/restore-drill.md); actual upstream Caddy 2.10.2 Linux binary loopback TLS/routing test passed, with public CI wiring committed in `80901e8` (result not claimed here) |
| Host agent | In `services/host-agent`: `go vet ./...`; `go test ./... -count=1` | CI job `go-host-agent` runs on Ubuntu and Windows and defines Linux race tests. The Linux `desktop-tauri` job also runs a real Go host-agent loopback test (SSH/SFTP/policy/RFB/revocation) and a separate disposable TigerVNC test; they are not one packaged-noVNC end-to-end trace. Windows service/ACL behavior remains unverified |
| Egress agent | In `services/egress-agent`: `go vet ./...`; `go test ./... -count=1` | CI job `go-egress-agent` runs Linux unit/loopback tests with fake children only. Real Hysteria 2.14.0, GOST 3.3.3-ownmesh.1, UID isolation, nftables startup checks, TLS metrics, traffic/UDP/SSE, and restore are recorded from the isolated Linux Docker runs in [Linux report 4](../reviews/linux-integration-report-4.md); reproduce with the report's commands on a disposable Linux host |
| Shared Go engine | In `packages/remote-go`: `go vet ./...`; `go test ./... -count=1` | CI job `go-remote-go` runs on Ubuntu; the `android` job cross-compiles and verifies JNI libraries and full libbox packaging. Local `3ee9a08` recorded `test` + `vet`. Fuzzing and production mobile runtime are not recorded |
| Desktop Rust core and patched noVNC | In `apps/desktop`: `cargo test --workspace --locked -j 1`. In `apps/desktop/third_party/novnc`: `node build.mjs --check`; `node --test tests/novnc-rfb.test.mjs` | CI `desktop-rust` runs the four core crate tests and noVNC hash/behavior checks; `desktop-tauri` runs desktop asset tests, `npm run check:webview` in headless Chrome, shell tests, and the ignored real Go host-agent/TigerVNC tests. Local `3ee9a08` Rust workspace passed 128 tests with 1 ignored. Installed Tauri package, live OS vaults, and one packaged-noVNC/real-VNC wire trace remain unverified |
| Web console | In `apps/web` after `npm ci`: `npm run check:api`; `OWNMESH_CONTROL_PYTHON="$(command -v python)" npm run check:api-wire`; `OWNMESH_CONTROL_PYTHON="$(command -v python)" npm test`; `npm run build`; also `npm run lint`, `npm run typecheck`, `npm run verify:contracts`, and `npm run check:visual` (headless browser with mock backend) | CI job `web` runs generated API type/wire checks, Vitest with the real loopback control-plane/SSE fixture, and the production bundle-budget build. Full installed/Caddy/TLS UI end-to-end acceptance is not recorded |
| Guards | In `packages/guards`: `python -m pytest -q`. Kernel fixture on a Linux Docker host: `docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .`; `bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test`; `bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6` | CI `python-guards` runs unit tests on every trigger; kernel-fixture build and IPv4/IPv6 runs are restricted to pushes to `main` and `workflow_dispatch`. Commit `4143495` passed both families on Linux `7.0.0-1020-azure` / nftables `1.0.6`, with blocking at +0.25 s and supervisor teardown at +3.17 s. Windows WFP native execution, reboot persistence, crash/restart stale recovery, and whole-tunnel/proxy IPv6 remain outside this fixture |
| Android | In `apps/android`: `./gradlew --no-daemon testDebugUnitTest assembleDebug` and `assembleRelease`; native builds via `python tools/native.py remote` / `python tools/libbox.py` and the `-PownmeshNative=remote|full` Gradle builds documented in [apps/android/README.md](../../apps/android/README.md) | CI job `android` builds JNI/remote and full libbox variants, runs JVM tests, builds unsigned debug/instrumented/release APKs, and checks ABIs, ELF segments, ZIP alignment, and release size. Latest local Linux run passed 157 JVM tests with 0 skipped and `assembleDebug`, including client-role host-policy 8 / desktop-password ticket 5 exact-vector/tamper/cross-domain tests (no mobile host state-machine claim). Unsigned release APK exists; production signing, device/routed-VPN, network-switch, power, and 16 KiB kernel acceptance remain unverified |
| HarmonyOS | In `apps/harmony`: `node --import ./tests/register.mjs --test "tests/*.test.mjs"`; `node tests/check-project.mjs`; `node tools/gen-i18n.mjs --check`; `node tools/gen-tokens.mjs --check` | CI job `harmony-static` runs Node logic tests, project consistency, i18n/token checks, native source archive checks, control-plane profile compatibility, and pinned sing-box profile checks without DevEco. Unsigned HAP packaging uses `apps/harmony/tools/build-hap.ps1` on a DevEco toolchain; the tag-only self-hosted `.github/workflows/harmony-hap.yml` is the tag gate for building and recording the unsigned HAP when its runner is available. Latest local result: 59 Node tests, 13 static project checks, i18n 595 logical strings, and a real unsigned HAP build passed, including client-role host-policy 8 / ticket 5 exact-vector/tamper/cross-domain tests (no mobile host state-machine claim). HAP proves unsigned packaging only; release signing and production ArkTS/TS runtime trust, native bridge/VPN integration, and device execution remain unverified |
| Deployment / Compose | On a disposable Linux Docker host, reproduce per [Linux report 4](../reviews/linux-integration-report-4.md) and set `OWNMESH_SMOKE_RESTORE=1` for the restore path in the [restore drill](../reviews/restore-drill.md); split restore adds `OWNMESH_SMOKE_SPLIT_RESTORE=1`; inventory run uses `OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_INVENTORY_SECONDS=3600` | GitHub CI does not run Compose, Headscale, egress, or image builds. Recorded isolated runs cover real Headscale 0.27.0, Caddy, Tailscale 1.88.1, Hysteria/GOST, UID/nftables, traffic/SSE, quarantine, encrypted restore, split restore with real Headscale stop/restart (split backup/restore, not split fresh-machine deployment), and the public-`80901e8` Ubuntu 22.04 real-time 3600 s 3-TUN/Caddy HTTPS/Headscale inventory run (one hour, not 24 h). They do not cover production host networking/systemd, public ACME/DNS/routing, cross-host failover, live TLS rotation, IPv6 data forwarding, or 24 h soak |

## Evidence boundaries and follow-up gates

The following are intentionally **not** claimed by the tests above:

- **Production-host runtime:** clean-host host-network Compose/systemd startup, public ACME DNS,
  production routing/firewall, cross-host egress, real failover, end-to-end certificate
  rotation, IPv6 data-plane forwarding, and the continuous 24 h soak/benchmark ledger.
- **Endpoint guards:** Windows WFP native apply/teardown, reboot persistence, crash/restart
  stale recovery, and whole-tunnel/proxy IPv6 acceptance (the Linux guards fixture tests the
  guard probe only).
- **Desktop:** installed Tauri package, native dialogs/updater/Windows signing, live OS
  vault/keychain backends, and a single end-to-end trace of the packaged patched noVNC through
  the Rust bridge/host guard against real TightVNC/TigerVNC. The CI Go host-agent loopback and
  TigerVNC cases are separate recorded segments.
- **Mobile:** Android device/emulator routed VPN, network switching, power, 16 KiB kernel, and
  production signing; HarmonyOS device/emulator runtime, production ArkTS/TS trust-state and
  native bridge/VPN wiring, production signing. HAP compilation/packaging is unsigned only.
- **Release:** signed installers/images/APKs/HAPs, SBOM/provenance, release manifest, image
  lock digests, release keys, and offline signing ceremonies. CI produces unsigned engineering
  artifacts and test images only.

## Evidence rules

1. Run the narrowest relevant tests plus the contracts checks before opening a PR. Include
   commands, environment (OS/toolchain), and exact results in the PR description or release
   ticket.
2. Wire-format, trust-document, or schema changes require updated vectors and synchronized
   consumers in all six languages (Python, Rust, Go, Kotlin, ArkTS, TypeScript); see
   [contracts and vectors](contracts-and-vectors.md).
3. Security-sensitive changes need adversarial tests for negative cases (policy downgrade,
   replay, rollback, refusal to trust unknown keys, etc.), not only happy paths.
4. If a runner or toolchain is unavailable, say so explicitly and mark the gate BLOCKED. Never
   replace evidence with "works on my machine" or a shorter surrogate run.
5. M0.5 gate evidence must be scripted and recorded under `tests/e2e/` or the release ticket
   per [design 14 §2](../design/14-delivery-roadmap.md). Existing reports in `docs/reviews/`
   and CI logs are partial revision-scoped evidence; the full M0.5 gate remains open.

## Troubleshooting test runs

- **`go` downloads a newer toolchain:** set `GOTOOLCHAIN=local` to use the pinned Go 1.24.5,
  as noted in the component READMEs.
- **Windows PowerShell execution or POSIX modes:** Windows skips POSIX mode assertions; use a
  Linux host or CI for ownership and firewall evidence.
- **`cryptography`/`argon2-cffi` missing:** install the component's `requirements-dev.txt` in
  its own virtual environment; do not mix the root tools venv with service venvs.
- **Vectors appear out of date:** inspect the diff from `tools/vectors/build_vectors.py --write`
  before committing; never hand-edit generated vectors or examples.
- **Docker/Compose unavailable on the development host:** use a disposable Linux Docker host
  and the reproduction commands in [Linux report 4](../reviews/linux-integration-report-4.md);
  do not mark the isolated runtime checks as passed from config-only tests.
*** End Patch
