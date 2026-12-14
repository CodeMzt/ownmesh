# Testing

English · [简体中文](../zh-CN/development/testing.md)

Tests live next to each component and are run from that component's directory. This page lists
the commands, the evidence recorded in component READMEs, and what could not be run in the
reference environment. Counts and pass/fail statements below are **point-in-time snapshots**,
not a permanent claim; re-run before relying on them, and update the owning README when the
result changes.

## Commands and recorded results

| Area | Command (from the component directory) | Evidence source and current status |
|---|---|---|
| Contracts and vectors | `python tools/vectors/build_vectors.py --check` and `python tools/check_contracts.py` from the repository root with `tools/requirements.txt` installed | Re-run during this documentation pass: **vectors up to date (8 files)**, **`check_contracts: OK (5922 checks)`**. CI also runs `python tools/check_repo.py` |
| Repository hygiene | `python tools/check_repo.py` | CI job `contracts`; not completed during this documentation pass (long scan of the working tree, which includes untracked caches). Run it in CI or on a clean tree |
| `meshctl` | `python -m pytest` in `tools/meshctl` (with its `.venv`) | README records **126 passed, 2 skipped** on Windows (POSIX mode assertions skipped); re-run during this pass exited 0 with the same skip pattern |
| Control plane | `python -m pytest` in `services/control-plane` (with its `.venv`) | 11 test modules covering vectors, config, DB, auth, bundles/portal, devices/inventory, host-policy, egress/ops, routing/quarantine, CLI. **In flux during this pass**: one re-run exited 0, a later run failed 3 tests (`tests/test_egress_ops.py::test_maintenance_freeze_blocks_mutations_while_reads_and_ops_continue`, `tests/test_egress_ops.py::test_maintenance_freeze_expiry_and_startup_clear`, `tests/test_hostpolicy.py::test_ticket_dual_sign_overlap_and_ticket_ttl_config`) while the component is being edited in parallel. Re-run and do not treat the suite as green |
| Host agent | `go test ./... -timeout 300s` in `services/host-agent` | README: runs ~4 s on Windows and covers real `x/crypto/ssh` clients, RFB guard matrix against an in-process fake VNC backend, SFTP, transfer/resume, fixed execs, policy vectors/lease/pin persistence. Windows tests executed; Linux runtime not executed (cross-compile `GOOS=linux go build ./...` verified in README) |
| Egress agent | `go test ./...`, `go vet ./...` in `services/egress-agent` | README: unit/integration tests with real Go code, real Unix sockets, fake upstream children, mock control plane, Linux-only `SO_PEERCRED`/permission tests skipped on Windows. Real Hysteria 2.14.0/GOST 3.3.3, real UID firewall, Docker ownership **not run** |
| Shared Go engine | `go test ./...`, `go vet ./...` in `packages/remote-go` | README: all packages pass on Go 1.24.5 Windows; consumes contract vectors in place; `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` passes. `go test -race ./...` **not run** (no C compiler); `c-shared` C ABI and JNI code **not compiled** |
| Desktop Rust core | `cargo test --workspace` in `apps/desktop`; per crate `cargo test -p ownmesh-{trust,rfb,ssh,journal}` | README: **78 passed, 0 failed** in debug and release for the four core crates. `src-tauri` is now a workspace member with its own test files (16 test functions across `core_flows`, `http_hardening`, `journal_roots`, `remote_flow`, `session_api`); its results are not yet in the README and were not run here. No Tauri WebView/installer or real host-agent/VNC E2E |
| Patched noVNC | `node build.mjs --check` and `node --test tests/novnc-rfb.test.mjs` in `apps/desktop/third_party/novnc` | README: pin/patch/dist hashes pass; **17 passed, 0 failed**. No Tauri/WebView or real VNC server run |
| Web console | `npm test` (`vitest run`), `npm run lint`, `npm run typecheck`, `npm run build`, `npm run verify:contracts`, `npm run check:visual` in `apps/web` | `npm test` re-run during this pass: **13 test files, 123 tests passed**. README records a measured build (first-load JS 107.54 KiB gzip against a 110 KiB budget, first-load CSS 7.95 KiB) and a 36-screenshot visual self-check against a mock backend. Lint/typecheck/build/visual checks were not re-run during this pass; real control-plane/SSE E2E was not run (mock backend only) |
| Guards | `python -m pytest` in `packages/guards` (with its `.venv`) | README: **189 passed** (ruff clean); no kernel/root/nftables or Windows WFP enforcement was run (BLOCKED for kernel evidence) |
| Android | `./gradlew --no-daemon testDebugUnitTest assembleDebug` in `apps/android` (JDK 17+ / 21, Android SDK Platform 36 / Build-Tools 36.0.0) | README documents the JVM unit tests and an installable unsigned **debug** APK; exact counts are in the delivery report, not the README. Native `libbox`/`libmeshremote.so` are not built or linked, so VPN/remote/transfer paths fail closed; no emulator/device tests, no release APK/R8 verification. Not re-run during this documentation pass |
| HarmonyOS | `node --import ./tests/register.mjs --test tests/core.test.mjs` and `node tests/check-project.mjs` in `apps/harmony/tests`; HAP build via `apps/harmony/tools/build-hap.ps1` | README: **14 tests, 14 pass** and **13 project checks passed** (Node 22.15+/24). Not re-run during this documentation pass; DevEco/HAP build not verified; native bridge and VPN kernel unlinked (fail closed) |
| Deploy / Compose | `docker compose --env-file ... -f ... config --quiet` (target) | Not run: Docker absent (`CFG090` warning); images not built; egress image stub exits 70 |

## What has not been run anywhere in this repository

These require environments the repository lacks and remain **BLOCKED** evidence under
[design 14 §1.2](../design/14-delivery-roadmap.md):

- Any Docker build (`deploy/images/*`) or `docker compose up`; real container startup, listener
  and socket ownership (`ss`/`ps`), read-only rootfs and per-UID mounts; `caddy validate` with
  the pinned DNS module and real ACME issuance.
- Real pinned Headscale/Tailscale join and DERP; the control plane's Headscale adapter is fake
  and its outbox dispatcher is not implemented.
- Real Hysteria 2 / GOST egress binaries, configs, and proxy auth; real per-UID nftables/iptables
  enforcement and cross-UID `SO_PEERCRED` (10002/10003).
- Linux runtime of the host agent; real TightVNC/TigerVNC servers; packaged patched noVNC inside
  a release Tauri WebView through the Rust bridge and the real host RFB guard.
- Web console real-backend E2E/SSE (tests use a mock backend); Tauri installer/package build and
  Windows signing; Android emulator/device tests, release APK, and VPN acceptance; HarmonyOS HAP
  build on the protected Windows runner; real HAP/APK signing.
- `go test -race` (needs cgo) and C ABI/JNI compilation (needs a C compiler/NDK).
- 24 h soak, performance benchmark ledger, and release signing ceremonies.

## Evidence rules

1. Run the narrowest relevant tests plus the contracts checks before opening a PR. Include
   commands, environment (OS/toolchain), and exact results in the PR description or release
   ticket.
2. Wire-format, trust-document, or schema changes require updated vectors and synchronized
   consumers in all six languages (Python, Rust, Go, Kotlin, ArkTS, TypeScript); see
   [contracts and vectors](contracts-and-vectors.md).
3. Security-sensitive changes need adversarial tests for the negative cases (policy downgrade,
   replay, rollback, refusal to trust unknown keys, etc.), not only happy paths.
4. If a runner or toolchain is unavailable, say so explicitly and mark the gate BLOCKED. Never
   replace evidence with "works on my machine" or a shorter surrogate run.
5. The M0.5 gate evidence must be recorded as scripted output under `tests/e2e/` or the release
   ticket per [design 14 §2](../design/14-delivery-roadmap.md); no such evidence exists yet.

## Troubleshooting test runs

- **`go` downloads a newer toolchain:** set `GOTOOLCHAIN=local` to use the pinned Go 1.24.5, as
  noted in the host-agent README.
- **Windows PowerShell execution or POSIX modes:** Windows skips POSIX mode assertions; use a
  Linux host/CI for real ownership and firewall evidence.
- **`cryptography`/`argon2-cffi` missing:** install the component's `requirements-dev.txt` in
  its own virtual environment; do not mix the root tools venv with service venvs.
- **Vectors appear out of date:** inspect the diff from `tools/vectors/build_vectors.py --write`
  before committing; never hand-edit generated vectors or examples.
