# Testing

English · [简体中文](../zh-CN/development/testing.md)

## Choose the smallest useful check

Name the action that could break. Reuse an existing result when it covers the
same build and scenario.

| Change | During development |
|---|---|
| Documentation or copy | Check affected links, terminology or translations. Stop there for documentation only. |
| Layout or gestures | Preview the affected sizes and states. In remote sessions keep the target and controls visible together. |
| State, transfer or permissions | Select focused cases. For data or access changes include interruption, denial or revocation where applicable. |
| Interface, packaging or native bridge | Verify the exchange between the producer and the real caller. Rebuild affected packages when build inputs change. |

**Reserve phones and tablets for integration.** Follow one continuous task from the
[launch checklist](../zh-CN/development/milestones-and-evidence.md). Use hardware earlier
only when an issue depends on system consent, hardware or OS networking. Avoid repeated
installation, scanning and enrollment for routine changes.

See the [CI workflow](../../.github/workflows/ci.yml) and [acceptance record](../reviews/release-readiness-v1.0.md)
for release requirements. Record the build, environment, result and limitations once.
Past results are in the [M0.5 evidence index](../reviews/m0.5-evidence-index.md).

## Command reference

Select the affected file, test name or package first. See component READMEs for setup
and environment variables.

| Area | Commands |
|---|---|
| Contracts and repository hygiene | From the repository root with `tools/requirements.txt` installed: `python tools/vectors/build_vectors.py --check`; `python tools/check_contracts.py`; `python tools/check_repo.py` |
| Control plane | In `services/control-plane` after installing `requirements-dev.txt`: `python -m ruff check app tests`; `python ../../tools/export_openapi.py --check`; `python -m pytest` |
| `meshctl` | In `tools/meshctl` after installing `requirements.txt` and `../../services/control-plane/requirements.txt`, with Go 1.24.5 on `PATH`: `OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest` |
| Host agent | `services/host-agent` · `go test ./... -count=1` · `go vet ./...` |
| Egress agent | `services/egress-agent` · `go test ./... -count=1` · `go vet ./...` |
| Shared Go engine | `packages/remote-go` · `go test ./... -count=1` · `go vet ./...` |
| Desktop Rust core and patched noVNC | In `apps/desktop`: `npm test` · `cargo test --workspace --locked -j 1`. In `apps/desktop/third_party/novnc`: `node build.mjs --check`; `node --test tests/novnc-rfb.test.mjs` |
| Web console | In `apps/web` after `npm ci`: `npm run check:api`; `OWNMESH_CONTROL_PYTHON="$(command -v python)" npm run check:api-wire`; `OWNMESH_CONTROL_PYTHON="$(command -v python)" npm test`; `npm run build`; also `npm run lint`, `npm run typecheck`, `npm run verify:contracts`, and `npm run check:visual` (headless browser with mock backend) |
| Guards | In `packages/guards`: `python -m pytest -q`. Kernel fixture on a Linux Docker host: `docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .`; `bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test`; `bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6` |
| Android | In `apps/android`: `./gradlew --no-daemon testDebugUnitTest assembleDebug` and `assembleRelease`; native builds via `python tools/native.py remote` / `python tools/libbox.py` and the `-PownmeshNative=full` Gradle builds documented in [apps/android/README.md](../../apps/android/README.md) |
| HarmonyOS | In `apps/harmony`: `node --import ./tests/register.mjs --test "tests/*.test.mjs"`; `node tests/check-project.mjs`; `node tools/gen-i18n.mjs --check`; `node tools/gen-tokens.mjs --check` |
| Deployment / Compose | On a disposable Linux Docker host, reproduce per [Linux report 4](../reviews/linux-integration-report-4.md) and set `OWNMESH_SMOKE_RESTORE=1` for the restore path in the [restore drill](../reviews/restore-drill.md); split restore adds `OWNMESH_SMOKE_SPLIT_RESTORE=1`; inventory run uses `OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_INVENTORY_SECONDS=3600` |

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
