# Environment and repository structure

English · [简体中文](../zh-CN/development/environment-and-structure.md)

## Toolchains

Exact pins live in [`contracts/version.json`](../../contracts/version.json) and each package's
lockfile (`package-lock.json`, `Cargo.lock`, `go.sum`, `requirements*.txt`). Do not commit
toolchain binaries, virtual environments, `node_modules`, caches, or build outputs.

| Component | Toolchain | Notes |
|---|---|---|
| `services/control-plane` | Python 3.12; FastAPI, SQLAlchemy 2 Core, Alembic, SQLite; pytest, ruff (`requirements-dev.txt`) | Uses a prepared `.venv` in its directory; recreate with `python -m venv .venv` and `pip install -r requirements-dev.txt` |
| `tools/meshctl` | Python 3.12; Typer, cryptography, argon2-cffi, jsonschema, PyYAML, httpx | Run from `tools/meshctl` with its `.venv` or `pip install -e tools/meshctl` |
| `packages/guards` | Python 3.12; cryptography, jsonschema; pytest | README records 189 unit tests passing; kernel tests need isolated namespaces/Windows runners and are not run (BLOCKED) |
| `tools/` contract checks | Python 3.12; `cryptography==46.0.3`, `jsonschema==4.25.1`, `PyYAML==6.0.3` (`tools/requirements.txt`) | Repository-root `.venv`; not runtime dependencies |
| `services/host-agent` | Go 1.24.5; `x/crypto v0.39.0`, `x/sys v0.34.0`, `pkg/sftp v1.13.9` (tests only) | Set `GOTOOLCHAIN=local` when you need the pinned local toolchain; `GOOS=linux go build ./...` was verified by cross-compilation only |
| `services/egress-agent` | Go 1.24.5; BurntSushi/toml, yaml.v3, x/sys, grpc/protobuf | Firewall plan rendering tested; kernel/Hysteria/GOST runtime not verified |
| `packages/remote-go` | Go 1.24.5; `x/crypto v0.36.0`, `x/sys v0.31.0` | Pure Go tests; C ABI build needs a C compiler (not available in the original dev environment) |
| `apps/desktop` | Rust stable workspace (Cargo.lock; members `trust`, `rfb`, `ssh`, `journal`, and `src-tauri`), Node.js for the patched noVNC checks | README records Rust 1.100.1 GNU on Windows; no OpenSSL/AWS-LC needed. The Tauri 2 shell (`src-tauri`) is now a workspace member; the README still describes it as a follow-up |
| `apps/desktop/third_party/novnc` | Node.js; pinned noVNC 1.7.0 + first-party narrow patch | `node build.mjs --check`, `node --test tests/novnc-rfb.test.mjs` |
| `apps/web` | Node.js ≥ 22, npm (package-lock.json); React 19, Vite, TypeScript, Vitest, ESLint, Stylelint | README quick start uses `npm install`/`npm ci`; build generates tokens/i18n and checks the bundle-size budget; visual self-check uses headless Edge + `playwright-core` |
| `apps/android` | JDK 17+ (JDK 21 used), Android SDK Platform 36 / Build-Tools 36.0.0, minSdk 26, Gradle 8.14.3 wrapper | Kotlin/Compose; README documents JVM unit tests and an unsigned debug APK; native `libbox`/`libmeshremote.so` libraries are not bundled |
| `apps/harmony` | DevEco Studio / HarmonyOS SDK per [CONTRIBUTING.md](../../CONTRIBUTING.md) (DevEco Studio 26.0.1.450, SDK 26.0.1.130) plus Node 22.15+/24 for logic/static tests | HAP build tooling requires the DevEco toolchain and is not verified in this environment |
| `deploy/` | Docker Engine 27+ and Compose v2.29+ (Linux host) | Docker is not available in the reference dev environment; no images were built |

Toolchain versions that are docs-only or unverified are labelled as such in the component
READMEs; treat `contracts/version.json` as the ledger to update when pins change.

## Repository layout

| Path | Contents | Read first |
|---|---|---|
| `apps/web/` | React 19 + Vite web console (auth, onboarding, overview, devices, permissions, traffic, security, settings; remote desktop/files are desktop-only routes) | [apps/web/README.md](../../apps/web/README.md) |
| `apps/desktop/` | Rust workspace (`trust`, `rfb`, `ssh`, `journal` crates), Tauri 2 shell sources under `src-tauri/`, and pinned patched noVNC | [apps/desktop/README.md](../../apps/desktop/README.md), [`apps/desktop/src-tauri/tauri.conf.json`](../../apps/desktop/src-tauri/tauri.conf.json) |
| `apps/harmony/` | ArkTS/ArkUI HarmonyOS app, VPN extension boundary, Node core tests and static checks | [apps/harmony/README.md](../../apps/harmony/README.md), [`apps/harmony/entry/src/main/cpp/README.md`](../../apps/harmony/entry/src/main/cpp/README.md) |
| `apps/android/` | Kotlin/Compose Android app with domain logic and unit tests | [apps/android/README.md](../../apps/android/README.md) |
| `services/control-plane/` | FastAPI + SQLAlchemy + SQLite control plane (M0.5 trust/bootstrap/device/inventory/host-policy/egress/ops contracts) | [README](../../services/control-plane/README.md) |
| `services/host-agent/` | Shared Go host agent: in-process SSH, SFTP, `ownmesh-transfer`, RFB policy guard, fixed execs, policy lease | [README](../../services/host-agent/README.md) |
| `services/egress-agent/` | `egress-ctl` + `egress-proxy` Go processes | [README](../../services/egress-agent/README.md) |
| `packages/remote-go/` | Shared Go engine for mobile clients: trust, VncAuth/RFB, transfer client, files journal, C ABI/JNI shims | [README](../../packages/remote-go/README.md) |
| `packages/guards/` | Optional WFP/nftables guard planners and signed recovery grants | [packages/guards/README.md](../../packages/guards/README.md) |
| `contracts/` | Version ledger, bootstrap schemas/locator, protocol constants/errors/state machines/transfer framing/vectors, config schemas, design tokens, i18n glossary and catalogs, API placeholder | [README](../../contracts/README.md) |
| `deploy/` | Compose profiles, image Dockerfiles, deployment/control/env examples, host-prep and tmpfiles scripts, synthetic image lock | [README](../../deploy/README.md) |
| `docs/` | Design set (EN + zh-CN), ADRs, review records, and user/self-hosting/development/troubleshooting guides | [docs/README.md](../README.md) |
| `design/brand/` | Brand assets and guidelines (the only design asset tree) | [README](../../design/brand/README.md) |
| `security/` | Release key registry/schema, disclosure metadata, release anchors (public only) | [README](../../security/README.md) |
| `tools/` | Contract/vector/repository check scripts; `tools/meshctl` operator CLI; `tools/vectors` generator | [tools/README.md](../../tools/README.md), [meshctl README](../../tools/meshctl/README.md) |
| `.github/workflows/ci.yml` | Currently runs only the contracts/repository-hygiene job; other jobs are commented out until their sources/toolchains land | [CI workflow](../../.github/workflows/ci.yml) |

Workstream ownership is defined in [design 14 §1](../design/14-delivery-roadmap.md). Workstreams
own disjoint directories; contract changes require WS0 review and synchronized consumers across
Python, Rust, Go, Kotlin, ArkTS, and TypeScript. Documentation work should stay within the
documentation trees and link to code READMEs instead of duplicating them.

## Environment notes

- **Virtual environments are local and ignored.** Use the root `.venv` for `tools/` checks,
  `tools/meshctl/.venv` for `meshctl`, `services/control-plane/.venv` for the control plane,
  and `packages/guards/.venv` for guards. Never commit them.
- **Windows dev vs Linux runtime.** Go tests for the host agent were run on Windows; Linux
  runtime paths (`renameat2`, `CLOCK_BOOTTIME`, `unix://` VNC, real firewall) are only
  cross-compiled. POSIX mode assertions are skipped on Windows. Many `meshctl` tests use temp
  directories and best-effort modes.
- **No Docker, no Linux firewall, no VNC servers, no emulator/device** in the original dev
  environment. Do not infer runtime success from render/unit tests.
- **Commands in READMEs may show developer-machine paths** (for example a custom Go or Rust
  toolchain directory). Use your own toolchain on `PATH`; repository documentation and scripts
  must not require personal absolute paths.
- **CI is intentionally small today.** Only the `contracts` job (vector freshness,
  `check_contracts.py`, `check_repo.py`) is defined. Do not add placeholder jobs that claim to
  pass; add each job with its real sources, commands, and branch-protection update.
