# Environment and repository structure

English · [简体中文](../zh-CN/development/environment-and-structure.md)

## Toolchains

Exact pins live in [`contracts/version.json`](../../contracts/version.json) and each package's
lockfile (`package-lock.json`, `Cargo.lock`, `go.sum`, `requirements*.txt`). Do not commit
toolchain binaries, virtual environments, `node_modules`, caches, or build outputs.

| Component | Toolchain | Notes |
|---|---|---|
| `services/control-plane` | Python 3.12; FastAPI, SQLAlchemy 2 Core, Alembic, SQLite; pytest, ruff (`requirements-dev.txt`) | Uses a prepared `.venv` in its directory; recreate with `python -m venv .venv` and `pip install -r requirements-dev.txt`. The workflow runs Ruff on `app tests` (new step; hosted CI after the next push), an offline OpenAPI drift check and pytest. |
| `tools/meshctl` | Python 3.12; Typer, cryptography, argon2-cffi, jsonschema, PyYAML, httpx | Run from `tools/meshctl` with its `.venv` or `pip install -e tools/meshctl`; CI also installs the matching control-plane schema and Go 1.24.5 for strict egress loaders. |
| `packages/guards` | Python 3.12; cryptography, jsonschema; pytest; Docker on the Linux kernel-fixture runner | Unit tests run in CI. The isolated Linux nftables kernel fixture (`scripts/Dockerfile.nft` + `scripts/verify_nft_namespace.sh`) runs in CI only on push to `main` or `workflow_dispatch`; Windows WFP and forced application-socket closure/reboot persistence are not verified. |
| `tools/` contract checks | Python 3.12; `cryptography==46.0.3`, `jsonschema==4.25.1`, `PyYAML==6.0.3` (`tools/requirements.txt`) | Repository-root `.venv`; not runtime dependencies |
| `services/host-agent` | Go 1.24.5; `x/crypto v0.39.0`, `x/sys v0.34.0`, `pkg/sftp v1.13.9` (tests only) | Set `GOTOOLCHAIN=local` when you need the pinned local toolchain; CI runs `go vet` and tests on Ubuntu and Windows, and the Linux desktop job exercises the real host-agent over loopback. Windows service/ACL behavior remains unverified. |
| `services/egress-agent` | Go 1.24.5; BurntSushi/toml, yaml.v3, x/sys, grpc/protobuf | CI runs Linux unit/loopback tests with fake children, not real Hysteria/GOST or a firewall. Isolated Linux runtime evidence is in the integration reports; production host networking/ACME remain unverified. |
| `packages/remote-go` | Go 1.24.5; `x/crypto v0.36.0`, `x/sys v0.31.0` | CI runs `go vet` and tests on Ubuntu; the Android job cross-compiles and links JNI/libbox. `go test -race` and fuzzing are not run; HarmonyOS VPN/native bridge integration remains open. |
| `apps/desktop` | Rust stable workspace (Cargo.lock; members `trust`, `rfb`, `ssh`, `journal`, and `src-tauri`), Node.js for the patched noVNC checks | README records Rust 1.100.1 GNU on Windows; no OpenSSL/AWS-LC needed. The Tauri 2 shell is a workspace member; CI has separate `desktop-rust` (core + noVNC) and Linux `desktop-tauri` (shell, WebView check, real Go host-agent/TigerVNC) jobs. |
| `apps/desktop/third_party/novnc` | Node.js; pinned noVNC 1.7.0 + first-party narrow patch | `node build.mjs --check`, `node --test tests/novnc-rfb.test.mjs` |
| `apps/web` | Node.js ≥ 22, npm (package-lock.json); React 19, Vite, TypeScript, Vitest, ESLint, Stylelint | CI runs API type/wire checks against a Python 3.12 control-plane fixture, Vitest with the real loopback fixture, and the production bundle-budget build. Visual self-check uses headless Edge/Chrome + `playwright-core`. |
| `apps/android` | JDK 17+ (JDK 21 used), Android SDK Platform 36 / Build-Tools 36.0.0, minSdk 26, Gradle 8.14.3 wrapper, Go 1.24.5 and pinned Go 1.26.12 for libbox | CI builds remote/JNI and full libbox variants, runs JVM tests, checks unsigned debug/instrumented/release APKs and alignment; no production signing or device run. |
| `apps/harmony` | DevEco Studio / HarmonyOS SDK per [CONTRIBUTING.md](../../CONTRIBUTING.md) (DevEco Studio 26.0.1.450, SDK 26.0.1.130) plus Node 22.15+/24 for logic/static tests | `harmony-static` CI runs Node logic, project, i18n, token and profile checks without DevEco; the unsigned HAP build is tag-only on a self-hosted Windows runner (`harmony-hap.yml`). |
| `deploy/` | Docker Engine 27+ and Compose v2.29+ (Linux host) | CI does not run Compose/Headscale/egress or build images; isolated Linux evidence is recorded in the integration reports. The reference Windows dev host has no Docker. |

Toolchain versions that are docs-only or unverified are labelled as such in the component
READMEs; treat `contracts/version.json` as the ledger to update when pins change.

## Local checks and CI gates

### Onboarding and local commands

Create only the ignored virtual environments you need (root `.venv` for `tools/`,
`services/control-plane/.venv`, `tools/meshctl/.venv`, `packages/guards/.venv`); use your
platform's Python launcher (`Scripts/python.exe` on Windows, `bin/python` on Linux/macOS).
Install dependencies from the pinned requirements/lockfiles before running checks. Commands
below match the CI jobs; component READMEs remain authoritative for component-specific setup.

| Area | Local commands matching CI |
|---|---|
| Contracts | `python -m pip install -r tools/requirements.txt`; `python tools/vectors/build_vectors.py --check`; `python tools/check_contracts.py`; `python tools/check_repo.py` |
| Control plane | In `services/control-plane` after `pip install -r requirements-dev.txt`: `python -m ruff check app tests`; `python ../../tools/export_openapi.py --check`; `python -m pytest`. The Ruff step is newly added to the workflow change set and will run on hosted CI after the next push. |
| `meshctl` | In `tools/meshctl`: install `requirements.txt` and `../../services/control-plane/requirements.txt`; ensure Go 1.24.5 is on `PATH`; `OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest` |
| Guards | In `packages/guards` after `pip install -e ".[dev]"`: `python -m pytest -q`. On a Linux Docker host: `docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .` and `bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test`. |
| Go components | `go vet ./...` and `go test ./... -count=1` in `services/host-agent` (CI matrix Ubuntu + Windows), `services/egress-agent` (Linux, fake children/loopback only), and `packages/remote-go` (Linux). |
| Web | In `apps/web` after `npm ci`: `npm run check:api`; `OWNMESH_CONTROL_PYTHON=/path/to/python npm run check:api-wire`; `OWNMESH_CONTROL_PYTHON=/path/to/python npm test`; `npm run build`. CI supplies Python 3.12 with control-plane `requirements-dev.txt`. |
| Desktop | `cargo test --locked -p ownmesh-trust -p ownmesh-rfb -p ownmesh-ssh -p ownmesh-journal`; in `third_party/novnc`: `node build.mjs --check` and `node --test tests/novnc-rfb.test.mjs`. The Linux CI job also builds web/desktop assets, runs desktop `npm test`, `npm run check:webview`, `cargo test -p ownmesh-desktop`, and the ignored real Go host-agent/TigerVNC tests. |
| HarmonyOS | In `apps/harmony` with Node 22: `node --import ./tests/register.mjs --test tests/*.test.mjs`, `node tests/check-project.mjs`, `node tools/gen-i18n.mjs --check`, `node tools/gen-tokens.mjs --check`; `harmony-static` also validates native sources and control-plane-rendered profiles. HAP packaging is the separate tag-only workflow below. |
| Android | CI installs SDK 36/NDK, cross-compiles remote/JNI, runs JVM tests and `-PownmeshNative=remote` debug/instrumented/unsigned-release builds, checks APK/ELF/ZIP alignment, verifies the libbox read-only module cache, compiles pinned libbox with Go 1.26.12/JDK 17, and builds/checks the full native APKs. See `apps/android/README.md` for local Gradle commands. |

### Triggers and gate scope

- **`ci.yml` triggers:** `push` to `main`, `pull_request` targeting `main`, and
  `workflow_dispatch`. Permissions are read-only, actions are pinned to full commit SHAs, no
  secrets or release/signing/publish steps run, and `pull_request_target` is not used. PR runs
  cancel superseded runs; push runs do not.
- **Component jobs on normal CI triggers:** `contracts` (vector freshness, contract checks,
  repo hygiene); `python-control-plane` (Ruff lint, offline OpenAPI drift check, pytest);
  `python-meshctl` (meshctl tests plus Alembic recovery drill); `python-guards` (unit tests —
  Linux nftables kernel fixture steps are conditional, see below); `go-host-agent` (Ubuntu and
  Windows matrix); `go-egress-agent` (Ubuntu); `go-remote-go` (Ubuntu); `web` (Node 22,
  generated API + real-HTTP wire checks, Vitest with real control-plane fixture, production
  bundle budget); `desktop-rust` (core crates + noVNC hashes/tests; Tauri shell is built in the
  Linux desktop job); `harmony-static` (Node logic/static/i18n/token/mobile-profile checks, no
  DevEco build); `android` (JVM tests, remote/JNI and full libbox builds, unsigned APK checks);
  `desktop-tauri` (Linux GTK/WebKit desktop assets, headless WebView check, shell tests, real
  Go host-agent loopback and TigerVNC tests).
- **Linux real-kernel guards gate:** only the `python-guards` kernel-fixture steps
  (`scripts/Dockerfile.nft` build and `scripts/verify_nft_namespace.sh`) are restricted to
  `push` on `main` and `workflow_dispatch`; they do **not** run on pull requests. Unit tests
  run on every trigger. The fixture verifies real nftables data-plane behavior on Linux; it
  does not cover forced closure of application TCP sockets, reboot persistence, or Windows
  WFP (Windows WFP backend is not shipped/run in CI).
- **Tag-only HarmonyOS HAP gate:** `.github/workflows/harmony-hap.yml` triggers only on
  `push` tags `v*` and `workflow_dispatch`, never on PRs. It runs on
  `[self-hosted, windows, harmony]` with `DEVECO_STUDIO_HOME` set, verifies the tag matches
  `VERSION`, runs static checks, builds the unsigned HAP, records its SHA-256 and uploads the
  unsigned artifact for offline signing. A missing/misconfigured self-hosted runner queues or
  fails the job (**BLOCKED**, never simulated on a hosted runner).
- **Current evidence and pending step:** the pushed device-retry batch `fa83d6a` passed its
  GitHub CI run (all jobs; [run 49550292086](https://github.com/CodeMzt/ownmesh/actions/runs/49550292086)).
  The new control-plane Ruff lint step is present in the working workflow change and has not
  run in hosted CI yet; it takes effect on the next push.
- **Not covered by CI / not completed:** Compose/Headscale/egress real-runtime runs, Docker
  image builds, nightly/soak lanes, production ACME/DNS/IPv6/failover, emulator/hardware
  runs, installed desktop packages, release image locks and signing. The self-hosted Harmony
  build runner and the offline/HSM formal signing ceremony are not completed; CI produces
  only unsigned engineering artifacts, and no signed release exists (ADR-0010). Do not treat
  unit/render/component checks as runtime or release acceptance, or add placeholder jobs that
  claim to pass.

## Repository layout

| Path | Contents | Read first |
|---|---|---|
| `apps/web/` | React 19 + Vite web console (auth, onboarding, overview, devices, permissions, traffic, security, settings; remote desktop/files are desktop-only routes) | [apps/web/README.md](../../apps/web/README.md) |
| `apps/desktop/` | Rust workspace (`trust`, `rfb`, `ssh`, `journal` crates), Tauri 2 shell sources under `src-tauri/`, and pinned patched noVNC | [apps/desktop/README.md](../../apps/desktop/README.md), [`apps/desktop/src-tauri/tauri.conf.json`](../../apps/desktop/src-tauri/tauri.conf.json) |
| `apps/harmony/` | ArkTS/ArkUI HarmonyOS app, VPN extension boundary, Node core tests and static checks | [apps/harmony/README.md](../../apps/harmony/README.md), [`apps/harmony/entry/src/main/cpp/README.md`](../../apps/harmony/entry/src/main/cpp/README.md) |
| `apps/android/` | Kotlin/Compose Android app with domain logic, unit tests and CI native/JNI packaging | [apps/android/README.md](../../apps/android/README.md) |
| `services/control-plane/` | FastAPI + SQLAlchemy + SQLite control plane (M0.5 trust/bootstrap/device/inventory/host-policy/egress/ops contracts) | [README](../../services/control-plane/README.md) |
| `services/host-agent/` | Shared Go host agent: in-process SSH, SFTP, `ownmesh-transfer`, RFB policy guard, fixed execs, policy lease | [README](../../services/host-agent/README.md) |
| `services/egress-agent/` | `egress-ctl` + `egress-proxy` Go processes | [README](../../services/egress-agent/README.md) |
| `packages/remote-go/` | Shared Go engine for mobile clients: trust, VncAuth/RFB, transfer client, files journal, C ABI/JNI shims | [README](../../packages/remote-go/README.md) |
| `packages/guards/` | Optional WFP/nftables guard planners, signed recovery grants, and isolated Linux kernel fixture | [packages/guards/README.md](../../packages/guards/README.md) |
| `contracts/` | Version ledger, bootstrap schemas/locator, protocol constants/errors/state machines/transfer framing/vectors, config schemas, design tokens, i18n glossary and catalogs, generated OpenAPI snapshots | [README](../../contracts/README.md) |
| `deploy/` | Compose profiles, image Dockerfiles, deployment/control/env examples, host-prep and tmpfiles scripts, synthetic image lock | [README](../../deploy/README.md) |
| `docs/` | Design set (EN + zh-CN), ADRs, review records, and user/self-hosting/development/troubleshooting guides | [docs/README.md](../README.md) |
| `design/brand/` | Brand assets and guidelines (the only design asset tree) | [README](../../design/brand/README.md) |
| `security/` | Release key registry/schema, disclosure metadata, release anchors (public only) | [README](../../security/README.md) |
| `tools/` | Contract/vector/repository check scripts; `tools/meshctl` operator CLI; `tools/vectors` generator | [tools/README.md](../../tools/README.md), [meshctl README](../../tools/meshctl/README.md) |
| `.github/workflows/ci.yml` | Contracts and component CI: tests, OpenAPI/bundle checks, native mobile builds, Linux desktop/real host-agent tests, and conditional Linux real-kernel guards fixture | [CI workflow](../../.github/workflows/ci.yml) |
| `.github/workflows/harmony-hap.yml` | Tag-only self-hosted Windows unsigned HAP build gate; missing runner/toolchain is BLOCKED; signing stays offline | [Harmony HAP workflow](../../.github/workflows/harmony-hap.yml) |

Workstream ownership is defined in [design 14 §1](../design/14-delivery-roadmap.md). Workstreams
own disjoint directories; contract changes require WS0 review and synchronized consumers across
Python, Rust, Go, Kotlin, ArkTS, and TypeScript. Documentation work should stay within the
documentation trees and link to code READMEs instead of duplicating them.

## Environment notes

- **Virtual environments are local and ignored.** Use the root `.venv` for `tools/` checks,
  `tools/meshctl/.venv` for `meshctl`, `services/control-plane/.venv` for the control plane,
  and `packages/guards/.venv` for guards. Never commit them.
- **Windows dev vs Linux runtime.** CI runs the host agent on Windows and Ubuntu and exercises
  real host-agent/TigerVNC paths on a Linux runner; Windows service/ACL behavior, live OS
  vaults and installed desktop packages still need verification. POSIX mode assertions are
  skipped on Windows; many `meshctl` tests use temp directories and best-effort modes.
- **Docker and runtime scope.** The reference Windows dev host has no Docker; isolated Linux
  Docker runs are recorded in the integration reports, but CI does not run Compose/Headscale/
  egress runtime or build images. Do not infer runtime success from render/unit/component tests.
- **Commands in READMEs may show developer-machine paths** (for example a custom Go or Rust
  toolchain directory). Use your own toolchain on `PATH`; repository documentation and scripts
  must not require personal absolute paths.
- **No placeholder CI jobs.** Do not add jobs that claim to pass without real sources and
  commands; the CI section above and `.github/workflows/*.yml` are the current scope, and
  self-hosted/formal signing gates remain incomplete.
