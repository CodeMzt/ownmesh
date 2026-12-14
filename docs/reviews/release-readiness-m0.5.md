# OwnMesh release-readiness snapshot — M0 / M0.5 (2026-12-14)

This record collects the **real local test results**, the repository-hygiene outcome, and the
items that remain **BLOCKED on environments or missing evidence** at the end of the M0/M0.5
implementation pass. It is a dated snapshot, not a substitute for the M0.5 integration gate,
and it does not claim that OwnMesh is production-ready. Component READMEs remain authoritative
for each component's behaviour and limits.

Environment for the local runs below: Windows host with Python 3.12.10 (per-component
`.venv` directories), Go 1.24.5, Rust/cargo 1.100.1 (GNU toolchain), Node.js v24.22.3
(package engines require Node >= 22), Git. A separate real Linux/Docker/Headscale run was
performed earlier by the Linux integration workstream and is recorded in
[linux-integration-report.md](linux-integration-report.md); a follow-up Linux re-verification
(`integration-linux-2`) was still running when this snapshot was written.

## 1. Verdict

| Layer | Status | Basis |
|---|---|---|
| Design baseline (design 00–15, ADRs, brand, zh-CN mirrors) | **Complete; conditionally frozen** | Four independent GPT-6-Astra xhigh review rounds; Round 4 verdict **APPROVE WITH REQUIRED CHANGES** (0 Blocker / 1 Major / 0 Minor). The only Major, **G4-01** (`egress-proxy` control-socket directory ownership), is fixed in the design, ADR-0004, the config contracts (`x-ownmesh-fixed-identities` verified by `check_contracts.py`) and the review/decision records (`gpt-6-astra-xhigh-round-4.md`, `gpt-3-decisions.md` context, `docs/README.md`). |
| M0 foundation (contracts, vectors, checks, governance, CI definitions) | **Implemented and validated locally** | `check_contracts.py`: 5,922 checks OK; `build_vectors.py --check`: 8 files up to date; `check_repo.py`: OK; CI workflows parse and satisfy the policy checks. |
| M0.5 reference implementations (control plane, `meshctl`, guards, host agent, egress agent, remote-go, desktop core + Tauri shell + noVNC, web, Android, HarmonyOS, deploy skeleton) | **Implemented with component tests and documented gaps** | Section 3 matrix; Android/HarmonyOS artifacts are unsigned local builds only. |
| M0.5 integration gate | **NOT PASSED — BLOCKED** | No real Compose stack end to end, no real built/running images, no real Headscale join or two-client harness, no real host-agent/VNC/noVNC E2E, no privileged guard tests, no 24 h soak, no release signing. Section 4. |
| Release artifacts | **None exist** | `security/release-keys.json` has `keys: []`; no release manifest/SBOM/provenance/signature; no signed installer, APK or HAP. |

Nothing in this repository should be described as production-ready, and no real Headscale join,
mobile VPN tunnel, Compose stack, or release signing has been verified as passing.

## 2. Repository hygiene, candidate set, and checks

### 2.1 Git candidate set

- After cleanup the non-ignored candidate set is **1,509 files (~24 MiB)**: project source,
  docs (EN + zh-CN), contracts, component assets and screenshots, and the pinned noVNC tree.
  `git status --porcelain --untracked-files=all` contains no `.venv`, `node_modules`, `.cache`,
  `.hvigor`, `oh_modules`, `target`, `build`, `dist` (except the pinned noVNC `dist/novnc/`),
  `.gradle`, `.pytest_cache`, `__pycache__`, `*.egg-info`, `*.db` or log candidates.
- Removed local ignored caches/build logs (not source, lockfiles, or evidence):
  `services/host-agent/.cache` (~319 MB Go module/toolchain cache),
  `services/control-plane/.pytest_cache` and `.ruff_cache`,
  `packages/guards/.pytest_cache`, `.ruff_cache` and `src/ownmesh_guards.egg-info`,
  `tools/meshctl/.pytest_cache`, `apps/harmony/.hvigor`, and project `__pycache__` directories.
- Kept locally (already ignored, never candidates): the Python `.venv` directories,
  `apps/web/node_modules`, `apps/web/dist`, `apps/desktop/target`, `apps/android` build/Gradle
  intermediates, and `apps/harmony/entry/build` (contains the locally built unsigned HAP that
  backs the README evidence). They are not required for commit and can be regenerated.
- `.gitignore`: added `*.db` / `*.db-journal`, and added
  `!apps/desktop/third_party/novnc/` + `!apps/desktop/third_party/novnc/**` so the pinned
  upstream tree, patched tree, `dist/novnc/` bundle (63 files) and the upstream
  `snap/local/svc_wrapper.sh` are commit candidates (otherwise a fresh clone would fail
  `node build.mjs --check`). All other `dist/`, `build/`, `local/` paths stay ignored.
  `check_repo.py` asserts ignore/not-ignore sentinels through `git check-ignore`.
- noVNC source archive `upstream/novnc-1.7.0-github.tar.gz` is **kept (726,728 bytes)**: it is
  small and lets the pinned tree/dist be verified and rebuilt offline. Its SHA-256, the
  upstream tree, patch, patched tree and dist tree hashes all verify via `node build.mjs --check`.

### 2.2 `tools/check_repo.py` (rewritten)

- Scans the git candidate set (`git ls-files --cached --others --exclude-standard`), not the
  raw working tree; a fallback walker with the same cache exclusions is used only when git is
  absent. Cache/build/generated paths appearing as candidates are a hard failure.
- No personal-path allowlist. Paths are scanned for personal/local absolute paths, the legacy
  product name and the old repository directory name, and private-key blocks / secret markers.
  Exemptions are limited to historical records under `docs/reviews/` (brand and historical
  paths) and ADR-0001 (legacy names only); secrets are scanned everywhere.
- Test-only content is handled by rule, not by allowlist: a PEM header alone (used in guards
  tests as a sentinel/assertion) is not flagged; only a header followed by a real base64 key
  body is. Fixed Ed25519 seeds remain confined to `contracts/protocol/vectors/test-keys.json`
  and `tools/vectors/build_vectors.py`; guards tests generate ephemeral keys at runtime.
- Pinned noVNC `upstream/`, `patched/`, `dist/` are treated as third-party sources verified by
  `node build.mjs --check` (not text-scanned); the first-party patch, wrappers, tests, notices
  and archive remain in scope.
- Visual assets (svg/png/jpg/jpeg/gif/webp/ico/bmp) are allowed as brand/evidence assets under
  the 2 MiB limit (20 MiB under `design/brand/`). Other binaries/archives are rejected except
  the pinned noVNC tree and `apps/android/gradle/wrapper/gradle-wrapper.jar`.
- Markdown tables/links are validated for all non-historical project Markdown (every relative
  link checked resolves after this pass); YAML workflows are checked for read-only default
  permissions, no `pull_request_target`, timeouts, full-SHA pinned actions and existing working
  directories; required files, LICENSE (GPL-3.0 text), REUSE metadata, CODEOWNERS, noVNC pin
  consistency and vector freshness are checked.

### 2.3 Secret and key hygiene

- No `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.age`, `.env` (other than documented
  `*.example` files) or private-key file is a git candidate; all such extensions are ignored.
- `security/release-keys.json` contains no release anchor (`keys: []`, by design); no real
  domain, token, private key or operator connection config was found in project-owned files.
- Removed local tool paths from `apps/web/screenshots/README.md` and `apps/harmony/README.md`
  in this pass; the owners of `apps/desktop/src-tauri/README.md` and `apps/android/README.md`
  removed theirs in parallel. Remaining scanner-exempt hits are historical `docs/reviews/`
  records and unmistakably synthetic test/system paths (e.g. `/home/user/work` in a
  remote-go journal fixture, `D:\ProgramData` in a pin-state unit test).

### 2.4 CI workflows (defined, not yet executed on GitHub)

- `.github/workflows/ci.yml` (default `permissions: contents: read`, actions pinned to full
  commit SHAs, no secrets, no `pull_request_target`): `contracts` (Python 3.12 + pinned tools
  + vector freshness + contract/repo checks), `python-control-plane` (pytest),
  `python-meshctl` (pytest), `python-guards` (pytest), `go-host-agent` (matrix
  ubuntu-24.04 + windows-latest: `go vet`, `go test ./... -count=1`), `go-egress-agent`
  (ubuntu-24.04), `go-remote-go` (ubuntu-24.04), `web` (Node 22: `npm ci`, `npm test`,
  `npm run build` with bundle gate), `desktop-rust` (ubuntu-24.04: `cargo test --locked` for
  the four core crates + noVNC hash check and Node tests), `harmony-static` (Node 22 logic,
  project, i18n and token checks). No job is a placeholder or simulated pass.
- `.github/workflows/harmony-hap.yml`: tag-only (`v*`) mandatory unsigned HAP release gate on
  `[self-hosted, windows, harmony]` with `DEVECO_STUDIO_HOME`; a missing runner/toolchain
  queues or fails the job (**BLOCKED**, never simulated on a hosted runner). Signing stays
  offline (ADR-0010).
- Deliberately **not** in CI yet: `android` (Gradle needs the SDK; command and latest owner
  evidence are in `apps/android/README.md`), `desktop-tauri` (Tauri shell builds/tests were
  verified locally; a hosted CI job needs the built web dist and packaging-runner setup),
  Compose/Headscale/egress runtime, Docker image builds, nightly/soak lanes and release
  signing (they need real images/runners/keys that do not exist).

## 3. Local test matrix (executed 2026-12-14)

| # | Component / check | Command (working directory) | Result |
|---|---|---|---|
| 1 | Contracts | `.venv` Python `tools/check_contracts.py` | **OK — 5,922 checks** |
| 2 | Vector freshness | `.venv` Python `tools/vectors/build_vectors.py --check` | **OK — 8 files up to date** |
| 3 | Repository hygiene | `.venv` Python `tools/check_repo.py` | **OK — 19,517 checks, 949 text files scanned, 1,509 candidate files** |
| 4 | Control plane | `services/control-plane/.venv` Python `-m pytest` | **113 passed**, 2 warnings, 34.11 s |
| 5 | `meshctl` | `tools/meshctl/.venv` Python `-m pytest` | **126 passed, 2 skipped**, 39.11 s (POSIX-only tests skipped on Windows) |
| 6 | Guards (unit) | `packages/guards/.venv` Python `-m pytest` | **189 passed**, 24.10 s |
| 7 | Host agent (Go) | `go vet ./...`; `go test ./... -count=1` (Go 1.24.5, Windows) | **vet exit 0; test exit 0** — 8 packages with tests, 52 test functions |
| 8 | Egress agent (Go) | `go vet ./...`; `go test ./... -count=1` (Go 1.24.5, Windows) | **vet exit 0; test exit 0** — 16 packages with tests, 105 test functions |
| 9 | Shared engine `remote-go` (Go) | `go vet ./...`; `go test ./... -count=1` (Go 1.24.5, Windows) | **vet exit 0; test exit 0** — 8 packages with tests, 98 test functions |
| 10 | Desktop core crates (Rust) | `cargo test --locked -p ownmesh-trust -p ownmesh-rfb -p ownmesh-ssh -p ownmesh-journal -j 1` | **78 passed, 0 failed** (trust 20+4+12, rfb 16+8, ssh 6+6, journal 6) |
| 11 | Desktop workspace incl. Tauri 2 shell | `cargo test --workspace --locked -j 1` (apps/desktop) | **111 passed, 0 failed** — core 78 + `ownmesh-desktop` 33 (16 unit + 7 `core_flows` + 1 `http_hardening` + 2 `journal_roots` + 5 `remote_flow` + 2 `session_api`) |
| 12 | Pinned noVNC hash check | `node build.mjs --check` (apps/desktop/third_party/novnc) | **OK** — archive/tree/patch/patched/dist hashes match `UPSTREAM_VERSION.json` |
| 13 | Patched noVNC behaviour | `node --test tests/novnc-rfb.test.mjs` | **17 passed, 0 failed** |
| 14 | Web console tests | `npm test` (apps/web) | **13 files, 123 passed** (Node v24.22.3), 24.45 s |
| 15 | Web production build + bundle gate | `npm run build` (apps/web) | **PASS** — prebuild + `tsc -b` + vite build + `[check-bundle] PASS`; first-load JS **107.54 KiB gzip** (budget 110), CSS **7.95 KiB gzip** (budget 16) |
| 16 | Web visual self-check | `node scripts/visual-check.mjs` | Not re-run in this pass; existing `screenshots/visual-report.json` and 36 PNGs from the web workstream record 0 console/page errors and 0 horizontal overflow against the mock backend |
| 17 | HarmonyOS logic tests | `node --import ./tests/register.mjs --test tests/core.test.mjs` (apps/harmony) | **14 tests, 14 pass, 0 fail** |
| 18 | HarmonyOS project check | `node tests/check-project.mjs` | **project check ok: 13 checks passed** |
| 19 | HarmonyOS generators | `node tools/gen-i18n.mjs --check`; `node tools/gen-tokens.mjs --check` | **OK** — 592 logical strings, 2 plural families, 7 files current; token check ok |
| 20 | HarmonyOS unsigned HAP | `tools/build-hap.ps1` with DevEco Studio 26.0.1.450 | Not re-run in this pass; existing local artifact `entry/build/default/outputs/default/entry-default-unsigned.hap` is **2,343,458 bytes**, SHA-256 `ca8e5c81246b41a3ecc31a015ddd85e8145847c18e35df2f52f2b61a740d2234` (matches README); unsigned, no `.so` files |
| 21 | Android JVM tests / debug APK / unsigned release APK | `gradlew testDebugUnitTest assembleDebug assembleRelease` | Not re-run by this QA pass; per `apps/android/README.md` and the owner's local artifacts: **98 tests, 0 failed**; debug APK 14,983,016 bytes on Windows (Linux run 14,762,554 bytes, 46 tasks BUILD SUCCESSFUL); unsigned release APK (R8) **2,091,182 bytes**, SHA-256 `602ed29605a5b39a557ab340145fbb5d1705a986b767d10cb5f00bd5b12b9170`, built on Windows; Artifact SHA-256 values match the local files in `apps/android/app/build/outputs/apk/` |
| 22 | Android device/emulator/lint | — | **Not run / BLOCKED** (no device/emulator; Android Lint, Robolectric/Compose UI and instrumentation tests are absent) |

### 3.1 Notes on the runs

- `check_repo.py` was run on the tree including this report: **OK (19,517 checks, 949 text
  files scanned, 1,509 files from git candidates)**; the tool prints these counts on every run.
- `meshctl`: the first run of this QA pass overlapped with active deploy/Dockerfile edits and
  reported **124 passed, 2 failed, 2 skipped**. The two failures were stale test expectations
  after deployment updates (`test_dockerfiles_skeletons_and_no_latest_or_secrets` expected a
  literal `read-only` in the now-real control-plane Dockerfile; `test_config_render` detected
  `deploy/compose/*.yml` drift around `cap_add: NET_BIND_SERVICE`). The deploy owner updated
  the Dockerfile comment, tests, and regenerated the compose files with
  `meshctl.compose_render.compose_files()`; the re-run above is **126 passed, 2 skipped**.
- `desktop`: the four core crates were also run separately with `--locked` (78 passed) before
  the full workspace run (111 passed). `src-tauri/README.md` records the same 33 shell tests
  and 111-test workspace run. No GUI/WebView2 window was opened, no installer was built, and
  the `remote_flow` tests use an in-process fake host-agent server on loopback, not a real
  host-agent + TightVNC/TigerVNC.
- Go runs are **Windows** runs. They exercise in-process SSH/SFTP/transfer/RFB-policy logic,
  UDS/fake-child egress paths and engine logic, but not Linux-only rename/ownership/firewall/
  real-binary behaviour. `go test -race`, `-buildmode=c-shared` and JNI compilation were not
  run here (no cgo/C-compiler setup in this pass).
- Control-plane tests run against `TestClient` with real SQLite/Alembic/crypto but a
  `FakeHeadscale`; no network, real Caddy, real Headscale or real egress collector was used.
- Web tests and build use the mock backend fixtures; no real control-plane/SSE E2E or
  Playwright suite was run.

### 3.2 Earlier Linux/Docker/Headscale evidence (from the Linux run, pre-fix)

The Linux integration record (`linux-integration-report.md`, real Linux host with Docker
29.1.3) is historical evidence and explicitly **not a pass**:

- Real pinned **Headscale v0.27.0** container: after discovering that `serve` requires a
  non-empty DERP map, a high-port configuration with a synthetic local DERP map returned
  `/health` 200, unauthenticated API 401, API with a one-time key 200, metrics 200, loopback
  listeners only. `meshctl`-rendered Headscale config passed real `configtest` but was not
  served directly.
- Python/Go/Node on Linux: control-plane first run 113 passed then a flaky failure in the
  host-policy key-order assertion; `meshctl` 127 passed + 1 failed (`0400` key overwrite on
  POSIX); host-agent 1 Linux-only failure in the trash/rename path; egress-agent 20 failures
  from non-root `chown`; remote-go 358 PASS / 0 FAIL; web 123 tests + build PASS; `check_contracts`
  5,922 checks OK.
- Docker/Compose: checked-in and rendered `docker compose config -q` passed; default image
  digests in the image lock/Dockerfiles were unresolved synthetic placeholders; skeleton
  control-plane/egress builds exited 70 (STUB); Caddy rejected `--adapter json` on pinned
  v2.10.2 and the upstream image lacked `dns.providers.rfc2136`; egress image had no vendored
  Hysteria 2/GOST binaries.

Fixes landed afterwards in the tree (not yet re-verified on Linux at the time of writing):
control-plane host-policy test uses set comparison; `meshctl` key test handles POSIX read-only
files; host-agent Linux rename path uses host-path directory opening; egress callers pass
`UID/GID -1` (or 0 for GID) in tests; control-plane Dockerfile now installs the real app;
compose render/Dockerfile dropped `--adapter json` and updated `cap_add`; a follow-up Linux
re-verification (`integration-linux-2`) is running. Until its report is linked and reviewed,
the M0.5 real-stack items remain **BLOCKED**.

## 4. BLOCKED / unverified items (environment or missing evidence)

1. **Real Compose stack end to end (single-host and split)** — BLOCKED. Requires real built
   images with resolved digests (the image lock is still synthetic), `docker compose up` with
   pinned Headscale + Caddy + control plane + egress + overlay client, UID/GID and socket
   ownership under the production matrix, Caddy with a pinned `dns.providers.rfc2136` build and
   no `--adapter json`, Headscale `serve` with a real/DERP configuration and `server_url`,
   vendored Hysteria 2.14.0/GOST 3.3.3 binaries, real nftables/iptables enforcement, public
   HY2/UDP 443 and ACME validation. The Linux report records these failures; later fixes have
   not yet been re-run on Linux.
2. **Real Headscale join/re-auth and two independent real client harnesses** — BLOCKED. No
   real join → final handshake with Tailscale/sing-box or a second real client exists; the
   control plane still uses `FakeHeadscale` and has no real Headscale HTTP adapter.
3. **Real desktop remote desktop E2E** — BLOCKED. The packaged patched noVNC inside a release
   Tauri WebView, through the Rust VncAuth/loopback bridge, through the Go host-agent RFB
   policy guard, to real TightVNC/TigerVNC servers (wire offers, colours, pacing, clipboard)
   has not been run. Also not verified: GUI/WebView2 launch with production CSP, Linux
   WebKitGTK build, installer packaging (NSIS/WiX/.deb), Windows Authenticode, live Windows
   Credential Manager / Linux Secret Service vault round-trips.
4. **Mobile native engines and device acceptance** — BLOCKED. Android `libbox` AAR from pinned
   sing-box 1.14.3 and `libmeshremote.so`/JNI/platform adapter are not built or linked; the
   APK is an unsigned debug/local build (plus an unsigned R8 release APK without native
   libraries) and no emulator/device, `VpnService` consent, Keystore/EncryptedSharedPreferences,
   Robolectric/Compose UI, instrumentation or Android Lint run exists. HarmonyOS NAPI/VPN
   extension and HUKS P-256 pairing are not linked/implemented; no device/emulator, HAP
   release signing or E2E run exists. Real mobile VPN/remote/files acceptance is unverified.
5. **Optional guards kernel enforcement** — BLOCKED. nftables namespace/conntrack and Windows
   WFP native/kernel tests need privileged self-hosted runners; only 189 unit tests (planners,
   grants, audit, nonce store) were run.
6. **Soak and scheduled acceptance** — BLOCKED. No `soak-short`/nightly Compose acceptance and
   no continuous ≥24 h `soak-24h` on a dedicated self-hosted Linux runner/VM; no benchmark
   ledger, memory/WAL/latency drift evidence or cleanup evidence exists.
7. **Release signing, SBOM and provenance** — NOT STARTED / BLOCKED. No release manifest,
   detached signatures, CycloneDX SBOM, build provenance, checksums or signing ceremony
   (`security/release-keys.json` `keys: []`); the offline/HSM custody flow is designed only.
   `tools/check_licenses`, hash-locked Python dependency locks and automated SBOM generation
   are not implemented.
8. **Control-plane implementation gaps (not only environment)** — real Headscale adapter,
   egress traffic collector/ingestion, `/api/v1/traffic/stream` SSE endpoint, background
   reaper/scheduler, persisted Idempotency-Key replay, real Caddy/UDS integration, OpenAPI
   artifact/TS type generation, real outbox dispatch and real backup/freeze helper integration
   are not implemented.
9. **Web real-backend integration** — no real control-plane/SSE E2E, no Playwright suite, and
   the visual-check screenshots are against a synthetic in-process mock. API types are
   hand-written (no OpenAPI).
10. **CI execution evidence** — the workflows are defined and locally YAML/policy validated,
    but have not yet run on GitHub-hosted runners. The Linux Go jobs rely on post-Linux-report
    fixes that still need Linux re-verification. Android and Tauri-shell jobs are intentionally
    omitted until a verified CI run exists; the tag-only HAP job depends on a self-hosted
    Windows DevEco Studio runner that is not provisioned here.
11. **Cross-language exact-byte vector gate** — only the Python `check_contracts.py` validates
    all vectors; Rust/Go/Kotlin/ArkTS/TS tests consume frozen vectors but the six-runner
    exact-byte gate described in design 12 §5.1 is not wired.

## 5. Changes made in this QA/hygiene pass

- `.gitignore`: `*.db`/`*.db-journal`; pinned noVNC tree exception (source archive, upstream,
  patched, dist and `snap/local`).
- `tools/check_repo.py`: rewritten as described in §2.2 (git candidate set, no personal-path
  allowlist, rule-based test-key handling, visual assets vs binary policy, workflow policy,
  REUSE/LICENSE checks, `.gitignore` sentinels, noVNC pin consistency).
- `.github/workflows/ci.yml`: replaced the M0-only skeleton with the 10 real jobs listed in
  §2.4; added `.github/workflows/harmony-hap.yml` (tag-only self-hosted Windows HAP gate).
- Governance/docs: refreshed `README.md`, `README.zh-CN.md`, `docs/README.md`,
  `apps/desktop/README.md` (Tauri 2 shell status, 111 workspace tests),
  `THIRD_PARTY_NOTICES.md` (actual pins, noVNC 1.7.0/MPL-2.0 + pako MIT, honest SBOM/license
  automation status), `REUSE.toml` (project GPL-3.0-or-later coverage + MPL-2.0 noVNC tree),
  `CHANGELOG.md`, `tools/README.md`; cleaned local paths in `apps/web/screenshots/README.md`
  and `apps/harmony/README.md`; fixed a malformed table row in `apps/web/README.md`.
- Cleaned ignored caches/build logs listed in §2.1. No functional source, design/ADR, or
  contract semantics were changed by this pass; files being edited in parallel
  (`apps/android/`, `apps/desktop/src-tauri/`, `docs/user-guide/`, `docs/self-hosting/`,
  `docs/development/`, `docs/troubleshooting/` and `docs/zh-CN/` mirrors) were left to their
  owners.

## 6. Final check re-run

After this report and the edits above, the checks were re-run with the repository `.venv`
(Python 3.12.10):

| Command | Result |
|---|---|
| `.venv` Python `tools/check_repo.py` | **OK — 19,517 checks, 949 text files scanned, 1,509 files from git candidates** |
| `.venv` Python `tools/check_contracts.py` | **OK — 5,922 checks** |
| `.venv` Python `tools/vectors/build_vectors.py --check` | **OK — 8 files up to date** |

## 7. Suggested next steps

1. Provision the self-hosted Windows DevEco Studio runner for `harmony-hap.yml`; run the
   Android Gradle job on a hosted SDK-equipped runner and add it to CI once verified.
2. Resolve the image lock/Dockerfile digests, rebuild control-plane/egress/Caddy/overlay
   images, fix the Caddy DNS-module/JSON-adapter issue and Headscale DERP configuration, and
   run the Linux `integration-linux-2` re-verification; record Compose bring-up evidence for
   single-host and split profiles (M0.5 gate).
3. Implement the missing control-plane pieces (real Headscale adapter, egress collector, SSE,
   reaper, Idempotency-Key persistence, OpenAPI export) and real Caddy/UDS integration.
4. Build mobile native artifacts (`libbox` AAR, `libmeshremote.so`/JNI + platform adapter,
   HarmonyOS NAPI/VPN + HUKS), then run device/emulator VPN and remote E2E with release-engine
   linking.
5. Build the packaged desktop app (installer, WebView2/Linux WebKitGTK run, live OS vault)
   and run the real packaged-noVNC + Rust bridge + host-agent RFB guard + TightVNC/TigerVNC E2E.
6. Run guards kernel tests on privileged runners; run `go test -race` and c-shared/JNI builds
   in CI; add the six-runner exact-byte vector gate.
7. Run nightly acceptance and a continuous ≥24 h soak on the dedicated `soak` runner with
   durable evidence and cleanup; implement offline release signing/SBOM/provenance before any
   release tag.
