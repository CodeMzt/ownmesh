# OwnMesh release readiness · M0.5

## 1. Verdict on 2026-12-15 UTC

**Engineering preview. The release gate remains open.** A passing integration
test applies only to the environment and revision described in the linked report.

| Area | Current evidence | Outstanding |
|---|---|---|
| Design | Bilingual 00–15 and 11 ADRs. Four review rounds and the G4-01 socket-ownership correction support a conditional freeze. | Revisit material implementation deviations with the same review discipline. |
| Server and egress | [Linux report 4](linux-integration-report-4.md) covers Caddy, two real Headscale clients, real TUNs, authenticated HY2 and SOCKS, UDP relay, metrics TLS, traffic history and SSE. Negative tests cover actual nftables and the verifier. | Host startup, split topology, public DNS and ACME, live rotation, long-duration and IPv6 data tests. |
| Disaster recovery | [A separate restored network](restore-drill.md) completed signature verification, decryption, restart under quarantine, blocked recovery, resume and independent node deletion. | Quiescent offline backups, split recovery, external medium and full D-12 and D-38 acceptance. |
| Apps | [Client record](client-integration.md) separates native linking and packaging, Android system TUN exercise, real SSH and SFTP, browser pixels and the Web API wire checks. | Installed system workflows, OS vaults, mobile network and power tests, HarmonyOS runtime, endpoint WFP/kernel and full interoperability. |
| Release | The source contains test fixtures, packaging checks and unsigned engineering builds. | Resolve production image locks, complete license/source inventory, generate release SBOM and provenance, enroll offline keys, sign and verify installers and updates. |

[Original Linux investigation](linux-integration-report.md) ·
[Second run](linux-integration-report-2.md) ·
[Headscale and Caddy integration](linux-integration-report-3.md)

Sections 2, 3, 5 and 6 preserve the 2026-12-14 evidence, including earlier
failures and claims about the tooling available then. Use the table above
and sections 4 and 7 for current scope.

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

## 4. Open gates

- **Linux deployment.** The smoke harness uses its own CA and isolated network
  namespaces. Exercise the generated host-network templates on clean hosts,
  validate real systemd socket activation and boot ordering, and repeat packet
  tests with IPv6, split origins, DNS changes and concurrent key rotation.
  Continue to require a full 24-hour run at the documented workload.
- **Recovery.** Retain the signed metadata, verify its counters independently,
  test an offline recipient and quiesced Headscale, and restore the split
  topology. Test interruption, revoked credentials, stale devices, and full
  re-enrollment. The current AES-GCM mode needs a locally readable backup key.
- **Applications.** Test the signed installed desktop application against
  real Windows and Linux displays, remove remaining IPC limitations, exercise
  the native vault, and test reconnect and transfer recovery. Test Android
  and HarmonyOS on hardware, including real overlay login and handover.
  Keep endpoint firewall and WFP tests separate from server nftables tests.
- **Packaging and governance.** The image lock has synthetic digests and
  `security/release-keys.json` has no trusted publishing keys. Complete
  full-package notices, corresponding source, SBOM, provenance, offline
  signatures, installer verification, upgrade and rollback before publication.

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

## 7. How to verify the current revision

Run the repository checks, vector regeneration check and OpenAPI drift check
from the root. Then run component tests in their own pinned environments.
Use [the Linux instructions](linux-integration-report-4.md) with
`OWNMESH_SMOKE_RESTORE=1` for a disposable full-stack exercise.
Follow [the client notes](client-integration.md) when comparing local
unsigned packages. A local build or a green CI job cannot close hardware,
production-network or release-signing gates.