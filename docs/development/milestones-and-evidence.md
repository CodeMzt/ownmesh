# Milestones and evidence status

English · [简体中文](../zh-CN/development/milestones-and-evidence.md)

[Design 14 · Delivery roadmap](../design/14-delivery-roadmap.md) owns sequencing: M0
(foundation), M0.5 (mandatory vertical-slice integration gate before parallel client work),
M1 (control plane MVP), M2 (deployment and egress integration), M3–M5 (clients), M6
(assurance, docs, release candidate). Its evidence rule (§1.2) is strict: a missing runner,
build machine, or environment makes a gate **BLOCKED**; it is never waived and never recorded
as passed. This page records the status observed in this repository on **2026-12-14** while
components are landing in parallel. Re-run tests and update this page when the tree changes.

**Bottom line: M0 contracts are complete and validated; the M0.5 gate has not passed; M1 is
partially implemented as the M0.5 vertical slice; no verified release client, container image,
or release artifact exists.** Component READMEs are the detailed source of truth; several were
added or updated on 2026-12-14 while this documentation was written.

## Milestone summary

| Milestone | Exit criteria source | Status |
|---|---|---|
| M0 · Foundation | [design 14 §2 M0](../design/14-delivery-roadmap.md) | **Done**: clean repository, GPL-3.0-or-later, governance, brand assets, v1.0 design set (EN + zh-CN), 11 ADRs (EN + zh-CN), reviews, contracts, vectors, CI contracts job |
| M0.5 · Vertical slice gate | [design 14 §2 M0.5](../design/14-delivery-roadmap.md) (nine exit criteria) | **Not passed / BLOCKED**: components tested individually at fixture level, but no clean-host pinned Headscale + Compose run, no real egress binaries/firewall, no real VNC/noVNC E2E, no two real client harnesses, no recorded `tests/e2e/` evidence |
| M1 · Control plane MVP | [design 14 §2 M1](../design/14-delivery-roadmap.md) | **Partial** (M0.5 vertical slice): trust, sealed bundles/portal, Fresh/step-up, devices/access/certificates/inventory, host-policy/tickets, egress endpoints, ops/freeze, routing/quarantine implemented in FastAPI with tests. Missing: real Headscale adapter, egress collector/traffic ingestion, SSE stream endpoint, background reaper/scheduler, persisted Idempotency-Key, OpenAPI snapshot/TS types, Playwright/E2E |
| M2 · Deployment and egress | [design 14 §2 M2](../design/14-delivery-roadmap.md) | **Skeleton only**: Compose render + invariant tests, `meshctl` config/bootstrap/backup helpers; images not built, egress image stub, Caddy ACME module unverified, no Linux/UID/firewall run |
| M3–M5 · Clients | [design 14 §2 M3–M5](../design/14-delivery-roadmap.md) | **Foundations plus partial client surfaces**: web console (routes, tests, visual self-check), Rust desktop core + Tauri 2 shell sources + patched noVNC, Go remote engine, Android app with an unsigned debug APK (native engines absent), HarmonyOS app logic; no verified release installers, no linked mobile native engines, no device acceptance |
| M6 · Assurance and release | [design 14 §2 M6](../design/14-delivery-roadmap.md) | **Not started**: no release manifest, no release key published, no soak runner, no benchmarks ledger, no signing ceremony |

## Component status (per component README plus this pass)

| Component | Implemented, with tests in the repo | Unverified / not in the repo | Key limitations |
|---|---|---|---|
| `contracts/`, `tools/` checks | Version ledger, bootstrap schemas/locator/examples, protocol constants/errors/actions/state machines/transfer framing/journal schema, frozen vectors, config schemas, design tokens, i18n glossary/catalogs, check scripts | — | `contracts/api/openapi.json` placeholder; `check_repo.py` needs a clean tree; vector consumers in CI only Python today |
| `services/control-plane` | Trust/vector verification, sealed bundle store + portal lookup + two-phase profiles, auth/CSRF/rate limits/Fresh/step-up, Argon2id/scrypt upgrade, devices/actions/certificates, signed inventory, host policy/tickets with monotonic nonce/lease, egress auth/registration/TLS pins, ops freeze/thaw/join-tokens, routing/quarantine; 11 pytest modules | Real Headscale; egress collector and `traffic_latest` ingestion (`/usage` returns `503 traffic_unavailable` unless populated out of band); `/api/v1/traffic/stream` SSE; background reaper/scheduler; real Caddy/UDS ownership; WebVNC/transfer; OpenAPI export; fuzzing | Fake Headscale only; outbox jobs not dispatched; Idempotency-Key accepted but not persisted; join refresh after consumption omits `auth_key`; restore reconciliation minimal (host-side `meshctl restore --quarantine` is the full flow). **Test suite was in flux during the 2026-12-14 docs pass**: one re-run exited 0, a later run failed 3 tests (`test_egress_ops.py` freeze tests and `test_hostpolicy.py` ticket dual-sign test) while code was being edited in parallel — re-run before treating it as green |
| `tools/meshctl` | Config init/validate/render; bootstrap dry-run/apply (state tree, keys, tokens, verifier, TOTP, egress material); `keys status`/`rotate` (file-level + plans)/`pins`; backup init-key/create/verify/combine/restore/thaw; `restore --quarantine`; `egress join-token`; host-agent init-config/verify-pins; `doctor` | `egress join\|register\|status`, `device ...`, `target ...` are placeholders exiting 4; no `up/down/status/upgrade/audit/admin/migrate-legacy/support bundle`; no `caddy apply-config` | README records **126 passed, 2 skipped** (Windows); re-run on 2026-12-14 exited 0. Backup uses host-local AES-256-GCM key instead of age; `keys rotate` never edits `control.db` (rotation plans `awaiting_control_plane_integration`); `egress-tls` rotation only writes a plan (exit 4); bootstrapped bundle must be recorded in control DB manually; Docker/Linux runtime unverified |
| `deploy/` | Three Compose projects generated from the renderer with invariant tests (host networking, no ports, UID/mount matrix, G4-01 socket ownership, read-only rootfs); example deployment/control/env/image-lock files; host-prep and tmpfiles templates | No image built; no Compose run; egress image stub exits 70 (HY2/GOST not vendored); Caddy rfc2136 fields env placeholders/unverified; overlay join injection pending; `host-prep.sh` not executed; alerts rules absent | Image lock digests synthetic (`CFG092`); GIDs skeleton defaults (`CFG091`); clean-host checklist C-01 not passed |
| `services/host-agent` | In-process SSH on overlay `:22380`, public-key-only auth, allowlisted `sftp` (read-only, path-confined, `os.Root` + Lstat), `ownmesh-transfer` framing (begin/resume/write/commit/abort/status, host temp records, no-replace commit, expiry), `ownmesh-rfb` guard (VncAuth passthrough, pixel format/encoding/message allowlists, clipboard gating), fixed execs (`fileop`, `clipboard`, `rotate`), host-policy verification with persisted pins/tombstones, monotonic lease, audit JSON-lines | Linux runtime (`renameat2`, hard-link fallback, `CLOCK_BOOTTIME`, `unix://` VNC); Windows service/ACL installation; real TightVNC/TigerVNC; noVNC bridge E2E; real OS clipboard/rotation helper binaries (unavailable → stable errors); real suspend/resume test | README: Windows `go test ./...` passes (~4 s) and `GOOS=linux go build ./...` succeeds; no Linux runtime tests. Transfer records plaintext under OS modes; no payload rate limit/quota; audit no rotation; Tight filters 3–4 rejected by design |
| `services/egress-agent` | `egress-ctl` (auth HTTP adapter, GOST gRPC plugin, registration, traffic sampler, TLS manager with stage/drain/reload/retire and rollback, metrics/HTTPS server, firewall plan CLI), `egress-proxy` (HY2/GOST config render+validation, UDS auth helpers, `control.sock` reload protocol, child supervision, loopback stats) | Real Hysteria 2.14.0/GOST 3.3.3 binaries and configs; real per-UID nftables/iptables enforcement; real cross-UID `SO_PEERCRED` and modes under Compose; real overlay/public networking; firewall-presence startup self-check; automatic metrics key rotation; ACME issuance | Unit/integration tests with real Unix sockets and fake children/mock control only; no Docker in dev environment; G4-01 proxy-owned `proxy/` directory requires bootstrap |
| `packages/remote-go` | Trust/bundle/locator/inventory/host-policy/ticket/lease/pin state, VncAuth/DES + credential derivation, RFB 3.8 client core (decoders Raw/CopyRect/Hextile/Tight, clipboard gating, pacing), `ownmesh-transfer` client + resume, AES-GCM journal + `needs_reselect`, pinned SSH client, C ABI/JNI transport core (handles, frames, fd dup) | Mobile VPN integration (sing-box/libbox/VpnService/Harmony VPN extension); platform keystores; JNI runtime bridge; real host-agent integration; SFTP browse client in this module | README: all Go packages pass on Windows; `go test -race` not run (no cgo compiler); `c-shared` C ABI and JNI not compiled; `GOOS=linux CGO_ENABLED=0 go build` passes |
| `apps/desktop` | Rust crates `ownmesh-trust`, `ownmesh-rfb`, `ownmesh-ssh`, `ownmesh-journal`; pinned patched noVNC + tests; **Tauri 2 shell `ownmesh-desktop` under `src-tauri/`** (workspace member; commands/core/http/logging/remote/validate/vault, capabilities, CSP, integration tests for core flows, HTTP hardening, journal roots, remote flow, session API) | Verified packaged installer/Tauri WebView E2E with real host agent and TightVNC/TigerVNC; live OS vault backends (fail closed); transfer/file-op payloads in Rust; updater/packaging and Windows signing | README: **78 passed** debug and release for the four core crates; noVNC `build.mjs --check` passes and **17 Node tests pass**. The README still lists `src-tauri/` as a follow-up; shell tests (16 test functions across 5 files) are not yet in the README test summary and were not verified here |
| `apps/web` | Routes `/login`, `/overview`, `/devices`, `/permissions`, `/traffic`, `/security`, `/settings`, `/onboarding`; devices lifecycle dialogs, bundle panel/locator QR, step-up dialog, permissions editor with clipboard coupling, traffic chart gaps/table, security sessions/trusted devices, settings/theme/language/diagnostics, desktop-only explanatory page; 13 Vitest files against a synthetic mock backend | Real control-plane/SSE E2E; Playwright suite; production deployment bundle; Tauri WebView host; OpenAPI-generated types | `npm test` re-run on 2026-12-14: **123 tests passed**; README records first-load JS **107.54 KiB gzip** (budget 110 KiB), CSS 7.95 KiB gzip, and a 36-screenshot visual self-check with 0 console/page errors at the tested viewports. Lint/typecheck/build/visual were not re-run in this pass |
| `apps/android` | Kotlin/Compose app + domain logic (bootstrap bundle/locator, inventory trust, permissions, device actions, auth/step-up, profile validation, transfer queue) with JVM unit tests; API client/models, secure store, preferences, VPN AIDL boundary, theme/strings | Native `libbox`/`libmeshremote.so`; emulator/device tests; release APK/R8 verification and signing; on-device VPN acceptance | README documents `testDebugUnitTest` and an installable unsigned **debug** APK via `assembleDebug`; native engines absent so VPN/remote/transfer paths fail closed; tests not re-run in this pass |
| `apps/harmony` | ArkTS/ArkUI pages/features (overview, devices, files, remote, security, settings), onboarding/sign-in, i18n, HTTP transport, trust service, Node tests for pure core logic and static project checks | Native Go engine + sing-box VPN extension linking (fail closed today); DevEco HAP build; real-device VPN acceptance; HUKS P-256 pairing/SSH keys | README: Node logic **14 tests pass**, project check **13 checks pass**; no `.so` referenced; `NotLinkedNativeBridge`/`UnlinkedVpnController` fail closed; tests not re-run in this pass |
| `packages/guards` | WFP/nftables plan generators, policy/grants, audit, canonical JSON, nonce store, signed recovery tickets, expiry supervisor, CLI | Kernel/WFP/nftables enforcement tests (nightly/self-hosted) | README: **189 unit tests passed** (ruff clean); kernel enforcement not run (BLOCKED); guards optional and disabled by default |

## Blocked items (environment and inputs)

1. **M0.5 clean-host run** — requires a Linux host with Docker Engine 27+/Compose v2.29+, real pinned Headscale/Tailscale, real Hysteria 2.14.0/GOST 3.3.3 binaries, and privileged network namespaces/firewall; none are available in the reference environment.
2. **Real client harnesses / M0.5 criterion 3 and 8** — two independent clients joining via join → final, packaged patched noVNC through the Rust bridge and real host guard against real TightVNC/TigerVNC; not present.
3. **Packaging toolchains** — Tauri bundle build and Windows signing; Android SDK/NDK for native engines and emulator/device acceptance; DevEco Studio and the protected self-hosted Windows runner for the mandatory release-tag HAP build.
4. **Performance/soak evidence** — benchmark ledger and 24 h self-hosted soak; no soak runner.
5. **Release signing** — offline key ceremony, `release-key.pub`, signed manifests, SBOM/provenance; `security/release-keys.json` `keys` is empty by design.
6. **Go race/C ABI** — `go test -race` and `-buildmode=c-shared` need cgo and a C compiler not present in the reference environment.

## What "done" looks like for the M0.5 gate

The nine exit criteria in [design 14 §2 M0.5](../design/14-delivery-roadmap.md) must be executed and
recorded as scripted evidence (commands, environment, pinned versions, results, G2 focused
examples and G3 closure cases) under `tests/e2e/` or the release ticket: clean-host single-host
and split bootstrap with real Headscale; per-subject inventory across TTLs; malicious SSH/RFB
clients constrained by the host guard and monotonic lease; backup helper freeze/quiesce and
quarantined restore; Fresh gate semantics; UID/mount/socket/firewall matrix under read-only
rootfs; device lifecycle recovery path; the six G3 closure cases; and the recorded evidence.
Until then, keep the status as **in progress / BLOCKED** in release notes and docs.

## Known documentation discrepancies to watch

- Component READMEs may lag behind files landed in parallel: `apps/desktop/README.md` still
  describes `src-tauri/` as not present, although the Tauri 2 shell and tests now exist; its
  test summary covers only the four core crates. Some READMEs (for example Android) refer to a
  separate delivery report for exact test counts.
- `tools/README.md` still describes `meshctl` as a later deliverable; `tools/meshctl/README.md`
  is the authoritative description of what `meshctl` implements today.
- Test counts and pass statements in READMEs are point-in-time; the control-plane suite was in
  flux during the last documentation pass (one all-pass re-run, then 3 failures mid-edit).
- Design documents describe the full target; several commands in design 10 (`meshctl upgrade`,
  `meshctl caddy apply-config`, `meshctl admin`, `meshctl device|target`, `meshctl egress
  join|status`, `meshctl egress rotate-token`) do not exist in the current CLI and must be
  labelled as planned in any user-facing text.
