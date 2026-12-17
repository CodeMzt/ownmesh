# Milestones and evidence status

English · [简体中文](../zh-CN/development/milestones-and-evidence.md)

[Design 14 · Delivery roadmap](../design/14-delivery-roadmap.md) owns sequencing: M0
(foundation), M0.5 (mandatory vertical-slice integration gate before parallel client work),
M1 (control plane MVP), M2 (deployment and egress integration), M3–M5 (clients), M6
(assurance, docs, release candidate). Its evidence rule (§1.2) is strict: a missing runner,
build machine, or environment makes a gate **BLOCKED**; it is never waived and never recorded
as passed. This page records the status observed on **2026-12-15**. Re-run tests and update
this page when the tree changes.

**Bottom line: M0 contracts are complete and validated; the M0.5 gate has not passed; M1
remains partially implemented as the M0.5 vertical slice (not promoted to M1); M2 has
isolated real-stack evidence only; no signed or verified release client, image, or artifact
exists.** Device-write idempotency retry work is pushed through `fa83d6a`; its point-in-time
snapshot totals are recorded once in [release readiness](../reviews/release-readiness-m0.5.md)
and the [client integration record](../reviews/client-integration.md), and are not final
counts while tests are still being added. Evidence lives in the
[Linux reports 3](../reviews/linux-integration-report-3.md) and
[4](../reviews/linux-integration-report-4.md), the
[encrypted backup/restore drill](../reviews/restore-drill.md), the client record, and the
release readiness record. Pending final CI, socket-level and inventory results are not
treated as passed.

## Milestone summary

| Milestone | Exit criteria source | Status |
|---|---|---|
| M0 · Foundation | [design 14 §2 M0](../design/14-delivery-roadmap.md) | **Done**: clean repository, GPL-3.0-or-later, governance, brand assets, v1.0 design set (EN + zh-CN), 11 ADRs (EN + zh-CN), reviews, contracts, vectors, CI contract and component jobs |
| M0.5 · Vertical slice gate | [design 14 §2 M0.5](../design/14-delivery-roadmap.md) (nine exit criteria) | **Not passed**: the current-version isolated Linux run covers real Headscale 0.27.0/Caddy, two real Tailscale 1.88.1 TUN clients, Hysteria 2.14.0/GOST 3.3.3, nftables server rules, traffic/SSE, device-write idempotency over Caddy/overlay, a short smoke and same-round encrypted restore; the earlier long soak belongs to the previous pre-idempotency version. Guards isolated Linux kernel tests passed on the recorded kernel/nft versions (see release readiness). Still missing: clean-host generated single-host/split host-network templates and systemd socket activation, public DNS/ACME, live TLS rotation, IPv6 data, complete G2/G3 closure evidence, continuous 24 h self-hosted soak with benchmark ledger, and installed packaged client acceptance; guards application socket forced close, reboot persistence and Windows WFP remain unverified |
| M1 · Control plane MVP | [design 14 §2 M1](../design/14-delivery-roadmap.md) | **Partial** (M0.5 vertical slice; not promoted to M1): trust, sealed bundles/portal, Fresh/step-up, devices/access/certificates/inventory, host-policy/tickets, egress endpoints, ops/freeze, routing/quarantine, real HTTP Headscale adapter, traffic collector/ingestion/query/SSE, background reaper/scheduler, Headscale outbox dispatcher, durable device-write Idempotency-Key receipts (default 24 h; `retention.idempotency_hours` 1–168 effective), five OpenAPI snapshots + generated TS types + real-HTTP wire checks. Remaining/unverified: full browser/Playwright E2E, production clean-host deployment, non-Headscale outbox notifications (egress kick/certificate/host revocation remain queued), audit archive export/pruning, fuzzing |
| M2 · Deployment and egress | [design 14 §2 M2](../design/14-delivery-roadmap.md) | **Partial / isolated evidence only**: control-plane, Caddy and egress core/dataplane/probe images built locally on Linux and run in isolated Compose with real Headscale, Tailscale, Hysteria, GOST, UID 10002/10003 isolation, nftables checks, metrics TLS, traffic/SSE and restore quarantine. Still unverified: signed release image digests, clean-host host-network/systemd templates, split topology, public ACME/DNS, live cert rotation, IPv6 data, failover and alerts |
| M3–M5 · Clients | [design 14 §2 M3–M5](../design/14-delivery-roadmap.md) | **Foundations plus partial client surfaces**: Web console with real control-plane fixture, API type/wire checks and visual self-check; Rust desktop core + Tauri 2 shell with Linux real host-agent/TigerVNC CI tests; pinned patched noVNC; Go remote engine with Android JNI and libbox linked for two ABIs plus emulator consent/TUN probe; unsigned Android APKs; HarmonyOS logic and unsigned HAP builds (default carries no native libraries). Still no signed/verified release installers, real routed mobile VPN/hardware acceptance, or complete installed Tauri/OS-vault workflows |
| M6 · Assurance and release | [design 14 §2 M6](../design/14-delivery-roadmap.md) | **Not complete / not started for release**: isolated soak/restore evidence exists, but no continuous 24 h self-hosted soak runner/ledger, benchmark ledger, release manifest, published release key, SBOM/provenance or signing ceremony |

## Component status (per component README and current evidence)

| Component | Implemented, with tests in the repo | Unverified / not in the repo | Key limitations |
|---|---|---|---|
| `contracts/`, `tools/` checks | Version ledger, bootstrap schemas/locator/examples, protocol constants/errors/actions/state machines/transfer framing/journal schema, frozen vectors, config schemas, design tokens, i18n glossary/catalogs, five generated OpenAPI snapshots (admin/portal/internal/egress/ops), check scripts | — | OpenAPI snapshots are generated and drift-checked; `check_repo.py` checks the git candidate set; vector consumers run in the Python/Go/Rust/Node/Android test jobs; fuzzing absent |
| `services/control-plane` | Trust/vector verification, sealed bundle store + portal lookup + two-phase profiles, auth/CSRF/rate limits/Fresh/step-up, Argon2id/scrypt upgrade, devices/actions/certificates, signed inventory, host policy/tickets with monotonic nonce/lease, egress auth/registration/TLS pins, ops freeze/thaw/join-tokens, routing/quarantine, real HTTP Headscale adapter + outbox dispatcher, traffic collector/rollups/query/SSE, background reaper, durable device-write Idempotency-Key receipts (default 24 h, `retention.idempotency_hours` 1–168 effective, replay secret omission, stale pending conflict within retention), five OpenAPI snapshots/TS wire checks; point-in-time snapshot totals in release readiness | Production clean-host deployment, complete browser E2E, fuzzing; non-Headscale outbox notifications (`egress_kick`/`cert_revoke`/`host_revoke`) remain queued; audit archive export/pruning unimplemented; IPv6 real traffic, public ACME, live rotation and 24 h soak remain open | Headscale I/O uses real HTTP adapter and ran against Headscale 0.27.0 in isolated Compose; unit tests use the offline fake adapter. Membership key is delivered once at bundle consumption by design and omitted from later refresh. Linux permissions govern production deployment; Windows tests cannot establish POSIX ownership/mode guarantees |
| `tools/meshctl` | Config init/validate/render; bootstrap dry-run/apply; `keys status`/`rotate` (file-level + plans)/`pins`; backup init-key/create/verify/combine/restore/thaw; `restore --quarantine`; `egress join-token`; host-agent init-config/verify-pins; `doctor` | `egress join\|register\|status`, `device ...`, `target ...` are placeholders exiting 4; no `up/down/status/upgrade/audit/admin/migrate-legacy/support bundle`; no `caddy apply-config` | Backup uses host-local AES-256-GCM key instead of age; `keys rotate` never edits `control.db` (rotation plans `awaiting_control_plane_integration`); `egress-tls` rotation only writes a plan (exit 4); bootstrapped bundle must be recorded in control DB manually; clean-host production runtime unverified |
| `deploy/` | Three Compose projects generated from renderer with invariant tests; example deployment/control/env/image-lock files; host-prep and tmpfiles templates; Dockerfiles run locally on Linux in isolated Compose with real nftables/UID isolation | No signed/published images; no clean-host generated host-network/systemd socket-activation run; split topology, public ACME/DNS, live rotation, IPv6 data, failover and alerts absent; `host-prep.sh` not executed | Image lock digests synthetic (`CFG092`); GID defaults (`CFG091`); local image IDs/artifacts are not release digests/signed; clean-host checklist C-01 not passed |
| `services/host-agent` | In-process SSH on overlay `:22380`, public-key-only auth, allowlisted `sftp` (read-only, path-confined, `os.Root` + Lstat), `ownmesh-transfer` framing, `ownmesh-rfb` guard, fixed execs, host-policy verification with persisted pins/tombstones, monotonic lease, audit JSON-lines; Linux runtime paths exercised by CI real host-agent/TigerVNC tests | Windows service/ACL installation; real TightVNC; real OS clipboard/rotation helper binaries; real suspend/resume test; packaged noVNC bridge E2E | Transfer records plaintext under OS modes; no payload rate limit/quota; audit no rotation; Tight filters 3–4 rejected by design |
| `services/egress-agent` | `egress-ctl` and `egress-proxy`; real Hysteria 2.14.0/GOST 3.3.3-ownmesh.1 binaries/configs, UDS auth, per-UID nftables isolation, metrics TLS and traffic accounting exercised in isolated Linux Compose | Public DNS/ACME, end-to-end cert rotation, IPv6 data forwarding, real failover, clean-host host-network/systemd deployment and 24 h soak; no Docker on Windows dev host | Windows unit/integration tests use real Unix sockets and fake children/mock control; real binaries/firewall evidence is isolated Linux; G4-01 proxy-owned `proxy/` directory requires bootstrap |
| `packages/remote-go` | Trust/bundle/locator/inventory/host-policy/ticket/lease/pin state, VncAuth/DES + credential derivation, RFB 3.8 client core, `ownmesh-transfer` client + resume, AES-GCM journal + `needs_reselect`, pinned SSH client, C ABI/JNI transport core; Android JNI built/linked for two ABIs; Windows host C ABI trust tests and HarmonyOS verifier HAP built | HarmonyOS VPN/native bridge linking (fail closed today); real-device mobile VPN/routing/handover and platform keystore acceptance; SFTP browse client in this module; `go test -race` and fuzzing not run | All Go packages pass on Windows; `GOOS=linux CGO_ENABLED=0 go build` passes; Android JNI/c-shared builds and emulator ART tests passed; real mobile networking remains unverified |
| `apps/desktop` | Rust crates `ownmesh-trust`, `ownmesh-rfb`, `ownmesh-ssh`, `ownmesh-journal`; pinned patched noVNC 1.7.0; Tauri 2 shell `ownmesh-desktop`; CI `6623868` passed including real Go host-agent loopback files/RFB/revocation and TigerVNC tests; snapshot totals in client record | Packaged signed installer/Tauri WebView E2E against installed app with real host agent and TightVNC; native chooser/dialog; live OS vault backends (fail closed); updater/packaging and Windows signing | Actual installed workflow pending; desktop frontend/production WebView checks passed at snapshot; actual installed app and native platform vaults remain open |
| `apps/web` | Routes `/login`, `/overview`, `/devices`, `/permissions`, `/traffic`, `/security`, `/settings`, `/onboarding`; device lifecycle, bundle/locator QR, step-up, permissions, traffic gaps/table, security, settings; real control-plane fixture, OpenAPI type/wire checks, visual self-check; snapshot totals in client record | Full browser + Caddy/TLS E2E; Playwright suite; production deployment bundle; Tauri WebView host; real external egress metrics transport | Fixture runs in jsdom; snapshot totals are point-in-time; lint/typecheck/build/visual not re-run for this snapshot |
| `apps/android` | Kotlin/Compose app + domain logic, config validation, transfer queue, device-write intent ledger; API client/models, secure store, Keystore Binder handoff, AIDL VPN boundary; libbox 1.14.3 + remote-go JNI linked for arm64-v8a/x86_64 in full builds; explicit gVisor TUN policy; unsigned debug/release APKs; emulator consent/TUN probe and ART tests; snapshot totals in client record | Real routed VPN/join→final/network switching/battery/16 KiB kernel on device; production signing/R8 on device; physical device acceptance | Native engines linked in full builds but real mobile integration remains unverified; unsigned release APK remains close to the 65 MiB ceiling and above the 50 MiB target; counts are point-in-time |
| `apps/harmony` | ArkTS/ArkUI pages/features, onboarding/sign-in, i18n, HTTP transport, trust service, device-write intent keys/replay suppression, Node logic tests, project checks, generators; unsigned HAP builds (default carries no `.so`; optional verifier/config-check builds); snapshot totals in client record | HarmonyOS device/emulator runtime, NAPI calls, HUKS, VPN lifecycle, platform signing, real control-plane requests/E2E; default HAP does not link native Go engine/sing-box VPN extension; optional native verification builds are host-side checks only | Optional packages are unsigned; no HarmonyOS device or emulator run yet; counts are point-in-time |
| `packages/guards` | WFP/nftables plan generators, policy/grants, audit, canonical JSON, nonce store, signed recovery tickets, expiry supervisor, CLI; unit tests; isolated Linux Docker kernel tests and `9bbb381` CI `scripts/Dockerfile.nft` build/test on the recorded kernel/nft versions (see release readiness) | Application socket forced close, reboot persistence and Windows WFP remain unverified; Windows WFP native backend not shipped; systemd boot persistence not executed | Guards optional and disabled by default; evidence is isolated Docker on recorded kernel/nft versions, not a production host |

### Device write retry boundary

`POST /api/v1/devices`, `POST /api/v1/devices/{device}/actions` and
`DELETE /api/v1/devices/{device}` require one `Idempotency-Key` (8–128 URL-safe
characters). Receipts are scoped to the calling source admin device across login
refreshes; effective retention is `retention.idempotency_hours` (default 24 h, range
1–168 h). The same method/path/`If-Match`/canonical body replays the stored outcome with
`Idempotent-Replayed: true`; different input or uncertain external issuance returns
`409 idempotency_conflict`; concurrent work returns `409 idempotency_in_progress`; a
stale pending reservation returns `409 idempotency_conflict` for the remainder of
retention and is not automatically reissued. One-time `enroll`/`rotate-token` secrets are
omitted on replay (`replay_secret_omitted: true`); a replacement must be requested
explicitly with a fresh key after checking device state.

Clients keep unresolved keys in memory only, scoped to authenticated session/device
identity, operation, target and confirmed request fields. The same confirmed intent
reuses its key across retries; editing a draft or request field creates a new intent key
and does not clear all other saved keys. Cleanup differs by client: Web clears unresolved
dialog/scope keys on close, navigation, target change, account switch or sign-out and
drops late responses; Desktop shares the Web renderer lifecycle, Rust stores no keys and
never retries HTTP itself; HarmonyOS clears all intents on session/device identity switch,
sign-out, 401 expiry or Preview toggle, while closing/reopening the sheet or switching
devices only invalidates the in-flight attempt; Android clears all keys on new session
login, 401 expiry, logout or forget-local, while dismissing a dialog does not clear all
keys. On replay, clients discard one-time bundle/locator material and require explicit
fresh-key replacement. The current isolated Caddy/dual-TUN/Headscale run verified create
replay and altered-request conflict, `enroll` replay non-secret receipt, DELETE replay
returning the original response and the pre-test active-device list, and same-round
encrypted restore; see [Linux report 4](../reviews/linux-integration-report-4.md) and the
[client record](../reviews/client-integration.md).

## Blocked items (environment and inputs)

1. **M0.5 clean-host gate** — isolated Linux Compose and restore evidence exist, but clean-host generated single-host/split host-network templates, real systemd socket activation/boot ordering, public DNS/ACME, live TLS rotation, IPv6 data forwarding, continuous 24 h self-hosted soak and benchmark ledger are not verified. Final CI, guards socket-level and inventory results are pending.
2. **Packaged real client acceptance / closure evidence** — isolated real Headscale/Caddy/TUN and restore evidence plus real host-agent/TigerVNC CI tests exist; still missing packaged patched noVNC through installed Tauri + real host guard against real TightVNC/TigerVNC with full wire trace, complete G2/G3 closure matrix, installed Windows/Linux desktop workflows, and mobile hardware acceptance.
3. **Packaging toolchains** — Tauri installer build/Windows signing and installed WebView2/GTK E2E; Android production signing/real-device acceptance and 16 KiB kernel; DevEco Studio and protected self-hosted Windows runner for the mandatory release-tag HAP gate (unsigned local HAPs exist; default HAP has no native libs).
4. **Release signing and supply chain** — offline key ceremony, `release-key.pub`, signed manifests, SBOM/provenance, production image digests; `security/release-keys.json` `keys` is empty by design and image locks are synthetic.
5. **Go race/fuzz/native runtime** — `go test -race` and fuzzing are not recorded; Android JNI/libbox builds and the HarmonyOS verifier HAP exist, but cross-process Keystore/handover and real-device runtime acceptance remain open.
6. **Guards runtime boundaries** — isolated Linux Docker/CI kernel tests pass on the recorded kernel/nft versions, but application socket forced close, reboot persistence and Windows WFP remain unverified; nightly privileged runners are still required for full guards evidence.

## What "done" looks like for the M0.5 gate

The nine exit criteria in [design 14 §2 M0.5](../design/14-delivery-roadmap.md) must be executed and
recorded as scripted evidence (commands, environment, pinned versions, results, G2 focused
examples and G3 closure cases) under `tests/e2e/` or the release ticket: clean-host
single-host and split bootstrap with real Headscale; per-subject inventory across TTLs;
malicious SSH/RFB clients constrained by the host guard and monotonic lease; backup helper
freeze/quiesce and quarantined restore; Fresh gate semantics; UID/mount/socket/firewall
matrix under read-only rootfs; device lifecycle recovery path; the six G3 closure cases;
and the recorded evidence. Until then, keep the status as **in progress / BLOCKED** in
release notes and docs.

## Known documentation discrepancies to watch

- Component READMEs may carry older point-in-time test counts; for the pushed device-retry
  batch, snapshot totals are recorded only in [release readiness](../reviews/release-readiness-m0.5.md)
  and [client integration](../reviews/client-integration.md) and are not final counts while
  tests are still being added.
- `tools/meshctl/README.md` and the adopted `meshctl --help` output are authoritative for the
  CLI surface; `tools/README.md` mirrors them. Local helper commands are runnable, while
  `device`/`target` and `egress join|register|status` are explicit exit-4 placeholders and
  remaining orchestration/plan items are integration-in-progress or undelivered; do not
  describe the whole CLI as placeholder-only.
- Design documents describe the full target; design 10 includes commands not delivered by
  the current CLI (`meshctl upgrade`, `meshctl caddy apply-config`, `meshctl admin`,
  `meshctl egress rotate-token`, `up|down|status|audit|migrate-legacy|support bundle`).
  `meshctl device|target` and `meshctl egress join|register|status` exist only as explicit
  exit-4 placeholders. Label all of these accordingly in user-facing text.
  `docs/development/testing.md` still carries earlier snapshots; refresh it when those
  suites are next re-run.
